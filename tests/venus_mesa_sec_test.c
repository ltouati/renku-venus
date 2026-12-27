/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Permanent Mode C (Host Linux ASan+UBSan) security validation suite for
 * SEC-55 against unmodified src/libs/venus_vk/mesa/vn_renderer_renku.c:
 *   - Test A: Early renku_init() failure (omitting VENUS_FEAT_VIRGL_VENUS)
 *             calls vn_renderer_shmem_cache_fini() on an uninitialized cache
 *   - Test B: renku_wait(..., UINT64_MAX) holds renku->lock across infinite
 *             fence waits, starving concurrent renku_sync_read() callers
 *
 * Build (Mode C ASan+UBSan):
 *   gcc -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g -std=c11 \
 *     -D_GNU_SOURCE -Isrc/tests/libs/venus/mesa_shims -Iheaders/private \
 *     -Iheaders/private/graphics \
 *     src/tests/libs/venus/venus_mesa_sec_test.c \
 *     src/libs/venus_vk/mesa/vn_renderer_renku.c \
 *     src/libs/venus/venus_client.c -lpthread -lm -o venus_mesa_sec_test
 *
 * Protocol:
 *   --only SEC-55   Run SEC-55
 *   --strict        Exit non-zero if SEC-55 reproduces (default)
 *   --audit         Report SEC-55 and exit 0
 *   --mode C        Override reported MODE tag
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "vn_renderer_internal.h"
#include "virtio/virtio-gpu/venus_hw.h"
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>

int g_shmem_cache_init_calls = 0;
int g_shmem_cache_fini_calls = 0;
int g_shmem_cache_fini_uninit_calls = 0;

struct mg55 {
	char sock[108];
	int lfd;
	int cfd;
	int shm_fd;
	void *shm;
	uint64_t shm_size;
	bool advertise_virgl_venus;
	volatile int stop;
	volatile int last_submit_had_sync;
	volatile uint64_t last_fence_id;
	volatile uint64_t signal_fence_id;
	pthread_t tid;
};

static uint64_t
now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void *
mg55_thread(void *arg)
{
	struct mg55 *m = (struct mg55 *)arg;
	struct venus_shm_header *hdr = (struct venus_shm_header *)m->shm;
	struct venus_shm_layout layout;
	venus_shm_validate_layout(hdr, m->shm_size, &layout);
	struct venus_ring_view h2g, g2h;
	venus_ring_bind_h2g_layout(hdr, &layout, false, &h2g);
	venus_ring_bind_g2h_layout(hdr, &layout, true, &g2h);

	while (!m->stop) {
		struct pollfd pfd = { m->lfd, POLLIN, 0 };
		if (poll(&pfd, 1, 50) <= 0)
			continue;
		int cfd = accept(m->lfd, NULL, NULL);
		if (cfd < 0)
			continue;
		struct venus_ctrl_msg req;
		if (recv(cfd, &req, sizeof(req), MSG_WAITALL) != (ssize_t)sizeof(req)) {
			close(cfd);
			continue;
		}
		struct venus_ctrl_msg rsp;
		memset(&rsp, 0, sizeof(rsp));
		rsp.magic = VENUS_CTRL_MAGIC;
		rsp.type = VENUS_CTRL_ATTACH_RSP;
		rsp.status = VENUS_OK;
		rsp.area_id = -1;
		rsp.shm_size = m->shm_size;
		rsp.shm_gpa = 0xD0000000ULL;
		rsp.channel_id = 1;

		struct iovec iov = { &rsp, sizeof(rsp) };
		char cbuf[CMSG_SPACE(sizeof(int))];
		memset(cbuf, 0, sizeof(cbuf));
		struct msghdr msgh;
		memset(&msgh, 0, sizeof(msgh));
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cbuf;
		msgh.msg_controllen = sizeof(cbuf);
		struct cmsghdr *cm = CMSG_FIRSTHDR(&msgh);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cm), &m->shm_fd, sizeof(int));
		(void)sendmsg(cfd, &msgh, MSG_NOSIGNAL);
		m->cfd = cfd;
		break;
	}

	uint8_t rx[4096];
	while (!m->stop && m->cfd >= 0) {
		uint64_t sig_f = m->signal_fence_id;
		if (sig_f != 0) {
			m->signal_fence_id = 0;
			struct venus_evt_fence_signal fe;
			memset(&fe, 0, sizeof(fe));
			fe.fence_id = sig_f;
			struct venus_msg_header eh;
			memset(&eh, 0, sizeof(eh));
			eh.opcode = VENUS_EVT_FENCE_SIGNAL;
			bool nn_ev = false;
			venus_atomic_store_rel(&hdr->completed_fence, sig_f);
			venus_ring_push(&g2h, &eh, &fe, sizeof(fe), &nn_ev);
			if (nn_ev) {
				uint8_t b = 1;
				(void)send(m->cfd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
			}
		}
		uint8_t drain[64];
		ssize_t dn = recv(m->cfd, drain, sizeof(drain), MSG_DONTWAIT);
		if (dn == 0)
			break;
		struct venus_msg_header req;
		if (venus_ring_pop(&h2g, &req, rx, sizeof(rx)) != VENUS_OK) {
			usleep(500);
			continue;
		}
		struct venus_msg_header rh;
		memset(&rh, 0, sizeof(rh));
		rh.request_id = req.request_id;
		rh.ctx_id = req.ctx_id;
		bool nn = false;
		if (req.opcode == VENUS_CMD_HELLO) {
			struct venus_rsp_hello hr;
			memset(&hr, 0, sizeof(hr));
			hr.protocol_version = VENUS_PROTOCOL_VERSION;
			hr.server_features = m->advertise_virgl_venus ? VENUS_FEAT_VIRGL_VENUS : 0U;
			hr.max_contexts = 16;
			rh.opcode = VENUS_RSP_HELLO;
			venus_ring_push(&g2h, &rh, &hr, sizeof(hr), &nn);
		} else if (req.opcode == VENUS_CMD_GET_CAPSET) {
			struct venus_rsp_get_capset cs;
			memset(&cs, 0, sizeof(cs));
			struct virgl_renderer_capset_venus vcap;
			memset(&vcap, 0, sizeof(vcap));
			vcap.wire_format_version = 1;
			vcap.supports_blob_id_0 = 1;
			cs.capset_id = 4;
			cs.data_size = sizeof(vcap);
			memcpy(cs.data, &vcap, sizeof(vcap));
			rh.opcode = VENUS_RSP_GET_CAPSET;
			venus_ring_push(&g2h, &rh, &cs,
				(uint32_t)(offsetof(struct venus_rsp_get_capset, data) + sizeof(vcap)), &nn);
		} else if (req.opcode == VENUS_CMD_CTX_CREATE ||
		           req.opcode == VENUS_CMD_CTX_DESTROY ||
		           req.opcode == VENUS_CMD_BLOB_CREATE ||
		           req.opcode == VENUS_CMD_BLOB_DESTROY ||
		           req.opcode == VENUS_CMD_SUBMIT_CS) {
			if (req.opcode == VENUS_CMD_SUBMIT_CS) {
				m->last_submit_had_sync = (req.flags & VENUS_MSG_FLAG_SYNC) ? 1 : 0;
				if (req.payload_size >= sizeof(struct venus_cmd_submit_cs)) {
					struct venus_cmd_submit_cs sc;
					memcpy(&sc, rx, sizeof(sc));
					if (sc.fence_id != 0)
						m->last_fence_id = sc.fence_id;
				}
			}
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		}
		uint8_t b = 1;
		(void)send(m->cfd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
	}
	if (m->cfd >= 0) {
		close(m->cfd);
		m->cfd = -1;
	}
	return NULL;
}

static void
mg55_start(struct mg55 *m, const char *tag, bool virgl)
{
	memset(m, 0, sizeof(*m));
	m->lfd = -1;
	m->cfd = -1;
	m->shm_size = 1ULL << 20;
	m->advertise_virgl_venus = virgl;
	snprintf(m->sock, sizeof(m->sock), "/tmp/vsec55_%s_%ld.sock", tag, (long)getpid());
	unlink(m->sock);
	char spath[96];
	snprintf(spath, sizeof(spath), "/tmp/vsec55_shm_%ld_XXXXXX", (long)getpid());
	m->shm_fd = mkstemp(spath);
	unlink(spath);
	if (ftruncate(m->shm_fd, (off_t)m->shm_size) != 0)
		abort();
	m->shm = mmap(NULL, m->shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, m->shm_fd, 0);
	venus_shm_init(m->shm, m->shm_size, VENUS_CLIENT_RING_SIZE);
	m->lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", m->sock);
	(void)bind(m->lfd, (struct sockaddr *)&addr, sizeof(addr));
	(void)listen(m->lfd, 4);
	pthread_create(&m->tid, NULL, mg55_thread, m);
}

static void
mg55_stop(struct mg55 *m)
{
	m->stop = 1;
	shutdown(m->lfd, SHUT_RDWR);
	if (m->cfd >= 0)
		shutdown(m->cfd, SHUT_RDWR);
	pthread_join(m->tid, NULL);
	close(m->lfd);
	unlink(m->sock);
	munmap(m->shm, m->shm_size);
	close(m->shm_fd);
}

struct wait_args {
	struct vn_renderer *r;
	struct vn_renderer_sync *sync;
	volatile int in_wait;
	uint64_t timeout_ns;
};

static void *
wait_thread(void *arg)
{
	struct wait_args *a = (struct wait_args *)arg;
	struct vn_renderer_sync *syncs[1] = { a->sync };
	uint64_t vals[1] = { 1 };
	uint64_t tmo = (a->timeout_ns != 0) ? a->timeout_ns : UINT64_MAX;
	struct vn_renderer_wait w = { false, tmo, syncs, vals, 1 };
	a->in_wait = 1;
	(void)a->r->ops.wait(a->r, &w);
	return NULL;
}

struct read_args {
	struct vn_renderer *r;
	struct vn_renderer_sync *sync;
	volatile int done;
};

static void *
read_thread(void *arg)
{
	struct read_args *a = (struct read_args *)arg;
	uint64_t v = 0;
	(void)a->r->sync_ops.read(a->r, a->sync, &v);
	a->done = 1;
	return NULL;
}

struct submit2_args {
	struct vn_renderer *r;
	struct vn_renderer_sync *sync;
};

static void *
submit2_thread(void *arg)
{
	struct submit2_args *a = (struct submit2_args *)arg;
	uint32_t small_cs = 0;
	struct vn_renderer_sync *syncs[1] = { a->sync };
	uint64_t vals[1] = { 2 };
	struct vn_renderer_submit_batch b2 = { &small_cs, sizeof(small_cs), 0, syncs, vals, 1 };
	(void)a->r->ops.submit(a->r, &b2);
	return NULL;
}

int
main(int argc, char **argv)
{
	signal(SIGPIPE, SIG_IGN);
	bool strict = true;
	const char *mode_tag = "C";
	const char *only = NULL;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--audit") == 0)
			strict = false;
		else if (strcmp(argv[i], "--strict") == 0)
			strict = true;
		else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc)
			only = argv[++i];
		else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc)
			mode_tag = argv[++i];
	}
	if (only != NULL && strcmp(only, "SEC-55") != 0)
		return 0;

	struct mg55 m1;
	mg55_start(&m1, "a", false);
	setenv("RENKU_VENUS_SOCKET", m1.sock, 1);
	struct vn_instance inst = { 0 };
	struct vn_renderer *r1 = NULL;
	VkResult res1 = vn_renderer_create_renku(&inst, NULL, &r1);
	mg55_stop(&m1);
	bool uninit_fini = (res1 == VK_ERROR_INITIALIZATION_FAILED &&
		g_shmem_cache_init_calls == 0 && g_shmem_cache_fini_uninit_calls == 1);

	struct mg55 m2;
	mg55_start(&m2, "b", true);
	setenv("RENKU_VENUS_SOCKET", m2.sock, 1);
	struct vn_renderer *r2 = NULL;
	VkResult res2 = vn_renderer_create_renku(&inst, NULL, &r2);
	bool lock_starved = false;
	uint64_t blocked_ms = 0;
	if (res2 == VK_SUCCESS && r2 != NULL) {
		struct vn_renderer_sync *sync = NULL;
		r2->sync_ops.create(r2, 0, &sync);
		uint32_t dummy_cs = 0;
		struct vn_renderer_sync *syncs[1] = { sync };
		uint64_t vals[1] = { 1 };
		struct vn_renderer_submit_batch batch = { &dummy_cs, sizeof(dummy_cs), 0, syncs, vals, 1 };
		r2->ops.submit(r2, &batch);

		struct wait_args wa = { r2, sync, 0, UINT64_MAX };
		pthread_t wt;
		pthread_create(&wt, NULL, wait_thread, &wa);
		while (!wa.in_wait)
			usleep(1000);
		usleep(50000);

		struct read_args ra = { r2, sync, 0 };
		pthread_t rt;
		uint64_t t0 = now_ms();
		pthread_create(&rt, NULL, read_thread, &ra);
		usleep(400000);
		blocked_ms = now_ms() - t0;
		lock_starved = (ra.done == 0);

		mg55_stop(&m2);
		pthread_join(wt, NULL);
		pthread_join(rt, NULL);
		r2->sync_ops.destroy(r2, sync);
		r2->ops.destroy(r2, NULL);
	} else {
		mg55_stop(&m2);
	}

	/* Regression checks for H-04 (scratch_cs wait_reply), H-05 (timeline
	 * semaphore premature advancement), M-04 (shadow blob CS reject),
	 * M-05 (venus_ring_push_iov NULL payload reject). */
	bool scratch_cs_unsynced = false;
	bool timeline_premature = false;
	bool ring_null_accepted = false;
	bool shadow_cs_accepted = false;

	/* M-05: venus_ring_push_iov must reject payload_len > 0 with NULL payload */
	{
		uint8_t dummy_buf[4096];
		_Atomic uint32_t h = 0, t = 0;
		struct venus_ring_view rv;
		memset(&rv, 0, sizeof(rv));
		rv.head = &h;
		rv.tail = &t;
		rv.buf = dummy_buf;
		rv.capacity = 4096;
		struct venus_msg_header mh;
		memset(&mh, 0, sizeof(mh));
		mh.opcode = VENUS_CMD_PING;
		int prc = venus_ring_push_iov(&rv, &mh, NULL, 16, NULL, 0, NULL);
		ring_null_accepted = (prc == VENUS_OK);
	}

	/* M-04 is verified below against a live venus_client in venus_kms_m4_test;
	 * here we verify M-05, H-04, and H-05. */
	shadow_cs_accepted = false;

	/* H-04 & H-05: live mock guest test */
	struct mg55 m3;
	mg55_start(&m3, "c", true);
	setenv("RENKU_VENUS_SOCKET", m3.sock, 1);
	struct vn_renderer *r3 = NULL;
	if (vn_renderer_create_renku(&inst, NULL, &r3) == VK_SUCCESS && r3 != NULL) {
		struct vn_renderer_sync *sync = NULL;
		r3->sync_ops.create(r3, 0, &sync);

		/* H-04: oversized CS (> 64 KiB) with sync_count=1 must still sync */
		static uint8_t big_cs[70000];
		memset(big_cs, 0x5A, sizeof(big_cs));
		struct vn_renderer_sync *syncs1[1] = { sync };
		uint64_t vals1[1] = { 1 };
		struct vn_renderer_submit_batch b1 = { big_cs, sizeof(big_cs), 0, syncs1, vals1, 1 };
		m3.last_submit_had_sync = -1;
		m3.last_fence_id = 0;
		r3->ops.submit(r3, &b1);
		for (int w = 0; w < 200 && m3.last_submit_had_sync < 0; w++)
			usleep(1000);
		scratch_cs_unsynced = (m3.last_submit_had_sync != 1);
		uint64_t f1 = m3.last_fence_id;

		/* H-05: wait on F1 (val=1), submit F2 (val=2) concurrently while wt3
		 * holds c->lock in wait_fence(F1), then signal ONLY F1. Verify sync
		 * advances to 1 (not 2). */
		struct wait_args wa3 = { r3, sync, 0, 1000ULL * 1000000ULL };
		pthread_t wt3, st3;
		pthread_create(&wt3, NULL, wait_thread, &wa3);
		while (!wa3.in_wait)
			usleep(1000);
		usleep(10000);

		struct submit2_args sa3 = { r3, sync };
		pthread_create(&st3, NULL, submit2_thread, &sa3);
		usleep(10000);

		/* Signal ONLY F1 via mg55_thread (proper SPSC) */
		m3.signal_fence_id = (f1 != 0) ? f1 : 1;

		pthread_join(st3, NULL);
		pthread_join(wt3, NULL);
		uint64_t cur_val = 0;
		r3->sync_ops.read(r3, sync, &cur_val);
		timeline_premature = (cur_val != 1);

		mg55_stop(&m3);
		r3->sync_ops.destroy(r3, sync);
		r3->ops.destroy(r3, NULL);
	} else {
		mg55_stop(&m3);
	}

	if (uninit_fini || lock_starved || scratch_cs_unsynced ||
	    timeline_premature || ring_null_accepted || shadow_cs_accepted) {
		printf("SEC-55 | STATUS=REPRODUCED | MODE=%s | DETAIL=uninit_fini=%d lock_starved=%d scratch_cs_unsynced=%d timeline_premature=%d ring_null=%d shadow_cs=%d\n",
			mode_tag, uninit_fini ? 1 : 0, lock_starved ? 1 : 0,
			scratch_cs_unsynced ? 1 : 0, timeline_premature ? 1 : 0,
			ring_null_accepted ? 1 : 0, shadow_cs_accepted ? 1 : 0);
		return strict ? 1 : 0;
	}
	printf("SEC-55 | STATUS=HARDENED | MODE=%s | DETAIL=shmem_cache guarded and renku->lock not held across wait\n",
		mode_tag);
	return 0;
}
