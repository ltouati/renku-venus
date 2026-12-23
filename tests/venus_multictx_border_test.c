/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * TDD regression tests for:
 *  1. EXACT_RES_ID namespace isolation from non-virgl Channel 0 blobs
 *  2. VENUS_CMD_BLOB_ATTACH / VENUS_CMD_BLOB_DETACH multi-context support & SEC isolation
 *  3. Multi-context out-of-order fence completion isolation in venus_client_wait_fence
 *  4. Server-side virgl ctx_attach_resource barrier without client fence pollution
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>

static int g_failures = 0;

#define CHECK(cond, msg, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

/* -------------------------------------------------------------------------- */
/* Minimal raw loopback client helper (for raw wire RPCs like BLOB_ATTACH)    */
/* -------------------------------------------------------------------------- */

struct raw_chan {
	int ctrl_fd;
	int shm_fd;
	uint8_t *shm_base;
	uint64_t shm_size;
	struct venus_shm_layout layout;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	uint32_t next_req_id;
};

static int
recv_ctrl_attach_rsp(int sock_fd, struct venus_ctrl_msg *rsp, int *out_fd)
{
	struct iovec iov = { .iov_base = rsp, .iov_len = sizeof(*rsp) };
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = u.buf;
	msg.msg_controllen = sizeof(u.buf);
	ssize_t n = recvmsg(sock_fd, &msg, 0);
	if (n != (ssize_t)sizeof(*rsp))
		return -1;
	int fd = -1;
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg != NULL && cmsg->cmsg_level == SOL_SOCKET &&
	    cmsg->cmsg_type == SCM_RIGHTS) {
		memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	}
	*out_fd = fd;
	return 0;
}

static int
raw_chan_open_class(const char *sock_path, uint32_t chan_class, struct raw_chan *rc)
{
	memset(rc, 0, sizeof(*rc));
	rc->ctrl_fd = -1;
	rc->shm_fd = -1;

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
	int connected = -1;
	for (int i = 0; i < 100; i++) {
		if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
			connected = 0;
			break;
		}
		usleep(20000);
	}
	if (connected != 0) {
		close(fd);
		return -1;
	}
	struct venus_ctrl_msg creq, crsp;
	memset(&creq, 0, sizeof(creq));
	creq.magic = VENUS_CTRL_MAGIC;
	creq.type = VENUS_CTRL_ATTACH_REQ;
	creq.channel_class = chan_class;
	if (send(fd, &creq, sizeof(creq), MSG_NOSIGNAL) != (ssize_t)sizeof(creq)) {
		close(fd);
		return -1;
	}
	int shm_fd = -1;
	if (recv_ctrl_attach_rsp(fd, &crsp, &shm_fd) != 0 || shm_fd < 0 ||
	    crsp.status < 0) {
		if (shm_fd >= 0)
			close(shm_fd);
		close(fd);
		return -1;
	}
	struct stat st;
	if (fstat(shm_fd, &st) != 0 || st.st_size < (off_t)VENUS_SHM_HEADER_SIZE) {
		close(shm_fd);
		close(fd);
		return -1;
	}
	void *map = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE,
		MAP_SHARED, shm_fd, 0);
	if (map == MAP_FAILED) {
		close(shm_fd);
		close(fd);
		return -1;
	}
	rc->ctrl_fd = fd;
	rc->shm_fd = shm_fd;
	rc->shm_base = (uint8_t *)map;
	rc->shm_size = (uint64_t)st.st_size;
	rc->hdr = (struct venus_shm_header *)map;
	if (venus_shm_validate_layout(rc->hdr, rc->shm_size, &rc->layout) != 0) {
		munmap(map, (size_t)st.st_size);
		close(shm_fd);
		close(fd);
		return -1;
	}
	venus_ring_bind_h2g_layout(rc->hdr, &rc->layout, true, &rc->h2g);
	venus_ring_bind_g2h_layout(rc->hdr, &rc->layout, true, &rc->g2h);
	rc->next_req_id = 1;
	return 0;
}

static void
raw_chan_close(struct raw_chan *rc)
{
	if (rc->shm_base != NULL && rc->shm_size > 0)
		munmap(rc->shm_base, (size_t)rc->shm_size);
	if (rc->shm_fd >= 0)
		close(rc->shm_fd);
	if (rc->ctrl_fd >= 0)
		close(rc->ctrl_fd);
	memset(rc, 0, sizeof(*rc));
	rc->ctrl_fd = -1;
	rc->shm_fd = -1;
}

static int
raw_chan_rpc(struct raw_chan *rc, uint32_t opcode, uint32_t ctx_id,
	const void *req_payload, uint32_t req_len,
	struct venus_msg_header *out_rsp_hdr, int timeout_ms)
{
	struct venus_msg_header hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = opcode;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = rc->next_req_id++;
	hdr.ctx_id = ctx_id;

	if (venus_ring_push(&rc->h2g, &hdr, req_payload, req_len, NULL) != 0)
		return VENUS_ERR_IO;

	uint8_t scratch[4096];
	for (int elapsed = 0; elapsed < timeout_ms; elapsed += 2) {
		struct venus_msg_header rh;
		int prc = venus_ring_pop(&rc->g2h, &rh, scratch, sizeof(scratch));
		if (prc == 0) {
			if (rh.request_id == hdr.request_id) {
				if (out_rsp_hdr != NULL)
					*out_rsp_hdr = rh;
				return rh.status;
			}
			continue;
		}
		usleep(2000);
	}
	return VENUS_ERR_TIMEDOUT;
}

static pid_t
spawn_guestd(const char *guestd_bin, const char *sock_path)
{
	unlink(sock_path);
	pid_t pid = fork();
	if (pid == 0) {
		execl(guestd_bin, guestd_bin, "--loopback", sock_path, (char *)NULL);
		_exit(127);
	}
	return pid;
}

static void
stop_guestd(pid_t pid, const char *sock_path)
{
	if (pid > 0) {
		kill(pid, SIGTERM);
		int st = 0;
		waitpid(pid, &st, 0);
	}
	unlink(sock_path);
}

/* -------------------------------------------------------------------------- */
/* Test 1 & 2 & 4: guestd EXACT_RES_ID, BLOB_ATTACH/DETACH & attach barrier   */
/* -------------------------------------------------------------------------- */

static void
test_guestd_multictx_and_exact_res_id(const char *guestd_bin)
{
	char sock_path[96];
	snprintf(sock_path, sizeof(sock_path), "/tmp/venus_multictx_test_%d.sock",
		(int)getpid());
	pid_t pid = spawn_guestd(guestd_bin, sock_path);
	CHECK(pid > 0, "failed to fork venus_guestd");
	if (pid <= 0)
		return;

	struct raw_chan ch0, ch1, ch2;
	CHECK(raw_chan_open_class(sock_path, VENUS_CHAN_CLASS_KMS_REALTIME, &ch0) == 0, "open ch0");
	CHECK(raw_chan_open_class(sock_path, VENUS_CHAN_CLASS_CLIENT_NORMAL, &ch1) == 0, "open ch1");
	CHECK(raw_chan_open_class(sock_path, VENUS_CHAN_CLASS_CLIENT_NORMAL, &ch2) == 0, "open ch2");

	/* Step 1: Channel 0 creates a non-virgl blob with resource_id = 7 (e.g. KMS scanout) */
	struct venus_cmd_blob_create bc0;
	memset(&bc0, 0, sizeof(bc0));
	bc0.resource_id = 7;
	bc0.blob_mem = VENUS_BLOB_MEM_GUEST;
	bc0.blob_flags = VENUS_BLOB_FLAG_MAPPABLE;
	bc0.blob_id = 0;
	bc0.shm_offset = ch0.layout.arena_offset;
	bc0.size = VENUS_PAGE_SIZE;
	int rc = raw_chan_rpc(&ch0, VENUS_CMD_BLOB_CREATE, 0, &bc0, sizeof(bc0), NULL, 2000);
	CHECK(rc == VENUS_OK, "ch0 non-virgl blob_create(res=7) expected OK, got %d", rc);

	/* Step 2: Channel 1 creates TWO virgl Venus contexts (ctx1=1, ctx2=2) */
	struct venus_cmd_ctx_create cc;
	memset(&cc, 0, sizeof(cc));
	cc.ctx_id = 1;
	cc.capset_id = VENUS_CAPSET_ID_VENUS;
	cc.flags = VENUS_CTX_FLAG_VIRGL_VENUS;
	snprintf(cc.name, sizeof(cc.name), "chrome-browser");
	cc.name_len = (uint32_t)strlen(cc.name);
	rc = raw_chan_rpc(&ch1, VENUS_CMD_CTX_CREATE, 1, &cc, sizeof(cc), NULL, 3000);
	CHECK(rc == VENUS_OK, "ch1 ctx1 create expected OK, got %d", rc);

	cc.ctx_id = 2;
	snprintf(cc.name, sizeof(cc.name), "chrome-gpu");
	cc.name_len = (uint32_t)strlen(cc.name);
	rc = raw_chan_rpc(&ch1, VENUS_CMD_CTX_CREATE, 2, &cc, sizeof(cc), NULL, 3000);
	CHECK(rc == VENUS_OK, "ch1 ctx2 create expected OK, got %d", rc);

	/* Step 3 (RED #1): Channel 1 creates EXACT_RES_ID blob with resource_id = 7
	 * on virgl ctx1. Non-virgl ch0 blob 7 must NOT collide with virgl ID namespace! */
	uint64_t fence_before = venus_atomic_load_acq(&ch1.hdr->completed_fence);
	struct venus_cmd_blob_create bc1;
	memset(&bc1, 0, sizeof(bc1));
	bc1.resource_id = 7;
	bc1.blob_mem = VENUS_BLOB_MEM_GUEST;
	bc1.blob_flags = VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_EXACT_RES_ID;
	bc1.blob_id = 0;
	bc1.shm_offset = ch1.layout.arena_offset;
	bc1.size = VENUS_PAGE_SIZE;
	rc = raw_chan_rpc(&ch1, VENUS_CMD_BLOB_CREATE, 1, &bc1, sizeof(bc1), NULL, 3000);
	CHECK(rc == VENUS_OK,
		"ch1 EXACT_RES_ID blob_create(res=7) collided with non-virgl ch0 blob (rc=%d)", rc);

	/* Step 4: Internal attach barrier must NOT leak to client completed_fence */
	uint64_t fence_after = venus_atomic_load_acq(&ch1.hdr->completed_fence);
	CHECK(fence_after == fence_before,
		"internal attach barrier leaked into client completed_fence (%llu -> %llu)",
		(unsigned long long)fence_before, (unsigned long long)fence_after);

	/* Step 5 (RED #2): Channel 1 attaches blob 7 to ctx2 via VENUS_CMD_BLOB_ATTACH */
	struct venus_cmd_blob_op bop;
	memset(&bop, 0, sizeof(bop));
	bop.resource_id = 7;
	rc = raw_chan_rpc(&ch1, VENUS_CMD_BLOB_ATTACH, 2, &bop, sizeof(bop), NULL, 3000);
	CHECK(rc == VENUS_OK, "ch1 BLOB_ATTACH(ctx=2, res=7) expected OK, got %d", rc);

	/* Step 6 (SEC): Channel 2 must NOT be allowed to attach Channel 1's blob */
	cc.ctx_id = 1;
	snprintf(cc.name, sizeof(cc.name), "other-client");
	cc.name_len = (uint32_t)strlen(cc.name);
	rc = raw_chan_rpc(&ch2, VENUS_CMD_CTX_CREATE, 1, &cc, sizeof(cc), NULL, 3000);
	CHECK(rc == VENUS_OK, "ch2 ctx1 create expected OK, got %d", rc);
	rc = raw_chan_rpc(&ch2, VENUS_CMD_BLOB_ATTACH, 1, &bop, sizeof(bop), NULL, 2000);
	CHECK(rc == VENUS_ERR_PERM, "ch2 cross-channel BLOB_ATTACH expected PERM, got %d", rc);

	/* Step 7 (RED #2b): Channel 1 detaches blob 7 from ctx2 via VENUS_CMD_BLOB_DETACH */
	rc = raw_chan_rpc(&ch1, VENUS_CMD_BLOB_DETACH, 2, &bop, sizeof(bop), NULL, 3000);
	CHECK(rc == VENUS_OK, "ch1 BLOB_DETACH(ctx=2, res=7) expected OK, got %d", rc);

	raw_chan_close(&ch2);
	raw_chan_close(&ch1);
	raw_chan_close(&ch0);
	stop_guestd(pid, sock_path);
}

/* -------------------------------------------------------------------------- */
/* Test 3: Multi-context out-of-order fence completion isolation              */
/* -------------------------------------------------------------------------- */

struct mock_fence_srv {
	int listen_fd;
	int shm_fd;
	uint8_t *shm_base;
	uint64_t shm_size;
	struct venus_shm_layout layout;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	volatile int release_fence1;
	volatile int stop;
};

static void *
mock_fence_srv_thread(void *arg)
{
	struct mock_fence_srv *s = (struct mock_fence_srv *)arg;
	int cfd = accept(s->listen_fd, NULL, NULL);
	if (cfd < 0)
		return NULL;

	/* Receive VENUS_CTRL_ATTACH_REQ and send VENUS_CTRL_ATTACH_RSP + shm_fd */
	struct venus_ctrl_msg creq, crsp;
	if (recv(cfd, &creq, sizeof(creq), 0) != (ssize_t)sizeof(creq)) {
		close(cfd);
		return NULL;
	}
	memset(&crsp, 0, sizeof(crsp));
	crsp.magic = VENUS_CTRL_MAGIC;
	crsp.type = VENUS_CTRL_ATTACH_RSP;
	crsp.status = 0;
	crsp.channel_id = 1;
	crsp.channel_class = creq.channel_class;
	crsp.shm_size = s->shm_size;
	crsp.area_id = -1;
	struct iovec iov = { .iov_base = &crsp, .iov_len = sizeof(crsp) };
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = u.buf;
	msg.msg_controllen = sizeof(u.buf);
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &s->shm_fd, sizeof(int));
	(void)sendmsg(cfd, &msg, 0);

	uint64_t pending_f1 = 0;
	uint64_t pending_f2 = 0;
	uint8_t payload[4096];

	while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
		struct venus_msg_header req;
		if (venus_ring_pop(&s->h2g, &req, payload, sizeof(payload)) == 0) {
			if (req.opcode == VENUS_CMD_HELLO) {
				struct venus_msg_header rsp = {0};
				struct venus_rsp_hello hr = {0};
				rsp.opcode = VENUS_RSP_HELLO;
				rsp.request_id = req.request_id;
				rsp.status = VENUS_OK;
				hr.protocol_version = VENUS_PROTOCOL_VERSION;
				hr.max_contexts = 64;
				snprintf(hr.device_name, sizeof(hr.device_name), "mock-fence");
				(void)venus_ring_push(&s->g2h, &rsp, &hr, sizeof(hr), NULL);
			} else if (req.opcode == VENUS_CMD_SUBMIT_CS &&
			           req.payload_size >= sizeof(struct venus_cmd_submit_cs)) {
				struct venus_cmd_submit_cs cmd;
				memcpy(&cmd, payload, sizeof(cmd));
				if (req.ctx_id == 1)
					pending_f1 = cmd.fence_id;
				else if (req.ctx_id == 2)
					pending_f2 = cmd.fence_id;

				if ((req.flags & VENUS_MSG_FLAG_SYNC) != 0) {
					struct venus_msg_header rsp = {0};
					rsp.opcode = VENUS_RSP_GENERIC;
					rsp.request_id = req.request_id;
					rsp.ctx_id = req.ctx_id;
					rsp.status = VENUS_OK;
					(void)venus_ring_push(&s->g2h, &rsp, NULL, 0, NULL);
				}

				/* Complete fence 2 (ctx 2) IMMEDIATELY while fence 1 (ctx 1) is still pending! */
				if (pending_f2 != 0) {
					struct venus_msg_header evh = {0};
					struct venus_evt_fence_signal ev = {0};
					evh.opcode = VENUS_EVT_FENCE_SIGNAL;
					evh.ctx_id = 2;
					ev.fence_id = pending_f2;
					ev.ring_idx = 0;
					(void)venus_ring_push(&s->g2h, &evh, &ev, sizeof(ev), NULL);
					pending_f2 = 0;
				}
			} else if ((req.flags & VENUS_MSG_FLAG_SYNC) != 0) {
				struct venus_msg_header rsp = {0};
				rsp.opcode = VENUS_RSP_GENERIC;
				rsp.request_id = req.request_id;
				rsp.ctx_id = req.ctx_id;
				rsp.status = VENUS_OK;
				(void)venus_ring_push(&s->g2h, &rsp, NULL, 0, NULL);
			}
		}

		if (pending_f1 != 0 && __atomic_load_n(&s->release_fence1, __ATOMIC_ACQUIRE)) {
			struct venus_msg_header evh = {0};
			struct venus_evt_fence_signal ev = {0};
			evh.opcode = VENUS_EVT_FENCE_SIGNAL;
			evh.ctx_id = 1;
			ev.fence_id = pending_f1;
			ev.ring_idx = 0;
			venus_atomic_store_rel(&s->hdr->completed_fence, pending_f1 + 1);
			(void)venus_ring_push(&s->g2h, &evh, &ev, sizeof(ev), NULL);
			pending_f1 = 0;
		}
		usleep(1000);
	}
	close(cfd);
	return NULL;
}

static void
test_out_of_order_multi_context_fence_wait(void)
{
	char sock_path[96];
	snprintf(sock_path, sizeof(sock_path), "/tmp/venus_ooo_fence_%d.sock", (int)getpid());
	unlink(sock_path);

	struct mock_fence_srv srv;
	memset(&srv, 0, sizeof(srv));
	srv.shm_size = 4U * 1024U * 1024U;
	srv.shm_fd = memfd_create("venus_ooo_test", MFD_CLOEXEC);
	CHECK(srv.shm_fd >= 0, "memfd_create");
	if (srv.shm_fd < 0)
		return;
	CHECK(ftruncate(srv.shm_fd, (off_t)srv.shm_size) == 0, "ftruncate");
	srv.shm_base = (uint8_t *)mmap(NULL, srv.shm_size, PROT_READ | PROT_WRITE,
		MAP_SHARED, srv.shm_fd, 0);
	CHECK(srv.shm_base != MAP_FAILED, "mmap");
	srv.hdr = (struct venus_shm_header *)srv.shm_base;
	CHECK(venus_shm_init(srv.shm_base, srv.shm_size, VENUS_DEFAULT_RING_SIZE) == 0,
		"venus_shm_init");
	CHECK(venus_shm_validate_layout(srv.hdr, srv.shm_size, &srv.layout) == 0,
		"venus_shm_validate_layout");
	srv.hdr->guest_status = VENUS_STATUS_GUEST_READY;
	venus_ring_bind_h2g_layout(srv.hdr, &srv.layout, false, &srv.h2g);
	venus_ring_bind_g2h_layout(srv.hdr, &srv.layout, false, &srv.g2h);

	srv.listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
	CHECK(bind(srv.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
	CHECK(listen(srv.listen_fd, 2) == 0, "listen");

	pthread_t tid;
	CHECK(pthread_create(&tid, NULL, mock_fence_srv_thread, &srv) == 0, "pthread_create");

	struct venus_client *c = NULL;
	int rc = venus_client_connect(sock_path, "ooo-test", &c);
	CHECK(rc == 0 && c != NULL, "venus_client_connect rc=%d", rc);
	if (c != NULL) {
		uint64_t f1 = 0, f2 = 0;
		rc = venus_client_submit_cs(c, 1, NULL, 0, NULL, 0, 0, true, &f1);
		CHECK(rc == 0 && f1 == 1, "submit f1 rc=%d f1=%llu", rc, (unsigned long long)f1);
		rc = venus_client_submit_cs(c, 2, NULL, 0, NULL, 0, 0, true, &f2);
		CHECK(rc == 0 && f2 == 2, "submit f2 rc=%d f2=%llu", rc, (unsigned long long)f2);

		/* Server completed f2 (ctx 2) immediately, while f1 (ctx 1) is still pending!
		 * Waiting on f1 MUST time out — NOT return VENUS_OK because f2 > f1 completed! */
		rc = venus_client_wait_fence(c, f1, 60);
		CHECK(rc == VENUS_ERR_TIMEDOUT,
			"wait_fence(f1=1) returned %d instead of TIMEDOUT when only f2=2 completed!", rc);

		/* Waiting on f2 MUST succeed immediately even though f1 is still pending */
		rc = venus_client_wait_fence(c, f2, 60);
		CHECK(rc == VENUS_OK,
			"wait_fence(f2=2) returned %d instead of OK after f2 completed", rc);

		/* Now release f1 on server -> wait_fence(f1) must succeed */
		__atomic_store_n(&srv.release_fence1, 1, __ATOMIC_RELEASE);
		rc = venus_client_wait_fence(c, f1, 500);
		CHECK(rc == VENUS_OK,
			"wait_fence(f1=1) after release returned %d instead of OK", rc);

		venus_client_disconnect(c);
	}

	__atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
	pthread_join(tid, NULL);
	close(srv.listen_fd);
	munmap(srv.shm_base, srv.shm_size);
	close(srv.shm_fd);
	unlink(sock_path);
}

int
main(int argc, char **argv)
{
	alarm(20);
	const char *guestd_bin = (argc > 1) ? argv[1] : "./guest/venus_guestd";
	printf("=== venus_multictx_border_test ===\n");
	test_guestd_multictx_and_exact_res_id(guestd_bin);
	test_out_of_order_multi_context_fence_wait();
	if (g_failures == 0) {
		printf("PASS: all multi-context & fence isolation tests passed\n");
		return 0;
	}
	fprintf(stderr, "FAILED: %d assertion(s) failed\n", g_failures);
	return 1;
}
