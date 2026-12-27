/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 */

#ifndef __HAIKU__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __HAIKU__
#include <OS.h>
#endif

#define VENUS_NO_LEGACY_RING_BIND 1
#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_ring.h>

#define VENUS_DEFAULT_TIMEOUT_MS	5000U
#define VENUS_HANDSHAKE_TIMEOUT_MS	1000U
#define VENUS_PAUSE_ITERS		8000U
#define VENUS_YIELD_ITERS		16U
#define VENUS_SPIN_ITERS		200U
#define VENUS_MAX_CLIENT_SLOTS		4U
#define VENUS_BAR4_DIRECT_MAX_BO	(16ULL << 20)
#define VENUS_BAR4_HEADROOM_MIN		(48ULL << 20)
#define VENUS_SHADOW_POOL_SIZE		(256ULL << 20)
#define VENUS_CLIENT_OOO_FENCES		64U

struct venus_client {
	int ctrl_fd;
	void *shm_base;
	uint64_t shm_size;
	uint64_t shm_gpa;
#ifdef __HAIKU__
	area_id cloned_area;
#endif
	void *shadow_pool_base;
	uint64_t shadow_pool_size;
#ifdef __HAIKU__
	area_id shadow_pool_area;
#endif
	struct venus_shm_arena shadow_arena;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	struct venus_shm_arena arena;
	struct venus_rsp_hello server_info;

	pthread_mutex_t lock;
	uint32_t channel_id;
	uint32_t channel_flags;
	uint64_t next_request_id;
	uint64_t next_fence_id;
	uint32_t next_ctx_id;
	uint32_t next_resource_id;
	uint64_t highest_fence;
	uint64_t ooo_fences[VENUS_CLIENT_OOO_FENCES];
	uint32_t ooo_fence_next;
	VENUS_ATOMIC(uint64_t) last_hotplug_seq;
	uint64_t bounce_offset;
	uint64_t bounce_size;
};


#ifdef __HAIKU__
static pthread_mutex_t s_venus_active_areas_lock = PTHREAD_MUTEX_INITIALIZER;
static area_id s_venus_active_areas[64];
static size_t s_venus_active_area_count = 0;

static bool
venus_active_area_contains(area_id id)
{
	bool found = false;
	pthread_mutex_lock(&s_venus_active_areas_lock);
	for (size_t i = 0; i < s_venus_active_area_count; i++) {
		if (s_venus_active_areas[i] == id) {
			found = true;
			break;
		}
	}
	pthread_mutex_unlock(&s_venus_active_areas_lock);
	return found;
}

static bool
venus_active_area_register(area_id id)
{
	bool ok = false;
	pthread_mutex_lock(&s_venus_active_areas_lock);
	for (size_t i = 0; i < s_venus_active_area_count; i++) {
		if (s_venus_active_areas[i] == id) {
			pthread_mutex_unlock(&s_venus_active_areas_lock);
			return false;
		}
	}
	if (s_venus_active_area_count < 64) {
		s_venus_active_areas[s_venus_active_area_count++] = id;
		ok = true;
	}
	pthread_mutex_unlock(&s_venus_active_areas_lock);
	return ok;
}

static void
venus_active_area_unregister(area_id id)
{
	pthread_mutex_lock(&s_venus_active_areas_lock);
	for (size_t i = 0; i < s_venus_active_area_count; i++) {
		if (s_venus_active_areas[i] == id) {
			s_venus_active_areas[i] =
				s_venus_active_areas[--s_venus_active_area_count];
			break;
		}
	}
	pthread_mutex_unlock(&s_venus_active_areas_lock);
}
#endif


static void
venus_client_lock(struct venus_client *c)
{
	pthread_mutex_lock(&c->lock);
}


static void
venus_client_unlock(struct venus_client *c)
{
	pthread_mutex_unlock(&c->lock);
}


static void
venus_client_record_fence_event_locked(struct venus_client *c, uint64_t fence_id)
{
	if (fence_id == 0 || fence_id <= c->highest_fence)
		return;
	for (uint32_t i = 0; i < VENUS_CLIENT_OOO_FENCES; i++) {
		if (c->ooo_fences[i] == fence_id)
			return;
	}
	c->ooo_fences[c->ooo_fence_next] = fence_id;
	c->ooo_fence_next = (c->ooo_fence_next + 1U) % VENUS_CLIENT_OOO_FENCES;
}


static bool
venus_client_fence_signaled_locked(const struct venus_client *c, uint64_t fence_id)
{
	if (fence_id == 0 || fence_id <= c->highest_fence)
		return true;
	for (uint32_t i = 0; i < VENUS_CLIENT_OOO_FENCES; i++) {
		if (c->ooo_fences[i] == fence_id)
			return true;
	}
	return false;
}


static uint64_t
venus_alloc_request_id(struct venus_client *c)
{
	return ++c->next_request_id;
}


static uint32_t
venus_alloc_ctx_id(struct venus_client *c)
{
	uint32_t id = ++c->next_ctx_id;
	if (id == 0)
		id = ++c->next_ctx_id;
	return id;
}


static uint32_t
venus_alloc_resource_id(struct venus_client *c)
{
	uint32_t id = (c->next_resource_id + 1U) & 0x00FFFFFFU;
	if (id == 0)
		id = 1U;
	c->next_resource_id = id;
	return id;
}


static uint64_t
venus_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}


static int
venus_ctrl_send_all(int fd, const struct venus_ctrl_msg *msg)
{
	const uint8_t *p = (const uint8_t *)msg;
	size_t remain = sizeof(*msg);

	while (remain > 0) {
		ssize_t n = send(fd, p, remain, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT)
				return VENUS_ERR_TIMEDOUT;
			return venus_from_errno(errno);
		}
		if (n == 0)
			return VENUS_ERR_PIPE;
		p += (size_t)n;
		remain -= (size_t)n;
	}
	return 0;
}


static int
venus_ctrl_recv_attach(int fd, struct venus_ctrl_msg *msg_out, int *fd_out)
{
	uint8_t *dst = (uint8_t *)msg_out;
	size_t got = 0;
	uint64_t deadline = venus_monotonic_ms() + VENUS_HANDSHAKE_TIMEOUT_MS;
	int first_fd = -1;

	*fd_out = -1;

	while (got < sizeof(*msg_out)) {
		uint64_t now = venus_monotonic_ms();
		if (now >= deadline) {
			if (first_fd >= 0)
				close(first_fd);
			return VENUS_ERR_TIMEDOUT;
		}

		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		uint64_t rem = deadline - now;
		int wait_ms = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
		if (wait_ms < 1)
			wait_ms = 1;

		int prc = poll(&pfd, 1, wait_ms);
		if (prc < 0) {
			if (errno == EINTR)
				continue;
			if (first_fd >= 0)
				close(first_fd);
			return venus_from_errno(errno);
		}
		if (prc == 0) {
			if (first_fd >= 0)
				close(first_fd);
			return VENUS_ERR_TIMEDOUT;
		}

		struct iovec iov;
		struct msghdr msgh;
		union {
			char buf[CMSG_SPACE(sizeof(int) * 16)];
			struct cmsghdr align;
		} cmsg_buf;

		memset(&msgh, 0, sizeof(msgh));
		memset(&cmsg_buf, 0, sizeof(cmsg_buf));
		iov.iov_base = dst + got;
		iov.iov_len = sizeof(*msg_out) - got;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsg_buf.buf;
		msgh.msg_controllen = sizeof(cmsg_buf.buf);

		int rflags = 0;
#ifdef MSG_CMSG_CLOEXEC
		rflags |= MSG_CMSG_CLOEXEC;
#endif
		ssize_t n;
		do {
			n = recvmsg(fd, &msgh, rflags);
		} while (n < 0 && errno == EINTR);

		if (n < 0) {
			int err = errno;
			if (first_fd >= 0)
				close(first_fd);
			if (err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT)
				return VENUS_ERR_TIMEDOUT;
			return venus_from_errno(err);
		}

		struct cmsghdr *cmsg;
		for (cmsg = CMSG_FIRSTHDR(&msgh); cmsg != NULL;
		     cmsg = CMSG_NXTHDR(&msgh, cmsg)) {
			if (cmsg->cmsg_level == SOL_SOCKET &&
			    cmsg->cmsg_type == SCM_RIGHTS &&
			    cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
				size_t data_len = (size_t)cmsg->cmsg_len - CMSG_LEN(0);
				size_t nfds = data_len / sizeof(int);
				const uint8_t *fd_bytes = (const uint8_t *)CMSG_DATA(cmsg);
				for (size_t i = 0; i < nfds; i++) {
					int received_fd = -1;
					memcpy(&received_fd, fd_bytes + i * sizeof(int),
						sizeof(int));
					if (received_fd < 0)
						continue;
					if (first_fd < 0) {
						(void)fcntl(received_fd, F_SETFD, FD_CLOEXEC);
						first_fd = received_fd;
					} else {
						close(received_fd);
					}
				}
			}
		}

		if (n == 0) {
			if (first_fd >= 0)
				close(first_fd);
			return VENUS_ERR_PROTO;
		}
		got += (size_t)n;
	}

	*fd_out = first_fd;
	return 0;
}


static int
venus_kick_guest(struct venus_client *c)
{
	struct venus_ctrl_msg kick;
	memset(&kick, 0, sizeof(kick));
	kick.magic = VENUS_CTRL_MAGIC;
	kick.type = VENUS_CTRL_KICK_GUEST;
	kick.channel_id = c->channel_id;
	int rc = venus_ctrl_send_all(c->ctrl_fd, &kick);
	if (rc < 0)
		return VENUS_ERR_PIPE;
	venus_atomic_store_rel(&c->hdr->h2g_doorbells,
		venus_atomic_load_rlx(&c->hdr->h2g_doorbells) + 1);
	return VENUS_OK;
}


static int
venus_drain_ctrl_events(struct venus_client *c)
{
	struct venus_ctrl_msg ev;
	for (;;) {
		ssize_t n = recv(c->ctrl_fd, &ev, sizeof(ev), MSG_DONTWAIT);
		if (n == 0)
			return VENUS_ERR_PIPE;
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				return 0;
			return VENUS_ERR_PIPE;
		}
	}
}


static int
venus_wait_guest_activity(struct venus_client *c, uint64_t deadline_ms,
	uint64_t target_fence)
{
	struct pollfd pfd;

	if (venus_monotonic_ms() >= deadline_ms)
		return VENUS_ERR_TIMEDOUT;

	/* Short user-space spin before blocking in poll() for fast GPU frames */
	for (unsigned int i = 0; i < 2000; i++) {
		if (venus_ring_used(&c->g2h) > 0)
			return 0;
		if (target_fence != 0 &&
		    venus_atomic_load_acq(&c->hdr->completed_fence) >= target_fence)
			return 0;
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}

	uint64_t now = venus_monotonic_ms();
	if (now >= deadline_ms)
		return VENUS_ERR_TIMEDOUT;

	uint64_t remain = deadline_ms - now;
	int wait_ms = (remain > 4ULL) ? 4 : (int)remain;
	if (wait_ms < 1)
		wait_ms = 1;

	venus_atomic_store_seq(&c->hdr->host_waiting, 1);
	venus_atomic_fence_seq();

	if (venus_ring_used(&c->g2h) > 0 ||
	    (target_fence != 0 &&
	     venus_atomic_load_acq(&c->hdr->completed_fence) >= target_fence)) {
		venus_atomic_store_rel(&c->hdr->host_waiting, 0);
		return 0;
	}

	pfd.fd = c->ctrl_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;

	int rc = poll(&pfd, 1, wait_ms);
	venus_atomic_store_rel(&c->hdr->host_waiting, 0);

	if (rc > 0) {
		if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 &&
		    (pfd.revents & POLLIN) == 0)
			return VENUS_ERR_PIPE;
		if (venus_drain_ctrl_events(c) < 0)
			return VENUS_ERR_PIPE;
	}
	return 0;
}


static int
venus_push_h2g_blocking(struct venus_client *c,
	const struct venus_msg_header *msg,
	const void *payload, uint32_t payload_len,
	const void *extra, uint32_t extra_len,
	uint32_t timeout_ms)
{
	uint64_t deadline = venus_monotonic_ms() + timeout_ms;
	bool need_notify = false;
	unsigned int spins = 0;

	for (;;) {
		int rc = venus_ring_push_iov(&c->h2g, msg, payload, payload_len,
			extra, extra_len, &need_notify);
		if (rc == 0) {
			venus_atomic_store_rel(&c->hdr->h2g_messages,
				venus_atomic_load_rlx(&c->hdr->h2g_messages) + 1);
			if (need_notify) {
				int krc = venus_kick_guest(c);
				if (krc < 0)
					return krc;
			}
			return 0;
		}
		if (rc != VENUS_ERR_AGAIN)
			return rc;

		/* Ring full: nudge guest and wait briefly. */
		if (venus_kick_guest(c) < 0)
			return VENUS_ERR_PIPE;
		if (spins++ < VENUS_SPIN_ITERS) {
			sched_yield();
			continue;
		}
		if (venus_monotonic_ms() >= deadline)
			return VENUS_ERR_TIMEDOUT;
		usleep(500);
	}
}


static int
venus_wait_reply_locked(struct venus_client *c, uint64_t request_id,
	uint32_t expected_opcode, void *rsp_buf, uint32_t rsp_cap,
	uint32_t *rsp_len_out, uint32_t timeout_ms)
{
	uint64_t deadline = venus_monotonic_ms() + timeout_ms;
	uint8_t scratch[VENUS_MAX_MSG_PAYLOAD];
	unsigned int pauses = 0;
	unsigned int yields = 0;
	unsigned int non_matching = 0;

	for (;;) {
		struct venus_msg_header hdr;
		int rc = venus_ring_pop(&c->g2h, &hdr, scratch, sizeof(scratch));
		if (rc == 0) {
			pauses = 0;
			yields = 0;
			if (hdr.opcode == VENUS_EVT_FENCE_SIGNAL &&
			    hdr.payload_size >= sizeof(struct venus_evt_fence_signal)) {
				struct venus_evt_fence_signal evt;
				memcpy(&evt, scratch, sizeof(evt));
				venus_client_record_fence_event_locked(c, evt.fence_id);
			} else if (hdr.opcode == VENUS_EVT_KMS_HOTPLUG &&
			    hdr.payload_size >= sizeof(struct venus_evt_kms_hotplug)) {
				struct venus_evt_kms_hotplug evt;
				memcpy(&evt, scratch, sizeof(evt));
				uint64_t prev = venus_atomic_load_acq(&c->last_hotplug_seq);
				if (evt.hotplug_seq > prev)
					venus_atomic_store_rel(&c->last_hotplug_seq, evt.hotplug_seq);
			} else if (hdr.opcode == VENUS_EVT_GUEST_SHUTDOWN) {
				return VENUS_ERR_PIPE;
			} else if (hdr.request_id == request_id) {
				if (hdr.status < 0)
					return hdr.status;
				if (expected_opcode != 0 &&
				    hdr.opcode != expected_opcode)
					return VENUS_ERR_PROTO;
				if (hdr.payload_size > rsp_cap)
					return VENUS_ERR_NOBUFS;
				if (hdr.payload_size > 0 && rsp_buf != NULL)
					memcpy(rsp_buf, scratch, hdr.payload_size);
				if (rsp_len_out != NULL)
					*rsp_len_out = hdr.payload_size;
				return VENUS_OK;
			}
			/* Enforce deadline & yield under non-matching G2H event floods. */
			non_matching++;
			if ((non_matching & 15U) == 0U && venus_monotonic_ms() >= deadline)
				return VENUS_ERR_TIMEDOUT;
			if ((non_matching & 255U) == 0U)
				sched_yield();
			continue;
		}
		if (rc != VENUS_ERR_AGAIN)
			return rc;

		if (pauses < VENUS_PAUSE_ITERS) {
			pauses++;
#if defined(__x86_64__) || defined(__i386__)
			__builtin_ia32_pause();
#endif
			continue;
		}
		if (yields < VENUS_YIELD_ITERS) {
			yields++;
			sched_yield();
			continue;
		}
		rc = venus_wait_guest_activity(c, deadline, 0);
		if (rc < 0)
			return rc;
	}
}


static int
venus_send_hello_locked(struct venus_client *c, const char *client_name)
{
	struct venus_msg_header hdr;
	struct venus_cmd_hello cmd;
	uint32_t rsp_len = 0;
	int rc;

	memset(&hdr, 0, sizeof(hdr));
	memset(&cmd, 0, sizeof(cmd));

	hdr.opcode = VENUS_CMD_HELLO;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = 0;

	cmd.protocol_version = VENUS_PROTOCOL_VERSION;
	cmd.client_features = VENUS_FEAT_VIRGL_VENUS | VENUS_FEAT_VULKAN_DIRECT
		| VENUS_FEAT_BLOB_ZERO_COPY | VENUS_FEAT_TIMELINE_FENCE
		| VENUS_FEAT_PRESENT_BLIT;
	if (client_name != NULL) {
		snprintf(cmd.client_name, sizeof(cmd.client_name), "%s",
			client_name);
	} else {
		snprintf(cmd.client_name, sizeof(cmd.client_name),
			"renku-venus-client");
	}

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc < 0)
		return rc;

	/* Always kick on initial handshake in case guest is waiting. */
	venus_kick_guest(c);

	rc = venus_wait_reply_locked(c, hdr.request_id, VENUS_RSP_HELLO,
		&c->server_info, sizeof(c->server_info), &rsp_len,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc < 0)
		return rc;
	if (rsp_len < sizeof(c->server_info))
		return VENUS_ERR_PROTO;
	if (c->server_info.protocol_version != VENUS_PROTOCOL_VERSION)
		return VENUS_ERR_PROTONOSUPPORT;
	c->server_info.device_name[sizeof(c->server_info.device_name) - 1] = '\0';
	c->server_info.backend_name[sizeof(c->server_info.backend_name) - 1] = '\0';

	return VENUS_OK;
}


int
venus_client_connect_ex(const char *socket_path, const char *client_name,
	uint32_t channel_class, struct venus_client **out_client)
{
	struct venus_client *c;
	struct sockaddr_un addr;
	struct venus_ctrl_msg req, rsp;
	int shm_fd = -1;
	int rc;

	if (out_client == NULL)
		return VENUS_ERR_INVALID;
	*out_client = NULL;

	/*
	 * Legacy pre-hardening binaries (e.g., external HaikuPorts Mesa ICD
	 * built against an older venus_mesa_winsys.h header) baked the old
	 * world-writable "/tmp/renku-venus.sock" default path. Redirect that
	 * exact legacy default to the hardened root-owned runtime socket so
	 * existing binaries keep working and can never be squatted via /tmp.
	 */
	if (socket_path == NULL || socket_path[0] == '\0'
		|| strcmp(socket_path, "/tmp/renku-venus.sock") == 0) {
		socket_path = VENUS_CTRL_DEFAULT_SOCKET;
	}

	c = (struct venus_client *)calloc(1, sizeof(*c));
	if (c == NULL)
		return VENUS_ERR_NOMEM;

	c->ctrl_fd = -1;
#ifdef __HAIKU__
	c->cloned_area = -1;
	c->shadow_pool_area = -1;
#endif
	pthread_mutex_init(&c->lock, NULL);

#ifdef SOCK_CLOEXEC
	c->ctrl_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
	c->ctrl_fd = socket(AF_UNIX, SOCK_STREAM, 0);
#endif
	if (c->ctrl_fd < 0) {
		rc = venus_from_errno(errno);
		goto fail;
	}
#ifndef SOCK_CLOEXEC
	(void)fcntl(c->ctrl_fd, F_SETFD, FD_CLOEXEC);
#endif

	{
		struct timeval tv;
		tv.tv_sec = VENUS_HANDSHAKE_TIMEOUT_MS / 1000U;
		tv.tv_usec = (VENUS_HANDSHAKE_TIMEOUT_MS % 1000U) * 1000U;
		(void)setsockopt(c->ctrl_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(c->ctrl_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(socket_path) >= sizeof(addr.sun_path)) {
		rc = VENUS_ERR_NAMETOOLONG;
		goto fail;
	}
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

	if (connect(c->ctrl_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		rc = venus_from_errno(errno);
		goto fail;
	}

#ifdef SO_PEERCRED
	{
		struct ucred cred;
		socklen_t cred_len = sizeof(cred);
		if (getsockopt(c->ctrl_fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0
		    || cred_len != sizeof(cred)) {
			rc = VENUS_ERR_PERM;
			goto fail;
		}
		bool is_default_sock = (strcmp(socket_path, VENUS_CTRL_DEFAULT_SOCKET) == 0
			|| strcmp(socket_path, VENUS_CTRL_RUNTIME_DIR "/renku-venus.sock") == 0
			|| strcmp(socket_path, "/var/run/renku-venus.sock") == 0);
		if (is_default_sock) {
			if (cred.uid != 0) {
				rc = VENUS_ERR_PERM;
				goto fail;
			}
		} else {
			if (cred.uid != 0 && cred.uid != geteuid()) {
				rc = VENUS_ERR_PERM;
				goto fail;
			}
		}
	}
#endif

	memset(&req, 0, sizeof(req));
	req.magic = VENUS_CTRL_MAGIC;
	req.type = VENUS_CTRL_ATTACH_REQ;
	req.channel_class = channel_class;
	rc = venus_ctrl_send_all(c->ctrl_fd, &req);
	if (rc < 0)
		goto fail;

	rc = venus_ctrl_recv_attach(c->ctrl_fd, &rsp, &shm_fd);
	if (rc < 0)
		goto fail;
	if (rsp.magic != VENUS_CTRL_MAGIC || rsp.type != VENUS_CTRL_ATTACH_RSP) {
		rc = VENUS_ERR_PROTO;
		goto fail;
	}
	if (rsp.status < 0) {
		rc = rsp.status;
		goto fail;
	}
	if (rsp.shm_size < VENUS_SHM_HEADER_SIZE
	    || rsp.shm_size > (512ULL * 1024ULL * 1024ULL)
	    || rsp.shm_size > (uint64_t)SIZE_MAX) {
		rc = VENUS_ERR_INVALID;
		goto fail;
	}

	c->shm_size = rsp.shm_size;
	c->shm_gpa = rsp.shm_gpa;
	c->channel_id = rsp.channel_id;
	c->channel_flags = rsp.channel_class;

#ifdef __HAIKU__
	if (rsp.area_id >= 0) {
		if (shm_fd >= 0) {
			close(shm_fd);
			shm_fd = -1;
		}
		thread_info tinfo;
		team_id my_team = (get_thread_info(find_thread(NULL), &tinfo) == B_OK)
			? tinfo.team : -1;
		area_info ainfo;
		if (my_team >= 0
		    && !venus_active_area_contains((area_id)rsp.area_id)
		    && get_area_info((area_id)rsp.area_id, &ainfo) == B_OK
		    && ainfo.team == my_team
		    && strcmp(ainfo.name, "venus_shm_xfer") == 0) {
			if (ainfo.address == NULL || (uint64_t)ainfo.size < c->shm_size) {
				delete_area((area_id)rsp.area_id);
				rc = VENUS_ERR_INVALID;
				goto fail;
			}
			if (!venus_active_area_register((area_id)rsp.area_id)) {
				delete_area((area_id)rsp.area_id);
				rc = VENUS_ERR_INVALID;
				goto fail;
			}
			c->cloned_area = (area_id)rsp.area_id;
			c->shm_base = ainfo.address;
		} else if (venus_active_area_contains((area_id)rsp.area_id)) {
			/* Reject forged area_id colliding with an already-live client. */
			rc = VENUS_ERR_INVALID;
			goto fail;
		} else {
			void *addr_ptr = NULL;
			area_id cloned = clone_area("venus_shm_client", &addr_ptr,
				B_ANY_ADDRESS, B_READ_AREA | B_WRITE_AREA,
				(area_id)rsp.area_id);
			if (cloned < 0) {
				rc = VENUS_ERR_ACCES;
				goto fail;
			}
			if (get_area_info(cloned, &ainfo) != B_OK
			    || (uint64_t)ainfo.size < c->shm_size) {
				delete_area(cloned);
				rc = VENUS_ERR_INVALID;
				goto fail;
			}
			if (!venus_active_area_register(cloned)) {
				delete_area(cloned);
				rc = VENUS_ERR_NOMEM;
				goto fail;
			}
			c->cloned_area = cloned;
			c->shm_base = addr_ptr;
		}
	} else
#endif
	if (shm_fd >= 0) {
		struct stat st;
		if (fstat(shm_fd, &st) != 0 || !S_ISREG(st.st_mode)
		    || st.st_size < 0 || (uint64_t)st.st_size < c->shm_size) {
			rc = VENUS_ERR_INVALID;
			goto fail;
		}
		void *mapped = mmap(NULL, (size_t)c->shm_size,
			PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
		close(shm_fd);
		shm_fd = -1;
		if (mapped == MAP_FAILED) {
			rc = venus_from_errno(errno);
			goto fail;
		}
		c->shm_base = mapped;
	} else {
		rc = VENUS_ERR_INVALID;
		goto fail;
	}

	c->hdr = (struct venus_shm_header *)c->shm_base;
	struct venus_shm_layout layout;
	rc = venus_shm_validate_layout(c->hdr, c->shm_size, &layout);
	if (rc < 0)
		goto fail;

	venus_ring_bind_h2g_layout(c->hdr, &layout, true, &c->h2g);
	venus_ring_bind_g2h_layout(c->hdr, &layout, true, &c->g2h);

	/* Each channel owns its entire isolated private SHM data arena. */
	rc = venus_arena_init(&c->arena, layout.arena_offset, layout.arena_size);
	if (rc < 0)
		goto fail;

	venus_client_lock(c);
	rc = venus_send_hello_locked(c, client_name);
	venus_client_unlock(c);
	if (rc < 0)
		goto fail;

	*out_client = c;
	return 0;

fail:
	if (shm_fd >= 0)
		close(shm_fd);
	venus_client_disconnect(c);
	return rc;
}


int
venus_client_connect(const char *socket_path, const char *client_name,
	struct venus_client **out_client)
{
	return venus_client_connect_ex(socket_path, client_name,
		VENUS_CHAN_CLASS_CLIENT_NORMAL, out_client);
}


uint32_t
venus_client_channel_id(const struct venus_client *c)
{
	return (c != NULL) ? c->channel_id : 0U;
}


uint32_t
venus_client_channel_flags(const struct venus_client *c)
{
	return (c != NULL) ? c->channel_flags : 0U;
}


uint32_t
venus_client_active_channel_mask(const struct venus_client *c)
{
	if (c == NULL || c->hdr == NULL)
		return 0U;
	if (c->hdr->channel_dir.magic != VENUS_CHAN_DIR_MAGIC)
		return 0U;
	return venus_atomic_load_acq(&c->hdr->channel_dir.active_mask);
}


uint32_t
venus_client_find_channel_for_pid(const struct venus_client *c, uint32_t pid)
{
	if (c == NULL || c->hdr == NULL || pid == 0)
		return 0U;
	if (c->hdr->channel_dir.magic != VENUS_CHAN_DIR_MAGIC)
		return 0U;

	uint32_t max_ch = c->hdr->channel_dir.max_channels;
	if (max_ch > VENUS_MAX_CHANNELS)
		max_ch = VENUS_MAX_CHANNELS;

	uint32_t active = venus_atomic_load_acq(&c->hdr->channel_dir.active_mask);
	for (uint32_t ch = 1U; ch < max_ch; ch++) {
		if ((active & (1U << ch)) == 0U)
			continue;
		const struct venus_channel_slot *slot = &c->hdr->channel_dir.slots[ch];
		if (venus_atomic_load_acq(&slot->host_state) == VENUS_CHAN_STATE_ACTIVE
		    && slot->peer_pid == pid) {
			return ch;
		}
	}
	return 0U;
}


void
venus_client_disconnect(struct venus_client *c)
{
	if (c == NULL)
		return;

#ifdef __HAIKU__
	if (c->shadow_pool_area >= 0) {
		delete_area(c->shadow_pool_area);
		c->shadow_pool_area = -1;
		c->shadow_pool_base = NULL;
		c->shadow_pool_size = 0;
	}
	if (c->cloned_area >= 0) {
		venus_active_area_unregister(c->cloned_area);
		delete_area(c->cloned_area);
		c->cloned_area = -1;
		c->shm_base = NULL;
	}
#endif
	if (c->shadow_pool_base != NULL && c->shadow_pool_size > 0) {
		munmap(c->shadow_pool_base, (size_t)c->shadow_pool_size);
		c->shadow_pool_base = NULL;
		c->shadow_pool_size = 0;
	}
	if (c->shm_base != NULL) {
		munmap(c->shm_base, (size_t)c->shm_size);
		c->shm_base = NULL;
	}
	if (c->ctrl_fd >= 0) {
		close(c->ctrl_fd);
		c->ctrl_fd = -1;
	}
	pthread_mutex_destroy(&c->lock);
	free(c);
}


const struct venus_rsp_hello *
venus_client_info(const struct venus_client *c)
{
	if (c == NULL)
		return NULL;
	return &c->server_info;
}


int
venus_client_ping(struct venus_client *c, uint32_t timeout_ms)
{
	struct venus_msg_header hdr;
	uint64_t nonce = 0x52454E4B55475055ULL;
	uint64_t echoed = 0;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL)
		return VENUS_ERR_INVALID;
	if (timeout_ms == 0)
		timeout_ms = VENUS_DEFAULT_TIMEOUT_MS;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_PING;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	nonce ^= hdr.request_id;

	rc = venus_push_h2g_blocking(c, &hdr, &nonce, sizeof(nonce), NULL, 0,
		timeout_ms);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id, VENUS_RSP_PONG,
			&echoed, sizeof(echoed), &rsp_len, timeout_ms);
		if (rc == 0 && (rsp_len != sizeof(echoed) || echoed != nonce))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_get_capset(struct venus_client *c, uint32_t capset_id,
	uint32_t capset_version, struct venus_rsp_get_capset *out_capset)
{
	struct venus_msg_header hdr;
	struct venus_cmd_get_capset cmd;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || out_capset == NULL)
		return VENUS_ERR_INVALID;

	memset(out_capset, 0, sizeof(*out_capset));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_GET_CAPSET;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	cmd.capset_id = capset_id;
	cmd.capset_version = capset_version;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GET_CAPSET, out_capset, sizeof(*out_capset),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0) {
			const size_t hdr_size = offsetof(struct venus_rsp_get_capset, data);
			if (rsp_len < hdr_size
			    || out_capset->data_size > VENUS_CAPSET_MAX_DATA
			    || out_capset->data_size > rsp_len - hdr_size) {
				memset(out_capset, 0, sizeof(*out_capset));
				rc = VENUS_ERR_PROTO;
			}
		}
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_ctx_create_ex(struct venus_client *c, uint32_t capset_id,
	uint32_t flags, const char *name, uint32_t *out_ctx_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_ctx_create cmd;
	uint32_t ctx_id;
	int rc;

	if (c == NULL || out_ctx_id == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	ctx_id = venus_alloc_ctx_id(c);

	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_CTX_CREATE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	memset(&cmd, 0, sizeof(cmd));
	cmd.ctx_id = ctx_id;
	cmd.capset_id = capset_id;
	cmd.flags = flags;
	if (name != NULL) {
		snprintf(cmd.name, sizeof(cmd.name), "%s", name);
		cmd.name_len = (uint32_t)strlen(cmd.name);
	}

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	if (rc == 0)
		*out_ctx_id = ctx_id;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_ctx_create(struct venus_client *c, uint32_t capset_id,
	const char *name, uint32_t *out_ctx_id)
{
	return venus_client_ctx_create_ex(c, capset_id, 0U, name, out_ctx_id);
}


int
venus_client_ctx_destroy(struct venus_client *c, uint32_t ctx_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_ctx_destroy cmd;
	int rc;

	if (c == NULL || ctx_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_CTX_DESTROY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	cmd.ctx_id = ctx_id;
	cmd.reserved = 0;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_blob_create(struct venus_client *c, uint32_t ctx_id,
	uint32_t blob_mem, uint32_t blob_flags, uint64_t blob_id, uint64_t size,
	struct venus_blob *out_blob)
{
	return venus_client_blob_create_with_id(c, ctx_id, 0, blob_mem,
		blob_flags, blob_id, size, out_blob);
}


int
venus_client_blob_create_with_id(struct venus_client *c, uint32_t ctx_id,
	uint32_t requested_res_id, uint32_t blob_mem, uint32_t blob_flags,
	uint64_t blob_id, uint64_t size, struct venus_blob *out_blob)
{
	struct venus_msg_header hdr;
	struct venus_cmd_blob_create cmd;
	uint64_t shm_offset = 0;
	uint64_t aligned_size;
	uint32_t res_id;
	int rc;

	if (c == NULL || out_blob == NULL || size == 0)
		return VENUS_ERR_INVALID;
	if (requested_res_id >= 0x01000000U)
		return VENUS_ERR_INVALID;

	aligned_size = venus_align_page(size);
	if (aligned_size < size)
		return VENUS_ERR_OVERFLOW;

	venus_client_lock(c);

	/*
	 * HOST3D blobs are backed by guest/GPU memory and synced explicitly via
	 * VENUS_CMD_BLOB_SYNC. Keep their CPU shadow in normal host RAM
	 * (shm_offset == 0) and stream through a reusable BAR4 bounce window so
	 * large textures/staging buffers and window resizes never exhaust the
	 * per-client BAR4 SHM arena.
	 */
	bool want_host_shadow = (blob_mem == VENUS_BLOB_MEM_HOST3D &&
		(blob_flags & VENUS_BLOB_FLAG_HOST_SHADOW) != 0);
	uint32_t wire_flags = blob_flags & ~VENUS_BLOB_FLAG_HOST_SHADOW;
	/*
	 * Prefer direct BAR4 WB placement for active <= VENUS_BAR4_DIRECT_MAX_BO
	 * HOST3D BOs while keeping >= VENUS_BAR4_HEADROOM_MIN BAR4 headroom for
	 * rings, shmems, and the bounce window; spill larger or overflow BOs
	 * cleanly into host RAM.
	 */
	bool prefer_direct_bar4 = (want_host_shadow &&
		(blob_flags & VENUS_BLOB_FLAG_MAPPABLE) != 0 &&
		aligned_size <= VENUS_BAR4_DIRECT_MAX_BO &&
		venus_arena_free_bytes(&c->arena) >= aligned_size + VENUS_BAR4_HEADROOM_MIN);
	if (want_host_shadow && !prefer_direct_bar4 && aligned_size <= (1ULL << 30)) {
		void *host_buf = NULL;
		bool from_pool = false;
		uint64_t pool_off = 0;
#ifdef __HAIKU__
		area_id shadow_area = -1;
#endif
		/*
		 * Lazily allocate a single demand-paged 128 MiB host-RAM shadow
		 * pool so all spilled HOST3D BOs share one Haiku area (and one
		 * NVMM hmapping slot in nested VMMs) while using zero physical
		 * RAM for untouched pages.
		 */
		if (c->shadow_pool_base == NULL && aligned_size <= VENUS_SHADOW_POOL_SIZE) {
			void *pool_buf = NULL;
#ifdef __HAIKU__
			void *src_buf = NULL;
			area_id src_area = create_area("venus_shadow_pool_src", &src_buf,
				B_ANY_ADDRESS, (size_t)VENUS_SHADOW_POOL_SIZE, B_NO_LOCK,
				B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA);
			if (src_area >= 0) {
				area_id pa = clone_area("venus_host_shadow_pool", &pool_buf,
					B_ANY_ADDRESS, B_READ_AREA | B_WRITE_AREA, src_area);
				delete_area(src_area);
				if (pa >= 0) {
					c->shadow_pool_area = pa;
					c->shadow_pool_base = pool_buf;
					c->shadow_pool_size = VENUS_SHADOW_POOL_SIZE;
					(void)venus_arena_init(&c->shadow_arena, 0,
						VENUS_SHADOW_POOL_SIZE);
				}
			}
#else
			pool_buf = mmap(NULL, (size_t)VENUS_SHADOW_POOL_SIZE,
				PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (pool_buf != MAP_FAILED) {
				c->shadow_pool_base = pool_buf;
				c->shadow_pool_size = VENUS_SHADOW_POOL_SIZE;
				(void)venus_arena_init(&c->shadow_arena, 0,
					VENUS_SHADOW_POOL_SIZE);
			}
#endif
		}
		if (c->shadow_pool_base != NULL &&
		    venus_arena_alloc(&c->shadow_arena, aligned_size, &pool_off) == 0) {
			host_buf = (uint8_t *)c->shadow_pool_base + pool_off;
			from_pool = true;
		} else {
#ifdef __HAIKU__
			void *src_buf = NULL;
			area_id src_area = create_area("venus_host_shadow_src", &src_buf,
				B_ANY_ADDRESS, (size_t)aligned_size, B_NO_LOCK,
				B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA);
			if (src_area >= 0) {
				shadow_area = clone_area("venus_host_shadow", &host_buf,
					B_ANY_ADDRESS, B_READ_AREA | B_WRITE_AREA, src_area);
				delete_area(src_area);
				if (shadow_area < 0)
					host_buf = NULL;
			}
#else
			host_buf = mmap(NULL, (size_t)aligned_size,
				PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (host_buf == MAP_FAILED)
				host_buf = NULL;
#endif
		}
		if (host_buf != NULL) {
			if (requested_res_id != 0) {
				res_id = requested_res_id;
				if (res_id <= 0x00FFFFFFU && res_id > c->next_resource_id)
					c->next_resource_id = res_id;
			} else {
				res_id = venus_alloc_resource_id(c);
			}

			memset(&hdr, 0, sizeof(hdr));
			hdr.opcode = VENUS_CMD_BLOB_CREATE;
			hdr.flags = VENUS_MSG_FLAG_SYNC;
			hdr.request_id = venus_alloc_request_id(c);
			hdr.ctx_id = ctx_id;

			memset(&cmd, 0, sizeof(cmd));
			cmd.resource_id = res_id;
			cmd.blob_mem = blob_mem;
			cmd.blob_flags = wire_flags;
			cmd.blob_id = blob_id;
			cmd.shm_offset = 0;
			cmd.size = aligned_size;

			rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd),
				NULL, 0, VENUS_DEFAULT_TIMEOUT_MS);
			if (rc == 0) {
				rc = venus_wait_reply_locked(c, hdr.request_id,
					VENUS_RSP_GENERIC, NULL, 0, NULL,
					VENUS_DEFAULT_TIMEOUT_MS);
			}
			if (rc == 0) {
				out_blob->resource_id = res_id;
				out_blob->shm_offset = 0;
				out_blob->size = aligned_size;
				out_blob->host_ptr = host_buf;
				venus_client_unlock(c);
				return 0;
			}
			if (from_pool) {
				(void)venus_arena_free(&c->shadow_arena, pool_off, aligned_size);
			} else {
#ifdef __HAIKU__
				if (shadow_area >= 0)
					delete_area(shadow_area);
#else
				munmap(host_buf, (size_t)aligned_size);
#endif
			}
			if (rc != VENUS_ERR_INVALID) {
				venus_client_unlock(c);
				return rc;
			}
			/* Legacy guest rejected shm_offset==0: fall back to BAR4 arena. */
		}
	}

	rc = venus_arena_alloc(&c->arena, aligned_size, &shm_offset);
	if (rc < 0) {
		venus_client_unlock(c);
		return rc;
	}

	if (requested_res_id != 0) {
		res_id = requested_res_id;
		if (res_id <= 0x00FFFFFFU && res_id > c->next_resource_id)
			c->next_resource_id = res_id;
	} else {
		res_id = venus_alloc_resource_id(c);
	}
	memset((uint8_t *)c->shm_base + shm_offset, 0, (size_t)aligned_size);

	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_BLOB_CREATE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	memset(&cmd, 0, sizeof(cmd));
	cmd.resource_id = res_id;
	cmd.blob_mem = blob_mem;
	cmd.blob_flags = wire_flags;
	cmd.blob_id = blob_id;
	cmd.shm_offset = shm_offset;
	cmd.size = aligned_size;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	if (rc < 0) {
		(void)venus_arena_free(&c->arena, shm_offset, aligned_size);
		venus_client_unlock(c);
		return rc;
	}

	out_blob->resource_id = res_id;
	out_blob->shm_offset = shm_offset;
	out_blob->size = aligned_size;
	out_blob->host_ptr = (uint8_t *)c->shm_base + shm_offset;

	venus_client_unlock(c);
	return 0;
}


int
venus_client_blob_destroy(struct venus_client *c, uint32_t ctx_id,
	struct venus_blob *blob)
{
	struct venus_msg_header hdr;
	struct venus_cmd_blob_op cmd;
	int rc;

	if (c == NULL || blob == NULL || blob->resource_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_BLOB_DESTROY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	cmd.resource_id = blob->resource_id;
	cmd.reserved = 0;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}

	if (blob->shm_offset == 0) {
		if (blob->host_ptr != NULL && blob->size > 0) {
			uintptr_t ptr_u = (uintptr_t)blob->host_ptr;
			uintptr_t pool_u = (uintptr_t)c->shadow_pool_base;
			if (c->shadow_pool_base != NULL &&
			    ptr_u >= pool_u &&
			    ptr_u - pool_u < c->shadow_pool_size) {
				(void)venus_arena_free(&c->shadow_arena,
					(uint64_t)(ptr_u - pool_u), blob->size);
			} else {
#ifdef __HAIKU__
				area_id shadow_area = area_for(blob->host_ptr);
				if (shadow_area >= 0)
					delete_area(shadow_area);
#else
				munmap(blob->host_ptr, (size_t)blob->size);
#endif
			}
		}
	} else {
		(void)venus_arena_free(&c->arena, blob->shm_offset, blob->size);
	}
	memset(blob, 0, sizeof(*blob));
	venus_client_unlock(c);
	return rc;
}


static int
venus_client_blob_ctx_op(struct venus_client *c, uint32_t opcode,
	uint32_t ctx_id, uint32_t resource_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_blob_op cmd;
	int rc;

	if (c == NULL || ctx_id == 0 || resource_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = opcode;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	cmd.resource_id = resource_id;
	cmd.reserved = 0;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_blob_attach(struct venus_client *c, uint32_t ctx_id,
	uint32_t resource_id)
{
	return venus_client_blob_ctx_op(c, VENUS_CMD_BLOB_ATTACH, ctx_id,
		resource_id);
}


int
venus_client_blob_detach(struct venus_client *c, uint32_t ctx_id,
	uint32_t resource_id)
{
	return venus_client_blob_ctx_op(c, VENUS_CMD_BLOB_DETACH, ctx_id,
		resource_id);
}


int
venus_client_blob_sync_range(struct venus_client *c, uint32_t ctx_id,
	const struct venus_blob *blob, uint32_t direction,
	uint64_t offset, uint64_t size,
	uint64_t *dirty_start_out, uint64_t *dirty_end_out)
{
	struct venus_msg_header hdr;
	struct venus_cmd_blob_sync cmd;
	int rc;

	if (c == NULL || blob == NULL || blob->resource_id == 0 || size == 0)
		return VENUS_ERR_INVALID;
	if (direction != VENUS_BLOB_SYNC_TO_DEVICE &&
	    direction != VENUS_BLOB_SYNC_FROM_DEVICE)
		return VENUS_ERR_INVALID;
	if (offset > blob->size || size > blob->size - offset)
		return VENUS_ERR_INVALID;

	if (dirty_start_out != NULL)
		*dirty_start_out = offset;
	if (dirty_end_out != NULL)
		*dirty_end_out = offset + size;

	venus_client_lock(c);
	if (blob->shm_offset == 0) {
		if (blob->host_ptr == NULL) {
			venus_client_unlock(c);
			return VENUS_ERR_INVALID;
		}
		if (c->bounce_size == 0) {
			static const uint64_t kBounceSizes[] = {
				4ULL * 1024ULL * 1024ULL,
				1ULL * 1024ULL * 1024ULL,
				256ULL * 1024ULL,
				64ULL * 1024ULL
			};
			for (size_t i = 0; i < sizeof(kBounceSizes) / sizeof(kBounceSizes[0]); i++) {
				uint64_t boff = 0;
				if (venus_arena_alloc(&c->arena, kBounceSizes[i], &boff) == 0) {
					c->bounce_offset = boff;
					c->bounce_size = kBounceSizes[i];
					break;
				}
			}
			if (c->bounce_size == 0) {
				venus_client_unlock(c);
				return VENUS_ERR_NOMEM;
			}
		}

		uint8_t *bounce_ptr = (uint8_t *)c->shm_base + c->bounce_offset;
		uint64_t done = 0;
		rc = 0;
		while (done < size) {
			uint64_t chunk = size - done;
			if (chunk > c->bounce_size)
				chunk = c->bounce_size;

			if (direction == VENUS_BLOB_SYNC_TO_DEVICE) {
				memcpy(bounce_ptr,
					(const uint8_t *)blob->host_ptr + offset + done,
					(size_t)chunk);
			}

			memset(&hdr, 0, sizeof(hdr));
			hdr.opcode = VENUS_CMD_BLOB_SYNC;
			hdr.flags = VENUS_MSG_FLAG_SYNC;
			hdr.request_id = venus_alloc_request_id(c);
			hdr.ctx_id = ctx_id;

			memset(&cmd, 0, sizeof(cmd));
			cmd.resource_id = blob->resource_id;
			cmd.direction = direction;
			cmd.offset = offset + done;
			cmd.size = chunk;

			uint64_t bounce_off = c->bounce_offset;
			rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd),
				&bounce_off, (uint32_t)sizeof(bounce_off),
				VENUS_DEFAULT_TIMEOUT_MS);
			if (rc == 0) {
				rc = venus_wait_reply_locked(c, hdr.request_id,
					VENUS_RSP_GENERIC, NULL, 0, NULL,
					VENUS_DEFAULT_TIMEOUT_MS);
			}
			if (rc < 0)
				break;

			if (direction == VENUS_BLOB_SYNC_FROM_DEVICE) {
				memcpy((uint8_t *)blob->host_ptr + offset + done,
					bounce_ptr, (size_t)chunk);
			}
			done += chunk;
		}
		venus_client_unlock(c);
		return rc;
	}

	bool want_dirty = (direction == VENUS_BLOB_SYNC_FROM_DEVICE &&
		dirty_start_out != NULL && dirty_end_out != NULL);

	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_BLOB_SYNC;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	memset(&cmd, 0, sizeof(cmd));
	cmd.resource_id = blob->resource_id;
	cmd.direction = direction | (want_dirty ? VENUS_BLOB_SYNC_FLAG_DIRTY_RANGE : 0U);
	cmd.offset = offset;
	cmd.size = size;

	uint64_t dirty_rsp[2] = { offset, offset + size };
	uint32_t rsp_len = 0;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, want_dirty ? dirty_rsp : NULL,
			want_dirty ? (uint32_t)sizeof(dirty_rsp) : 0U,
			want_dirty ? &rsp_len : NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	if (rc == 0 && want_dirty && rsp_len >= sizeof(dirty_rsp)) {
		uint64_t ds = dirty_rsp[0];
		uint64_t de = dirty_rsp[1];
		if (ds <= de && de <= blob->size) {
			*dirty_start_out = ds;
			*dirty_end_out = de;
		}
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_blob_sync(struct venus_client *c, uint32_t ctx_id,
	const struct venus_blob *blob, uint32_t direction,
	uint64_t offset, uint64_t size)
{
	return venus_client_blob_sync_range(c, ctx_id, blob, direction,
		offset, size, NULL, NULL);
}


int
venus_client_blob_get_map_info(struct venus_client *c, uint32_t ctx_id,
	uint32_t resource_id, struct venus_rsp_blob_map_info *out_info)
{
	struct venus_msg_header hdr;
	struct venus_cmd_blob_op cmd;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || resource_id == 0 || out_info == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_BLOB_GET_MAP_INFO;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	cmd.resource_id = resource_id;
	cmd.reserved = 0;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_BLOB_GET_MAP_INFO, out_info, sizeof(*out_info),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_info))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_blob_export_scanout(struct venus_client *c, uint32_t ctx_id,
	const struct venus_cmd_blob_export_scanout *cmd,
	struct venus_rsp_blob_export_scanout *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || cmd->resource_id == 0 || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_BLOB_EXPORT_SCANOUT;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_BLOB_EXPORT_SCANOUT, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_submit_cs(struct venus_client *c, uint32_t ctx_id,
	const struct venus_blob *cs_blob, uint64_t cs_offset,
	const void *inline_data, uint32_t cs_size, uint32_t ring_idx,
	bool wait_reply, uint64_t *out_fence_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_submit_cs cmd;
	uint64_t fence_id = 0;
	const void *extra = NULL;
	uint32_t extra_len = 0;
	int rc;

	if (c == NULL || (cs_size == 0 && out_fence_id == NULL))
		return VENUS_ERR_INVALID;

	if (cs_size > 0) {
		if (cs_blob != NULL) {
			if (cs_blob->shm_offset == 0 ||
			    cs_offset > cs_blob->size ||
			    cs_size > cs_blob->size - cs_offset)
				return VENUS_ERR_INVALID;
		} else {
			if (inline_data == NULL ||
			    cs_size > VENUS_MAX_MSG_PAYLOAD - (uint32_t)sizeof(cmd))
				return VENUS_ERR_MSGSIZE;
			extra = inline_data;
			extra_len = cs_size;
		}
	}

	venus_client_lock(c);
	if (out_fence_id != NULL) {
		fence_id = ++c->next_fence_id;
		if (fence_id == 0)
			fence_id = ++c->next_fence_id;
	}

	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_SUBMIT_CS;
	hdr.flags = (wait_reply ? VENUS_MSG_FLAG_SYNC : 0U)
		| (fence_id != 0 ? VENUS_MSG_FLAG_FENCE : 0U);
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	memset(&cmd, 0, sizeof(cmd));
	cmd.ring_idx = ring_idx;
	cmd.cs_size = cs_size;
	cmd.fence_id = fence_id;
	if (cs_blob != NULL) {
		cmd.cs_resource_id = cs_blob->resource_id;
		cmd.cs_shm_offset = cs_blob->shm_offset + cs_offset;
		cmd.inline_size = 0;
	} else {
		cmd.inline_size = cs_size;
	}

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd),
		extra, extra_len, VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0 && wait_reply) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	if (rc == 0 && out_fence_id != NULL)
		*out_fence_id = fence_id;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_wait_fence(struct venus_client *c, uint64_t fence_id,
	uint32_t timeout_ms)
{
	uint64_t deadline;
	uint8_t scratch[VENUS_MAX_MSG_PAYLOAD];
	unsigned int pauses = 0;
	unsigned int yields = 0;
	unsigned int non_matching = 0;

	if (c == NULL)
		return VENUS_ERR_INVALID;
	if (fence_id == 0)
		return VENUS_OK;
	if (timeout_ms == 0)
		timeout_ms = VENUS_DEFAULT_TIMEOUT_MS;

	deadline = venus_monotonic_ms() + timeout_ms;

	/* Fast lock-free check against shared timeline counter first. */
	if (venus_atomic_load_acq(&c->hdr->completed_fence) >= fence_id)
		return VENUS_OK;

	venus_client_lock(c);
	for (;;) {
		uint64_t shared_done = venus_atomic_load_acq(&c->hdr->completed_fence);
		if (shared_done > c->highest_fence)
			c->highest_fence = shared_done;
		if (venus_client_fence_signaled_locked(c, fence_id)) {
			venus_client_unlock(c);
			return VENUS_OK;
		}

		struct venus_msg_header hdr;
		int rc = venus_ring_pop(&c->g2h, &hdr, scratch, sizeof(scratch));
		if (rc == 0) {
			pauses = 0;
			yields = 0;
			if (hdr.opcode == VENUS_EVT_FENCE_SIGNAL &&
			    hdr.payload_size >= sizeof(struct venus_evt_fence_signal)) {
				struct venus_evt_fence_signal evt;
				memcpy(&evt, scratch, sizeof(evt));
				venus_client_record_fence_event_locked(c, evt.fence_id);
				if (venus_client_fence_signaled_locked(c, fence_id)) {
					venus_client_unlock(c);
					return VENUS_OK;
				}
			} else if (hdr.opcode == VENUS_EVT_KMS_HOTPLUG &&
			    hdr.payload_size >= sizeof(struct venus_evt_kms_hotplug)) {
				struct venus_evt_kms_hotplug evt;
				memcpy(&evt, scratch, sizeof(evt));
				uint64_t prev = venus_atomic_load_acq(&c->last_hotplug_seq);
				if (evt.hotplug_seq > prev)
					venus_atomic_store_rel(&c->last_hotplug_seq, evt.hotplug_seq);
			} else if (hdr.opcode == VENUS_EVT_GUEST_SHUTDOWN) {
				venus_client_unlock(c);
				return VENUS_ERR_PIPE;
			}
			non_matching++;
			if ((non_matching & 15U) == 0U && venus_monotonic_ms() >= deadline) {
				venus_client_unlock(c);
				return VENUS_ERR_TIMEDOUT;
			}
			if ((non_matching & 255U) == 0U)
				sched_yield();
			continue;
		}
		if (rc != VENUS_ERR_AGAIN) {
			venus_client_unlock(c);
			return rc;
		}

		if (pauses < VENUS_PAUSE_ITERS) {
			pauses++;
#if defined(__x86_64__) || defined(__i386__)
			__builtin_ia32_pause();
#endif
			continue;
		}
		if (yields < VENUS_YIELD_ITERS) {
			yields++;
			sched_yield();
			continue;
		}
		rc = venus_wait_guest_activity(c, deadline, fence_id);
		if (rc < 0) {
			venus_client_unlock(c);
			return rc;
		}
	}
}


int
venus_client_present_blit(struct venus_client *c, uint32_t ctx_id,
	uint32_t src_resource_id, const struct venus_blob *dst_blob,
	uint32_t width, uint32_t height, uint32_t stride, uint32_t format,
	uint32_t frame_index, struct venus_rsp_present_blit *out_rsp)
{
	struct venus_msg_header hdr;
	struct venus_cmd_present_blit cmd;
	struct venus_rsp_present_blit rsp;
	uint32_t rsp_len = 0;
	uint64_t needed;
	int rc;

	if (c == NULL || dst_blob == NULL || width == 0 || height == 0
	    || dst_blob->shm_offset == 0)
		return VENUS_ERR_INVALID;
	if ((uint64_t)stride < (uint64_t)width * 4ULL)
		return VENUS_ERR_INVALID;
	if ((uint64_t)height > UINT64_MAX / (uint64_t)stride)
		return VENUS_ERR_INVALID;
	needed = (uint64_t)stride * (uint64_t)height;
	if (needed > dst_blob->size)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_PRESENT_BLIT;
	hdr.flags = VENUS_MSG_FLAG_SYNC | VENUS_MSG_FLAG_FENCE;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	memset(&cmd, 0, sizeof(cmd));
	cmd.src_resource_id = src_resource_id;
	cmd.dst_resource_id = dst_blob->resource_id;
	cmd.dst_shm_offset = dst_blob->shm_offset;
	cmd.width = width;
	cmd.height = height;
	cmd.stride = stride;
	cmd.format = format;
	cmd.frame_index = frame_index;
	cmd.fence_id = ++c->next_fence_id;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_PRESENT_BLIT, &rsp, sizeof(rsp), &rsp_len,
			VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(rsp))
			rc = VENUS_ERR_PROTO;
	}
	if (rc == 0 && out_rsp != NULL)
		*out_rsp = rsp;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_vk_exec(struct venus_client *c, uint32_t ctx_id,
	const void *req_data, uint32_t req_size,
	void *rsp_buf, uint32_t rsp_cap, uint32_t *out_rsp_size)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || req_data == NULL || req_size == 0 ||
	    req_size > VENUS_MAX_MSG_PAYLOAD)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VK_EXEC;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	hdr.ctx_id = ctx_id;

	rc = venus_push_h2g_blocking(c, &hdr, req_data, req_size, NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VK_EXEC, rsp_buf, rsp_cap, out_rsp_size,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_kms_get_config(struct venus_client *c,
	struct venus_rsp_kms_get_config *out_cfg)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || out_cfg == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_KMS_GET_CONFIG;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, NULL, 0, NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		memset(out_cfg, 0, sizeof(*out_cfg));
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_KMS_GET_CONFIG, out_cfg, sizeof(*out_cfg),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_cfg))
			rc = VENUS_ERR_PROTO;
		if (rc == 0) {
			if (out_cfg->output_count > VENUS_KMS_MAX_OUTPUTS)
				out_cfg->output_count = VENUS_KMS_MAX_OUTPUTS;
			out_cfg->driver_name[sizeof(out_cfg->driver_name) - 1] = '\0';
			for (uint32_t i = 0; i < VENUS_KMS_MAX_OUTPUTS; i++) {
				if (out_cfg->outputs[i].mode_count > VENUS_KMS_MAX_MODES)
					out_cfg->outputs[i].mode_count = VENUS_KMS_MAX_MODES;
				out_cfg->outputs[i].name[sizeof(out_cfg->outputs[i].name) - 1] = '\0';
			}
		}
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_kms_set_mode(struct venus_client *c,
	const struct venus_cmd_kms_set_mode *cmd)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_KMS_SET_MODE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_kms_present_frame(struct venus_client *c,
	const struct venus_cmd_kms_present_frame *cmd,
	struct venus_rsp_kms_present_frame *out_rsp)
{
	struct venus_msg_header hdr;
	struct venus_rsp_kms_present_frame rsp;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || cmd->overlay_count > VENUS_KMS_MAX_OVERLAYS)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&rsp, 0, sizeof(rsp));
	hdr.opcode = VENUS_CMD_KMS_PRESENT_FRAME;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_KMS_PRESENT_FRAME, &rsp, sizeof(rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(rsp))
			rc = VENUS_ERR_PROTO;
	}
	if (rc == 0 && out_rsp != NULL)
		*out_rsp = rsp;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_kms_capture_frame(struct venus_client *c,
	const struct venus_cmd_kms_capture_frame *cmd,
	struct venus_rsp_kms_capture_frame *out_rsp)
{
	struct venus_msg_header hdr;
	struct venus_rsp_kms_capture_frame rsp;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&rsp, 0, sizeof(rsp));
	hdr.opcode = VENUS_CMD_KMS_CAPTURE_FRAME;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_KMS_CAPTURE_FRAME, &rsp, sizeof(rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(rsp))
			rc = VENUS_ERR_PROTO;
	}
	if (rc == 0 && out_rsp != NULL)
		*out_rsp = rsp;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_kms_set_cursor(struct venus_client *c,
	const struct venus_cmd_kms_set_cursor *cmd)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_KMS_SET_CURSOR;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_power_state(struct venus_client *c, uint32_t command,
	struct venus_rsp_power_state *out_rsp)
{
	struct venus_msg_header hdr;
	struct venus_cmd_power_state cmd;
	struct venus_rsp_power_state rsp;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&cmd, 0, sizeof(cmd));
	memset(&rsp, 0, sizeof(rsp));
	hdr.opcode = VENUS_CMD_POWER_STATE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	cmd.command = command;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_POWER_STATE, &rsp, sizeof(rsp), &rsp_len,
			VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(rsp))
			rc = VENUS_ERR_PROTO;
	}
	if (rc == 0 && out_rsp != NULL)
		*out_rsp = rsp;
	venus_client_unlock(c);
	return rc;
}


int
venus_client_gpu_policy(struct venus_client *c,
	const struct venus_cmd_gpu_policy *cmd,
	struct venus_rsp_gpu_policy *out_rsp)
{
	struct venus_msg_header hdr;
	struct venus_rsp_gpu_policy rsp;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&rsp, 0, sizeof(rsp));
	hdr.opcode = VENUS_CMD_GPU_POLICY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GPU_POLICY, &rsp, sizeof(rsp), &rsp_len,
			VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(rsp))
			rc = VENUS_ERR_PROTO;
	}
	if (rc == 0 && out_rsp != NULL) {
		rsp.igpu_name[sizeof(rsp.igpu_name) - 1] = '\0';
		rsp.dgpu_name[sizeof(rsp.dgpu_name) - 1] = '\0';
		*out_rsp = rsp;
	}
	venus_client_unlock(c);
	return rc;
}


uint64_t
venus_client_kms_hotplug_seq(const struct venus_client *c)
{
	if (c == NULL || c->hdr == NULL)
		return 0;
	uint64_t shm_seq = venus_atomic_load_acq(&c->hdr->kms_hotplug_seq);
	uint64_t evt_seq = venus_atomic_load_acq(&c->last_hotplug_seq);
	return (shm_seq > evt_seq) ? shm_seq : evt_seq;
}


uint64_t
venus_client_guest_heartbeat(const struct venus_client *c)
{
	if (c == NULL || c->hdr == NULL)
		return 0;
	return venus_atomic_load_acq(&c->hdr->guest_heartbeat);
}


int
venus_client_kms_wait_hotplug(struct venus_client *c, uint64_t after_seq,
	uint32_t timeout_ms, uint64_t *out_seq)
{
	if (c == NULL || c->hdr == NULL || c->ctrl_fd < 0)
		return VENUS_ERR_INVALID;

	uint64_t seq = venus_client_kms_hotplug_seq(c);
	if (seq > after_seq) {
		if (out_seq != NULL)
			*out_seq = seq;
		return VENUS_OK;
	}

	uint64_t deadline = venus_monotonic_ms() + timeout_ms;
	for (;;) {
		uint32_t gstat = venus_atomic_load_acq(&c->hdr->guest_status);
		if ((gstat & (VENUS_STATUS_GUEST_BLANKED | VENUS_STATUS_ERROR)) != 0)
			return VENUS_ERR_PIPE;

		seq = venus_client_kms_hotplug_seq(c);
		if (seq > after_seq) {
			if (out_seq != NULL)
				*out_seq = seq;
			return VENUS_OK;
		}

		uint64_t now = venus_monotonic_ms();
		if (now >= deadline)
			return VENUS_ERR_TIMEDOUT;
		uint64_t rem = deadline - now;
		int wait_ms = (rem > 25ULL) ? 25 : (int)rem;

		struct pollfd pfd;
		pfd.fd = c->ctrl_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int prc = poll(&pfd, 1, wait_ms);
		if (prc < 0) {
			if (errno == EINTR)
				continue;
			return venus_from_errno(errno);
		}
		if (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
			return VENUS_ERR_PIPE;

		/*
		 * If the channel is idle (trylock succeeds), drain any pending
		 * async events on G2H so the ring cannot fill up when the host
		 * is otherwise idle.
		 */
		if (prc > 0 && (pfd.revents & POLLIN) != 0) {
			if (pthread_mutex_trylock(&c->lock) == 0) {
				if (venus_drain_ctrl_events(c) == VENUS_ERR_PIPE) {
					pthread_mutex_unlock(&c->lock);
					return VENUS_ERR_PIPE;
				}
				uint8_t scratch[VENUS_MAX_MSG_PAYLOAD];
				for (int i = 0; i < 8; i++) {
					struct venus_msg_header hdr;
					int rc = venus_ring_pop(&c->g2h, &hdr, scratch,
						sizeof(scratch));
					if (rc == VENUS_ERR_AGAIN)
						break;
					if (rc != 0) {
						venus_client_unlock(c);
						return rc;
					}
					if (hdr.opcode == VENUS_EVT_KMS_HOTPLUG &&
					    hdr.payload_size >= sizeof(struct venus_evt_kms_hotplug)) {
						struct venus_evt_kms_hotplug evt;
						memcpy(&evt, scratch, sizeof(evt));
						uint64_t prev = venus_atomic_load_acq(
							&c->last_hotplug_seq);
						if (evt.hotplug_seq > prev) {
							venus_atomic_store_rel(
								&c->last_hotplug_seq,
								evt.hotplug_seq);
						}
					} else if (hdr.opcode == VENUS_EVT_FENCE_SIGNAL &&
					    hdr.payload_size >= sizeof(struct venus_evt_fence_signal)) {
						struct venus_evt_fence_signal evt;
						memcpy(&evt, scratch, sizeof(evt));
						venus_client_record_fence_event_locked(c, evt.fence_id);
					} else if (hdr.opcode == VENUS_EVT_GUEST_SHUTDOWN) {
						venus_client_unlock(c);
						return VENUS_ERR_PIPE;
					}
				}
				venus_client_unlock(c);
			} else {
				/* Avoid 100% CPU busy-spin on level-triggered POLLIN while c->lock is held. */
				usleep(1000);
			}
		}
	}
}


int
venus_client_kms_hotplug_test(struct venus_client *c,
	const struct venus_cmd_kms_hotplug_test *cmd)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_KMS_HOTPLUG_TEST;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


void
venus_color_temp_to_rgb(uint32_t kelvin, float *out_r, float *out_g,
	float *out_b)
{
	if (kelvin < 1000U)
		kelvin = 1000U;
	if (kelvin > 10000U)
		kelvin = 10000U;

	double r = 1.0, g = 1.0, b = 1.0;
	if (kelvin != 6500U) {
		double t = (double)kelvin / 100.0;
		if (t <= 66.0) {
			r = 255.0;
			g = 99.4708025861 * log(t) - 161.1195681661;
			if (t <= 19.0)
				b = 0.0;
			else
				b = 138.5177312231 * log(t - 10.0) - 305.0447927307;
		} else {
			r = 329.698727446 * pow(t - 60.0, -0.1332047592);
			g = 288.1221695283 * pow(t - 60.0, -0.0755148492);
			b = 255.0;
		}
		if (r < 0.0) r = 0.0;
		if (r > 255.0) r = 255.0;
		if (g < 0.0) g = 0.0;
		if (g > 255.0) g = 255.0;
		if (b < 0.0) b = 0.0;
		if (b > 255.0) b = 255.0;
		r /= 255.0;
		g /= 255.0;
		b /= 255.0;
	}

	if (out_r != NULL)
		*out_r = (float)r;
	if (out_g != NULL)
		*out_g = (float)g;
	if (out_b != NULL)
		*out_b = (float)b;
}


uint64_t
venus_double_to_drm_ctm(double val)
{
	/* Linux DRM S31.32 sign-magnitude format: bit 63 = sign, bits 62..0 = |val| * 2^32 */
	bool neg = (val < 0.0);
	if (isnan(val))
		return 0;
	double mag = neg ? -val : val;
	if (mag > 2147483647.0)
		mag = 2147483647.0;
	uint64_t fixed = (uint64_t)(mag * 4294967296.0 + 0.5);
	fixed &= ~(1ULL << 63);
	if (neg && fixed != 0)
		fixed |= (1ULL << 63);
	return fixed;
}


int
venus_client_kms_set_color(struct venus_client *c,
	const struct venus_cmd_kms_set_color *cmd)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || cmd == NULL)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_KMS_SET_COLOR;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_query_caps(struct venus_client *c,
	struct venus_rsp_video_query_caps *out_caps)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || out_caps == NULL)
		return VENUS_ERR_INVALID;

	memset(out_caps, 0, sizeof(*out_caps));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_QUERY_CAPS;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, NULL, 0, NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_QUERY_CAPS, out_caps, sizeof(*out_caps),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_caps))
			rc = VENUS_ERR_PROTO;
		if (rc == 0)
			out_caps->driver_name[sizeof(out_caps->driver_name) - 1] = '\0';
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_session_create(struct venus_client *c,
	const struct venus_cmd_video_session_create *cmd,
	struct venus_rsp_video_session_create *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_SESSION_CREATE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_SESSION_CREATE, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_decode(struct venus_client *c,
	const struct venus_cmd_video_decode *cmd,
	struct venus_rsp_video_decode *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || cmd->session_id == 0 || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_DECODE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_DECODE, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);

	if (rc == 0) {
		if (out_rsp->decode_status > VENUS_VIDEO_STATUS_EOF) {
			rc = VENUS_ERR_PROTO;
		} else if (out_rsp->decode_status == VENUS_VIDEO_STATUS_FRAME_READY) {
			bool ok = (out_rsp->width > 0 &&
				out_rsp->width <= VENUS_VIDEO_MAX_DIMENSION &&
				out_rsp->height > 0 &&
				out_rsp->height <= VENUS_VIDEO_MAX_DIMENSION);
			if (ok && (cmd->out_shm_size > 0 || out_rsp->frame_bytes > 0)) {
				if (out_rsp->frame_bytes > cmd->out_shm_size)
					ok = false;
				if (ok && out_rsp->out_pixfmt == VENUS_VIDEO_PIXFMT_NV12) {
					uint64_t y_sz = (uint64_t)out_rsp->stride *
						(uint64_t)out_rsp->height;
					uint64_t uv_min_stride = ((uint64_t)out_rsp->width + 1ULL) & ~1ULL;
					uint64_t uv_h = ((uint64_t)out_rsp->height + 1ULL) / 2ULL;
					uint64_t uv_sz = (uint64_t)out_rsp->uv_stride * uv_h;
					if (out_rsp->stride < out_rsp->width ||
					    (uint64_t)out_rsp->uv_stride < uv_min_stride ||
					    y_sz > cmd->out_shm_size ||
					    out_rsp->uv_offset < y_sz ||
					    out_rsp->uv_offset > cmd->out_shm_size ||
					    uv_sz > cmd->out_shm_size - out_rsp->uv_offset)
						ok = false;
				} else if (ok && out_rsp->out_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32) {
					uint64_t min_stride = (uint64_t)out_rsp->width * 4ULL;
					uint64_t sz = (uint64_t)out_rsp->stride *
						(uint64_t)out_rsp->height;
					if ((uint64_t)out_rsp->stride < min_stride ||
					    sz > cmd->out_shm_size)
						ok = false;
				} else {
					ok = false;
				}
			} else if (ok) {
				if ((cmd->flags & VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT) == 0 ||
				    out_rsp->scanout_token == 0 || out_rsp->frame_bytes != 0)
					ok = false;
			}
			if (!ok)
				rc = VENUS_ERR_PROTO;
		}
	}
	if (rc != 0)
		memset(out_rsp, 0, sizeof(*out_rsp));
	return rc;
}


int
venus_client_video_session_destroy(struct venus_client *c, uint32_t session_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_video_session_destroy cmd;
	int rc;

	if (c == NULL || session_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&cmd, 0, sizeof(cmd));
	hdr.opcode = VENUS_CMD_VIDEO_SESSION_DESTROY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	cmd.session_id = session_id;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_enc_query_caps(struct venus_client *c,
	struct venus_rsp_video_enc_query_caps *out_caps)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || out_caps == NULL)
		return VENUS_ERR_INVALID;

	memset(out_caps, 0, sizeof(*out_caps));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_ENC_QUERY_CAPS;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, NULL, 0, NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_ENC_QUERY_CAPS, out_caps, sizeof(*out_caps),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_caps))
			rc = VENUS_ERR_PROTO;
		if (rc == 0)
			out_caps->driver_name[sizeof(out_caps->driver_name) - 1] = '\0';
		else
			memset(out_caps, 0, sizeof(*out_caps));
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_enc_session_create(struct venus_client *c,
	const struct venus_cmd_video_enc_session_create *cmd,
	struct venus_rsp_video_enc_session_create *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_ENC_SESSION_CREATE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_ENC_SESSION_CREATE, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && (rsp_len < sizeof(*out_rsp) || out_rsp->session_id == 0))
			rc = VENUS_ERR_PROTO;
		if (rc != 0)
			memset(out_rsp, 0, sizeof(*out_rsp));
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_enc_reconfig(struct venus_client *c,
	const struct venus_cmd_video_enc_reconfig *cmd)
{
	struct venus_msg_header hdr;
	int rc;

	if (c == NULL || cmd == NULL || cmd->session_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_ENC_RECONFIG;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_enc_encode(struct venus_client *c,
	const struct venus_cmd_video_enc_encode *cmd,
	struct venus_rsp_video_enc_encode *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || cmd->session_id == 0 || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_VIDEO_ENC_ENCODE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_VIDEO_ENC_ENCODE, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
		if (rc == 0) {
			if (out_rsp->encode_status > VENUS_VIDEO_ENC_STATUS_NEED_MORE_DATA) {
				rc = VENUS_ERR_PROTO;
			} else if (out_rsp->encode_status == VENUS_VIDEO_ENC_STATUS_PACKET_READY) {
				if ((uint64_t)out_rsp->packet_bytes > cmd->out_shm_size ||
				    out_rsp->packet_bytes > VENUS_VIDEO_MAX_PACKET_SIZE) {
					rc = VENUS_ERR_PROTO;
				}
			} else if (out_rsp->packet_bytes != 0) {
				rc = VENUS_ERR_PROTO;
			}
		}
		if (rc != 0)
			memset(out_rsp, 0, sizeof(*out_rsp));
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_video_enc_session_destroy(struct venus_client *c, uint32_t session_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_video_enc_session_destroy cmd;
	int rc;

	if (c == NULL || session_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&cmd, 0, sizeof(cmd));
	hdr.opcode = VENUS_CMD_VIDEO_ENC_SESSION_DESTROY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	cmd.session_id = session_id;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_audio_query(struct venus_client *c,
	struct venus_rsp_audio_query *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_AUDIO_QUERY;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, NULL, 0, NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_AUDIO_QUERY, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
		if (rc == 0) {
			if (out_rsp->device_count > VENUS_AUDIO_MAX_DEVICES)
				out_rsp->device_count = VENUS_AUDIO_MAX_DEVICES;
			for (uint32_t i = 0; i < VENUS_AUDIO_MAX_DEVICES; i++) {
				out_rsp->devices[i].name[sizeof(out_rsp->devices[i].name) - 1] = '\0';
			}
		}
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_audio_open(struct venus_client *c,
	const struct venus_cmd_audio_open *cmd,
	struct venus_rsp_audio_open *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || out_rsp == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_AUDIO_OPEN;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_AUDIO_OPEN, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_audio_write(struct venus_client *c,
	const struct venus_cmd_audio_write *cmd,
	const void *pcm_data,
	struct venus_rsp_audio_write *out_rsp)
{
	struct venus_msg_header hdr;
	uint32_t rsp_len = 0;
	int rc;

	if (c == NULL || cmd == NULL || out_rsp == NULL)
		return VENUS_ERR_INVALID;
	if (cmd->byte_length > VENUS_AUDIO_MAX_WRITE_BYTES)
		return VENUS_ERR_INVALID;
	if (cmd->byte_length > 0 && pcm_data == NULL)
		return VENUS_ERR_INVALID;

	memset(out_rsp, 0, sizeof(*out_rsp));
	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_CMD_AUDIO_WRITE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);

	rc = venus_push_h2g_blocking(c, &hdr, cmd, sizeof(*cmd),
		pcm_data, cmd->byte_length, VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_AUDIO_WRITE, out_rsp, sizeof(*out_rsp),
			&rsp_len, VENUS_DEFAULT_TIMEOUT_MS);
		if (rc == 0 && rsp_len < sizeof(*out_rsp))
			rc = VENUS_ERR_PROTO;
	}
	venus_client_unlock(c);
	return rc;
}


int
venus_client_audio_close(struct venus_client *c, uint32_t stream_id)
{
	struct venus_msg_header hdr;
	struct venus_cmd_audio_close cmd;
	int rc;

	if (c == NULL || stream_id == 0)
		return VENUS_ERR_INVALID;

	venus_client_lock(c);
	memset(&hdr, 0, sizeof(hdr));
	memset(&cmd, 0, sizeof(cmd));
	hdr.opcode = VENUS_CMD_AUDIO_CLOSE;
	hdr.flags = VENUS_MSG_FLAG_SYNC;
	hdr.request_id = venus_alloc_request_id(c);
	cmd.stream_id = stream_id;

	rc = venus_push_h2g_blocking(c, &hdr, &cmd, sizeof(cmd), NULL, 0,
		VENUS_DEFAULT_TIMEOUT_MS);
	if (rc == 0) {
		rc = venus_wait_reply_locked(c, hdr.request_id,
			VENUS_RSP_GENERIC, NULL, 0, NULL,
			VENUS_DEFAULT_TIMEOUT_MS);
	}
	venus_client_unlock(c);
	return rc;
}
