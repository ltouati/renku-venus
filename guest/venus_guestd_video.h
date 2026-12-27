/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Guest-side hardware video decode dispatcher for venus_guestd.
 *
 * Runs FFmpeg / VA-API (libvenus_vaapi.so) strictly out-of-process in an
 * unprivileged, rlimit-capped, seccomp-bpf-confined child worker over
 * SOCK_SEQPACKET + SCM_RIGHTS (passing only per-request memfd slices and
 * returning at most 1 DMA-BUF fd; never exposing PCI BAR0/2/4 or /dev/dri/card0).
 * Enforces per-channel session isolation, caps.max_width/height limits,
 * dual-slot KMS scanout invalidation on resolution/generation change, and
 * strict owner_ch validation on scanout tokens.
 */

#ifndef _RENKU_VENUS_GUESTD_VIDEO_H_
#define _RENKU_VENUS_GUESTD_VIDEO_H_

#include <sys/syscall.h>
#include <sys/wait.h>

#include "venus_vaapi_abi.h"
#include "venus_vaapi_worker.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define GUESTD_MAX_VIDEO_SESSIONS	16U
#define GUESTD_MAX_VIDEO_PER_CHAN	4U
#define GUESTD_MAX_VIDEO_ENC_PER_CHAN	4U
#define GUESTD_VIDEO_SCANOUT_SLOTS	2U
#define GUESTD_VIDEO_RPC_TIMEOUT_MS	5000
#define GUESTD_VIDEO_MAX_RESPAWNS	5U
#define GUESTD_VIDEO_RESPAWN_WINDOW_NS	(60ULL * 1000000000ULL)

struct guest_video_scanout_slot {
	uint32_t token;
	uint32_t generation;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	bool is_dmabuf;
	VkBuffer vk_buf;
	VkDeviceMemory vk_buf_mem;
	void *vk_buf_ptr;
	VkImage vk_img;
	VkDeviceMemory vk_img_mem;
};

struct guest_video_session {
	bool in_use;
	uint32_t session_id;
	uint32_t worker_sess_id;
	uint32_t owner_ch;
	uint32_t codec;
	uint32_t default_pixfmt;
	uint32_t hw_active;
	uint32_t staging_next_slot;
	bool dmabuf_import_failed;
	struct guest_video_scanout_slot slots[GUESTD_VIDEO_SCANOUT_SLOTS];
};

struct guest_video_enc_session {
	bool in_use;
	uint32_t session_id;
	uint32_t worker_sess_id;
	uint32_t owner_ch;
	uint32_t codec;
	uint32_t src_width;
	uint32_t src_height;
	uint32_t enc_width;
	uint32_t enc_height;
	uint32_t in_pixfmt;
	uint32_t bitrate_kbps;
	uint32_t fps_num;
	uint32_t fps_den;
	uint32_t gop_size;
	uint32_t flags;
	uint32_t hw_active;
	uint32_t kms_output_id;
	bool source_kms;
	uint32_t sent_slot_gen[KMS_DMABUF_SLOTS];
	int in_memfd;
	void *in_memfd_map;
	size_t in_memfd_cap;
	int out_memfd;
	void *out_memfd_map;
	size_t out_memfd_cap;
};

struct guest_video_state {
	bool initialized;
	bool ever_ready;
	bool worker_alive;
	bool enc_supported;
	bool respawn_exhausted_logged;
	uint32_t respawn_count;
	uint64_t respawn_window_ns;
	pid_t worker_pid;
	int worker_fd;
	pid_t zygote_pid;
	int zygote_fd;
	struct venus_vaapi_caps caps;
	struct venus_vaapi_enc_caps enc_caps;
	uint32_t next_session_id;
	uint32_t next_enc_session_id;
	struct guest_video_session sessions[GUESTD_MAX_VIDEO_SESSIONS];
	struct guest_video_enc_session enc_sessions[GUESTD_MAX_VIDEO_SESSIONS];
};

static int
guestd_create_memfd(const char *name, size_t size, const void *initial_data)
{
	int fd = (int)syscall(SYS_memfd_create, name, MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (size > 0) {
		if (ftruncate(fd, (off_t)size) != 0) {
			close(fd);
			return -1;
		}
		if (initial_data != NULL) {
			void *m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (m == MAP_FAILED) {
				close(fd);
				return -1;
			}
			memcpy(m, initial_data, size);
			munmap(m, size);
		}
	}
	return fd;
}

static void
guestd_video_enc_release_memfds(struct guest_video_enc_session *s)
{
	if (s == NULL)
		return;
	if (s->in_memfd_map != NULL && s->in_memfd_cap > 0) {
		munmap(s->in_memfd_map, s->in_memfd_cap);
		s->in_memfd_map = NULL;
		s->in_memfd_cap = 0;
	}
	if (s->in_memfd >= 0) {
		close(s->in_memfd);
		s->in_memfd = -1;
	}
	if (s->out_memfd_map != NULL && s->out_memfd_cap > 0) {
		munmap(s->out_memfd_map, s->out_memfd_cap);
		s->out_memfd_map = NULL;
		s->out_memfd_cap = 0;
	}
	if (s->out_memfd >= 0) {
		close(s->out_memfd);
		s->out_memfd = -1;
	}
}

static bool
guestd_video_enc_ensure_memfd(int *fd_p, void **map_p, size_t *cap_p,
	const char *name, size_t needed, size_t min_alloc)
{
	if (needed == 0)
		return false;
	if (*fd_p >= 0 && *map_p != NULL && *cap_p >= needed)
		return true;

	size_t alloc_sz = (needed < min_alloc) ? min_alloc : needed;
	alloc_sz = (alloc_sz + 4095U) & ~(size_t)4095U;
	int fd = guestd_create_memfd(name, alloc_sz, NULL);
	if (fd < 0)
		return false;
	void *m = mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		close(fd);
		return false;
	}

	if (*map_p != NULL && *cap_p > 0)
		munmap(*map_p, *cap_p);
	if (*fd_p >= 0)
		close(*fd_p);

	*fd_p = fd;
	*map_p = m;
	*cap_p = alloc_sz;
	return true;
}

static bool
guestd_video_token_in_use(struct guestd_state *g, uint32_t tok)
{
	/* Caller holds g->vk_lock. */
	if (g->video == NULL || tok == 0)
		return false;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		if (!g->video->sessions[i].in_use)
			continue;
		for (size_t j = 0; j < GUESTD_VIDEO_SCANOUT_SLOTS; j++) {
			if (g->video->sessions[i].slots[j].token == tok)
				return true;
		}
	}
	return false;
}

static void
guestd_video_release_scanout_slot(struct guestd_state *g,
	struct guest_video_scanout_slot *sl, bool clear_token)
{
	if (sl == NULL)
		return;
	bool has_vk = (sl->vk_buf != 0 || sl->vk_buf_mem != 0 ||
		sl->vk_img != 0 || sl->vk_img_mem != 0);
	if (!has_vk && !clear_token)
		return;

	guestd_kms_worker_wait_idle(g);
	pthread_mutex_lock(&g->vk_lock);
	if (clear_token)
		sl->token = 0;
	sl->generation = 0;
	sl->width = 0;
	sl->height = 0;
	sl->stride = 0;
	sl->is_dmabuf = false;
	if (g->vk_ready && has_vk) {
		(void)guestd_vk_drain_in_flight(g);
		if (sl->vk_buf_ptr != NULL && sl->vk_buf_mem != 0) {
			g->vk.UnmapMemory(g->vk_device, sl->vk_buf_mem);
			sl->vk_buf_ptr = NULL;
		}
		if (sl->vk_buf != 0) {
			g->vk.DestroyBuffer(g->vk_device, sl->vk_buf, NULL);
			sl->vk_buf = 0;
		}
		if (sl->vk_buf_mem != 0) {
			g->vk.FreeMemory(g->vk_device, sl->vk_buf_mem, NULL);
			sl->vk_buf_mem = 0;
		}
		if (sl->vk_img != 0) {
			g->vk.DestroyImage(g->vk_device, sl->vk_img, NULL);
			sl->vk_img = 0;
		}
		if (sl->vk_img_mem != 0) {
			g->vk.FreeMemory(g->vk_device, sl->vk_img_mem, NULL);
			sl->vk_img_mem = 0;
		}
	}
	pthread_mutex_unlock(&g->vk_lock);
}

static void
guestd_video_release_all_scanouts(struct guestd_state *g,
	struct guest_video_session *s, bool clear_token)
{
	if (s == NULL)
		return;
	for (size_t i = 0; i < GUESTD_VIDEO_SCANOUT_SLOTS; i++)
		guestd_video_release_scanout_slot(g, &s->slots[i], clear_token);
}

struct guestd_video_zygote_req {
	uint32_t op;		/* 0 = spawn worker, 1 = reap worker */
	uint32_t allow_sw;
	pid_t target_pid;
	int wait_flags;
	char env_lib[256];
};

struct guestd_video_zygote_rsp {
	pid_t pid;
	int status;
	int reaped;
};

static void
guestd_video_kill_zygote(struct guest_video_state *v)
{
	if (v == NULL)
		return;
	if (v->zygote_fd >= 0) {
		close(v->zygote_fd);
		v->zygote_fd = -1;
	}
	if (v->zygote_pid > 0) {
		(void)kill(v->zygote_pid, SIGTERM);
		while (waitpid(v->zygote_pid, NULL, 0) < 0 && errno == EINTR)
			;
		v->zygote_pid = -1;
	}
}

static bool
guestd_video_wait_worker(struct guest_video_state *v, pid_t pid,
	int *out_status, int flags)
{
	if (pid <= 0)
		return false;
	if (v->zygote_fd >= 0) {
		struct guestd_video_zygote_req req;
		struct guestd_video_zygote_rsp rsp;
		memset(&req, 0, sizeof(req));
		memset(&rsp, 0, sizeof(rsp));
		req.op = 1U;
		req.target_pid = pid;
		req.wait_flags = flags;
		if (vaapi_ipc_send_msg(v->zygote_fd, &req, sizeof(req), NULL, 0) != 0 ||
		    vaapi_ipc_recv_msg(v->zygote_fd, &rsp, sizeof(rsp), NULL, 0, NULL,
		        GUESTD_VIDEO_RPC_TIMEOUT_MS) != 0) {
			/* Close/kill zygote on IPC error/timeout so replies never desync. */
			guestd_video_kill_zygote(v);
			return false;
		}
		if (rsp.reaped != 0) {
			if (out_status != NULL)
				*out_status = rsp.status;
			return true;
		}
		return false;
	}
	return waitpid(pid, out_status, flags) == pid;
}

static void
guestd_video_kill_worker_reason(struct guestd_state *g, const char *reason,
	uint32_t op, int rpc_rc)
{
	if (g->video == NULL)
		return;
	struct guest_video_state *v = g->video;
	pid_t old_pid = v->worker_pid;
	int st = 0;
	bool reaped = false;
	bool sent_sigkill = false;

	if (old_pid > 0 && guestd_video_wait_worker(v, old_pid, &st, WNOHANG)) {
		reaped = true;
	}

	if (v->worker_fd >= 0) {
		if (v->worker_alive && !reaped) {
			struct vaapi_ipc_req req;
			memset(&req, 0, sizeof(req));
			req.magic = VAAPI_IPC_MAGIC;
			req.op = VAAPI_IPC_SHUTDOWN;
			(void)vaapi_ipc_send_msg(v->worker_fd, &req, sizeof(req), NULL, 0);
		}
		close(v->worker_fd);
		v->worker_fd = -1;
	}
	if (old_pid > 0) {
		if (!reaped) {
			for (int i = 0; i < 20; i++) {
				if (guestd_video_wait_worker(v, old_pid, &st, WNOHANG)) {
					reaped = true;
					break;
				}
				usleep(5000);
			}
		}
		if (!reaped) {
			sent_sigkill = true;
			kill(old_pid, SIGKILL);
			if (guestd_video_wait_worker(v, old_pid, &st, 0))
				reaped = true;
		}
		v->worker_pid = -1;
	}

	if (reason != NULL) {
		if (reaped && WIFSIGNALED(st)) {
			fprintf(stderr,
				"venus_guestd: video worker pid=%d died (%s op=%u rc=%d signal=%d%s)\n",
				(int)old_pid, reason, op, rpc_rc, WTERMSIG(st),
				sent_sigkill ? " forced" : "");
		} else if (reaped && WIFEXITED(st)) {
			fprintf(stderr,
				"venus_guestd: video worker pid=%d died (%s op=%u rc=%d exit=%d)\n",
				(int)old_pid, reason, op, rpc_rc, WEXITSTATUS(st));
		} else {
			fprintf(stderr,
				"venus_guestd: video worker pid=%d died (%s op=%u rc=%d status=0x%x)\n",
				(int)old_pid, reason, op, rpc_rc, st);
		}
		fflush(stderr);
	}

	v->worker_alive = false;
	g->vk_has_video_decode = false;
	g->vk_has_video_encode = false;
	g->vk_has_kms_capture = false;

	/* Release all scanout slots and encode memfds from dead worker sessions safely */
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		struct guest_video_session *s = &v->sessions[i];
		if (s->in_use) {
			guestd_video_release_all_scanouts(g, s, true);
			memset(s, 0, sizeof(*s));
		}
		struct guest_video_enc_session *es = &v->enc_sessions[i];
		if (es->in_use) {
			guestd_video_enc_release_memfds(es);
			memset(es, 0, sizeof(*es));
			es->in_memfd = -1;
			es->out_memfd = -1;
		}
	}
}

static void
guestd_video_kill_worker(struct guestd_state *g)
{
	guestd_video_kill_worker_reason(g, NULL, 0, 0);
}

static int
guestd_video_rpc(struct guestd_state *g, const struct vaapi_ipc_req *req,
	const int *send_fds, size_t send_fd_count,
	struct vaapi_ipc_rsp *rsp, int *out_dmabuf_fd)
{
	if (out_dmabuf_fd != NULL)
		*out_dmabuf_fd = -1;
	if (g->video == NULL || !g->video->worker_alive || g->video->worker_fd < 0)
		return VENUS_ERR_NOTSUP;

	int send_rc = vaapi_ipc_send_msg(g->video->worker_fd, req, sizeof(*req),
		send_fds, send_fd_count);
	if (send_rc != 0) {
		guestd_video_kill_worker_reason(g, "ipc-send-failed", req->op, send_rc);
		return VENUS_ERR_IO;
	}

	int rx_fds[1] = { -1 };
	size_t rx_fd_count = 0;
	int rc = vaapi_ipc_recv_msg(g->video->worker_fd, rsp, sizeof(*rsp),
		rx_fds, 1, &rx_fd_count, GUESTD_VIDEO_RPC_TIMEOUT_MS);
	if (rc != 0 || rsp->magic != VAAPI_IPC_MAGIC) {
		if (rx_fds[0] >= 0)
			close(rx_fds[0]);
		guestd_video_kill_worker_reason(g,
			(rc == -ETIMEDOUT) ? "ipc-timeout" :
			(rc == -EPIPE) ? "ipc-eof" : "ipc-recv-failed",
			req->op, rc);
		return VENUS_ERR_IO;
	}
	if (out_dmabuf_fd != NULL && rx_fd_count > 0) {
		*out_dmabuf_fd = rx_fds[0];
	} else if (rx_fds[0] >= 0) {
		close(rx_fds[0]);
	}
	return 0;
}

static int
guestd_video_zygote_main(int zfd, bool allow_test_overrides)
{
	(void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
	signal(SIGPIPE, SIG_IGN);

	/* Close all FDs > 2 except zfd so zygote holds zero parent DRM/BAR/SHM FDs. */
	DIR *dir = opendir("/proc/self/fd");
	if (dir != NULL) {
		int dfd = dirfd(dir);
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			if (de->d_name[0] == '.')
				continue;
			int fd = atoi(de->d_name);
			if (fd > 2 && fd != zfd && fd != dfd)
				close(fd);
		}
		closedir(dir);
	}

	for (;;) {
		struct guestd_video_zygote_req req;
		struct guestd_video_zygote_rsp rsp;
		memset(&req, 0, sizeof(req));
		memset(&rsp, 0, sizeof(rsp));
		int rx_fd = -1;
		size_t rx_cnt = 0;
		if (vaapi_ipc_recv_msg(zfd, &req, sizeof(req), &rx_fd, 1, &rx_cnt, -1) != 0)
			break;
		if (req.op == 1U) {
			if (rx_fd >= 0)
				close(rx_fd);
			int wf = (req.wait_flags == WNOHANG) ? WNOHANG : 0;
			int st = 0;
			if (req.target_pid > 0) {
				pid_t wrc;
				do {
					wrc = waitpid(req.target_pid, &st, wf);
				} while (wrc < 0 && errno == EINTR);
				if (wrc == req.target_pid) {
					rsp.pid = req.target_pid;
					rsp.status = st;
					rsp.reaped = 1;
				}
			}
		} else {
			pid_t cpid = -1;
			if (rx_cnt == 1 && rx_fd >= 0) {
				req.env_lib[sizeof(req.env_lib) - 1] = '\0';
				cpid = fork();
				if (cpid == 0) {
					close(zfd);
					int fl = fcntl(rx_fd, F_GETFD, 0);
					if (fl >= 0)
						(void)fcntl(rx_fd, F_SETFD, fl & ~FD_CLOEXEC);
					char fd_str[32];
					snprintf(fd_str, sizeof(fd_str), "%d", rx_fd);
					const char *argv[8];
					int n = 0;
					argv[n++] = "/proc/self/exe";
					argv[n++] = "--vaapi-worker";
					argv[n++] = fd_str;
					if (allow_test_overrides && req.allow_sw != 0)
						argv[n++] = "--vaapi-worker-sw";
					if (allow_test_overrides && req.env_lib[0] == '/') {
						argv[n++] = "--vaapi-worker-lib";
						argv[n++] = req.env_lib;
					}
					argv[n++] = NULL;
					execv("/proc/self/exe", (char *const *)argv);
					_exit(127);
				}
				close(rx_fd);
			}
			rsp.pid = cpid;
		}
		if (vaapi_ipc_send_msg(zfd, &rsp, sizeof(rsp), NULL, 0) != 0)
			break;
	}
	close(zfd);
	return 0;
}

static void
guestd_video_spawn_zygote(struct guestd_state *g)
{
	struct guest_video_state *v = g->video;
	if (v == NULL || v->zygote_fd >= 0)
		return;
	int zsv[2] = { -1, -1 };
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, zsv) != 0)
		return;
	/* Format fd string BEFORE fork() so child uses only async-signal-safe calls
	 * before execv() (prevents multithreaded fork() deadlock and drops all
	 * inherited parent Vulkan/DRM/heap mappings). */
	char zfd_str[32];
	snprintf(zfd_str, sizeof(zfd_str), "%d", zsv[1]);
	const char *zargv[5];
	int zn = 0;
	zargv[zn++] = "/proc/self/exe";
	zargv[zn++] = "--vaapi-zygote";
	zargv[zn++] = zfd_str;
	if (g->loopback)
		zargv[zn++] = "--vaapi-zygote-test";
	zargv[zn++] = NULL;

	pid_t zpid = fork();
	if (zpid < 0) {
		close(zsv[0]);
		close(zsv[1]);
		return;
	}
	if (zpid == 0) {
		close(zsv[0]);
		int fl = fcntl(zsv[1], F_GETFD, 0);
		if (fl >= 0)
			(void)fcntl(zsv[1], F_SETFD, fl & ~FD_CLOEXEC);
		execv("/proc/self/exe", (char *const *)zargv);
		_exit(127);
	}
	close(zsv[1]);
	v->zygote_pid = zpid;
	v->zygote_fd = zsv[0];
}

static bool
guestd_video_spawn_worker(struct guestd_state *g, bool is_respawn)
{
	struct guest_video_state *v = g->video;
	if (v == NULL)
		return false;

	/* Only allow VENUS_VAAPI_HELPER and SW fallback in --loopback test mode */
	const char *env_lib = g->loopback ? getenv("VENUS_VAAPI_HELPER") : NULL;
	if (env_lib != NULL && env_lib[0] != '/')
		env_lib = NULL;
	const char *sw_env = getenv("VENUS_VIDEO_ALLOW_SW_TEST");
	bool allow_sw = g->loopback && (sw_env != NULL && strcmp(sw_env, "1") == 0);

	/* Quick pre-check before spawning worker: see if any absolute helper exists */
	bool have_lib = (env_lib != NULL && access(env_lib, R_OK) == 0) ||
		(access("/usr/lib/x86_64-linux-gnu/libvenus_vaapi.so", R_OK) == 0) ||
		(access("/lib/libvenus_vaapi.so", R_OK) == 0);
	if (!have_lib)
		return false;

	int sv[2] = { -1, -1 };
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
		return false;

	pid_t pid = -1;
	if (v->zygote_fd >= 0) {
		/* Spawn via single-threaded pre-seccomp zygote so even post-seccomp
		 * respawns get a clean fork()+execv() with fresh ASLR and zero
		 * inherited parent heap/MMIO/Vulkan mappings. */
		struct guestd_video_zygote_req zreq;
		struct guestd_video_zygote_rsp zrsp;
		memset(&zreq, 0, sizeof(zreq));
		memset(&zrsp, 0, sizeof(zrsp));
		zreq.op = 0U;
		zreq.allow_sw = allow_sw ? 1U : 0U;
		if (env_lib != NULL)
			snprintf(zreq.env_lib, sizeof(zreq.env_lib), "%s", env_lib);
		int send_fd = sv[1];
		int src = vaapi_ipc_send_msg(v->zygote_fd, &zreq, sizeof(zreq), &send_fd, 1);
		close(sv[1]);
		sv[1] = -1;
		if (src != 0 ||
		    vaapi_ipc_recv_msg(v->zygote_fd, &zrsp, sizeof(zrsp), NULL, 0, NULL,
		        GUESTD_VIDEO_RPC_TIMEOUT_MS) != 0 ||
		    zrsp.pid <= 0) {
			guestd_video_kill_zygote(v);
			close(sv[0]);
			return false;
		}
		pid = zrsp.pid;
	} else {
		pid = fork();
		if (pid < 0) {
			close(sv[0]);
			close(sv[1]);
			return false;
		}
		if (pid == 0) {
			close(sv[0]);
			int fl = fcntl(sv[1], F_GETFD, 0);
			if (fl >= 0)
				(void)fcntl(sv[1], F_SETFD, fl & ~FD_CLOEXEC);

			char fd_str[32];
			snprintf(fd_str, sizeof(fd_str), "%d", sv[1]);

			const char *argv[8];
			int n = 0;
			argv[n++] = "/proc/self/exe";
			argv[n++] = "--vaapi-worker";
			argv[n++] = fd_str;
			if (allow_sw)
				argv[n++] = "--vaapi-worker-sw";
			if (env_lib != NULL) {
				argv[n++] = "--vaapi-worker-lib";
				argv[n++] = env_lib;
			}
			argv[n++] = NULL;
			execv("/proc/self/exe", (char *const *)argv);
			_exit(127);
		}
		close(sv[1]);
	}
	v->worker_pid = pid;
	v->worker_fd = sv[0];

	struct vaapi_ipc_rsp init_rsp;
	memset(&init_rsp, 0, sizeof(init_rsp));
	int dummy_fd = -1;
	size_t dummy_cnt = 0;
	int rrc = vaapi_ipc_recv_msg(v->worker_fd, &init_rsp, sizeof(init_rsp),
		&dummy_fd, 1, &dummy_cnt, GUESTD_VIDEO_RPC_TIMEOUT_MS);
	if (dummy_fd >= 0)
		close(dummy_fd);
	if (rrc != 0 || init_rsp.magic != VAAPI_IPC_MAGIC ||
	    init_rsp.status != VENUS_OK ||
	    init_rsp.caps.abi_version != VENUS_VAAPI_ABI_VERSION ||
	    (init_rsp.caps.codec_mask == 0 &&
	     (init_rsp.enc_supported == 0 || init_rsp.enc_caps.codec_mask == 0))) {
		guestd_video_kill_worker_reason(g, "init-failed", VAAPI_IPC_INIT_CAPS, rrc);
		return false;
	}

	v->caps = init_rsp.caps;
	v->caps.driver_name[sizeof(v->caps.driver_name) - 1] = '\0';
	if (v->caps.max_width == 0 || v->caps.max_width > VENUS_VIDEO_MAX_DIMENSION)
		v->caps.max_width = 4096U;
	if (v->caps.max_height == 0 || v->caps.max_height > VENUS_VIDEO_MAX_DIMENSION)
		v->caps.max_height = 4096U;

	v->enc_supported = (init_rsp.enc_supported != 0 &&
		init_rsp.enc_caps.codec_mask != 0);
	if (v->enc_supported) {
		v->enc_caps = init_rsp.enc_caps;
		v->enc_caps.driver_name[sizeof(v->enc_caps.driver_name) - 1] = '\0';
		if (v->enc_caps.max_width == 0 ||
		    v->enc_caps.max_width > VENUS_VIDEO_MAX_DIMENSION)
			v->enc_caps.max_width = 4096U;
		if (v->enc_caps.max_height == 0 ||
		    v->enc_caps.max_height > VENUS_VIDEO_MAX_DIMENSION)
			v->enc_caps.max_height = 4096U;
	}

	v->worker_alive = true;
	v->ever_ready = true;
	if (v->caps.hw_backend != 0)
		g->vk_has_video_decode = true;
	if (v->enc_supported && (v->enc_caps.hw_backend != 0 || g->loopback)) {
		g->vk_has_video_encode = true;
		if ((v->enc_caps.flags & VENUS_VIDEO_ENC_CAP_KMS_CAPTURE) != 0 || g->loopback)
			g->vk_has_kms_capture = true;
	}

	fprintf(stderr, "venus_guestd: out-of-process video worker %s (pid=%d backend=%u driver='%s' dec=0x%x enc=0x%x drm_mod=%d)\n",
		is_respawn ? "respawned" : "active",
		(int)v->worker_pid, v->caps.hw_backend, v->caps.driver_name,
		v->caps.codec_mask, v->enc_supported ? v->enc_caps.codec_mask : 0U,
		g->vk_has_drm_modifier ? 1 : 0);
	fflush(stderr);
	return true;
}

static bool
guestd_video_init(struct guestd_state *g)
{
	if (g->video == NULL) {
		g->video = calloc(1, sizeof(*g->video));
		if (g->video == NULL)
			return false;
		g->video->worker_pid = -1;
		g->video->worker_fd = -1;
		g->video->zygote_pid = -1;
		g->video->zygote_fd = -1;
		for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
			g->video->enc_sessions[i].in_memfd = -1;
			g->video->enc_sessions[i].out_memfd = -1;
		}
	}
	struct guest_video_state *v = g->video;
	if (v->initialized)
		return v->worker_alive;
	v->initialized = true;
	guestd_video_spawn_zygote(g);
	return guestd_video_spawn_worker(g, false);
}

static bool
guestd_video_ensure_worker(struct guestd_state *g)
{
	if (g == NULL || g->video == NULL)
		return false;
	struct guest_video_state *v = g->video;
	if (v->worker_alive)
		return true;
	if (!v->ever_ready)
		return false;

	uint64_t now = monotonic_ns();
	if (v->respawn_window_ns == 0 ||
	    now - v->respawn_window_ns >= GUESTD_VIDEO_RESPAWN_WINDOW_NS) {
		v->respawn_window_ns = now;
		v->respawn_count = 0;
		v->respawn_exhausted_logged = false;
	}
	if (v->respawn_count >= GUESTD_VIDEO_MAX_RESPAWNS) {
		if (!v->respawn_exhausted_logged) {
			fprintf(stderr,
				"venus_guestd: video worker respawn limit (%u/%us) reached; disabling video\n",
				GUESTD_VIDEO_MAX_RESPAWNS,
				(unsigned)(GUESTD_VIDEO_RESPAWN_WINDOW_NS / 1000000000ULL));
			fflush(stderr);
			v->respawn_exhausted_logged = true;
		}
		return false;
	}

	v->respawn_count++;
	fprintf(stderr, "venus_guestd: respawning video worker (attempt %u/%u)\n",
		v->respawn_count, GUESTD_VIDEO_MAX_RESPAWNS);
	fflush(stderr);
	return guestd_video_spawn_worker(g, true);
}

static bool
guestd_video_any_slot_mismatch(const struct guest_video_session *s,
	uint32_t width, uint32_t height, uint32_t generation, bool check_gen)
{
	for (size_t i = 0; i < GUESTD_VIDEO_SCANOUT_SLOTS; i++) {
		const struct guest_video_scanout_slot *sl = &s->slots[i];
		if (sl->token == 0 && sl->vk_img == 0 && sl->vk_buf == 0)
			continue;
		if (sl->width != width || sl->height != height)
			return true;
		if (check_gen && sl->generation != 0 && sl->generation != generation)
			return true;
	}
	return false;
}

static uint32_t
guestd_video_update_scanout_dmabuf(struct guestd_state *g,
	struct guest_video_session *s, struct venus_vaapi_frame_info *info)
{
	int fd = info->export_dmabuf_fd;
	info->export_dmabuf_fd = -1;

	uint32_t max_w = (g->video != NULL && g->video->caps.max_width > 0)
		? g->video->caps.max_width : 4096U;
	uint32_t max_h = (g->video != NULL && g->video->caps.max_height > 0)
		? g->video->caps.max_height : 4096U;

	if (s->dmabuf_import_failed || !g->vk_ready || !g->vk_has_drm_modifier ||
	    g->vk.GetMemoryFdPropertiesKHR == NULL || g->vk.CmdBlitImage == NULL ||
	    info->export_slot >= GUESTD_VIDEO_SCANOUT_SLOTS ||
	    info->width == 0 || info->height == 0 ||
	    info->width > max_w || info->height > max_h) {
		if (fd >= 0)
			close(fd);
		return 0;
	}

	/* Invalidate BOTH ping-pong slots under kms_worker_wait_idle + vk_lock
	 * whenever resolution or VPP generation changes (SEC-29). */
	if (guestd_video_any_slot_mismatch(s, info->width, info->height,
	    info->export_generation, true)) {
		guestd_video_release_all_scanouts(g, s, true);
	}

	struct guest_video_scanout_slot *sl = &s->slots[info->export_slot];

	/* Fast path: reuse already-imported DMA-BUF VkImage for this ping-pong slot */
	if (fd < 0) {
		uint32_t reused_tok = 0;
		pthread_mutex_lock(&g->vk_lock);
		if (sl->is_dmabuf && sl->token != 0 && sl->vk_img != 0 &&
		    sl->generation == info->export_generation &&
		    sl->width == info->width && sl->height == info->height)
			reused_tok = sl->token;
		pthread_mutex_unlock(&g->vk_lock);
		return reused_tok;
	}

	/* Validate DRM fourcc strictly against ARGB8888 / XRGB8888 (SEC-29) */
	if (info->export_drm_fourcc != 0x34325241U /* DRM_FORMAT_ARGB8888 */ &&
	    info->export_drm_fourcc != 0x34325258U /* DRM_FORMAT_XRGB8888 */) {
		close(fd);
		s->dmabuf_import_failed = true;
		return 0;
	}

	/* First-time import for this (slot, generation): validate plane layout */
	uint64_t plane_bytes = (uint64_t)info->export_pitch * (uint64_t)info->height;
	if (info->export_pitch < info->width * 4U ||
	    plane_bytes > 256ULL * 1024ULL * 1024ULL ||
	    (info->export_size != 0 &&
	     ((uint64_t)info->export_offset > (uint64_t)info->export_size ||
	      plane_bytes > (uint64_t)info->export_size - (uint64_t)info->export_offset))) {
		close(fd);
		s->dmabuf_import_failed = true;
		return 0;
	}

	guestd_video_release_scanout_slot(g, sl, false);

	struct vk_funcs *vk = &g->vk;
	VkImage vk_img = 0;
	VkDeviceMemory vk_img_mem = 0;

	struct VkSubresourceLayout plane_layout;
	memset(&plane_layout, 0, sizeof(plane_layout));
	plane_layout.offset = info->export_offset;
	plane_layout.size = 0;
	plane_layout.rowPitch = info->export_pitch;

	struct VkImageDrmFormatModifierExplicitCreateInfoEXT mod_ci;
	memset(&mod_ci, 0, sizeof(mod_ci));
	mod_ci.sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT;
	mod_ci.drmFormatModifier = info->export_modifier;
	mod_ci.drmFormatModifierPlaneCount = 1U;
	mod_ci.pPlaneLayouts = &plane_layout;

	struct VkExternalMemoryImageCreateInfo emi;
	memset(&emi, 0, sizeof(emi));
	emi.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO;
	emi.pNext = &mod_ci;
	emi.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;

	struct VkImageCreateInfo ici;
	memset(&ici, 0, sizeof(ici));
	ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
	ici.pNext = &emi;
	ici.imageType = VK_IMAGE_TYPE_2D;
	ici.format = VK_FORMAT_B8G8R8A8_UNORM;
	ici.extent.width = info->width;
	ici.extent.height = info->height;
	ici.extent.depth = 1;
	ici.mipLevels = 1;
	ici.arrayLayers = 1;
	ici.samples = VK_SAMPLE_COUNT_1_BIT;
	ici.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
	ici.usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
	ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
	ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

	pthread_mutex_lock(&g->vk_lock);
	if (vk->CreateImage(g->vk_device, &ici, NULL, &vk_img) != VK_SUCCESS)
		goto fail_locked;

	struct VkMemoryRequirements imr;
	memset(&imr, 0, sizeof(imr));
	vk->GetImageMemoryRequirements(g->vk_device, vk_img, &imr);

	struct VkMemoryFdPropertiesKHR fd_props;
	memset(&fd_props, 0, sizeof(fd_props));
	fd_props.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR;
	if (vk->GetMemoryFdPropertiesKHR(g->vk_device,
	    VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, fd, &fd_props) != VK_SUCCESS)
		goto fail_locked;

	uint32_t combined_bits = imr.memoryTypeBits & fd_props.memoryTypeBits;
	uint32_t imt = vk_find_memory_type(&g->vk_mem_props, combined_bits,
		VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
	if (imt == UINT32_MAX)
		imt = vk_find_memory_type(&g->vk_mem_props, combined_bits, 0);
	if (imt == UINT32_MAX)
		goto fail_locked;

	struct VkMemoryDedicatedAllocateInfo ded;
	memset(&ded, 0, sizeof(ded));
	ded.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO;
	ded.image = vk_img;

	struct VkImportMemoryFdInfoKHR imp;
	memset(&imp, 0, sizeof(imp));
	imp.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR;
	imp.pNext = &ded;
	imp.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
	imp.fd = fd;

	VkDeviceSize alloc_size = imr.size;
	if (info->export_size != 0 && (VkDeviceSize)info->export_size > alloc_size)
		alloc_size = (VkDeviceSize)info->export_size;

	struct VkMemoryAllocateInfo mai;
	memset(&mai, 0, sizeof(mai));
	mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	mai.pNext = &imp;
	mai.allocationSize = alloc_size;
	mai.memoryTypeIndex = imt;

	if (vk->AllocateMemory(g->vk_device, &mai, NULL, &vk_img_mem) != VK_SUCCESS)
		goto fail_locked;
	/* Per Vulkan spec, successful AllocateMemory takes ownership of fd. */
	fd = -1;

	if (vk->BindImageMemory(g->vk_device, vk_img, vk_img_mem, 0) != VK_SUCCESS)
		goto fail_locked;

	if (sl->token == 0)
		sl->token = guestd_alloc_scanout_token(g);
	if (sl->token == 0)
		goto fail_locked;
	sl->generation = info->export_generation;
	sl->width = info->width;
	sl->height = info->height;
	sl->stride = info->export_pitch;
	sl->is_dmabuf = true;
	sl->vk_img = vk_img;
	sl->vk_img_mem = vk_img_mem;
	uint32_t out_tok = sl->token;
	pthread_mutex_unlock(&g->vk_lock);
	return out_tok;

fail_locked:
	if (vk_img != 0)
		vk->DestroyImage(g->vk_device, vk_img, NULL);
	if (vk_img_mem != 0)
		vk->FreeMemory(g->vk_device, vk_img_mem, NULL);
	pthread_mutex_unlock(&g->vk_lock);
	if (fd >= 0)
		close(fd);
	s->dmabuf_import_failed = true;
	return 0;
}

static uint32_t
guestd_video_update_scanout_vk(struct guestd_state *g,
	struct guest_video_session *s, const uint8_t *bgra_src,
	uint32_t width, uint32_t height, uint32_t stride)
{
	uint32_t max_w = (g->video != NULL && g->video->caps.max_width > 0)
		? g->video->caps.max_width : 4096U;
	uint32_t max_h = (g->video != NULL && g->video->caps.max_height > 0)
		? g->video->caps.max_height : 4096U;

	if (!g->vk_ready || g->vk.CmdCopyBufferToImage == NULL ||
	    g->vk.CmdBlitImage == NULL || bgra_src == NULL ||
	    width == 0 || height == 0 || width > max_w || height > max_h ||
	    (uint64_t)stride < (uint64_t)width * 4ULL)
		return 0;

	/* On mid-stream resolution change, invalidate BOTH ping-pong slots and
	 * their scanout tokens under kms_worker_wait_idle + vk_lock (SEC-29). */
	if (guestd_video_any_slot_mismatch(s, width, height, 0, false)) {
		guestd_video_release_all_scanouts(g, s, true);
		s->staging_next_slot = 0;
	}

	uint32_t idx = s->staging_next_slot % GUESTD_VIDEO_SCANOUT_SLOTS;
	struct guest_video_scanout_slot *sl = &s->slots[idx];

	if (sl->is_dmabuf || sl->vk_buf == 0 || sl->vk_img == 0 ||
	    sl->width != width || sl->height != height) {
		guestd_video_release_scanout_slot(g, sl, false);

		struct vk_funcs *vk = &g->vk;
		VkImage vk_img = 0;
		VkDeviceMemory vk_img_mem = 0;
		VkBuffer vk_buf = 0;
		VkDeviceMemory vk_buf_mem = 0;
		void *vk_ptr = NULL;

		struct VkImageCreateInfo ici;
		memset(&ici, 0, sizeof(ici));
		ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
		ici.imageType = VK_IMAGE_TYPE_2D;
		ici.format = VK_FORMAT_B8G8R8A8_UNORM;
		ici.extent.width = width;
		ici.extent.height = height;
		ici.extent.depth = 1;
		ici.mipLevels = 1;
		ici.arrayLayers = 1;
		ici.samples = VK_SAMPLE_COUNT_1_BIT;
		ici.tiling = VK_IMAGE_TILING_OPTIMAL;
		ici.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
		ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
		ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

		pthread_mutex_lock(&g->vk_lock);
		if (vk->CreateImage(g->vk_device, &ici, NULL, &vk_img) != VK_SUCCESS)
			goto fail_locked;

		struct VkMemoryRequirements imr;
		vk->GetImageMemoryRequirements(g->vk_device, vk_img, &imr);
		uint32_t imt = vk_find_memory_type(&g->vk_mem_props, imr.memoryTypeBits,
			VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
		if (imt == UINT32_MAX)
			imt = vk_find_memory_type(&g->vk_mem_props, imr.memoryTypeBits, 0);
		if (imt == UINT32_MAX)
			goto fail_locked;

		struct VkMemoryAllocateInfo imai;
		memset(&imai, 0, sizeof(imai));
		imai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
		imai.allocationSize = imr.size;
		imai.memoryTypeIndex = imt;
		if (vk->AllocateMemory(g->vk_device, &imai, NULL, &vk_img_mem) != VK_SUCCESS ||
		    vk->BindImageMemory(g->vk_device, vk_img, vk_img_mem, 0) != VK_SUCCESS)
			goto fail_locked;

		VkDeviceSize compact = (VkDeviceSize)width * (VkDeviceSize)height * 4ULL;
		struct VkBufferCreateInfo bci;
		memset(&bci, 0, sizeof(bci));
		bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
		bci.size = compact;
		bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
		bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
		if (vk->CreateBuffer(g->vk_device, &bci, NULL, &vk_buf) != VK_SUCCESS)
			goto fail_locked;

		struct VkMemoryRequirements bmr;
		vk->GetBufferMemoryRequirements(g->vk_device, vk_buf, &bmr);
		uint32_t bmt = vk_find_host_staging_memory_type(&g->vk_mem_props,
			bmr.memoryTypeBits);
		if (bmt == UINT32_MAX)
			goto fail_locked;

		struct VkMemoryAllocateInfo bmai;
		memset(&bmai, 0, sizeof(bmai));
		bmai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
		bmai.allocationSize = bmr.size;
		bmai.memoryTypeIndex = bmt;
		if (vk->AllocateMemory(g->vk_device, &bmai, NULL, &vk_buf_mem) != VK_SUCCESS ||
		    vk->BindBufferMemory(g->vk_device, vk_buf, vk_buf_mem, 0) != VK_SUCCESS ||
		    vk->MapMemory(g->vk_device, vk_buf_mem, 0, compact, 0, &vk_ptr) != VK_SUCCESS)
			goto fail_locked;

		if (sl->token == 0)
			sl->token = guestd_alloc_scanout_token(g);
		if (sl->token == 0)
			goto fail_locked;
		sl->is_dmabuf = false;
		sl->vk_img = vk_img;
		sl->vk_img_mem = vk_img_mem;
		sl->vk_buf = vk_buf;
		sl->vk_buf_mem = vk_buf_mem;
		sl->vk_buf_ptr = vk_ptr;
		sl->width = width;
		sl->height = height;
		sl->stride = width * 4U;
		pthread_mutex_unlock(&g->vk_lock);
		goto copy_pixels;

	fail_locked:
		if (vk_ptr != NULL && vk_buf_mem != 0)
			vk->UnmapMemory(g->vk_device, vk_buf_mem);
		if (vk_buf != 0)
			vk->DestroyBuffer(g->vk_device, vk_buf, NULL);
		if (vk_buf_mem != 0)
			vk->FreeMemory(g->vk_device, vk_buf_mem, NULL);
		if (vk_img != 0)
			vk->DestroyImage(g->vk_device, vk_img, NULL);
		if (vk_img_mem != 0)
			vk->FreeMemory(g->vk_device, vk_img_mem, NULL);
		pthread_mutex_unlock(&g->vk_lock);
		return 0;
	}

copy_pixels:
	/* Ensure KMS worker is not concurrently blitting this staging slot */
	guestd_kms_worker_wait_idle(g);
	pthread_mutex_lock(&g->vk_lock);
	(void)guestd_vk_drain_in_flight(g);
	if (sl->vk_buf_ptr != NULL) {
		size_t rb = (size_t)width * 4U;
		uint8_t *dp = (uint8_t *)sl->vk_buf_ptr;
		for (uint32_t y = 0; y < height; y++)
			memcpy(dp + (size_t)y * rb, bgra_src + (size_t)y * stride, rb);
	}
	uint32_t out_tok = sl->token;
	pthread_mutex_unlock(&g->vk_lock);
	s->staging_next_slot = (idx + 1U) % GUESTD_VIDEO_SCANOUT_SLOTS;
	return out_tok;
}

static bool
guestd_video_find_scanout(struct guestd_state *g, uint32_t owner_ch,
	uint32_t scanout_token, VkBuffer *out_buf, VkImage *out_img,
	uint32_t *out_w, uint32_t *out_h, uint32_t *out_stride)
{
	/* Caller holds g->vk_lock. */
	if (g->video == NULL || scanout_token == 0)
		return false;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		struct guest_video_session *s = &g->video->sessions[i];
		if (!s->in_use)
			continue;
		if (!guestd_channel_matches_owner(g, s->owner_ch, owner_ch))
			continue;
		for (size_t j = 0; j < GUESTD_VIDEO_SCANOUT_SLOTS; j++) {
			struct guest_video_scanout_slot *sl = &s->slots[j];
			if (sl->token == scanout_token &&
			    sl->vk_img != 0 && sl->width > 0 && sl->height > 0 &&
			    (sl->is_dmabuf || sl->vk_buf != 0)) {
				*out_buf = sl->is_dmabuf ? 0 : sl->vk_buf;
				*out_img = sl->vk_img;
				*out_w = sl->width;
				*out_h = sl->height;
				*out_stride = sl->stride;
				return true;
			}
		}
	}
	return false;
}

static void
guestd_video_destroy_session_entry(struct guestd_state *g,
	struct guest_video_session *s)
{
	if (s == NULL || !s->in_use)
		return;
	guestd_video_release_all_scanouts(g, s, true);
	if (s->worker_sess_id != 0 && g->video != NULL && g->video->worker_alive) {
		struct vaapi_ipc_req req;
		struct vaapi_ipc_rsp rsp;
		memset(&req, 0, sizeof(req));
		memset(&rsp, 0, sizeof(rsp));
		req.magic = VAAPI_IPC_MAGIC;
		req.op = VAAPI_IPC_SESS_DESTROY;
		req.sess_id = s->worker_sess_id;
		(void)guestd_video_rpc(g, &req, NULL, 0, &rsp, NULL);
	}
	pthread_mutex_lock(&g->vk_lock);
	memset(s, 0, sizeof(*s));
	pthread_mutex_unlock(&g->vk_lock);
}

static void
guestd_video_enc_destroy_session_entry(struct guestd_state *g,
	struct guest_video_enc_session *s)
{
	if (s == NULL || !s->in_use)
		return;
	if (s->worker_sess_id != 0 && g->video != NULL && g->video->worker_alive) {
		struct vaapi_ipc_req req;
		struct vaapi_ipc_rsp rsp;
		memset(&req, 0, sizeof(req));
		memset(&rsp, 0, sizeof(rsp));
		req.magic = VAAPI_IPC_MAGIC;
		req.op = VAAPI_IPC_ENC_DESTROY;
		req.sess_id = s->worker_sess_id;
		(void)guestd_video_rpc(g, &req, NULL, 0, &rsp, NULL);
	}
	guestd_video_enc_release_memfds(s);
	memset(s, 0, sizeof(*s));
	s->in_memfd = -1;
	s->out_memfd = -1;
}

static void
guestd_video_cleanup_channel(struct guestd_state *g, uint32_t ch)
{
	if (g->video == NULL)
		return;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		struct guest_video_session *s = &g->video->sessions[i];
		if (s->in_use && s->owner_ch == ch)
			guestd_video_destroy_session_entry(g, s);
		struct guest_video_enc_session *es = &g->video->enc_sessions[i];
		if (es->in_use && es->owner_ch == ch)
			guestd_video_enc_destroy_session_entry(g, es);
	}
}

static void
guestd_video_shutdown(struct guestd_state *g)
{
	if (g->video == NULL)
		return;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		guestd_video_destroy_session_entry(g, &g->video->sessions[i]);
		guestd_video_enc_destroy_session_entry(g, &g->video->enc_sessions[i]);
	}
	guestd_video_kill_worker(g);
	guestd_video_kill_zygote(g->video);
	free(g->video);
	g->video = NULL;
}

static void
guestd_handle_video_query_caps(struct guestd_state *g,
	const struct venus_msg_header *req)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_query_caps rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_QUERY_CAPS;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (guestd_video_ensure_worker(g)) {
		rsp.hw_backend = g->video->caps.hw_backend;
		rsp.codec_mask = g->video->caps.codec_mask;
		rsp.max_width = g->video->caps.max_width;
		rsp.max_height = g->video->caps.max_height;
		rsp.pixfmt_mask = g->video->caps.pixfmt_mask;
		rsp.flags = (g->vk_ready ? 1U : 0U)
			| (g->vk_has_drm_modifier ? 2U : 0U);
		snprintf(rsp.driver_name, sizeof(rsp.driver_name), "%s",
			g->video->caps.driver_name);
	}
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static void
guestd_handle_video_session_create(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_session_create rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_SESSION_CREATE;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (req->payload_size < sizeof(struct venus_cmd_video_session_create)) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}
	if (!guestd_video_ensure_worker(g)) {
		rsp_hdr.status = VENUS_ERR_NOTSUP;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct venus_cmd_video_session_create cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	uint32_t max_w = g->video->caps.max_width;
	uint32_t max_h = g->video->caps.max_height;
	if (max_w == 0 || max_w > VENUS_VIDEO_MAX_DIMENSION)
		max_w = 4096U;
	if (max_h == 0 || max_h > VENUS_VIDEO_MAX_DIMENSION)
		max_h = 4096U;

	if (cmd.codec < VENUS_VIDEO_CODEC_H264 || cmd.codec > VENUS_VIDEO_CODEC_VC1 ||
	    cmd.width < 16U || cmd.height < 16U ||
	    cmd.width > max_w || cmd.height > max_h ||
	    (cmd.out_pixfmt != VENUS_VIDEO_PIXFMT_NV12 &&
	     cmd.out_pixfmt != VENUS_VIDEO_PIXFMT_BGRA32) ||
	    cmd.extradata_size > VENUS_VIDEO_MAX_EXTRADATA ||
	    cmd.flags != 0) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	int ed_fd = -1;
	if (cmd.extradata_size > 0) {
		if (!guestd_shm_range_valid_ch(g, g->active_ch,
		    cmd.extradata_shm_offset, cmd.extradata_size)) {
			rsp_hdr.status = VENUS_ERR_INVALID;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		ed_fd = guestd_create_memfd("venus-vid-ed", cmd.extradata_size,
			g->shm_base + cmd.extradata_shm_offset);
		if (ed_fd < 0) {
			rsp_hdr.status = VENUS_ERR_NOMEM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
	}

	uint32_t chan_count = 0;
	struct guest_video_session *slot = NULL;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		if (g->video->sessions[i].in_use) {
			if (g->video->sessions[i].owner_ch == g->active_ch)
				chan_count++;
		} else if (slot == NULL) {
			slot = &g->video->sessions[i];
		}
	}
	if (slot == NULL || chan_count >= GUESTD_MAX_VIDEO_PER_CHAN) {
		if (ed_fd >= 0)
			close(ed_fd);
		rsp_hdr.status = VENUS_ERR_NOBUFS;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct vaapi_ipc_req wreq;
	struct vaapi_ipc_rsp wrsp;
	memset(&wreq, 0, sizeof(wreq));
	memset(&wrsp, 0, sizeof(wrsp));
	wreq.magic = VAAPI_IPC_MAGIC;
	wreq.op = VAAPI_IPC_SESS_CREATE;
	wreq.codec = cmd.codec;
	wreq.width = cmd.width;
	wreq.height = cmd.height;
	wreq.pkt_size = cmd.extradata_size;
	wreq.has_in_fd = (ed_fd >= 0) ? 1U : 0U;

	int rpc_rc = guestd_video_rpc(g, &wreq,
		(ed_fd >= 0) ? &ed_fd : NULL, (ed_fd >= 0) ? 1U : 0U,
		&wrsp, NULL);
	if (ed_fd >= 0)
		close(ed_fd);
	if (rpc_rc != 0 || wrsp.status != VENUS_OK || wrsp.sess_id == 0) {
		fprintf(stderr,
			"venus_guestd: video session_create(codec=%u %ux%u pixfmt=%u ed=%u) failed rpc_rc=%d status=%d\n",
			cmd.codec, cmd.width, cmd.height, cmd.out_pixfmt,
			cmd.extradata_size, rpc_rc, wrsp.status);
		fflush(stderr);
		rsp_hdr.status = (rpc_rc != 0) ? rpc_rc
			: (wrsp.status != 0 ? wrsp.status : VENUS_ERR_NOTSUP);
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (++g->video->next_session_id == 0)
		g->video->next_session_id = 1U;

	pthread_mutex_lock(&g->vk_lock);
	memset(slot, 0, sizeof(*slot));
	slot->in_use = true;
	slot->session_id = g->video->next_session_id;
	slot->worker_sess_id = wrsp.sess_id;
	slot->owner_ch = g->active_ch;
	slot->codec = cmd.codec;
	slot->default_pixfmt = cmd.out_pixfmt;
	slot->hw_active = wrsp.hw_active;
	pthread_mutex_unlock(&g->vk_lock);

	rsp.session_id = slot->session_id;
	rsp.hw_active = wrsp.hw_active;
	rsp.out_pixfmt = cmd.out_pixfmt;
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static struct guest_video_session *
guestd_find_video_session(struct guestd_state *g, uint32_t session_id,
	int32_t *out_err)
{
	if (g->video == NULL || session_id == 0) {
		*out_err = VENUS_ERR_INVALID;
		return NULL;
	}
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		struct guest_video_session *s = &g->video->sessions[i];
		if (s->in_use && s->session_id == session_id) {
			if (s->owner_ch != g->active_ch) {
				*out_err = VENUS_ERR_PERM;
				return NULL;
			}
			*out_err = 0;
			return s;
		}
	}
	*out_err = VENUS_ERR_NOENT;
	return NULL;
}

static void
guestd_handle_video_decode(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_decode rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_DECODE;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (req->payload_size < sizeof(struct venus_cmd_video_decode)) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}
	struct venus_cmd_video_decode cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	const uint32_t allowed_flags = VENUS_VIDEO_DECODE_FLAG_FLUSH
		| VENUS_VIDEO_DECODE_FLAG_RESET
		| VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT;
	if ((cmd.flags & ~allowed_flags) != 0 ||
	    cmd.bitstream_size > VENUS_VIDEO_MAX_PACKET_SIZE) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	int32_t find_err = 0;
	struct guest_video_session *s = guestd_find_video_session(g,
		cmd.session_id, &find_err);
	if (s == NULL) {
		rsp_hdr.status = find_err;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	uint32_t pixfmt = (cmd.out_pixfmt != 0) ? cmd.out_pixfmt : s->default_pixfmt;
	if (pixfmt != VENUS_VIDEO_PIXFMT_NV12 && pixfmt != VENUS_VIDEO_PIXFMT_BGRA32) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}
	bool want_scanout = (cmd.flags & VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT) != 0;
	if (want_scanout)
		pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;

	const uint8_t *pkt_ptr = NULL;
	if (cmd.bitstream_size > 0) {
		if (!guestd_shm_range_valid_ch(g, g->active_ch,
		    cmd.bitstream_shm_offset, cmd.bitstream_size)) {
			rsp_hdr.status = VENUS_ERR_INVALID;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		pkt_ptr = g->shm_base + cmd.bitstream_shm_offset;
	}

	uint8_t *out_ptr = NULL;
	size_t out_cap = 0;
	if ((cmd.flags & VENUS_VIDEO_DECODE_FLAG_RESET) == 0) {
		if (cmd.out_shm_size == 0) {
			/* Zero-SHM Mode-B decode is only valid with EXPORT_SCANOUT */
			if (!want_scanout || !g->vk_has_drm_modifier || s->dmabuf_import_failed) {
				rsp_hdr.status = want_scanout ? VENUS_ERR_NOTSUP : VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				return;
			}
		} else {
			if (cmd.out_shm_size > (256ULL << 20) ||
			    !guestd_shm_range_valid_ch(g, g->active_ch,
			    cmd.out_shm_offset, cmd.out_shm_size)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				return;
			}
			out_ptr = g->shm_base + cmd.out_shm_offset;
			out_cap = (size_t)cmd.out_shm_size;
		}
	}

	/* Ensure KMS worker is idle before worker potentially overwrites/recreates VPP slots */
	if (want_scanout && (cmd.flags & VENUS_VIDEO_DECODE_FLAG_RESET) == 0)
		guestd_kms_worker_wait_idle(g);

	int in_fd = -1;
	int out_fd = -1;
	void *out_map = NULL;
	int send_fds[VAAPI_IPC_MAX_FDS];
	size_t send_fd_count = 0;

	if (pkt_ptr != NULL && cmd.bitstream_size > 0) {
		in_fd = guestd_create_memfd("venus-vid-in", cmd.bitstream_size, pkt_ptr);
		if (in_fd < 0) {
			rsp_hdr.status = VENUS_ERR_NOMEM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		send_fds[send_fd_count++] = in_fd;
	}
	if (out_ptr != NULL && out_cap > 0) {
		out_fd = guestd_create_memfd("venus-vid-out", out_cap, NULL);
		if (out_fd < 0) {
			if (in_fd >= 0) close(in_fd);
			rsp_hdr.status = VENUS_ERR_NOMEM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		out_map = mmap(NULL, out_cap, PROT_READ, MAP_SHARED, out_fd, 0);
		if (out_map == MAP_FAILED) {
			out_map = NULL;
			close(out_fd);
			if (in_fd >= 0) close(in_fd);
			rsp_hdr.status = VENUS_ERR_NOMEM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		send_fds[send_fd_count++] = out_fd;
	}

	struct vaapi_ipc_req wreq;
	struct vaapi_ipc_rsp wrsp;
	memset(&wreq, 0, sizeof(wreq));
	memset(&wrsp, 0, sizeof(wrsp));
	wreq.magic = VAAPI_IPC_MAGIC;
	wreq.op = VAAPI_IPC_SESS_DECODE;
	wreq.sess_id = s->worker_sess_id;
	wreq.pkt_size = cmd.bitstream_size;
	wreq.out_size = (uint32_t)out_cap;
	wreq.flags = cmd.flags;
	wreq.out_pixfmt = pixfmt;
	wreq.has_in_fd = (in_fd >= 0) ? 1U : 0U;
	wreq.has_out_fd = (out_fd >= 0) ? 1U : 0U;
	wreq.pts = cmd.pts;

	int dmabuf_fd = -1;
	int rpc_rc = guestd_video_rpc(g, &wreq, send_fds, send_fd_count,
		&wrsp, &dmabuf_fd);

	if (in_fd >= 0)
		close(in_fd);

	if (rpc_rc != 0 || wrsp.status != 0) {
		fprintf(stderr,
			"venus_guestd: video decode(sid=%u pkt=%u out=%zu pixfmt=%u flags=0x%x) failed rpc_rc=%d status=%d\n",
			cmd.session_id, cmd.bitstream_size, out_cap, pixfmt,
			cmd.flags, rpc_rc, wrsp.status);
		fflush(stderr);
		if (dmabuf_fd >= 0)
			close(dmabuf_fd);
		if (out_map != NULL)
			munmap(out_map, out_cap);
		if (out_fd >= 0)
			close(out_fd);
		rsp_hdr.status = (rpc_rc != 0) ? rpc_rc : wrsp.status;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct venus_vaapi_frame_info info = wrsp.info;
	info.export_dmabuf_fd = dmabuf_fd;

	if (out_ptr != NULL && out_map != NULL &&
	    info.decode_status == VENUS_VIDEO_STATUS_FRAME_READY &&
	    info.frame_bytes > 0) {
		size_t copy_len = (info.frame_bytes <= out_cap)
			? (size_t)info.frame_bytes : out_cap;
		memcpy(out_ptr, out_map, copy_len);
	}

	if (out_map != NULL)
		munmap(out_map, out_cap);
	if (out_fd >= 0)
		close(out_fd);

	rsp.decode_status = info.decode_status;
	rsp.width = info.width;
	rsp.height = info.height;
	rsp.stride = info.stride;
	rsp.uv_offset = info.uv_offset;
	rsp.uv_stride = info.uv_stride;
	rsp.out_pixfmt = info.out_pixfmt;
	rsp.pts = info.pts;
	rsp.frame_bytes = info.frame_bytes;
	rsp.interlaced = info.interlaced;

	if (want_scanout && info.decode_status == VENUS_VIDEO_STATUS_FRAME_READY &&
	    info.out_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32) {
		if ((info.frame_flags & VENUS_VAAPI_FRAME_FLAG_DMABUF) != 0)
			rsp.scanout_token = guestd_video_update_scanout_dmabuf(g, s, &info);
		if (rsp.scanout_token == 0 && out_ptr != NULL) {
			rsp.scanout_token = guestd_video_update_scanout_vk(g, s, out_ptr,
				info.width, info.height, info.stride);
		}
	}

	if (info.export_dmabuf_fd >= 0)
		close(info.export_dmabuf_fd);

	if (want_scanout && out_ptr == NULL &&
	    info.decode_status == VENUS_VIDEO_STATUS_FRAME_READY &&
	    rsp.scanout_token == 0) {
		/* Packet was already consumed; signal IO error so host disables zero-copy without re-feeding */
		rsp_hdr.status = VENUS_ERR_IO;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static void
guestd_handle_video_session_destroy(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	if (req->payload_size < sizeof(struct venus_cmd_video_session_destroy)) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}
	struct venus_cmd_video_session_destroy cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	int32_t find_err = 0;
	struct guest_video_session *s = guestd_find_video_session(g,
		cmd.session_id, &find_err);
	if (s == NULL) {
		send_generic_reply(g, req, find_err);
		return;
	}
	guestd_video_destroy_session_entry(g, s);
	send_generic_reply(g, req, VENUS_OK);
}

/* -------------------------------------------------------------------------- */
/* Hardware Video Encode & Zero-Readback KMS Capture Handlers                 */
/* -------------------------------------------------------------------------- */

static struct guest_video_enc_session *
guestd_find_video_enc_session(struct guestd_state *g, uint32_t session_id,
	int32_t *out_err)
{
	if (g->video == NULL || session_id == 0) {
		*out_err = VENUS_ERR_INVALID;
		return NULL;
	}
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		struct guest_video_enc_session *s = &g->video->enc_sessions[i];
		if (s->in_use && s->session_id == session_id) {
			if (s->owner_ch != g->active_ch) {
				*out_err = VENUS_ERR_PERM;
				return NULL;
			}
			*out_err = 0;
			return s;
		}
	}
	*out_err = VENUS_ERR_NOENT;
	return NULL;
}

static void
guestd_handle_video_enc_query_caps(struct guestd_state *g,
	const struct venus_msg_header *req)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_enc_query_caps rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_ENC_QUERY_CAPS;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (guestd_video_ensure_worker(g) && g->video->enc_supported) {
		rsp.hw_backend = g->video->enc_caps.hw_backend;
		rsp.codec_mask = g->video->enc_caps.codec_mask;
		rsp.max_width = g->video->enc_caps.max_width;
		rsp.max_height = g->video->enc_caps.max_height;
		rsp.in_pixfmt_mask = g->video->enc_caps.in_pixfmt_mask;
		rsp.flags = g->video->enc_caps.flags;
		if (g->loopback)
			rsp.flags |= VENUS_VIDEO_ENC_CAP_KMS_CAPTURE;
		snprintf(rsp.driver_name, sizeof(rsp.driver_name), "%s",
			g->video->enc_caps.driver_name);
	}
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static void
guestd_handle_video_enc_session_create(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_enc_session_create rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_ENC_SESSION_CREATE;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (req->payload_size < sizeof(struct venus_cmd_video_enc_session_create)) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct venus_cmd_video_enc_session_create cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	const uint32_t allowed_flags = VENUS_VIDEO_ENC_FLAG_FORCE_IDR
		| VENUS_VIDEO_ENC_FLAG_LOW_LATENCY
		| VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED
		| VENUS_VIDEO_ENC_FLAG_SOURCE_KMS;
	if ((cmd.flags & ~allowed_flags) != 0) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	bool source_kms = (cmd.flags & VENUS_VIDEO_ENC_FLAG_SOURCE_KMS) != 0;
	if (source_kms) {
		if ((g->channels[g->active_ch].flags & VENUS_CHAN_FLAG_CAPTURE) == 0) {
			rsp_hdr.status = VENUS_ERR_PERM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		if (cmd.kms_output_id >= VENUS_KMS_MAX_OUTPUTS) {
			rsp_hdr.status = VENUS_ERR_INVALID;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
	}

	if (!guestd_video_ensure_worker(g) || !g->video->enc_supported) {
		rsp_hdr.status = VENUS_ERR_NOTSUP;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	uint32_t max_w = g->video->enc_caps.max_width;
	uint32_t max_h = g->video->enc_caps.max_height;
	if (max_w == 0 || max_w > VENUS_VIDEO_MAX_DIMENSION)
		max_w = 4096U;
	if (max_h == 0 || max_h > VENUS_VIDEO_MAX_DIMENSION)
		max_h = 4096U;

	uint32_t src_w = cmd.src_width;
	uint32_t src_h = cmd.src_height;
	if (source_kms && src_w == 0 && src_h == 0 && g->kms != NULL &&
	    cmd.kms_output_id < VENUS_KMS_MAX_OUTPUTS) {
		src_w = g->kms->cfg.outputs[cmd.kms_output_id].current_mode.width;
		src_h = g->kms->cfg.outputs[cmd.kms_output_id].current_mode.height;
	}
	uint32_t enc_w = cmd.enc_width ? cmd.enc_width : src_w;
	uint32_t enc_h = cmd.enc_height ? cmd.enc_height : src_h;
	uint32_t in_pixfmt = cmd.in_pixfmt;
	if (source_kms && in_pixfmt == 0)
		in_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;

	if (cmd.codec < VENUS_VIDEO_CODEC_H264 || cmd.codec > VENUS_VIDEO_CODEC_AV1 ||
	    (g->video->enc_caps.codec_mask & VENUS_VIDEO_CODEC_BIT(cmd.codec)) == 0 ||
	    src_w < 16U || src_h < 16U || src_w > max_w || src_h > max_h ||
	    enc_w < 16U || enc_h < 16U || enc_w > max_w || enc_h > max_h ||
	    (enc_w & 1U) != 0 || (enc_h & 1U) != 0 ||
	    (in_pixfmt != VENUS_VIDEO_PIXFMT_NV12 &&
	     in_pixfmt != VENUS_VIDEO_PIXFMT_BGRA32) ||
	    cmd.bitrate_kbps > 500000U ||
	    ((cmd.fps_num == 0) != (cmd.fps_den == 0)) ||
	    cmd.fps_num > 240000U || cmd.fps_den > 10000U ||
	    cmd.gop_size > 10000U) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	uint32_t chan_count = 0;
	struct guest_video_enc_session *slot = NULL;
	for (size_t i = 0; i < GUESTD_MAX_VIDEO_SESSIONS; i++) {
		if (g->video->enc_sessions[i].in_use) {
			if (g->video->enc_sessions[i].owner_ch == g->active_ch)
				chan_count++;
		} else if (slot == NULL) {
			slot = &g->video->enc_sessions[i];
		}
	}
	if (slot == NULL || chan_count >= GUESTD_MAX_VIDEO_ENC_PER_CHAN) {
		rsp_hdr.status = VENUS_ERR_NOBUFS;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct vaapi_ipc_req wreq;
	struct vaapi_ipc_rsp wrsp;
	memset(&wreq, 0, sizeof(wreq));
	memset(&wrsp, 0, sizeof(wrsp));
	wreq.magic = VAAPI_IPC_MAGIC;
	wreq.op = VAAPI_IPC_ENC_CREATE;
	wreq.enc_cfg.codec = cmd.codec;
	wreq.enc_cfg.src_width = src_w;
	wreq.enc_cfg.src_height = src_h;
	wreq.enc_cfg.enc_width = enc_w;
	wreq.enc_cfg.enc_height = enc_h;
	wreq.enc_cfg.in_pixfmt = in_pixfmt;
	wreq.enc_cfg.bitrate_kbps = cmd.bitrate_kbps ? cmd.bitrate_kbps : 4000U;
	wreq.enc_cfg.fps_num = cmd.fps_num ? cmd.fps_num : 60U;
	wreq.enc_cfg.fps_den = cmd.fps_den ? cmd.fps_den : 1U;
	wreq.enc_cfg.gop_size = cmd.gop_size ? cmd.gop_size : 60U;
	wreq.enc_cfg.flags = cmd.flags;

	int rpc_rc = guestd_video_rpc(g, &wreq, NULL, 0, &wrsp, NULL);
	if (rpc_rc != 0 || wrsp.status != VENUS_OK || wrsp.sess_id == 0) {
		fprintf(stderr,
			"venus_guestd: video enc_session_create(codec=%u %ux%u->%ux%u pixfmt=%u) failed rpc_rc=%d status=%d\n",
			cmd.codec, cmd.src_width, cmd.src_height,
			cmd.enc_width, cmd.enc_height, cmd.in_pixfmt,
			rpc_rc, wrsp.status);
		fflush(stderr);
		rsp_hdr.status = (rpc_rc != 0) ? rpc_rc
			: (wrsp.status != 0 ? wrsp.status : VENUS_ERR_NOTSUP);
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (++g->video->next_enc_session_id == 0)
		g->video->next_enc_session_id = 1U;

	memset(slot, 0, sizeof(*slot));
	slot->in_memfd = -1;
	slot->out_memfd = -1;
	slot->in_use = true;
	slot->session_id = g->video->next_enc_session_id;
	slot->worker_sess_id = wrsp.sess_id;
	slot->owner_ch = g->active_ch;
	slot->codec = cmd.codec;
	slot->src_width = src_w;
	slot->src_height = src_h;
	slot->enc_width = enc_w;
	slot->enc_height = enc_h;
	slot->in_pixfmt = in_pixfmt;
	slot->bitrate_kbps = wreq.enc_cfg.bitrate_kbps;
	slot->fps_num = wreq.enc_cfg.fps_num;
	slot->fps_den = wreq.enc_cfg.fps_den;
	slot->gop_size = wreq.enc_cfg.gop_size;
	slot->flags = cmd.flags;
	slot->hw_active = wrsp.hw_active;
	slot->kms_output_id = source_kms ? cmd.kms_output_id : 0U;
	slot->source_kms = source_kms;

	rsp.session_id = slot->session_id;
	rsp.hw_active = wrsp.hw_active;
	rsp.codec = cmd.codec;
	rsp.flags = cmd.flags;
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static void
guestd_handle_video_enc_reconfig(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	if (req->payload_size < sizeof(struct venus_cmd_video_enc_reconfig)) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}
	struct venus_cmd_video_enc_reconfig cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	const uint32_t allowed_flags = VENUS_VIDEO_ENC_FLAG_FORCE_IDR
		| VENUS_VIDEO_ENC_FLAG_LOW_LATENCY
		| VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED;
	if ((cmd.flags & ~allowed_flags) != 0 ||
	    cmd.bitrate_kbps > 500000U ||
	    ((cmd.fps_num == 0) != (cmd.fps_den == 0)) ||
	    cmd.fps_num > 240000U || cmd.fps_den > 10000U ||
	    cmd.gop_size > 10000U) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}

	int32_t find_err = 0;
	struct guest_video_enc_session *s = guestd_find_video_enc_session(g,
		cmd.session_id, &find_err);
	if (s == NULL) {
		send_generic_reply(g, req, find_err);
		return;
	}

	struct vaapi_ipc_req wreq;
	struct vaapi_ipc_rsp wrsp;
	memset(&wreq, 0, sizeof(wreq));
	memset(&wrsp, 0, sizeof(wrsp));
	wreq.magic = VAAPI_IPC_MAGIC;
	wreq.op = VAAPI_IPC_ENC_RECONFIG;
	wreq.sess_id = s->worker_sess_id;
	wreq.enc_cfg.codec = s->codec;
	wreq.enc_cfg.src_width = s->src_width;
	wreq.enc_cfg.src_height = s->src_height;
	wreq.enc_cfg.enc_width = s->enc_width;
	wreq.enc_cfg.enc_height = s->enc_height;
	wreq.enc_cfg.in_pixfmt = s->in_pixfmt;
	wreq.enc_cfg.bitrate_kbps = cmd.bitrate_kbps ? cmd.bitrate_kbps : s->bitrate_kbps;
	wreq.enc_cfg.fps_num = (cmd.fps_num && cmd.fps_den) ? cmd.fps_num : s->fps_num;
	wreq.enc_cfg.fps_den = (cmd.fps_num && cmd.fps_den) ? cmd.fps_den : s->fps_den;
	wreq.enc_cfg.gop_size = cmd.gop_size ? cmd.gop_size : s->gop_size;
	wreq.enc_cfg.flags = (s->source_kms ? VENUS_VIDEO_ENC_FLAG_SOURCE_KMS : 0U)
		| cmd.flags;

	int rpc_rc = guestd_video_rpc(g, &wreq, NULL, 0, &wrsp, NULL);
	if (rpc_rc != 0 || wrsp.status != VENUS_OK) {
		send_generic_reply(g, req, (rpc_rc != 0) ? rpc_rc : wrsp.status);
		return;
	}

	s->bitrate_kbps = wreq.enc_cfg.bitrate_kbps;
	s->fps_num = wreq.enc_cfg.fps_num;
	s->fps_den = wreq.enc_cfg.fps_den;
	s->gop_size = wreq.enc_cfg.gop_size;
	s->flags = wreq.enc_cfg.flags;
	send_generic_reply(g, req, VENUS_OK);
}

static void
guestd_handle_video_enc_encode(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	struct venus_msg_header rsp_hdr;
	struct venus_rsp_video_enc_encode rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_VIDEO_ENC_ENCODE;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;

	if (req->payload_size < sizeof(struct venus_cmd_video_enc_encode)) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}
	struct venus_cmd_video_enc_encode cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	const uint32_t allowed_flags = VENUS_VIDEO_ENC_FLAG_FORCE_IDR
		| VENUS_VIDEO_ENC_FLAG_LOW_LATENCY
		| VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED
		| VENUS_VIDEO_ENC_FLAG_SOURCE_KMS;
	if ((cmd.flags & ~allowed_flags) != 0) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	int32_t find_err = 0;
	struct guest_video_enc_session *s = guestd_find_video_enc_session(g,
		cmd.session_id, &find_err);
	if (s == NULL) {
		rsp_hdr.status = find_err;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if ((cmd.flags & VENUS_VIDEO_ENC_FLAG_SOURCE_KMS) != 0 && !s->source_kms) {
		rsp_hdr.status = ((g->channels[g->active_ch].flags & VENUS_CHAN_FLAG_CAPTURE) == 0)
			? VENUS_ERR_PERM : VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (s->source_kms &&
	    (g->channels[g->active_ch].flags & VENUS_CHAN_FLAG_CAPTURE) == 0) {
		rsp_hdr.status = VENUS_ERR_PERM;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (cmd.out_shm_size == 0 || cmd.out_shm_size > VENUS_VIDEO_MAX_PACKET_SIZE ||
	    !guestd_shm_range_valid_ch(g, g->active_ch,
	    cmd.out_shm_offset, cmd.out_shm_size)) {
		rsp_hdr.status = VENUS_ERR_INVALID;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (!guestd_video_enc_ensure_memfd(&s->out_memfd, &s->out_memfd_map,
	    &s->out_memfd_cap, "venus-venc-out", (size_t)cmd.out_shm_size, 65536U)) {
		rsp_hdr.status = VENUS_ERR_NOMEM;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	struct vaapi_ipc_req wreq;
	struct vaapi_ipc_rsp wrsp;
	memset(&wreq, 0, sizeof(wreq));
	memset(&wrsp, 0, sizeof(wrsp));
	wreq.magic = VAAPI_IPC_MAGIC;
	wreq.op = VAAPI_IPC_ENC_ENCODE;
	wreq.sess_id = s->worker_sess_id;
	wreq.out_size = (uint32_t)cmd.out_shm_size;
	wreq.flags = cmd.flags;
	wreq.pts = cmd.pts;
	wreq.has_out_fd = 1U;

	int send_fds[VAAPI_IPC_MAX_FDS];
	size_t send_fd_count = 0;
	uint64_t kms_seq = 0;
	uint32_t actual_src_w = s->src_width;
	uint32_t actual_src_h = s->src_height;
	int close_dmabuf_fd = -1;
	bool update_slot_gen = false;
	uint32_t exp_slot = 0;
	uint32_t exp_gen = 0;

	if (s->source_kms) {
		struct kms_scanout_export exp;
		bool skip_unch = ((cmd.flags | s->flags) & VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED) != 0;
		enum kms_scanout_export_status est = guestd_kms_export_active_scanout(
			g, s->kms_output_id, cmd.last_kms_frame_seq, skip_unch,
			s->sent_slot_gen, KMS_DMABUF_SLOTS, &exp);
		if (est == KMS_EXPORT_UNCHANGED) {
			rsp.encode_status = VENUS_VIDEO_ENC_STATUS_UNCHANGED;
			rsp.packet_bytes = 0;
			rsp.flags = 0;
			rsp.pts = cmd.pts;
			rsp.kms_frame_seq = exp.frame_seq;
			rsp.encode_time_ns = 0;
			rsp.src_width = exp.width ? exp.width : s->src_width;
			rsp.src_height = exp.height ? exp.height : s->src_height;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		if (est != KMS_EXPORT_OK) {
			rsp_hdr.status = VENUS_ERR_AGAIN;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}

		kms_seq = exp.frame_seq;
		actual_src_w = exp.width;
		actual_src_h = exp.height;
		exp_slot = exp.slot;
		exp_gen = exp.generation;

		if (exp.is_dmabuf) {
			wreq.enc_is_dmabuf = 1U;
			wreq.enc_dmabuf.dmabuf_fd = -1;
			wreq.enc_dmabuf.slot = exp.slot;
			wreq.enc_dmabuf.generation = exp.generation;
			wreq.enc_dmabuf.width = exp.width;
			wreq.enc_dmabuf.height = exp.height;
			wreq.enc_dmabuf.pitch = exp.pitch;
			wreq.enc_dmabuf.offset = exp.offset;
			wreq.enc_dmabuf.drm_fourcc = exp.drm_fourcc;
			wreq.enc_dmabuf.size = exp.size;
			wreq.enc_dmabuf.drm_modifier = exp.drm_modifier;
			if (exp.dmabuf_fd >= 0) {
				wreq.has_in_fd = 1U;
				send_fds[send_fd_count++] = exp.dmabuf_fd;
				close_dmabuf_fd = exp.dmabuf_fd;
			}
			send_fds[send_fd_count++] = s->out_memfd;
			update_slot_gen = true;
		} else {
			/* Loopback virtual scanout capture fallback */
			if (exp.virt_pixels == NULL || exp.virt_size == 0 ||
			    exp.virt_size > (256ULL << 20)) {
				free(exp.virt_pixels);
				rsp_hdr.status = VENUS_ERR_IO;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				return;
			}
			if (!guestd_video_enc_ensure_memfd(&s->in_memfd, &s->in_memfd_map,
			    &s->in_memfd_cap, "venus-venc-in", exp.virt_size, 65536U)) {
				free(exp.virt_pixels);
				rsp_hdr.status = VENUS_ERR_NOMEM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				return;
			}
			memcpy(s->in_memfd_map, exp.virt_pixels, exp.virt_size);
			free(exp.virt_pixels);

			wreq.enc_is_dmabuf = 0U;
			wreq.width = exp.width;
			wreq.height = exp.height;
			wreq.enc_stride = exp.pitch;
			wreq.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
			wreq.pkt_size = (uint32_t)exp.virt_size;
			wreq.has_in_fd = 1U;
			send_fds[send_fd_count++] = s->in_memfd;
			send_fds[send_fd_count++] = s->out_memfd;
			update_slot_gen = true;
		}
	} else {
		/* Generic BAR4 SHM input encode */
		uint64_t required_bytes = 0;
		bool stride_ok = false;
		if (s->in_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32) {
			uint64_t min_stride = (uint64_t)s->src_width * 4ULL;
			if (cmd.in_stride >= min_stride && (cmd.in_stride & 3U) == 0) {
				required_bytes = (uint64_t)cmd.in_stride * (uint64_t)s->src_height;
				stride_ok = true;
			}
		} else if (s->in_pixfmt == VENUS_VIDEO_PIXFMT_NV12) {
			uint32_t uv_w = (s->src_width + 1U) & ~1U;
			uint32_t uv_h = (s->src_height + 1U) / 2U;
			if (cmd.in_stride >= uv_w && (cmd.in_stride & 1U) == 0) {
				required_bytes = (uint64_t)cmd.in_stride *
					(uint64_t)(s->src_height + uv_h);
				stride_ok = true;
			}
		}

		if (!stride_ok || cmd.in_shm_size == 0 ||
		    cmd.in_shm_size > (256U << 20) ||
		    (uint64_t)cmd.in_shm_size < required_bytes ||
		    !guestd_shm_range_valid_ch(g, g->active_ch,
		    cmd.in_shm_offset, cmd.in_shm_size)) {
			rsp_hdr.status = VENUS_ERR_INVALID;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}

		if (!guestd_video_enc_ensure_memfd(&s->in_memfd, &s->in_memfd_map,
		    &s->in_memfd_cap, "venus-venc-in", (size_t)cmd.in_shm_size, 65536U)) {
			rsp_hdr.status = VENUS_ERR_NOMEM;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		memcpy(s->in_memfd_map, g->shm_base + cmd.in_shm_offset,
			(size_t)cmd.in_shm_size);

		wreq.enc_is_dmabuf = 0U;
		wreq.width = s->src_width;
		wreq.height = s->src_height;
		wreq.enc_stride = cmd.in_stride;
		wreq.out_pixfmt = s->in_pixfmt;
		wreq.pkt_size = cmd.in_shm_size;
		wreq.has_in_fd = 1U;
		send_fds[send_fd_count++] = s->in_memfd;
		send_fds[send_fd_count++] = s->out_memfd;
	}

	int rpc_rc = guestd_video_rpc(g, &wreq, send_fds, send_fd_count,
		&wrsp, NULL);
	if (close_dmabuf_fd >= 0)
		close(close_dmabuf_fd);

	if (rpc_rc != 0 || wrsp.status != VENUS_OK) {
		rsp_hdr.status = (rpc_rc != 0) ? rpc_rc : wrsp.status;
		guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
		return;
	}

	if (update_slot_gen && exp_slot < KMS_DMABUF_SLOTS) {
		bool reset_slots = (actual_src_w != s->src_width || actual_src_h != s->src_height) ||
			(s->sent_slot_gen[exp_slot] != 0 && s->sent_slot_gen[exp_slot] != exp_gen);
		if (!reset_slots && exp_gen != 0) {
			for (uint32_t i = 0; i < KMS_DMABUF_SLOTS; i++) {
				if (s->sent_slot_gen[i] != 0) {
					uint32_t fwd = exp_gen - s->sent_slot_gen[i];
					uint32_t rev = s->sent_slot_gen[i] - exp_gen;
					uint32_t dist = (fwd < rev) ? fwd : rev;
					if (dist >= KMS_DMABUF_SLOTS) {
						reset_slots = true;
						break;
					}
				}
			}
		}
		if (reset_slots) {
			memset(s->sent_slot_gen, 0, sizeof(s->sent_slot_gen));
			s->src_width = actual_src_w;
			s->src_height = actual_src_h;
		}
		s->sent_slot_gen[exp_slot] = exp_gen;
	}

	uint32_t pkt_bytes = wrsp.enc_res.packet_bytes;
	if (wrsp.enc_res.encode_status == VENUS_VIDEO_ENC_STATUS_PACKET_READY &&
	    pkt_bytes > 0) {
		if (pkt_bytes > cmd.out_shm_size ||
		    pkt_bytes > VENUS_VIDEO_MAX_PACKET_SIZE) {
			rsp_hdr.status = VENUS_ERR_NOBUFS;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			return;
		}
		memcpy(g->shm_base + cmd.out_shm_offset, s->out_memfd_map, pkt_bytes);
	}

	rsp.encode_status = wrsp.enc_res.encode_status;
	rsp.packet_bytes = pkt_bytes;
	rsp.flags = wrsp.enc_res.pkt_flags;
	rsp.pts = wrsp.enc_res.pts;
	rsp.kms_frame_seq = kms_seq;
	rsp.encode_time_ns = wrsp.enc_res.encode_time_ns;
	rsp.src_width = wrsp.enc_res.src_width ? wrsp.enc_res.src_width : actual_src_w;
	rsp.src_height = wrsp.enc_res.src_height ? wrsp.enc_res.src_height : actual_src_h;
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}

static void
guestd_handle_video_enc_session_destroy(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	if (req->payload_size < sizeof(struct venus_cmd_video_enc_session_destroy)) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}
	struct venus_cmd_video_enc_session_destroy cmd;
	memcpy(&cmd, payload, sizeof(cmd));

	int32_t find_err = 0;
	struct guest_video_enc_session *s = guestd_find_video_enc_session(g,
		cmd.session_id, &find_err);
	if (s == NULL) {
		send_generic_reply(g, req, find_err);
		return;
	}
	guestd_video_enc_destroy_session_entry(g, s);
	send_generic_reply(g, req, VENUS_OK);
}

#endif /* _RENKU_VENUS_GUESTD_VIDEO_H_ */
