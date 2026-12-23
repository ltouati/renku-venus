/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Out-of-process FFmpeg / VA-API video decode worker protocol and main loop.
 *
 * Isolates libvenus_vaapi.so (libavcodec, libswscale, libva, VA-API drivers)
 * in a dedicated unprivileged child process communicating with venus_guestd
 * strictly over SOCK_SEQPACKET + SCM_RIGHTS (passing only per-request memfd
 * slices and returning at most 1 DMA-BUF fd; never mapping PCI BAR0/2/4 or
 * /dev/dri/card0), confined with PR_SET_NO_NEW_PRIVS, rlimits, and a strict
 * allowlist seccomp-bpf filter.
 */

#ifndef _RENKU_VENUS_VAAPI_WORKER_H_
#define _RENKU_VENUS_VAAPI_WORKER_H_

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <graphics/venus/venus_protocol.h>
#include "venus_vaapi_abi.h"
#include "venus_seccomp.h"

#define VAAPI_IPC_MAGIC			0x5641574BU /* "VAWK" */
#define VAAPI_WORKER_MAX_SESSIONS	16U
#define VAAPI_IPC_MAX_FDS		2U

enum vaapi_ipc_op {
	VAAPI_IPC_INIT_CAPS	= 1,
	VAAPI_IPC_SESS_CREATE	= 2,
	VAAPI_IPC_SESS_DECODE	= 3,
	VAAPI_IPC_SESS_DESTROY	= 4,
	VAAPI_IPC_SHUTDOWN	= 5,
	VAAPI_IPC_ENC_QUERY_CAPS	= 6,
	VAAPI_IPC_ENC_CREATE		= 7,
	VAAPI_IPC_ENC_RECONFIG		= 8,
	VAAPI_IPC_ENC_ENCODE		= 9,
	VAAPI_IPC_ENC_DESTROY		= 10,
};

struct vaapi_ipc_req {
	uint32_t magic;
	uint32_t op;
	uint32_t sess_id;
	uint32_t codec;
	uint32_t width;
	uint32_t height;
	uint32_t pkt_size;
	uint32_t out_size;
	uint32_t flags;
	uint32_t out_pixfmt;
	uint32_t has_in_fd;
	uint32_t has_out_fd;
	int64_t pts;
	uint32_t enc_is_dmabuf;
	uint32_t enc_stride;
	struct venus_vaapi_enc_config enc_cfg;
	struct venus_vaapi_enc_dmabuf_desc enc_dmabuf;
};

struct vaapi_ipc_rsp {
	uint32_t magic;
	int32_t status;
	uint32_t sess_id;
	uint32_t hw_active;
	uint32_t has_dmabuf_fd;
	uint32_t enc_supported;
	struct venus_vaapi_caps caps;
	struct venus_vaapi_frame_info info;
	struct venus_vaapi_enc_caps enc_caps;
	struct venus_vaapi_enc_result enc_res;
};

static int
vaapi_ipc_send_msg(int sock_fd, const void *buf, size_t len,
	const int *fds, size_t fd_count)
{
	if (fd_count > VAAPI_IPC_MAX_FDS)
		return -EINVAL;

	struct iovec iov;
	iov.iov_base = (void *)buf;
	iov.iov_len = len;

	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;

	union {
		char buf[CMSG_SPACE(sizeof(int) * VAAPI_IPC_MAX_FDS)];
		struct cmsghdr align;
	} cmsg_buf;
	if (fd_count > 0 && fds != NULL) {
		memset(&cmsg_buf, 0, sizeof(cmsg_buf));
		mh.msg_control = cmsg_buf.buf;
		mh.msg_controllen = CMSG_SPACE(sizeof(int) * fd_count);
		struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int) * fd_count);
		memcpy(CMSG_DATA(cm), fds, sizeof(int) * fd_count);
	}

	ssize_t n;
	do {
		n = sendmsg(sock_fd, &mh, MSG_NOSIGNAL);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		return -errno;
	return ((size_t)n == len) ? 0 : -EIO;
}

static int
vaapi_ipc_recv_msg(int sock_fd, void *buf, size_t len,
	int *out_fds, size_t max_fds, size_t *out_fd_count, int timeout_ms)
{
	if (out_fd_count != NULL)
		*out_fd_count = 0;
	for (size_t i = 0; i < max_fds; i++)
		out_fds[i] = -1;

	if (timeout_ms >= 0) {
		struct pollfd pfd;
		pfd.fd = sock_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int prc;
		do {
			prc = poll(&pfd, 1, timeout_ms);
		} while (prc < 0 && errno == EINTR);
		if (prc == 0)
			return -ETIMEDOUT;
		if (prc < 0)
			return -errno;
		if ((pfd.revents & (POLLERR | POLLNVAL)) != 0)
			return -EIO;
	}

	struct iovec iov;
	iov.iov_base = buf;
	iov.iov_len = len;

	union {
		char buf[CMSG_SPACE(sizeof(int) * 8)];
		struct cmsghdr align;
	} cmsg_buf;
	memset(&cmsg_buf, 0, sizeof(cmsg_buf));

	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cmsg_buf.buf;
	mh.msg_controllen = sizeof(cmsg_buf.buf);

	ssize_t n;
	do {
		n = recvmsg(sock_fd, &mh, MSG_CMSG_CLOEXEC);
	} while (n < 0 && errno == EINTR);
	if (n == 0)
		return -EPIPE;
	if (n < 0)
		return -errno;

	size_t got_fds = 0;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL;
	     cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
			size_t data_len = cm->cmsg_len - CMSG_LEN(0);
			size_t cnt = data_len / sizeof(int);
			for (size_t i = 0; i < cnt; i++) {
				int fd = -1;
				memcpy(&fd, CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
				if (fd >= 0) {
					if (got_fds < max_fds && out_fds != NULL) {
						out_fds[got_fds++] = fd;
					} else {
						close(fd);
					}
				}
			}
		}
	}
	if (out_fd_count != NULL)
		*out_fd_count = got_fds;

	if ((mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || (size_t)n != len) {
		for (size_t i = 0; i < got_fds; i++) {
			if (out_fds[i] >= 0) {
				close(out_fds[i]);
				out_fds[i] = -1;
			}
		}
		if (out_fd_count != NULL)
			*out_fd_count = 0;
		return -EPROTO;
	}
	return 0;
}

static void
vaapi_worker_apply_sandbox(void)
{
	/* Drop privileges if worker started as root (e.g. direct root test run) */
	if (geteuid() == 0) {
		(void)setgroups(0, NULL);
		if (setresgid(65534U, 65534U, 65534U) != 0 ||
		    setresuid(65534U, 65534U, 65534U) != 0)
			_exit(126);
	}

	struct rlimit rl;
	rl.rlim_cur = 0;
	rl.rlim_max = 0;
	(void)setrlimit(RLIMIT_CORE, &rl);

	/* Allow up to 256 MiB for memfd/log writes and ignore SIGXFSZ so oversized
	 * writes return -EFBIG instead of terminating the worker with signal=25. */
	(void)signal(SIGXFSZ, SIG_IGN);
	rl.rlim_cur = 256ULL * 1024ULL * 1024ULL;
	rl.rlim_max = 256ULL * 1024ULL * 1024ULL;
	(void)setrlimit(RLIMIT_FSIZE, &rl);

	/* Keep enough FDs for DRM + VA-API surfaces + transient IPC memfds */
	rl.rlim_cur = 128;
	rl.rlim_max = 128;
	(void)setrlimit(RLIMIT_NOFILE, &rl);

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
	/* Cap virtual address space (skipped under ASan/TSan shadow maps).
	 * Allow 8 GiB VA headroom so VA-API GTT/surface mappings and post-seccomp
	 * fork-respawned workers inheriting venus_guestd's VMA footprint never
	 * fail mmap() with ENOMEM. */
	rl.rlim_cur = 8ULL * 1024ULL * 1024ULL * 1024ULL;
	rl.rlim_max = 8ULL * 1024ULL * 1024ULL * 1024ULL;
	(void)setrlimit(RLIMIT_AS, &rl);
#endif

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		_exit(126);
	if (!vaapi_worker_install_seccomp_filter())
		_exit(126);
}

static int
venus_vaapi_worker_main(int ipc_fd, bool allow_sw, const char *override_lib)
{
	(void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

	/* Close all stray FDs > 2 other than ipc_fd (including FDs >= 64). */
	{
		DIR *fddir = opendir("/proc/self/fd");
		if (fddir != NULL) {
			int dfd = dirfd(fddir);
			struct dirent *de;
			while ((de = readdir(fddir)) != NULL) {
				if (de->d_name[0] < '0' || de->d_name[0] > '9')
					continue;
				char *end = NULL;
				long fd = strtol(de->d_name, &end, 10);
				if (end == NULL || *end != '\0' || fd <= 2 ||
				    fd == (long)ipc_fd || fd == (long)dfd || fd > 1048576L)
					continue;
				close((int)fd);
			}
			closedir(fddir);
		} else {
			long max_fd = sysconf(_SC_OPEN_MAX);
			if (max_fd < 64 || max_fd > 4096)
				max_fd = 4096;
			for (int fd = 3; fd < (int)max_fd; fd++) {
				if (fd != ipc_fd)
					close(fd);
			}
		}
	}

	/* Load libvenus_vaapi.so strictly from absolute paths (never relative dlopen) */
	const char *candidates[3] = {
		(override_lib != NULL && override_lib[0] == '/') ? override_lib : NULL,
		"/usr/lib/x86_64-linux-gnu/libvenus_vaapi.so",
		"/lib/libvenus_vaapi.so",
	};
	void *dl = NULL;
	for (size_t i = 0; i < 3; i++) {
		if (candidates[i] == NULL)
			continue;
		dl = dlopen(candidates[i], RTLD_NOW | RTLD_LOCAL);
		if (dl != NULL)
			break;
	}

	struct vaapi_ipc_rsp init_rsp;
	memset(&init_rsp, 0, sizeof(init_rsp));
	init_rsp.magic = VAAPI_IPC_MAGIC;
	init_rsp.info.export_dmabuf_fd = -1;

	if (dl == NULL) {
		init_rsp.status = VENUS_ERR_NOTSUP;
		(void)vaapi_ipc_send_msg(ipc_fd, &init_rsp, sizeof(init_rsp), NULL, 0);
		close(ipc_fd);
		return 0;
	}

	venus_vaapi_init_fn fn_init = NULL;
	venus_vaapi_shutdown_fn fn_shutdown = NULL;
	venus_vaapi_session_create_fn fn_create = NULL;
	venus_vaapi_session_decode_fn fn_decode = NULL;
	venus_vaapi_session_destroy_fn fn_destroy = NULL;

	venus_vaapi_enc_query_caps_fn fn_enc_query_caps = NULL;
	venus_vaapi_enc_session_create_fn fn_enc_create = NULL;
	venus_vaapi_enc_session_reconfig_fn fn_enc_reconfig = NULL;
	venus_vaapi_enc_session_encode_shm_fn fn_enc_encode_shm = NULL;
	venus_vaapi_enc_session_encode_dmabuf_fn fn_enc_encode_dmabuf = NULL;
	venus_vaapi_enc_session_destroy_fn fn_enc_destroy = NULL;

	*(void **)(&fn_init) = dlsym(dl, "venus_vaapi_init");
	*(void **)(&fn_shutdown) = dlsym(dl, "venus_vaapi_shutdown");
	*(void **)(&fn_create) = dlsym(dl, "venus_vaapi_session_create");
	*(void **)(&fn_decode) = dlsym(dl, "venus_vaapi_session_decode");
	*(void **)(&fn_destroy) = dlsym(dl, "venus_vaapi_session_destroy");

	*(void **)(&fn_enc_query_caps) = dlsym(dl, "venus_vaapi_enc_query_caps");
	*(void **)(&fn_enc_create) = dlsym(dl, "venus_vaapi_enc_session_create");
	*(void **)(&fn_enc_reconfig) = dlsym(dl, "venus_vaapi_enc_session_reconfig");
	*(void **)(&fn_enc_encode_shm) = dlsym(dl, "venus_vaapi_enc_session_encode_shm");
	*(void **)(&fn_enc_encode_dmabuf) = dlsym(dl, "venus_vaapi_enc_session_encode_dmabuf");
	*(void **)(&fn_enc_destroy) = dlsym(dl, "venus_vaapi_enc_session_destroy");

	bool enc_avail = (fn_enc_query_caps != NULL && fn_enc_create != NULL &&
		fn_enc_reconfig != NULL && fn_enc_encode_shm != NULL &&
		fn_enc_encode_dmabuf != NULL && fn_enc_destroy != NULL);

	if (fn_init == NULL || fn_shutdown == NULL || fn_create == NULL ||
	    fn_decode == NULL || fn_destroy == NULL) {
		dlclose(dl);
		init_rsp.status = VENUS_ERR_NOTSUP;
		(void)vaapi_ipc_send_msg(ipc_fd, &init_rsp, sizeof(init_rsp), NULL, 0);
		close(ipc_fd);
		return 0;
	}

	struct venus_vaapi_caps caps;
	memset(&caps, 0, sizeof(caps));
	void *ctx = fn_init("/dev/dri/renderD128", allow_sw, &caps);
	if (ctx == NULL || caps.abi_version != VENUS_VAAPI_ABI_VERSION) {
		if (ctx != NULL)
			fn_shutdown(ctx);
		dlclose(dl);
		init_rsp.status = VENUS_ERR_NOTSUP;
		(void)vaapi_ipc_send_msg(ipc_fd, &init_rsp, sizeof(init_rsp), NULL, 0);
		close(ipc_fd);
		return 0;
	}

	struct venus_vaapi_enc_caps enc_caps;
	memset(&enc_caps, 0, sizeof(enc_caps));
	bool enc_ready = false;
	if (enc_avail) {
		if (fn_enc_query_caps(ctx, &enc_caps) == VENUS_OK &&
		    enc_caps.codec_mask != 0) {
			enc_caps.driver_name[sizeof(enc_caps.driver_name) - 1] = '\0';
			enc_ready = true;
		}
	}

	/* Confine worker BEFORE processing any untrusted client bitstreams */
	vaapi_worker_apply_sandbox();

	init_rsp.status = VENUS_OK;
	init_rsp.caps = caps;
	init_rsp.enc_supported = enc_ready ? 1U : 0U;
	init_rsp.enc_caps = enc_caps;
	if (vaapi_ipc_send_msg(ipc_fd, &init_rsp, sizeof(init_rsp), NULL, 0) != 0)
		goto done;

	struct {
		bool in_use;
		uint32_t id;
		void *impl;
	} sessions[VAAPI_WORKER_MAX_SESSIONS];
	memset(sessions, 0, sizeof(sessions));
	uint32_t next_id = 0;

	struct {
		bool in_use;
		uint32_t id;
		void *impl;
	} enc_sessions[VAAPI_WORKER_MAX_SESSIONS];
	memset(enc_sessions, 0, sizeof(enc_sessions));
	uint32_t next_enc_id = 0;

	for (;;) {
		struct vaapi_ipc_req req;
		int fds[VAAPI_IPC_MAX_FDS];
		size_t fd_count = 0;
		int rrc = vaapi_ipc_recv_msg(ipc_fd, &req, sizeof(req),
			fds, VAAPI_IPC_MAX_FDS, &fd_count, -1);
		if (rrc != 0)
			break;
		if (req.magic != VAAPI_IPC_MAGIC) {
			for (size_t i = 0; i < fd_count; i++)
				if (fds[i] >= 0) close(fds[i]);
			break;
		}
		if (req.op == VAAPI_IPC_SHUTDOWN) {
			for (size_t i = 0; i < fd_count; i++)
				if (fds[i] >= 0) close(fds[i]);
			break;
		}

		struct vaapi_ipc_rsp rsp;
		memset(&rsp, 0, sizeof(rsp));
		rsp.magic = VAAPI_IPC_MAGIC;
		rsp.info.export_dmabuf_fd = -1;
		int out_dmabuf_fd = -1;

		if (req.op == VAAPI_IPC_SESS_CREATE) {
			int ed_fd = (req.has_in_fd && fd_count >= 1) ? fds[0] : -1;
			uint8_t *ed_map = NULL;
			if (req.pkt_size > VENUS_VIDEO_MAX_EXTRADATA) {
				rsp.status = VENUS_ERR_INVALID;
			} else if (req.pkt_size > 0) {
				struct stat st;
				if (ed_fd < 0 || fstat(ed_fd, &st) != 0 ||
				    st.st_size < (off_t)req.pkt_size) {
					rsp.status = VENUS_ERR_INVALID;
				} else {
					ed_map = mmap(NULL, req.pkt_size, PROT_READ,
						MAP_SHARED, ed_fd, 0);
					if (ed_map == MAP_FAILED) {
						ed_map = NULL;
						rsp.status = VENUS_ERR_NOMEM;
					}
				}
			}

			if (rsp.status == 0) {
				int slot = -1;
				for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
					if (!sessions[i].in_use) {
						slot = (int)i;
						break;
					}
				}
				if (slot < 0) {
					rsp.status = VENUS_ERR_NOBUFS;
				} else {
					uint32_t hw_active = 0;
					void *impl = fn_create(ctx, req.codec, req.width, req.height,
						ed_map, req.pkt_size, &hw_active);
					if (impl == NULL) {
						rsp.status = VENUS_ERR_NOTSUP;
					} else {
						if (++next_id == 0)
							next_id = 1U;
						sessions[slot].in_use = true;
						sessions[slot].id = next_id;
						sessions[slot].impl = impl;
						rsp.status = VENUS_OK;
						rsp.sess_id = next_id;
						rsp.hw_active = hw_active;
					}
				}
			}
			if (ed_map != NULL)
				munmap(ed_map, req.pkt_size);
		} else if (req.op == VAAPI_IPC_SESS_DECODE) {
			void *impl = NULL;
			for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
				if (sessions[i].in_use && sessions[i].id == req.sess_id) {
					impl = sessions[i].impl;
					break;
				}
			}
			size_t fd_idx = 0;
			int in_fd = (req.has_in_fd && fd_idx < fd_count) ? fds[fd_idx++] : -1;
			int out_fd = (req.has_out_fd && fd_idx < fd_count) ? fds[fd_idx++] : -1;
			uint8_t *in_map = NULL;
			uint8_t *out_map = NULL;

			if (impl == NULL || req.pkt_size > VENUS_VIDEO_MAX_PACKET_SIZE ||
			    req.out_size > (256U << 20)) {
				rsp.status = VENUS_ERR_INVALID;
			} else {
				if (req.pkt_size > 0) {
					struct stat st;
					if (in_fd < 0 || fstat(in_fd, &st) != 0 ||
					    st.st_size < (off_t)req.pkt_size) {
						rsp.status = VENUS_ERR_INVALID;
					} else {
						in_map = mmap(NULL, req.pkt_size, PROT_READ,
							MAP_SHARED, in_fd, 0);
						if (in_map == MAP_FAILED) {
							in_map = NULL;
							rsp.status = VENUS_ERR_NOMEM;
						}
					}
				}
				if (rsp.status == 0 && req.out_size > 0) {
					struct stat st;
					if (out_fd < 0 || fstat(out_fd, &st) != 0 ||
					    st.st_size < (off_t)req.out_size) {
						rsp.status = VENUS_ERR_INVALID;
					} else {
						out_map = mmap(NULL, req.out_size,
							PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
						if (out_map == MAP_FAILED) {
							out_map = NULL;
							rsp.status = VENUS_ERR_NOMEM;
						}
					}
				}
				if (rsp.status == 0) {
					rsp.status = fn_decode(ctx, impl, in_map, req.pkt_size,
						req.pts, req.flags, req.out_pixfmt,
						out_map, req.out_size, &rsp.info);
					if (rsp.status == 0 && rsp.info.export_dmabuf_fd >= 0) {
						out_dmabuf_fd = rsp.info.export_dmabuf_fd;
						rsp.info.export_dmabuf_fd = -1;
						rsp.has_dmabuf_fd = 1U;
					} else if (rsp.info.export_dmabuf_fd >= 0) {
						close(rsp.info.export_dmabuf_fd);
						rsp.info.export_dmabuf_fd = -1;
					}
				}
			}
			if (in_map != NULL)
				munmap(in_map, req.pkt_size);
			if (out_map != NULL)
				munmap(out_map, req.out_size);
		} else if (req.op == VAAPI_IPC_SESS_DESTROY) {
			for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
				if (sessions[i].in_use && sessions[i].id == req.sess_id) {
					fn_destroy(ctx, sessions[i].impl);
					sessions[i].in_use = false;
					sessions[i].id = 0;
					sessions[i].impl = NULL;
					break;
				}
			}
			rsp.status = VENUS_OK;
		} else if (req.op == VAAPI_IPC_ENC_QUERY_CAPS) {
			if (!enc_ready) {
				rsp.status = VENUS_ERR_NOTSUP;
			} else {
				rsp.status = VENUS_OK;
				rsp.enc_supported = 1U;
				rsp.enc_caps = enc_caps;
			}
		} else if (req.op == VAAPI_IPC_ENC_CREATE) {
			if (!enc_ready) {
				rsp.status = VENUS_ERR_NOTSUP;
			} else {
				int slot = -1;
				for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
					if (!enc_sessions[i].in_use) {
						slot = (int)i;
						break;
					}
				}
				if (slot < 0) {
					rsp.status = VENUS_ERR_NOBUFS;
				} else {
					uint32_t hw_active = 0;
					void *impl = fn_enc_create(ctx, &req.enc_cfg, &hw_active);
					if (impl == NULL) {
						rsp.status = VENUS_ERR_NOTSUP;
					} else {
						if (++next_enc_id == 0)
							next_enc_id = 1U;
						enc_sessions[slot].in_use = true;
						enc_sessions[slot].id = next_enc_id;
						enc_sessions[slot].impl = impl;
						rsp.status = VENUS_OK;
						rsp.sess_id = next_enc_id;
						rsp.hw_active = hw_active;
					}
				}
			}
		} else if (req.op == VAAPI_IPC_ENC_RECONFIG) {
			if (!enc_ready) {
				rsp.status = VENUS_ERR_NOTSUP;
			} else {
				void *impl = NULL;
				for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
					if (enc_sessions[i].in_use && enc_sessions[i].id == req.sess_id) {
						impl = enc_sessions[i].impl;
						break;
					}
				}
				if (impl == NULL) {
					rsp.status = VENUS_ERR_NOENT;
				} else {
					rsp.status = fn_enc_reconfig(ctx, impl, &req.enc_cfg);
				}
			}
		} else if (req.op == VAAPI_IPC_ENC_ENCODE) {
			if (!enc_ready) {
				rsp.status = VENUS_ERR_NOTSUP;
			} else {
				void *impl = NULL;
				for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
					if (enc_sessions[i].in_use && enc_sessions[i].id == req.sess_id) {
						impl = enc_sessions[i].impl;
						break;
					}
				}
				size_t fd_idx = 0;
				int in_fd = (req.has_in_fd && fd_idx < fd_count) ? fds[fd_idx++] : -1;
				int out_fd = (req.has_out_fd && fd_idx < fd_count) ? fds[fd_idx++] : -1;
				uint8_t *in_map = NULL;
				uint8_t *out_map = NULL;

				if (impl == NULL || req.out_size == 0 ||
				    req.out_size > VENUS_VIDEO_MAX_PACKET_SIZE ||
				    out_fd < 0) {
					rsp.status = VENUS_ERR_INVALID;
				} else {
					struct stat out_st;
					if (fstat(out_fd, &out_st) != 0 ||
					    out_st.st_size < (off_t)req.out_size) {
						rsp.status = VENUS_ERR_INVALID;
					} else {
						out_map = mmap(NULL, req.out_size,
							PROT_READ | PROT_WRITE, MAP_SHARED,
							out_fd, 0);
						if (out_map == MAP_FAILED) {
							out_map = NULL;
							rsp.status = VENUS_ERR_NOMEM;
						}
					}
				}

				if (rsp.status == 0) {
					if (req.enc_is_dmabuf != 0) {
						struct venus_vaapi_enc_dmabuf_desc desc = req.enc_dmabuf;
						desc.dmabuf_fd = in_fd;
						rsp.status = fn_enc_encode_dmabuf(ctx, impl,
							&desc, req.pts, req.flags,
							out_map, req.out_size, &rsp.enc_res);
					} else {
						if (in_fd < 0 || req.pkt_size == 0 ||
						    req.pkt_size > (256U << 20)) {
							rsp.status = VENUS_ERR_INVALID;
						} else {
							struct stat in_st;
							if (fstat(in_fd, &in_st) != 0 ||
							    in_st.st_size < (off_t)req.pkt_size) {
								rsp.status = VENUS_ERR_INVALID;
							} else {
								in_map = mmap(NULL, req.pkt_size,
									PROT_READ, MAP_SHARED,
									in_fd, 0);
								if (in_map == MAP_FAILED) {
									in_map = NULL;
									rsp.status = VENUS_ERR_NOMEM;
								}
							}
						}
						if (rsp.status == 0) {
							rsp.status = fn_enc_encode_shm(ctx, impl,
								in_map, req.pkt_size,
								req.width, req.height,
								req.enc_stride, req.out_pixfmt,
								req.pts, req.flags,
								out_map, req.out_size,
								&rsp.enc_res);
						}
					}
					if (rsp.status == 0 &&
					    rsp.enc_res.packet_bytes > req.out_size) {
						rsp.enc_res.packet_bytes = req.out_size;
					}
				}

				if (in_map != NULL)
					munmap(in_map, req.pkt_size);
				if (out_map != NULL)
					munmap(out_map, req.out_size);
			}
		} else if (req.op == VAAPI_IPC_ENC_DESTROY) {
			if (enc_ready) {
				for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
					if (enc_sessions[i].in_use &&
					    enc_sessions[i].id == req.sess_id) {
						fn_enc_destroy(ctx, enc_sessions[i].impl);
						enc_sessions[i].in_use = false;
						enc_sessions[i].id = 0;
						enc_sessions[i].impl = NULL;
						break;
					}
				}
			}
			rsp.status = VENUS_OK;
		} else {
			rsp.status = VENUS_ERR_INVALID;
		}

		for (size_t i = 0; i < fd_count; i++) {
			if (fds[i] >= 0)
				close(fds[i]);
		}

		int send_rc = vaapi_ipc_send_msg(ipc_fd, &rsp, sizeof(rsp),
			(out_dmabuf_fd >= 0) ? &out_dmabuf_fd : NULL,
			(out_dmabuf_fd >= 0) ? 1U : 0U);
		if (out_dmabuf_fd >= 0)
			close(out_dmabuf_fd);
		if (send_rc != 0)
			break;
	}

	for (uint32_t i = 0; i < VAAPI_WORKER_MAX_SESSIONS; i++) {
		if (sessions[i].in_use && sessions[i].impl != NULL) {
			fn_destroy(ctx, sessions[i].impl);
			sessions[i].in_use = false;
		}
		if (enc_ready && enc_sessions[i].in_use && enc_sessions[i].impl != NULL) {
			fn_enc_destroy(ctx, enc_sessions[i].impl);
			enc_sessions[i].in_use = false;
		}
	}

done:
	fn_shutdown(ctx);
	dlclose(dl);
	close(ipc_fd);
	return 0;
}

#endif /* _RENKU_VENUS_VAAPI_WORKER_H_ */
