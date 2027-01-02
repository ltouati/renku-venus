/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2027 RenkuOS Contributors
 * All rights reserved.
 *
 * Helpers for guest S3 suspend/resume coordination.
 */

#ifndef _VENUS_S3_HELPERS_H_
#define _VENUS_S3_HELPERS_H_

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

static inline int
venus_guest_init_child_exit_code(int status)
{
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	if (WIFEXITED(status)) {
		int code = WEXITSTATUS(status);
		return code != 0 ? code : 1;
	}
	return 1;
}

static inline void
venus_guest_init_format_child_exit(pid_t pid, int status, char *buf,
	size_t buf_len)
{
	if (buf == NULL || buf_len == 0)
		return;
	if (WIFSIGNALED(status)) {
		snprintf(buf, buf_len,
			"renku-venus-init: venus_guestd (pid=%d) terminated by signal %d",
			(int)pid, WTERMSIG(status));
	} else if (WIFEXITED(status)) {
		snprintf(buf, buf_len,
			"renku-venus-init: venus_guestd (pid=%d) exited with status %d",
			(int)pid, WEXITSTATUS(status));
	} else {
		snprintf(buf, buf_len,
			"renku-venus-init: venus_guestd (pid=%d) stopped unexpectedly (raw=0x%x)",
			(int)pid, (unsigned)status);
	}
}

static inline bool
venus_guest_init_drop_caps(bool keep_sys_boot)
{
#if defined(__linux__)
	_Static_assert(CAP_SYS_BOOT < 32, "CAP_SYS_BOOT fits in cap data[0]");
	_Static_assert(CAP_SETPCAP < 32, "CAP_SETPCAP fits in cap data[0]");

	struct __user_cap_header_struct hdr;
	struct __user_cap_data_struct data[2];
	memset(&hdr, 0, sizeof(hdr));
	memset(data, 0, sizeof(data));
	hdr.version = _LINUX_CAPABILITY_VERSION_3;
	hdr.pid = 0;
	if (syscall(SYS_capget, &hdr, data) != 0)
		return false;

	bool has_setpcap = (data[0].effective & (1U << CAP_SETPCAP)) != 0U;

	/* Drop all bounding capabilities (keeping CAP_SYS_BOOT only when requested
	 * for PID-1 crash reboot). When CAP_SETPCAP is held, fail closed on any
	 * unexpected PR_CAPBSET_DROP error other than EINVAL (past CAP_LAST_CAP). */
	for (unsigned long cap = 0; cap < 64UL; cap++) {
		if (keep_sys_boot && cap == CAP_SYS_BOOT)
			continue;
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
			if (errno == EINVAL)
				break;
			if (has_setpcap)
				return false;
		}
	}
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
	(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
#endif
	const uint32_t keep_mask = keep_sys_boot ? (1U << CAP_SYS_BOOT) : 0U;
	data[0].permitted &= keep_mask;
	data[0].effective &= keep_mask;
	data[0].inheritable = 0U;
	data[1].permitted = 0U;
	data[1].effective = 0U;
	data[1].inheritable = 0U;
	return syscall(SYS_capset, &hdr, data) == 0;
#else
	(void)keep_sys_boot;
	return false;
#endif
}

static inline bool
venus_guest_init_drop_caps_keep_boot(void)
{
	return venus_guest_init_drop_caps(true);
}

static inline int
venus_s3_write_power_state_freeze_fd(int fd)
{
	static const char kFreezeCmd[] = "freeze\n";
	if (fd < 0)
		return -EINVAL;

	size_t total = sizeof(kFreezeCmd) - 1;
	size_t written = 0;
	while (written < total) {
		ssize_t n = pwrite(fd, kFreezeCmd + written, total - written,
			(off_t)written);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		written += (size_t)n;
	}
	return 0;
}

static inline int
venus_s3_write_power_state_freeze(const char *path)
{
	if (path == NULL || path[0] == '\0')
		return -EINVAL;

	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	int rc = venus_s3_write_power_state_freeze_fd(fd);
	close(fd);
	return rc;
}

static inline int
venus_s3_request_freeze_fd(int fd)
{
	if (fd < 0)
		return -EINVAL;

	unsigned char cmd = 'F';
	ssize_t n;
	do {
		n = write(fd, &cmd, 1);
	} while (n < 0 && errno == EINTR);
	if (n != 1)
		return n < 0 ? -errno : -EIO;

	unsigned char status = 0;
	do {
		n = read(fd, &status, 1);
	} while (n < 0 && errno == EINTR);
	if (n != 1)
		return n < 0 ? -errno : -EIO;
	return status == 0 ? 0 : -(int)status;
}

#endif /* _VENUS_S3_HELPERS_H_ */
