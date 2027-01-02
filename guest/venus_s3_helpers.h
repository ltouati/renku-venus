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
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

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

static inline int
venus_s3_write_power_state_freeze(const char *path)
{
	static const char kFreezeCmd[] = "freeze\n";
	if (path == NULL || path[0] == '\0')
		return -EINVAL;

	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	size_t total = sizeof(kFreezeCmd) - 1;
	size_t written = 0;
	int rc = 0;
	while (written < total) {
		ssize_t n = write(fd, kFreezeCmd + written, total - written);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = -errno;
			break;
		}
		if (n == 0) {
			rc = -EIO;
			break;
		}
		written += (size_t)n;
	}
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
