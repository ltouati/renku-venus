/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2027 RenkuOS Contributors
 * All rights reserved.
 *
 * TDD unit & E2E tests for guest crash diagnostics and immediate recovery:
 *   1. Async-signal-safe hex/dec formatters (including INT64_MIN/UINT64_MAX)
 *   2. /proc/self/maps parser (permissions, rw-s MMIO rejection, long lines,
 *      control-char sanitization, overflow guard, <anon>)
 *   3. End-to-end NULL function pointer SIGSEGV capture (stage, rip=0x0,
 *      caller_ra, map[caller]) AND non-zero RIP crash capture (map[rip])
 *   4. guest_init child-exit status formatting & non-zero exit code mapping
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../guest/venus_crash_diag.h"
#include "../guest/venus_s3_helpers.h"
#include "../guest/venus_seccomp.h"

static void
disable_core_dumps(void)
{
	struct rlimit rl = { 0, 0 };
	(void)setrlimit(RLIMIT_CORE, &rl);
}

static pid_t
waitpid_eintr(pid_t pid, int *status)
{
	pid_t wrc;
	do {
		wrc = waitpid(pid, status, 0);
	} while (wrc < 0 && errno == EINTR);
	return wrc;
}

static void
test_format_helpers(void)
{
	char buf[64];

	size_t n = venus_crash_format_hex_u64(0ULL, buf, sizeof(buf));
	assert(n == 3 && strcmp(buf, "0x0") == 0);

	n = venus_crash_format_hex_u64(0x7ffdf9e783f8ULL, buf, sizeof(buf));
	assert(strcmp(buf, "0x7ffdf9e783f8") == 0 && n == strlen(buf));

	n = venus_crash_format_hex_u64(UINT64_MAX, buf, sizeof(buf));
	assert(strcmp(buf, "0xffffffffffffffff") == 0 && n == strlen(buf));

	n = venus_crash_format_dec_i64(0, buf, sizeof(buf));
	assert(n == 1 && strcmp(buf, "0") == 0);

	n = venus_crash_format_dec_i64(11, buf, sizeof(buf));
	assert(n == 2 && strcmp(buf, "11") == 0);

	n = venus_crash_format_dec_i64(-22, buf, sizeof(buf));
	assert(n == 3 && strcmp(buf, "-22") == 0);

	n = venus_crash_format_dec_i64(INT64_MIN, buf, sizeof(buf));
	assert(strcmp(buf, "-9223372036854775808") == 0 && n == strlen(buf));

	/* Tiny buffer must stay NUL-terminated without overflow */
	n = venus_crash_format_hex_u64(0xdeadbeefULL, buf, 4);
	assert(n == 3 && buf[3] == '\0');
	printf("  [PASS] format_helpers\n");
}

static void
test_maps_parser_and_lookup(void)
{
	/* Construct a >520-byte line to verify smooth path truncation without VMA loss */
	char long_path[480];
	memset(long_path, 'a', sizeof(long_path) - 1);
	long_path[0] = '/';
	long_path[sizeof(long_path) - 1] = '\0';

	char sample[2048];
	int slen = snprintf(sample, sizeof(sample),
		"7f1000000000-7f1000020000 r--p 00000000 00:02 123 /usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so\n"
		"7f1000020000-7f1000500000 r-xp 00020000 00:02 123 /usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so\n"
		"7f1000500000-7f1000510000 ---p 00500000 00:02 123 /usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so\n"
		"7f2000000000-7f2000010000 rw-s 00000000 00:06 999 /dev/renku_venus_shm\n"
		"7f3000000000-7f3000010000 rw-p 00000000 00:00 0\n"
		"7f4000000000-7f4000010000 r-xp 00000000 00:02 456 /tmp/evil\x1b[31m.so\n"
		"7f5000000000-7f5000010000 r-xp 00001000 00:02 789 %s\n"
		"7ffdf9e58000-7ffdf9e79000 rw-p 00000000 00:00 0                          [stack]\n",
		long_path);
	assert(slen > 0 && (size_t)slen < sizeof(sample));

	char tmpl[] = "/tmp/venus_maps_test_XXXXXX";
	int fd = mkstemp(tmpl);
	assert(fd >= 0);
	/* Unlink immediately so assertion failures never leave temp files behind. */
	int urc = unlink(tmpl);
	assert(urc == 0);
	ssize_t wr = write(fd, sample, (size_t)slen);
	assert(wr == (ssize_t)slen);

	struct venus_crash_map_entry entry;
	off_t lrc;

	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f1000059fa0ULL, 1, &entry));
	assert(entry.start == 0x7f1000020000ULL);
	assert(entry.end == 0x7f1000500000ULL);
	assert(entry.file_offset == 0x20000ULL);
	assert(entry.readable && !entry.writable && entry.is_private);
	assert(strcmp(entry.path, "/usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so") == 0);

	/* Unreadable guard page */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f1000500100ULL, 8, &entry));
	assert(!entry.readable && !venus_crash_is_safe_stack_map(&entry));

	/* Shared device/MMIO mapping (rw-s) MUST be rejected as unsafe for rsp read */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f2000001000ULL, 8, &entry));
	assert(entry.readable && entry.writable && !entry.is_private);
	assert(!venus_crash_is_safe_stack_map(&entry));

	/* Anonymous private rw-p (thread stack) is safe for rsp read */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f3000001000ULL, 8, &entry));
	assert(entry.path[0] == '\0' && venus_crash_is_safe_stack_map(&entry));

	/* Control/ESC characters in path MUST be scrubbed */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f4000001000ULL, 1, &entry));
	assert(strchr(entry.path, '\x1b') == NULL);
	assert(strcmp(entry.path, "/tmp/evil?[31m.so") == 0);

	/* Long >512-byte line MUST still parse VMA range and offset */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7f5000001000ULL, 1, &entry));
	assert(entry.start == 0x7f5000000000ULL && entry.file_offset == 0x1000ULL);
	assert(entry.path[0] == '/');

	/* Main [stack] mapping */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(venus_crash_find_map_in_fd(fd, 0x7ffdf9e783f8ULL, 8, &entry));
	assert(venus_crash_is_safe_stack_map(&entry));
	assert(strcmp(entry.path, "[stack]") == 0);

	/* Range crossing end of mapping, NULL, and uint64 overflow must NOT match */
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(!venus_crash_find_map_in_fd(fd, 0x7ffdf9e78ffcULL, 8, &entry));
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(!venus_crash_find_map_in_fd(fd, 0x0ULL, 8, &entry));
	lrc = lseek(fd, 0, SEEK_SET);
	assert(lrc == 0);
	assert(!venus_crash_find_map_in_fd(fd, UINT64_MAX - 2ULL, 8, &entry));

	close(fd);
	printf("  [PASS] maps_parser_and_lookup\n");
}

static void __attribute__((noinline))
trigger_null_call(void)
{
	void (*volatile fn)(void) = NULL;
	fn();
}

static void __attribute__((noinline))
trigger_bad_read(void)
{
	volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)0x1000ULL;
	(void)*p;
}

static void
run_crash_child_and_capture(void (*crash_fn)(void), const char *stage,
	char *out, size_t out_len, int *out_status)
{
	int pfd[2] = { -1, -1 };
	int prc = pipe(pfd);
	assert(prc == 0);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		disable_core_dumps();
		close(pfd[0]);
		int drc = dup2(pfd[1], STDERR_FILENO);
		if (drc < 0)
			_exit(99);
		close(pfd[1]);

		venus_crash_install_handlers();
		venus_crash_set_stage(stage);
		crash_fn();
		_exit(0);
	}

	close(pfd[1]);
	size_t used = 0;
	while (used + 1 < out_len) {
		ssize_t n = read(pfd[0], out + used, out_len - 1 - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		used += (size_t)n;
	}
	out[used] = '\0';
	close(pfd[0]);

	pid_t wrc = waitpid_eintr(pid, out_status);
	assert(wrc == pid);
}

static void
test_e2e_null_call_and_nonzero_rip_diag(void)
{
	char out[4096];
	int status = 0;

	/* 1. NULL function pointer call (rip=0x0, resolved map[caller]) */
	run_crash_child_and_capture(trigger_null_call, "vk:create_device",
		out, sizeof(out), &status);
	assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	assert(strstr(out, "FATAL sig=11") != NULL);
	assert(strstr(out, "stage=vk:create_device") != NULL);
	assert(strstr(out, "rip=0x0 ") != NULL);
	assert(strstr(out, "caller_ra=0x") != NULL);
	assert(strstr(out, "map[caller]:") != NULL);

	/* 2. Non-zero RIP data fault (resolved map[rip]) */
	run_crash_child_and_capture(trigger_bad_read, "event_loop",
		out, sizeof(out), &status);
	assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	assert(strstr(out, "FATAL sig=11") != NULL);
	assert(strstr(out, "stage=event_loop") != NULL);
	assert(strstr(out, "addr=0x1000 ") != NULL);
	assert(strstr(out, "map[rip]:") != NULL);

	printf("  [PASS] e2e_null_call_and_nonzero_rip_diag\n");
}

static void
test_guest_init_child_exit_helpers(void)
{
	char msg[256];
	int status = 0;
	pid_t pid, wrc;

	/* Simulate child killed by SIGSEGV */
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		disable_core_dumps();
		raise(SIGSEGV);
	}
	wrc = waitpid_eintr(pid, &status);
	assert(wrc == pid);
	assert(venus_guest_init_child_exit_code(status) == 128 + SIGSEGV);
	venus_guest_init_format_child_exit(pid, status, msg, sizeof(msg));
	assert(strstr(msg, "terminated by signal 11") != NULL);

	/* Simulate child exiting cleanly with status 0 -> still non-zero for PID 1 restart */
	pid = fork();
	assert(pid >= 0);
	if (pid == 0)
		_exit(0);
	wrc = waitpid_eintr(pid, &status);
	assert(wrc == pid);
	assert(venus_guest_init_child_exit_code(status) == 1);
	venus_guest_init_format_child_exit(pid, status, msg, sizeof(msg));
	assert(strstr(msg, "exited with status 0") != NULL);

	/* Simulate child exiting with status 42 */
	pid = fork();
	assert(pid >= 0);
	if (pid == 0)
		_exit(42);
	wrc = waitpid_eintr(pid, &status);
	assert(wrc == pid);
	assert(venus_guest_init_child_exit_code(status) == 42);
	venus_guest_init_format_child_exit(pid, status, msg, sizeof(msg));
	assert(strstr(msg, "exited with status 42") != NULL);

	printf("  [PASS] guest_init_child_exit_helpers\n");
}

static void
test_guest_init_supervisor_sandbox(void)
{
	/* Verify PID-1 supervisor drops capabilities (keeping at most CAP_SYS_BOOT)
	 * and installs a strict allowlist seccomp-BPF filter that permits only
	 * supervisor loop operations while blocking openat/socket/execve/bad ioctl. */
	const uint32_t kAllowedIoctl = (uint32_t)_IOR('V', 2, uint32_t);

	char tmpl[] = "/tmp/venus_init_sandbox_XXXXXX";
	int power_fd = mkstemp(tmpl);
	assert(power_fd >= 0);
	assert(unlink(tmpl) == 0);

	int sv[2] = { -1, -1 };
	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		disable_core_dumps();
		close(sv[1]);

		if (!venus_guest_init_drop_caps_keep_boot())
			_exit(10);
		if (!guest_init_install_seccomp_filter(kAllowedIoctl))
			_exit(11);

		/* Signal parent that sandbox is active so parent inspects /proc/<pid>/status */
		unsigned char ready = 'R';
		if (send(sv[0], &ready, 1, MSG_NOSIGNAL | MSG_DONTWAIT) != 1)
			_exit(12);

		/* Wait for parent's 'G' (go) via poll() + read() */
		struct pollfd pfd = { .fd = sv[0], .events = POLLIN, .revents = 0 };
		if (poll(&pfd, 1, 5000) != 1 || (pfd.revents & POLLIN) == 0)
			_exit(13);
		unsigned char go = 0;
		if (read(sv[0], &go, 1) != 1 || go != 'G')
			_exit(14);

		/* Allowed supervisor operations must succeed */
		if (venus_s3_write_power_state_freeze_fd(power_fd) != 0)
			_exit(15);
		if (getpid() <= 0)
			_exit(16);
		int wst = 0;
		errno = 0;
		if (waitpid(-1, &wst, WNOHANG) != -1 || errno != ECHILD)
			_exit(17);
		/* Exact allowed ioctl cmd must pass seccomp and reach kernel (ENOTTY on file) */
		uint32_t dummy = 0;
		errno = 0;
		if (ioctl(power_fd, (unsigned long)kAllowedIoctl, &dummy) == 0 || errno == EPERM)
			_exit(18);

		/* Disallowed syscalls & smuggled arguments MUST fail with EPERM */
		errno = 0;
		if (open("/etc/passwd", O_RDONLY) >= 0 || errno != EPERM)
			_exit(20);
		errno = 0;
		if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM)
			_exit(21);
		errno = 0;
		if (ioctl(power_fd, 0xDEADBEEFUL, &dummy) == 0 || errno != EPERM)
			_exit(22);
		errno = 0;
		if (ioctl(power_fd, ((unsigned long)1ULL << 32) | kAllowedIoctl, &dummy) == 0
		    || errno != EPERM)
			_exit(24);
		errno = 0;
		if (reboot(LINUX_REBOOT_CMD_POWER_OFF) == 0 || errno != EPERM)
			_exit(25);
		errno = 0;
		char *argv_bad[] = { "/bin/true", NULL };
		char *envp_bad[] = { NULL };
		if (execve("/bin/true", argv_bad, envp_bad) == 0 || errno != EPERM)
			_exit(23);

		close(power_fd);
		close(sv[0]);
		_exit(0);
	}

	close(sv[0]);
	unsigned char ready = 0;
	ssize_t rn = read(sv[1], &ready, 1);
	assert(rn == 1 && ready == 'R');

	/* Inspect /proc/<child>/status from parent to confirm Seccomp=2, NNP=1 & Caps */
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	int sfd = open(path, O_RDONLY | O_CLOEXEC);
	assert(sfd >= 0);
	char sbuf[4096];
	ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
	close(sfd);
	assert(sn > 0);
	sbuf[sn] = '\0';
	assert(strstr(sbuf, "Seccomp:\t2\n") != NULL);
	assert(strstr(sbuf, "NoNewPrivs:\t1\n") != NULL);
	const char *cap_eff_line = strstr(sbuf, "CapEff:\t");
	const char *cap_prm_line = strstr(sbuf, "CapPrm:\t");
	const char *cap_inh_line = strstr(sbuf, "CapInh:\t");
	const char *cap_amb_line = strstr(sbuf, "CapAmb:\t");
	assert(cap_eff_line != NULL && cap_prm_line != NULL &&
		cap_inh_line != NULL && cap_amb_line != NULL);
	assert((strtoull(cap_eff_line + 8, NULL, 16) & ~(1ULL << 22)) == 0ULL);
	assert((strtoull(cap_prm_line + 8, NULL, 16) & ~(1ULL << 22)) == 0ULL);
	assert(strtoull(cap_inh_line + 8, NULL, 16) == 0ULL);
	assert(strtoull(cap_amb_line + 8, NULL, 16) == 0ULL);

	/* Release child to execute allowed & denied syscall checks */
	unsigned char go = 'G';
	assert(write(sv[1], &go, 1) == 1);
	close(sv[1]);

	int status = 0;
	pid_t wrc = waitpid_eintr(pid, &status);
	assert(wrc == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	char fbuf[16];
	memset(fbuf, 0, sizeof(fbuf));
	assert(pread(power_fd, fbuf, sizeof(fbuf) - 1, 0) == 7);
	assert(strcmp(fbuf, "freeze\n") == 0);
	close(power_fd);
	printf("  [PASS] guest_init_supervisor_sandbox\n");
}

int
main(void)
{
	printf("[TEST] Reverse-Venus guest crash diagnostics & recovery\n");
	test_format_helpers();
	test_maps_parser_and_lookup();
	test_e2e_null_call_and_nonzero_rip_diag();
	test_guest_init_child_exit_helpers();
	test_guest_init_supervisor_sandbox();
	printf("=== VENUS_GUEST_CRASH_RECOVERY_TEST_PASS ===\n");
	return 0;
}
