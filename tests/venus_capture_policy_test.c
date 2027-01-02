/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Unit & security tests for venus_capture_policy.c (screen-sharing allowlist).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../vmm/gpu_microvm/venus_capture_policy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
		exit(1); \
	} \
} while (0)

static void
write_file(const char *path, const char *data, mode_t mode)
{
	(void)unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
	CHECK(fd >= 0, "open test policy file");
	CHECK(fchmod(fd, mode) == 0, "fchmod test policy file");
	size_t len = strlen(data);
	CHECK(write(fd, data, len) == (ssize_t)len, "write test policy file");
	close(fd);
}

int
main(void)
{
	char tmpdir[] = "/tmp/venus_cap_pol_XXXXXX";
	CHECK(mkdtemp(tmpdir) != NULL, "mkdtemp");
	CHECK(chmod(tmpdir, 0755) == 0, "chmod tmpdir 0755");

	/* 1. Built-in system servers always allowed */
	CHECK(venus_capture_is_builtin_system_server("/boot/system/servers/app_server"), "app_server builtin");
	CHECK(venus_capture_is_builtin_system_server("/boot/system/servers/media_addon_server"), "media_addon_server builtin");
	CHECK(!venus_capture_is_builtin_system_server("/boot/system/apps/Cast"), "Cast is not system server");

	/* 2. Path validation rejects traversal, /tmp, relative, trailing slash, control chars */
	CHECK(venus_capture_path_is_valid_app("/boot/system/apps/Cast"), "valid system app");
	CHECK(venus_capture_path_is_valid_app("/boot/system/apps/HaikuRemoteDesktop/HaikuRemoteDesktop"), "valid nested app");
	CHECK(venus_capture_path_is_valid_app("/boot/system/non-packaged/apps/OBS"), "valid non-packaged app");
	CHECK(venus_capture_path_is_valid_app("/boot/home/config/apps/MyRecorder"), "valid home app");
	CHECK(!venus_capture_path_is_valid_app("/tmp/evil"), "reject /tmp");
	CHECK(!venus_capture_path_is_valid_app("/boot/system/apps/../bin/sh"), "reject .. traversal");
	CHECK(!venus_capture_path_is_valid_app("/boot/system/apps/"), "reject trailing slash");
	CHECK(!venus_capture_path_is_valid_app("relative/app"), "reject relative");
	CHECK(!venus_capture_path_is_valid_app("/boot/system/apps/bad\nname"), "reject control char");
	CHECK(!venus_capture_path_is_valid_app("/boot/system/apps//Cast"), "reject double slash");

	/* 3. Missing policy file falls back to defaults (Cast, Capture, HaikuRemoteDesktop) */
	char missing[512];
	snprintf(missing, sizeof(missing), "%s/nonexistent.json", tmpdir);
	CHECK(venus_capture_policy_check_file(missing, "/boot/system/apps/Cast", false), "default Cast allowed");
	CHECK(venus_capture_policy_check_file(missing, "/boot/system/apps/Capture", false), "default Capture allowed");
	CHECK(venus_capture_policy_check_file(missing, "/boot/system/apps/HaikuRemoteDesktop/HaikuRemoteDesktop", false), "default HRD allowed");
	CHECK(!venus_capture_policy_check_file(missing, "/boot/system/apps/RandomApp", false), "unknown app denied by default");
	CHECK(venus_capture_policy_check_file(missing, "/boot/system/servers/app_server", false), "app_server always allowed");

	/* 4. Explicit policy overrides defaults (revoking Cast denies Cast; adding OBS allows OBS) */
	char policy[512];
	snprintf(policy, sizeof(policy), "%s/policy.json", tmpdir);
	write_file(policy,
		"{\n"
		"  \"version\": 1,\n"
		"  \"apps\": [\n"
		"    {\"path\": \"/boot/system/apps/Cast\", \"allowed\": false},\n"
		"    {\"allowed\": true, \"path\": \"/boot/system/non-packaged/apps/OBS\", \"extra\": {\"note\": \"ok\"}},\n"
		"    {\"path\": \"/tmp/evil\", \"allowed\": true}\n"
		"  ]\n"
		"}\n",
		0644);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "revoked Cast denied");
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Capture", false), "unlisted Capture denied once policy exists");
	CHECK(venus_capture_policy_check_file(policy, "/boot/system/non-packaged/apps/OBS", false), "custom OBS allowed");
	CHECK(!venus_capture_policy_check_file(policy, "/tmp/evil", false), "/tmp/evil rejected even if in policy");
	CHECK(venus_capture_policy_check_file(policy, "/boot/system/servers/app_server", false), "app_server immune to policy");

	/* 5. Duplicate entry deny-wins */
	write_file(policy,
		"{\"version\":1,\"apps\":["
		"{\"path\":\"/boot/system/apps/Cast\",\"allowed\":true},"
		"{\"path\":\"/boot/system/apps/Cast\",\"allowed\":false}"
		"]}",
		0644);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "deny wins on duplicates");

	/* 6. Security: group/world-writable policy file fails closed */
	write_file(policy, "{\"version\":1,\"apps\":[{\"path\":\"/boot/system/apps/Cast\",\"allowed\":true}]}", 0664);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "group-writable policy rejected");
	CHECK(chmod(policy, 0644) == 0, "restore 0644");
	CHECK(venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "0644 policy accepted");

	/* 7. Security: symlink policy file rejected (O_NOFOLLOW) */
	char linkpath[512];
	snprintf(linkpath, sizeof(linkpath), "%s/symlink.json", tmpdir);
	CHECK(symlink(policy, linkpath) == 0, "symlink");
	CHECK(!venus_capture_policy_check_file(linkpath, "/boot/system/apps/Cast", false), "symlink policy rejected");
	(void)unlink(linkpath);

	/* 8. Security: malformed JSON, duplicate entry keys, wrong version, and FIFO fail closed */
	write_file(policy, "{\"version\":1,\"apps\":[{\"path\":\"/boot/system/apps/Cast\",\"allowed\":true}", 0644);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "truncated JSON fails closed");
	write_file(policy, "{\"version\":2,\"apps\":[{\"path\":\"/boot/system/apps/Cast\",\"allowed\":true}]}", 0644);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "unsupported version fails closed");
	write_file(policy, "{\"version\":1,\"apps\":[{\"path\":\"/boot/system/apps/Cast\",\"allowed\":false,\"allowed\":true}]}", 0644);
	CHECK(!venus_capture_policy_check_file(policy, "/boot/system/apps/Cast", false), "duplicate allowed key fails closed");

	char fifopath[512];
	snprintf(fifopath, sizeof(fifopath), "%s/fifo.json", tmpdir);
	CHECK(mkfifo(fifopath, 0644) == 0, "mkfifo");
	CHECK(!venus_capture_policy_check_file(fifopath, "/boot/system/apps/Cast", false), "FIFO fails closed without blocking");
	(void)unlink(fifopath);

	/* 9. Atomic runtime capture_state.json writer (including NULL pointer safety) */
	char statepath[512];
	snprintf(statepath, sizeof(statepath), "%s/capture_state.json", tmpdir);
	CHECK(venus_capture_state_write_atomic(statepath, NULL, 3, NULL, 2) == 0, "NULL pointers clamped cleanly");
	struct venus_capture_active_entry act[1];
	memset(act, 0, sizeof(act));
	snprintf(act[0].path, sizeof(act[0].path), "%s", "/boot/system/apps/Cast");
	act[0].pid = 4242;
	act[0].since_sec = 1798798000ULL;

	struct venus_capture_denied_entry den[1];
	memset(den, 0, sizeof(den));
	snprintf(den[0].path, sizeof(den[0].path), "%s", "/boot/system/apps/My \"App\"");
	den[0].pid = 9001;
	den[0].at_sec = 1798798012ULL;

	CHECK(venus_capture_state_write_atomic(statepath, act, 1, den, 1) == 0, "state write succeeds");
	FILE *fp = fopen(statepath, "r");
	CHECK(fp != NULL, "fopen state");
	char sbuf[1024];
	size_t n = fread(sbuf, 1, sizeof(sbuf) - 1, fp);
	fclose(fp);
	sbuf[n] = '\0';
	CHECK(strstr(sbuf, "\"/boot/system/apps/Cast\"") != NULL, "active Cast present");
	CHECK(strstr(sbuf, "\"pid\":4242") != NULL, "active pid present");
	CHECK(strstr(sbuf, "\\\"App\\\"") != NULL, "denied path JSON-escaped");

	(void)unlink(policy);
	(void)unlink(statepath);
	(void)rmdir(tmpdir);

	/* 10. Privacy server availability state matrix (installed vs stock Haiku vs tamper kill) */
	CHECK(!venus_privacy_should_enforce_probe(false, 0),
		"not installed -> legacy mode");
	CHECK(!venus_privacy_should_enforce_probe(true, VENUS_PRIVACY_B_UNSUPPORTED),
		"installed on stock Haiku (B_UNSUPPORTED) -> graceful fallback to legacy mode");
	CHECK(venus_privacy_should_enforce_probe(true, 0),
		"installed on RenkuOS (B_OK) -> enforce via privacy_server");
	CHECK(venus_privacy_should_enforce_probe(true, -2147483639 /* B_TIMED_OUT */),
		"installed on RenkuOS but killed -> stay in privacy_server mode (fail closed)");

	printf("[OK] venus_capture_policy_test passed (10/10 groups)\n");
	return 0;
}
