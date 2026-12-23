/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * TDD test for out-of-process VA-API video worker crash diagnostics,
 * seccomp-safe automatic respawn, and respawn rate-limit circuit breaker.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_protocol.h>

#define TEST_VAAPI_CRASH_PTS	(-0x51A50001LL)
#define TEST_VAAPI_STDERR_PTS	(-0x51A50002LL)

static int g_failures = 0;

#define CHECK(cond, msg, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

static bool
file_contains(const char *path, const char *needle)
{
	FILE *f = fopen(path, "r");
	if (f == NULL)
		return false;
	char buf[4096];
	bool found = false;
	while (fgets(buf, sizeof(buf), f) != NULL) {
		if (strstr(buf, needle) != NULL) {
			found = true;
			break;
		}
	}
	fclose(f);
	return found;
}

static pid_t
spawn_guestd(const char *guestd_bin, const char *vaapi_shim,
	const char *sock_path, const char *log_path)
{
	unlink(sock_path);
	unlink(log_path);
	pid_t pid = fork();
	if (pid == 0) {
		int lfd = open(log_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
		if (lfd >= 0) {
			dup2(lfd, STDERR_FILENO);
			close(lfd);
		}
		setenv("VENUS_VAAPI_HELPER", vaapi_shim, 1);
		setenv("VENUS_VIDEO_ALLOW_SW_TEST", "1", 1);
		execl(guestd_bin, guestd_bin, "--loopback", sock_path, (char *)NULL);
		_exit(127);
	}
	return pid;
}

static void
stop_guestd(pid_t pid, const char *sock_path, const char *log_path)
{
	if (pid > 0) {
		kill(pid, SIGTERM);
		int st = 0;
		waitpid(pid, &st, 0);
	}
	unlink(sock_path);
	unlink(log_path);
}

static int
do_decode_once(struct venus_client *c, uint32_t sess_id,
	const struct venus_blob *in_blob, const struct venus_blob *out_blob,
	int64_t pts, struct venus_rsp_video_decode *out_rsp)
{
	struct venus_cmd_video_decode cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.session_id = sess_id;
	cmd.bitstream_shm_offset = in_blob->shm_offset;
	cmd.bitstream_size = 128;
	cmd.out_shm_offset = out_blob->shm_offset;
	cmd.out_shm_size = out_blob->size;
	cmd.pts = pts;
	cmd.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
	return venus_client_video_decode(c, &cmd, out_rsp);
}

int
main(int argc, char **argv)
{
	alarm(30);
	const char *guestd_bin = (argc > 1) ? argv[1] : "./guest/venus_guestd";
	const char *vaapi_shim = (argc > 2) ? argv[2] : "/tmp/libvenus_test_vaapi_shim.so";

	char sock_path[96], log_path[96];
	snprintf(sock_path, sizeof(sock_path), "/tmp/venus_vid_respawn_%d.sock", (int)getpid());
	snprintf(log_path, sizeof(log_path), "/tmp/venus_vid_respawn_%d.log", (int)getpid());

	pid_t pid = spawn_guestd(guestd_bin, vaapi_shim, sock_path, log_path);
	CHECK(pid > 0, "fork venus_guestd");
	if (pid <= 0)
		return 1;

	struct venus_client *c = NULL;
	int rc = -1;
	for (int i = 0; i < 100; i++) {
		rc = venus_client_connect(sock_path, "vid-respawn-test", &c);
		if (rc == 0 && c != NULL)
			break;
		usleep(20000);
	}
	CHECK(rc == 0 && c != NULL, "connect to guestd rc=%d", rc);
	if (c == NULL) {
		stop_guestd(pid, sock_path, log_path);
		return 1;
	}

	/* 1. Initial caps must report H.264 active */
	struct venus_rsp_video_query_caps caps;
	memset(&caps, 0, sizeof(caps));
	rc = venus_client_video_query_caps(c, &caps);
	CHECK(rc == 0 && (caps.codec_mask & VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264)) != 0,
		"initial video caps expected H264 (rc=%d mask=0x%x)", rc, caps.codec_mask);

	struct venus_blob in_blob = {0}, out_blob = {0};
	CHECK(venus_client_blob_create(c, 0, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0, 4096, &in_blob) == 0, "alloc in_blob");
	CHECK(venus_client_blob_create(c, 0, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0, 128 * 128 * 4, &out_blob) == 0, "alloc out_blob");
	memset(in_blob.host_ptr, 0xAB, 128);

	/* 2. Create session & trigger worker crash on decode */
	struct venus_cmd_video_session_create sc;
	struct venus_rsp_video_session_create sr;
	memset(&sc, 0, sizeof(sc));
	memset(&sr, 0, sizeof(sr));
	sc.codec = VENUS_VIDEO_CODEC_H264;
	sc.width = 1280;
	sc.height = 720;
	sc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
	rc = venus_client_video_session_create(c, &sc, &sr);
	CHECK(rc == 0 && sr.session_id != 0, "create session 1 rc=%d sid=%u", rc, sr.session_id);

	struct venus_rsp_video_decode dr;
	memset(&dr, 0, sizeof(dr));
	/* 2a. Verify worker can write to regular-file stderr without SIGXFSZ (signal=25) */
	rc = do_decode_once(c, sr.session_id, &in_blob, &out_blob, TEST_VAAPI_STDERR_PTS, &dr);
	CHECK(rc == 0 && dr.decode_status == VENUS_VIDEO_STATUS_FRAME_READY,
		"stderr write inside worker must not trigger SIGXFSZ (rc=%d status=%u)",
		rc, dr.decode_status);

	/* 2b. Trigger worker crash on decode */
	memset(&dr, 0, sizeof(dr));
	rc = do_decode_once(c, sr.session_id, &in_blob, &out_blob, TEST_VAAPI_CRASH_PTS, &dr);
	CHECK(rc == VENUS_ERR_IO, "crash decode expected VENUS_ERR_IO, got %d", rc);

	/* 3. Verify stderr diagnostic logged worker death reason */
	CHECK(file_contains(log_path, "exit=99"),
		"guestd stderr log must record worker exit=99");

	/* 4. Query caps -> worker must automatically respawn and restore codec_mask! */
	memset(&caps, 0, sizeof(caps));
	rc = venus_client_video_query_caps(c, &caps);
	CHECK(rc == 0 && (caps.codec_mask & VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264)) != 0,
		"post-crash video caps must respawn worker and restore H264 (rc=%d mask=0x%x)",
		rc, caps.codec_mask);

	/* 5. Create new session after respawn & decode a valid frame */
	memset(&sr, 0, sizeof(sr));
	rc = venus_client_video_session_create(c, &sc, &sr);
	CHECK(rc == 0 && sr.session_id != 0,
		"post-respawn session create expected OK, got rc=%d sid=%u", rc, sr.session_id);
	if (rc == 0 && sr.session_id != 0) {
		memset(&dr, 0, sizeof(dr));
		rc = do_decode_once(c, sr.session_id, &in_blob, &out_blob, 1000, &dr);
		CHECK(rc == 0 && dr.decode_status == VENUS_VIDEO_STATUS_FRAME_READY,
			"post-respawn decode expected FRAME_READY, got rc=%d status=%u",
			rc, dr.decode_status);
		(void)venus_client_video_session_destroy(c, sr.session_id);
	}

	/* 6. Exhaust respawn budget (circuit breaker): repeated crashes must stop respawning */
	bool breaker_tripped = false;
	for (int attempt = 0; attempt < 8; attempt++) {
		memset(&sr, 0, sizeof(sr));
		rc = venus_client_video_session_create(c, &sc, &sr);
		if (rc == VENUS_ERR_NOTSUP) {
			breaker_tripped = true;
			break;
		}
		if (rc == 0 && sr.session_id != 0) {
			memset(&dr, 0, sizeof(dr));
			(void)do_decode_once(c, sr.session_id, &in_blob, &out_blob,
				TEST_VAAPI_CRASH_PTS, &dr);
		}
	}
	CHECK(breaker_tripped, "respawn circuit breaker must trip after repeated crashes");

	venus_client_blob_destroy(c, 0, &out_blob);
	venus_client_blob_destroy(c, 0, &in_blob);
	venus_client_disconnect(c);
	stop_guestd(pid, sock_path, log_path);

	if (g_failures == 0) {
		printf("PASS: video worker crash logging, respawn, and circuit breaker passed\n");
		return 0;
	}
	fprintf(stderr, "FAILED: %d assertion(s) failed\n", g_failures);
	return 1;
}
