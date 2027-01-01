/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2027 RenkuOS Contributors
 * All rights reserved.
 *
 * End-to-end tests for Venus Channel 0 (KMS_REALTIME) fault diagnostics and
 * clean reconnect recovery across both venus_guestd (loopback) and
 * venus_pci_dev (PCI broker generation-reset handshake).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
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
#include <time.h>
#include <unistd.h>

#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>

#include "pci_bus.h"
#include "venus_pci_dev.h"

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond) do { \
	if (cond) { \
		g_passed++; \
	} else { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		g_failed++; \
	} \
} while (0)

static uint64_t
now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

struct raw_chan {
	int fd;
	int shm_fd;
	void *shm_base;
	size_t shm_size;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	uint32_t channel_id;
};

static bool
raw_chan_connect(const char *sock_path, uint32_t chan_class,
	struct raw_chan *out)
{
	memset(out, 0, sizeof(*out));
	out->fd = -1;
	out->shm_fd = -1;

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return false;
	}

	struct venus_ctrl_msg req;
	memset(&req, 0, sizeof(req));
	req.magic = VENUS_CTRL_MAGIC;
	req.type = VENUS_CTRL_ATTACH_REQ;
	req.channel_class = chan_class;
	if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
		close(fd);
		return false;
	}

	struct venus_ctrl_msg rsp;
	memset(&rsp, 0, sizeof(rsp));
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { .iov_base = &rsp, .iov_len = sizeof(rsp) };
	struct msghdr msgh;
	memset(&msgh, 0, sizeof(msgh));
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	msgh.msg_control = cbuf;
	msgh.msg_controllen = sizeof(cbuf);

	if (recvmsg(fd, &msgh, MSG_CMSG_CLOEXEC) != (ssize_t)sizeof(rsp)) {
		close(fd);
		return false;
	}
	int sfd = -1;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msgh); cm != NULL;
	     cm = CMSG_NXTHDR(&msgh, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
		    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
			memcpy(&sfd, CMSG_DATA(cm), sizeof(int));
			break;
		}
	}
	if (rsp.magic != VENUS_CTRL_MAGIC || rsp.type != VENUS_CTRL_ATTACH_RSP ||
	    rsp.status != VENUS_OK || sfd < 0) {
		if (sfd >= 0)
			close(sfd);
		close(fd);
		return false;
	}

	void *base = mmap(NULL, (size_t)rsp.shm_size, PROT_READ | PROT_WRITE,
		MAP_SHARED, sfd, 0);
	if (base == MAP_FAILED) {
		close(sfd);
		close(fd);
		return false;
	}

	struct venus_shm_layout layout;
	if (venus_shm_validate_layout((struct venus_shm_header *)base,
	    rsp.shm_size, &layout) != 0) {
		munmap(base, (size_t)rsp.shm_size);
		close(sfd);
		close(fd);
		return false;
	}

	out->fd = fd;
	out->shm_fd = sfd;
	out->shm_base = base;
	out->shm_size = (size_t)rsp.shm_size;
	out->hdr = (struct venus_shm_header *)base;
	out->channel_id = rsp.channel_id;
	venus_ring_bind_h2g_layout(out->hdr, &layout, true, &out->h2g);
	venus_ring_bind_g2h_layout(out->hdr, &layout, true, &out->g2h);
	return true;
}

static void
raw_chan_kick(struct raw_chan *rc)
{
	struct venus_ctrl_msg msg;
	memset(&msg, 0, sizeof(msg));
	msg.magic = VENUS_CTRL_MAGIC;
	msg.type = VENUS_CTRL_KICK_GUEST;
	msg.channel_id = rc->channel_id;
	(void)send(rc->fd, &msg, sizeof(msg), MSG_NOSIGNAL);
}

static void
raw_chan_close(struct raw_chan *rc)
{
	if (rc->shm_base != NULL && rc->shm_size > 0)
		munmap(rc->shm_base, rc->shm_size);
	if (rc->shm_fd >= 0)
		close(rc->shm_fd);
	if (rc->fd >= 0)
		close(rc->fd);
	memset(rc, 0, sizeof(*rc));
	rc->fd = -1;
	rc->shm_fd = -1;
}

static bool
read_file_text(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	size_t total = 0;
	while (total + 1 < cap) {
		ssize_t n = read(fd, buf + total, cap - 1 - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	buf[total] = '\0';
	close(fd);
	return true;
}

/* -------------------------------------------------------------------------- */
/* Test 1: Loopback venus_guestd Channel 0 fault logging & reconnect recovery */
/* -------------------------------------------------------------------------- */

static void
test_loopback_ch0_fault_log_and_recovery(const char *guestd_path)
{
	char sock[128], log_path[128];
	snprintf(sock, sizeof(sock), "/tmp/vch0_rec_%d.sock", (int)getpid());
	snprintf(log_path, sizeof(log_path), "/tmp/vch0_rec_%d.log", (int)getpid());
	unlink(sock);
	unlink(log_path);

	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		int lfd = open(log_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (lfd >= 0) {
			dup2(lfd, STDOUT_FILENO);
			dup2(lfd, STDERR_FILENO);
			if (lfd > 2)
				close(lfd);
		}
		execl(guestd_path, guestd_path,
			"--loopback", sock,
			"--shm-mb", "16",
			"--gpu", "cpu",
			(char *)NULL);
		_exit(127);
	}

	bool ready = false;
	for (int i = 0; i < 200; i++) {
		struct stat sb;
		if (stat(sock, &sb) == 0) {
			ready = true;
			break;
		}
		usleep(20000);
	}
	CHECK(ready);
	if (!ready) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		unlink(sock);
		unlink(log_path);
		return;
	}

	/* Connect raw Channel 0 client and corrupt its H2G ring with bad magic. */
	struct raw_chan ch0;
	bool attached = raw_chan_connect(sock, VENUS_CHAN_CLASS_KMS_REALTIME, &ch0);
	CHECK(attached);
	if (attached) {
		CHECK(ch0.channel_id == 0);

		uint32_t head = venus_atomic_load_rlx(&ch0.hdr->h2g_head);
		uint32_t mask = ch0.h2g.capacity - 1U;
		struct venus_msg_header bad;
		memset(&bad, 0, sizeof(bad));
		bad.magic = 0xDEADBEEFU;
		bad.opcode = VENUS_CMD_PING;
		bad.payload_size = 8U;
		bad.request_id = 0x1234ULL;
		for (size_t i = 0; i < sizeof(bad); i++)
			ch0.h2g.buf[(head + i) & mask] = ((const uint8_t *)&bad)[i];
		venus_atomic_store_rel(&ch0.hdr->h2g_head, head + (uint32_t)sizeof(bad));
		raw_chan_kick(&ch0);

		/* Wait for guestd to quarantine Channel 0 (VENUS_STATUS_ERROR). */
		bool saw_error = false;
		uint64_t deadline = now_ms() + 2000ULL;
		while (now_ms() < deadline) {
			if ((venus_atomic_load_acq(&ch0.hdr->guest_status)
			     & VENUS_STATUS_ERROR) != 0) {
				saw_error = true;
				break;
			}
			usleep(10000);
		}
		CHECK(saw_error);

		/* Channel 1 must stay healthy while Channel 0 is faulted. */
		struct venus_client *ch1 = NULL;
		CHECK(venus_client_connect(sock, "ch1_probe", &ch1) == 0);
		if (ch1 != NULL) {
			CHECK(venus_client_ping(ch1, 1000) == 0);
			venus_client_disconnect(ch1);
		}

		/* Check diagnostic fault log line on stderr. */
		char logbuf[8192];
		CHECK(read_file_text(log_path, logbuf, sizeof(logbuf)));
		CHECK(strstr(logbuf, "faulting ch=0") != NULL);
		CHECK(strstr(logbuf, "h2g_pop") != NULL);
		CHECK(strstr(logbuf, "0xdeadbeef") != NULL);

		/* Disconnect faulted Channel 0 client (simulating app_server exit). */
		raw_chan_close(&ch0);
		usleep(50000);

		/* Reconnect a fresh Channel 0 client (simulating restarted app_server). */
		struct venus_client *ch0_new = NULL;
		int rc = venus_client_connect_ex(sock, "app_server_restarted",
			VENUS_CHAN_CLASS_KMS_REALTIME, &ch0_new);
		CHECK(rc == 0 && ch0_new != NULL);
		if (ch0_new != NULL) {
			CHECK(venus_client_ping(ch0_new, 1000) == 0);
			venus_client_disconnect(ch0_new);
		}

		/* Verify reset was logged cleanly. */
		CHECK(read_file_text(log_path, logbuf, sizeof(logbuf)));
		CHECK(strstr(logbuf, "reset ch=0") != NULL);
	}

	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	unlink(sock);
	unlink(log_path);
}

/* -------------------------------------------------------------------------- */
/* Test 2: PCI broker (venus_pci_dev) Channel 0 generation-reset handshake    */
/* -------------------------------------------------------------------------- */

struct pci_mock_guest {
	struct venus_shm_header *hdr;
	_Atomic bool stop;
	_Atomic bool ack_enabled;
	_Atomic uint32_t reset_count;
	_Atomic uint32_t kick_count;
};

static void
mock_msi_cb(void *opaque, uint64_t addr, uint32_t data)
{
	(void)addr;
	(void)data;
	struct pci_mock_guest *mg = (struct pci_mock_guest *)opaque;
	if (mg != NULL)
		atomic_fetch_add(&mg->kick_count, 1U);
}

static void *
pci_mock_guest_thread(void *arg)
{
	struct pci_mock_guest *mg = (struct pci_mock_guest *)arg;
	struct venus_channel_slot *ds0 = &mg->hdr->channel_dir.slots[0];
	uint32_t last_gen = venus_atomic_load_acq(&ds0->generation);

	while (!atomic_load(&mg->stop)) {
		uint32_t hgen = venus_atomic_load_acq(&ds0->generation);
		if (hgen != last_gen && atomic_load(&mg->ack_enabled)) {
			/* Mimic venus_guestd's guestd_reset_channel0(). */
			venus_atomic_store_rel(&mg->hdr->h2g_head, 0U);
			venus_atomic_store_rel(&mg->hdr->h2g_tail, 0U);
			venus_atomic_store_rel(&mg->hdr->g2h_head, 0U);
			venus_atomic_store_rel(&mg->hdr->g2h_tail, 0U);
			venus_atomic_store_rel(&mg->hdr->host_waiting, 0U);
			venus_atomic_store_rel(&mg->hdr->guest_waiting, 0U);
			venus_atomic_store_rel(&mg->hdr->guest_status,
				VENUS_STATUS_GUEST_READY);
			venus_atomic_store_rel(&ds0->guest_gen, hgen);
			venus_atomic_store_rel(&ds0->guest_state,
				VENUS_CHAN_GUEST_ATTACHED);
			last_gen = hgen;
			atomic_fetch_add(&mg->reset_count, 1U);
		}
		usleep(2000);
	}
	return NULL;
}

static void
test_pci_broker_ch0_reconnect_handshake(void)
{
	char shm_tmpl[] = "/tmp/vch0_bar2_XXXXXX";
	int shm_fd = mkstemp(shm_tmpl);
	CHECK(shm_fd >= 0);
	if (shm_fd < 0)
		return;
	unlink(shm_tmpl);

	size_t shm_size = 2U * 1024U * 1024U;
	CHECK(ftruncate(shm_fd, (off_t)shm_size) == 0);
	void *shm = mmap(NULL, shm_size, PROT_READ | PROT_WRITE, MAP_SHARED,
		shm_fd, 0);
	CHECK(shm != MAP_FAILED);
	if (shm == MAP_FAILED) {
		close(shm_fd);
		return;
	}

	struct pci_bus bus;
	pci_bus_init(&bus);

	struct pci_mock_guest mg;
	memset(&mg, 0, sizeof(mg));
	mg.hdr = (struct venus_shm_header *)shm;
	atomic_store(&mg.stop, false);
	atomic_store(&mg.ack_enabled, true);

	struct venus_pci_dev vdev;
	CHECK(venus_pci_dev_init(&vdev, &bus, VENUS_DEFAULT_BAR0_GPA,
		VENUS_DEFAULT_BAR2_GPA, shm_size, shm, -1, shm_fd,
		mock_msi_cb, NULL, &mg) == 0);
	vdev.allow_test_kms_auth = true;

	/* Simulate guest booted and marked Channel 0 READY. */
	venus_atomic_store_rel(&mg.hdr->guest_status, VENUS_STATUS_GUEST_READY);

	char sock[128];
	snprintf(sock, sizeof(sock), "/tmp/vch0_pci_%d.sock", (int)getpid());
	unlink(sock);
	CHECK(venus_pci_dev_start_ctrl_server(&vdev, sock) == 0);

	pthread_t gtid;
	CHECK(pthread_create(&gtid, NULL, pci_mock_guest_thread, &mg) == 0);

	/* 1. Initial attach: cold boot stays on generation 1 (no extra reset wait). */
	struct raw_chan c1;
	CHECK(raw_chan_connect(sock, VENUS_CHAN_CLASS_KMS_REALTIME, &c1));
	CHECK(c1.channel_id == 0);
	CHECK(venus_atomic_load_acq(&mg.hdr->channel_dir.slots[0].generation) == 1U);
	CHECK(atomic_load(&mg.reset_count) == 0U);

	/* Corrupt ring pointers & set VENUS_STATUS_ERROR, then disconnect c1. */
	venus_atomic_store_rel(&mg.hdr->h2g_head, 0x123456U);
	venus_atomic_store_rel(&mg.hdr->g2h_head, 0x654321U);
	venus_atomic_store_rel(&mg.hdr->guest_status,
		VENUS_STATUS_GUEST_READY | VENUS_STATUS_ERROR);
	raw_chan_close(&c1);
	usleep(30000);

	/* 2. Reconnect: broker bumps generation -> 2, kicks guest, waits for
	 *    guest_gen == 2 BEFORE returning ATTACH_RSP, so c2 sees clean rings. */
	struct raw_chan c2;
	CHECK(raw_chan_connect(sock, VENUS_CHAN_CLASS_KMS_REALTIME, &c2));
	CHECK(c2.channel_id == 0);
	CHECK(venus_atomic_load_acq(&mg.hdr->channel_dir.slots[0].generation) == 2U);
	CHECK(venus_atomic_load_acq(&mg.hdr->channel_dir.slots[0].guest_gen) == 2U);
	CHECK(atomic_load(&mg.reset_count) == 1U);
	CHECK(venus_atomic_load_acq(&c2.hdr->h2g_head) == 0U);
	CHECK(venus_atomic_load_acq(&c2.hdr->h2g_tail) == 0U);
	CHECK(venus_atomic_load_acq(&c2.hdr->g2h_head) == 0U);
	CHECK(venus_atomic_load_acq(&c2.hdr->g2h_tail) == 0U);
	CHECK((venus_atomic_load_acq(&c2.hdr->guest_status) & VENUS_STATUS_ERROR) == 0U);
	raw_chan_close(&c2);
	usleep(30000);

	/* 3. Backward-compatibility: if an older guest does not ack guest_gen,
	 *    attach still completes within bounded timeout (< 1000ms). */
	atomic_store(&mg.ack_enabled, false);
	uint64_t t0 = now_ms();
	struct raw_chan c3;
	CHECK(raw_chan_connect(sock, VENUS_CHAN_CLASS_KMS_REALTIME, &c3));
	uint64_t dt = now_ms() - t0;
	CHECK(dt < 1000ULL);
	CHECK(venus_atomic_load_acq(&mg.hdr->channel_dir.slots[0].generation) == 3U);
	raw_chan_close(&c3);

	atomic_store(&mg.stop, true);
	pthread_join(gtid, NULL);

	venus_pci_dev_stop_ctrl_server(&vdev);
	venus_pci_dev_destroy(&vdev);
	pci_bus_destroy(&bus);
	unlink(sock);
	munmap(shm, shm_size);
	close(shm_fd);
}

int
main(int argc, char **argv)
{
	const char *guestd_path = "./build/venus_guestd_asan";
	for (int i = 1; i + 1 < argc; i++) {
		if (strcmp(argv[i], "--guestd") == 0)
			guestd_path = argv[++i];
	}

	signal(SIGPIPE, SIG_IGN);
	test_loopback_ch0_fault_log_and_recovery(guestd_path);
	test_pci_broker_ch0_reconnect_handshake();

	printf("venus_ch0_recovery_test: %d passed, %d failed\n",
		g_passed, g_failed);
	return (g_failed == 0) ? 0 : 1;
}
