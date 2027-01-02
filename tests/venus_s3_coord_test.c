/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2027 RenkuOS Contributors
 * All rights reserved.
 *
 * TDD unit tests for Reverse-Venus host/guest S3 suspend coordination:
 *   1. BAR0 VENUS_REG_STATUS host/guest bit ownership separation
 *   2. venus_pci_dev_set_host_suspend() / venus_pci_dev_guest_is_suspended()
 *   3. venus_s3_write_power_state_freeze() helper against mock sysfs file
 *   4. venus_s3_status_requests_suspend() helper
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <graphics/venus/venus_protocol.h>
#include "../guest/venus_s3_helpers.h"
#include "../vmm/gpu_microvm/pci_bus.h"
#include "../vmm/gpu_microvm/venus_pci_dev.h"

static uint32_t g_msi_count;

static void
test_msi_cb(void *opaque, uint64_t addr, uint32_t data)
{
	(void)opaque;
	(void)addr;
	(void)data;
	g_msi_count++;
}

static void
test_intx_cb(void *opaque, int irq, bool level)
{
	(void)opaque;
	(void)irq;
	(void)level;
}

static void
test_status_bit_separation(void)
{
	struct pci_bus bus;
	struct venus_pci_dev dev;
	size_t shm_size = 4U * 1024U * 1024U;
	void *shm = calloc(1, shm_size);
	assert(shm != NULL);

	pci_bus_init(&bus);
	assert(venus_pci_dev_init(&dev, &bus, VENUS_DEFAULT_BAR0_GPA,
		VENUS_DEFAULT_BAR2_GPA, shm_size, shm, -1, -1,
		test_msi_cb, test_intx_cb, NULL) == 0);

	/* Enable IRQ mask so kick_guest increments IRQ status & count. */
	venus_pci_dev_mmio_write(&dev, VENUS_REG_IRQ_MASK, VENUS_IRQ_H2G_RING);
	assert(!venus_pci_dev_guest_is_suspended(&dev));

	/* Guest writes GUEST_READY; host bits remain unaffected. */
	venus_pci_dev_mmio_write(&dev, VENUS_REG_STATUS, VENUS_STATUS_GUEST_READY);
	uint32_t st = venus_pci_dev_mmio_read(&dev, VENUS_REG_STATUS);
	assert((st & VENUS_STATUS_HOST_READY) != 0);
	assert((st & VENUS_STATUS_GUEST_READY) != 0);
	assert((st & VENUS_STATUS_HOST_SUSPEND) == 0);
	assert((st & VENUS_STATUS_GUEST_SUSPENDED) == 0);

	/* Host requests S3 suspend -> bit set + IRQ raised. */
	uint64_t prev_irqs = dev.h2g_irq_count;
	venus_pci_dev_set_host_suspend(&dev, true);
	st = venus_pci_dev_mmio_read(&dev, VENUS_REG_STATUS);
	assert((st & VENUS_STATUS_HOST_SUSPEND) != 0);
	assert(dev.h2g_irq_count > prev_irqs);

	/* Guest MUST NOT be able to clear VENUS_STATUS_HOST_SUSPEND. */
	venus_pci_dev_mmio_write(&dev, VENUS_REG_STATUS,
		VENUS_STATUS_GUEST_READY | VENUS_STATUS_GUEST_SUSPENDED);
	st = venus_pci_dev_mmio_read(&dev, VENUS_REG_STATUS);
	assert((st & VENUS_STATUS_HOST_SUSPEND) != 0);
	assert((st & VENUS_STATUS_GUEST_SUSPENDED) != 0);
	assert(venus_pci_dev_guest_is_suspended(&dev));

	/* Guest MUST NOT be able to forge VENUS_STATUS_HOST_SUSPEND when host clears it. */
	venus_pci_dev_set_host_suspend(&dev, false);
	venus_pci_dev_mmio_write(&dev, VENUS_REG_STATUS,
		VENUS_STATUS_GUEST_READY | VENUS_STATUS_HOST_SUSPEND);
	st = venus_pci_dev_mmio_read(&dev, VENUS_REG_STATUS);
	assert((st & VENUS_STATUS_HOST_SUSPEND) == 0);
	assert((st & VENUS_STATUS_GUEST_SUSPENDED) == 0);
	assert(!venus_pci_dev_guest_is_suspended(&dev));

	/* Reset clears guest bits while preserving HOST_READY and HOST_SUSPEND. */
	venus_pci_dev_set_host_suspend(&dev, true);
	venus_pci_dev_mmio_write(&dev, VENUS_REG_STATUS,
		VENUS_STATUS_GUEST_READY | VENUS_STATUS_GUEST_SUSPENDED);
	assert(venus_pci_dev_guest_is_suspended(&dev));
	venus_pci_dev_mmio_write(&dev, VENUS_REG_STATUS, VENUS_STATUS_RESET);
	assert(!venus_pci_dev_guest_is_suspended(&dev));
	st = venus_pci_dev_mmio_read(&dev, VENUS_REG_STATUS);
	assert((st & VENUS_STATUS_HOST_READY) != 0);
	assert((st & VENUS_STATUS_HOST_SUSPEND) != 0);
	venus_pci_dev_set_host_suspend(&dev, false);

	venus_pci_dev_destroy(&dev);
	pci_bus_destroy(&bus);
	free(shm);
	printf("  [PASS] status_bit_separation\n");
}

static void
test_power_state_freeze_write(void)
{
	char tmpl[] = "/tmp/venus_s3_power_XXXXXX";
	int fd = mkstemp(tmpl);
	assert(fd >= 0);
	close(fd);

	int rc = venus_s3_write_power_state_freeze(tmpl);
	assert(rc == 0);

	char buf[32];
	memset(buf, 0, sizeof(buf));
	fd = open(tmpl, O_RDONLY);
	assert(fd >= 0);
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	unlink(tmpl);

	assert(n == 7);
	assert(strcmp(buf, "freeze\n") == 0);

	/* Missing path returns negative errno. */
	assert(venus_s3_write_power_state_freeze("/tmp/venus_s3_nonexistent_path_xyz") < 0);

	/* Pre-opened fd helper must support repeated freeze writes via pwrite(offset=0). */
	char tmpl2[] = "/tmp/venus_s3_power_fd_XXXXXX";
	int pfd = mkstemp(tmpl2);
	assert(pfd >= 0);
	assert(unlink(tmpl2) == 0);
	assert(venus_s3_write_power_state_freeze_fd(pfd) == 0);
	assert(venus_s3_write_power_state_freeze_fd(pfd) == 0);
	memset(buf, 0, sizeof(buf));
	ssize_t pn = pread(pfd, buf, sizeof(buf) - 1, 0);
	assert(pn == 7 && strcmp(buf, "freeze\n") == 0);
	close(pfd);
	assert(venus_s3_write_power_state_freeze_fd(-1) == -EINVAL);
	printf("  [PASS] power_state_freeze_write\n");
}

static void
test_request_freeze_fd(void)
{
	int sv[2] = { -1, -1 };
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		close(sv[0]);
		unsigned char cmd = 0;
		assert(read(sv[1], &cmd, 1) == 1 && cmd == 'F');
		unsigned char ok = 0;
		assert(write(sv[1], &ok, 1) == 1);
		assert(read(sv[1], &cmd, 1) == 1 && cmd == 'F');
		unsigned char err = EPERM;
		assert(write(sv[1], &err, 1) == 1);
		close(sv[1]);
		_exit(0);
	}
	close(sv[1]);
	assert(venus_s3_request_freeze_fd(sv[0]) == 0);
	assert(venus_s3_request_freeze_fd(sv[0]) == -EPERM);
	assert(venus_s3_request_freeze_fd(-1) == -EINVAL);
	close(sv[0]);
	(void)waitpid(pid, NULL, 0);
	printf("  [PASS] request_freeze_fd\n");
}

static void
test_status_requests_suspend_helper(void)
{
	assert(!venus_s3_status_requests_suspend(0));
	assert(!venus_s3_status_requests_suspend(VENUS_STATUS_HOST_READY | VENUS_STATUS_GUEST_READY));
	assert(venus_s3_status_requests_suspend(
		VENUS_STATUS_HOST_READY | VENUS_STATUS_GUEST_READY | VENUS_STATUS_HOST_SUSPEND));
	printf("  [PASS] status_requests_suspend_helper\n");
}

int
main(void)
{
	printf("[TEST] Reverse-Venus S3 coordination\n");
	test_status_bit_separation();
	test_power_state_freeze_write();
	test_request_freeze_fd();
	test_status_requests_suspend_helper();
	printf("=== VENUS_S3_COORD_TEST_PASS ===\n");
	return 0;
}
