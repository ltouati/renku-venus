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

#include "venus_pci_dev.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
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
#include <image.h>
extern area_id _kern_transfer_area(area_id area, void **_address,
	uint32 addressSpec, team_id target);
#endif

#include <graphics/venus/venus_ring.h>


static uint64_t
venus_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}


static uint64_t
venus_monotonic_us(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}


static uint64_t
venus_realtime_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0)
		return 0;
	return (uint64_t)ts.tv_sec;
}


static bool
venus_get_peer_image_path(uint32_t peer_pid, char *out, size_t out_len)
{
	if (peer_pid == 0 || out == NULL || out_len < 2U)
		return false;
	out[0] = '\0';
#ifdef __HAIKU__
	int32 cookie = 0;
	image_info img;
	while (get_next_image_info((team_id)peer_pid, &cookie, &img) == B_OK) {
		if (img.type == B_APP_IMAGE) {
			size_t len = strnlen(img.name, sizeof(img.name));
			if (len == 0 || len >= out_len || img.name[0] != '/')
				return false;
			memcpy(out, img.name, len);
			out[len] = '\0';
			return true;
		}
	}
	return false;
#else
	char proc_path[64];
	snprintf(proc_path, sizeof(proc_path), "/proc/%u/exe", peer_pid);
	ssize_t n = readlink(proc_path, out, out_len - 1U);
	if (n <= 0 || (size_t)n >= out_len - 1U) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return out[0] == '/';
#endif
}


static bool
venus_peer_matches_image(uint32_t peer_pid, const char *expected_path)
{
	if (peer_pid == 0 || expected_path == NULL)
		return false;
#ifdef __HAIKU__
	team_info ti;
	if (get_team_info((team_id)peer_pid, &ti) != B_OK || ti.uid != 0)
		return false;
#endif
	char actual[VENUS_CAPTURE_MAX_PATH_LEN];
	if (!venus_get_peer_image_path(peer_pid, actual, sizeof(actual)))
		return false;
	return strcmp(actual, expected_path) == 0;
}


static void
venus_remove_denied_capture_locked(struct venus_pci_dev *dev, const char *path)
{
	if (path == NULL || path[0] == '\0')
		return;
	uint32_t dst = 0;
	for (uint32_t i = 0; i < dev->recent_denied_count; i++) {
		if (strcmp(dev->recent_denied[i].path, path) == 0)
			continue;
		if (dst != i)
			dev->recent_denied[dst] = dev->recent_denied[i];
		dst++;
	}
	dev->recent_denied_count = dst;
}


static void
venus_record_denied_capture_locked(struct venus_pci_dev *dev, const char *path,
	uint32_t peer_pid, uint64_t now_sec)
{
	if (path == NULL || !venus_capture_path_is_valid_app(path))
		return;

	venus_remove_denied_capture_locked(dev, path);
	uint32_t keep = dev->recent_denied_count;
	if (keep >= VENUS_CAPTURE_MAX_DENIED)
		keep = VENUS_CAPTURE_MAX_DENIED - 1U;
	if (keep > 0) {
		memmove(&dev->recent_denied[1], &dev->recent_denied[0],
			(size_t)keep * sizeof(dev->recent_denied[0]));
	}
	memset(&dev->recent_denied[0], 0, sizeof(dev->recent_denied[0]));
	snprintf(dev->recent_denied[0].path, sizeof(dev->recent_denied[0].path),
		"%s", path);
	dev->recent_denied[0].pid = peer_pid;
	dev->recent_denied[0].at_sec = now_sec;
	dev->recent_denied_count = keep + 1U;
}


static void
venus_publish_capture_state(struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return;

	char state_path[VENUS_CAPTURE_MAX_PATH_LEN];
	struct venus_capture_active_entry active[VENUS_MAX_BROKER_CONNS];
	struct venus_capture_denied_entry denied[VENUS_CAPTURE_MAX_DENIED];
	size_t active_count = 0;
	size_t denied_count = 0;

	pthread_mutex_lock(&dev->state_write_lock);
	pthread_mutex_lock(&dev->lock);
	if (dev->capture_state_path[0] != '\0') {
		snprintf(state_path, sizeof(state_path), "%s", dev->capture_state_path);
	} else {
		snprintf(state_path, sizeof(state_path), "%s",
			VENUS_CAPTURE_STATE_DEFAULT_PATH);
	}
	for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
		const struct venus_broker_client *c = &dev->clients[i];
		if (c->fd < 0 || !c->attached)
			continue;
		if ((c->granted_flags & VENUS_CHAN_FLAG_CAPTURE) == 0)
			continue;
		if (c->peer_image_path[0] == '\0')
			continue;
		memset(&active[active_count], 0, sizeof(active[active_count]));
		snprintf(active[active_count].path, sizeof(active[active_count].path),
			"%s", c->peer_image_path);
		active[active_count].pid = c->peer_pid;
		active[active_count].since_sec = c->capture_since_sec;
		active_count++;
	}
	denied_count = dev->recent_denied_count;
	if (denied_count > VENUS_CAPTURE_MAX_DENIED)
		denied_count = VENUS_CAPTURE_MAX_DENIED;
	if (denied_count > 0) {
		memcpy(denied, dev->recent_denied,
			denied_count * sizeof(denied[0]));
	}
	pthread_mutex_unlock(&dev->lock);

	(void)venus_capture_state_write_atomic(state_path, active, active_count,
		denied, denied_count);
	pthread_mutex_unlock(&dev->state_write_lock);
}


#ifdef __HAIKU__
static int32_t
venus_grant_area_to_peer(int32_t src_area, uint32_t peer_pid)
{
	if (src_area < 0)
		return -1;
	if (peer_pid == (uint32_t)getpid()) {
		/*
		 * Same-team callers (e.g., internal gpu_microvm power thread or
		 * in-process tests) can clone our non-cloneable area directly without
		 * B_CLONEABLE_AREA and must not transfer an area to our own team.
		 */
		return src_area;
	}
	void *tmp_addr = NULL;
	area_id tmp = clone_area(VENUS_CTRL_SHM_XFER_NAME, &tmp_addr, B_ANY_ADDRESS,
		B_READ_AREA | B_WRITE_AREA, (area_id)src_area);
	if (tmp < 0)
		return -1;
	void *peer_addr = NULL;
	area_id granted = _kern_transfer_area(tmp, &peer_addr, B_ANY_ADDRESS,
		(team_id)peer_pid);
	if (granted < 0) {
		delete_area(tmp);
		return -1;
	}
	return (int32_t)granted;
}
#endif


static int
venus_ensure_socket_dir(const char *socket_path)
{
	const size_t rt_len = strlen(VENUS_CTRL_RUNTIME_DIR);
	if (strncmp(socket_path, VENUS_CTRL_RUNTIME_DIR, rt_len) == 0 &&
	    socket_path[rt_len] == '/') {
		(void)mkdir("/var/run", 0755);
		(void)mkdir(VENUS_CTRL_RUNTIME_DIR, 0755);
		struct stat dst;
		if (lstat(VENUS_CTRL_RUNTIME_DIR, &dst) != 0 ||
		    !S_ISDIR(dst.st_mode) ||
		    (dst.st_uid != 0 && dst.st_uid != geteuid()) ||
		    (dst.st_mode & 0022) != 0) {
			return VENUS_ERR_PERM;
		}
	}
	struct stat sst;
	if (lstat(socket_path, &sst) == 0 && S_ISLNK(sst.st_mode))
		return VENUS_ERR_PERM;
	return VENUS_OK;
}


static void
venus_update_intx_locked(struct venus_pci_dev *dev)
{
	bool want = (dev->irq_status & dev->irq_mask) != 0;
	if (want != dev->intx_asserted) {
		dev->intx_asserted = want;
		if (dev->intx_cb != NULL)
			dev->intx_cb(dev->opaque, VENUS_PCI_IRQ_LINE, want);
	}
}


static void
venus_wake_ctrl_locked(struct venus_pci_dev *dev)
{
	if (dev->wake_pipe[1] >= 0) {
		char b = 1;
		ssize_t wn = write(dev->wake_pipe[1], &b, 1);
		(void)wn;
	}
}


static void
venus_notify_host_clients_locked(struct venus_pci_dev *dev, uint32_t ch_mask)
{
	struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;
	if (hdr != NULL && hdr->channel_dir.magic == VENUS_CHAN_DIR_MAGIC) {
		uint32_t dir_mask = venus_atomic_exchange_acq_rel(
			&hdr->channel_dir.g2h_notify_mask, 0U);
		ch_mask |= dir_mask;
	}
	if (ch_mask == 0U)
		ch_mask = 1U; /* Legacy guest doorbell defaults to Channel 0 */

	for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
		struct venus_broker_client *c = &dev->clients[i];
		if (c->fd < 0 || !c->attached)
			continue;
		if (c->channel_id >= VENUS_MAX_CHANNELS)
			continue;
		if ((ch_mask & (1U << c->channel_id)) == 0)
			continue;

		struct venus_ctrl_msg ev;
		memset(&ev, 0, sizeof(ev));
		ev.magic = VENUS_CTRL_MAGIC;
		ev.type = VENUS_CTRL_GUEST_EVENT;
		ev.channel_id = c->channel_id;
		(void)send(c->fd, &ev, sizeof(ev), MSG_DONTWAIT | MSG_NOSIGNAL);
	}

	if (dev->closing_slot_count > 0)
		venus_wake_ctrl_locked(dev);
}


static int
venus_posix_slot_alloc(void *opaque, uint32_t ch_id, uint64_t slot_gpa,
	uint64_t slot_size, void **hva_out, int32_t *area_id_out, int *shm_fd_out,
	bool *iommu_mapped_out)
{
	(void)opaque;
	(void)ch_id;
	(void)slot_gpa;

	char tmpl[] = "/tmp/renku-venus-ch-XXXXXX";
	int fd = mkstemp(tmpl);
	if (fd < 0)
		return venus_from_errno(errno);
	(void)unlink(tmpl);
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	if (ftruncate(fd, (off_t)slot_size) < 0) {
		int err = venus_from_errno(errno);
		close(fd);
		return err;
	}
	void *hva = mmap(NULL, (size_t)slot_size, PROT_READ | PROT_WRITE,
		MAP_SHARED, fd, 0);
	if (hva == MAP_FAILED) {
		int err = venus_from_errno(errno);
		close(fd);
		return err;
	}

	*hva_out = hva;
	*area_id_out = -1;
	*shm_fd_out = fd;
	*iommu_mapped_out = false;
	return VENUS_OK;
}


static int
venus_posix_slot_free(void *opaque, uint32_t ch_id, uint64_t slot_gpa,
	uint64_t slot_size, void *hva, int32_t area_id, int shm_fd,
	bool iommu_mapped)
{
	(void)opaque;
	(void)ch_id;
	(void)slot_gpa;
	(void)area_id;
	(void)iommu_mapped;

	if (hva != NULL && slot_size > 0)
		munmap(hva, (size_t)slot_size);
	if (shm_fd >= 0)
		close(shm_fd);
	return 0;
}


static void
venus_init_channel_dir(struct venus_pci_dev *dev)
{
	struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;
	struct venus_channel_dir *dir = &hdr->channel_dir;

	memset(dir, 0, sizeof(*dir));
	dir->magic = VENUS_CHAN_DIR_MAGIC;
	dir->version = 1U;
	dir->max_channels = VENUS_MAX_CHANNELS;
	venus_atomic_store_rel(&dir->active_mask, 1U);
	venus_atomic_store_rel(&dir->g2h_notify_mask, 0U);

	for (uint32_t i = 0; i < VENUS_MAX_CHANNELS; i++) {
		dir->slots[i].channel_id = i;
		venus_atomic_store_rel(&dir->slots[i].host_state, VENUS_CHAN_STATE_FREE);
		venus_atomic_store_rel(&dir->slots[i].guest_state,
			VENUS_CHAN_GUEST_DETACHED);
		venus_atomic_store_rel(&dir->slots[i].generation, 0U);
		venus_atomic_store_rel(&dir->slots[i].guest_gen, 0U);
	}

	/* Channel 0 is permanently backed by BAR2 (KMS_REALTIME). */
	dir->slots[0].flags = VENUS_CHAN_FLAG_KMS;
	dir->slots[0].bar4_offset = 0;
	dir->slots[0].shm_size = dev->shm_size;
	dir->slots[0].shm_gpa = dev->shm_gpa;
	venus_atomic_store_rel(&dir->slots[0].generation, 1U);
	venus_atomic_store_rel(&dir->slots[0].guest_gen, 1U);
	venus_atomic_store_rel(&dir->slots[0].guest_state,
		VENUS_CHAN_GUEST_ATTACHED);
	venus_atomic_store_rel(&dir->slots[0].host_state, VENUS_CHAN_STATE_ACTIVE);
}


int
venus_pci_dev_init(struct venus_pci_dev *dev, struct pci_bus *bus,
	uint64_t bar0_gpa, uint64_t shm_gpa, uint64_t shm_size,
	void *shm_hva, int32_t shm_area_id, int shm_fd,
	venus_msi_cb_t msi_cb, venus_intx_cb_t intx_cb, void *opaque)
{
	int rc;

	if (dev == NULL || bus == NULL || shm_hva == NULL)
		return VENUS_ERR_INVALID;

	memset(dev, 0, sizeof(*dev));
	dev->bar0_gpa = bar0_gpa;
	dev->shm_gpa = shm_gpa;
	dev->shm_size = shm_size;
	dev->shm_hva = shm_hva;
	dev->shm_area_id = shm_area_id;
	dev->shm_fd = shm_fd;
	dev->bar4_gpa = VENUS_DEFAULT_BAR4_GPA;
	dev->bar4_size = VENUS_BAR4_APERTURE_SIZE;
	dev->client_slot_size = VENUS_CLIENT_SLOT_SIZE;
	dev->msi_cb = msi_cb;
	dev->intx_cb = intx_cb;
	dev->opaque = opaque;
	dev->listen_fd = -1;
	dev->wake_pipe[0] = -1;
	dev->wake_pipe[1] = -1;
	dev->kms_owner_idx = -1;
	dev->closing_timeout_ms = VENUS_BROKER_CLOSING_TIMEOUT_MS;
	dev->status = VENUS_STATUS_HOST_READY;
	dev->features = VENUS_FEAT_VIRGL_VENUS | VENUS_FEAT_VULKAN_DIRECT
		| VENUS_FEAT_BLOB_ZERO_COPY | VENUS_FEAT_TIMELINE_FENCE
		| VENUS_FEAT_PRESENT_BLIT | VENUS_FEAT_MSI
		| VENUS_FEAT_MULTI_CLIENT;
	dev->irq_mask = VENUS_IRQ_H2G_RING;
	pthread_mutex_init(&dev->lock, NULL);
	pthread_mutex_init(&dev->state_write_lock, NULL);

	for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++)
		dev->clients[i].fd = -1;
	for (uint32_t i = 0; i < VENUS_MAX_CHANNELS; i++) {
		dev->slots[i].state = VENUS_SLOT_FREE;
		dev->slots[i].area_id = -1;
		dev->slots[i].shm_fd = -1;
	}
	dev->slots[0].state = VENUS_SLOT_ACTIVE;
	dev->slots[0].generation = 1U;
	dev->slots[0].flags = VENUS_CHAN_FLAG_KMS;
	dev->slots[0].hva = shm_hva;
	dev->slots[0].gpa = shm_gpa;
	dev->slots[0].size = shm_size;
	dev->slots[0].area_id = shm_area_id;
	dev->slots[0].shm_fd = shm_fd;

	rc = venus_shm_init(shm_hva, shm_size, VENUS_DEFAULT_RING_SIZE);
	if (rc < 0)
		return rc;
	venus_init_channel_dir(dev);

	dev->pci_dev = pci_bus_add_device(bus, VENUS_PCI_SLOT, 0,
		RENKU_VENUS_PCI_VENDOR_ID, RENKU_VENUS_PCI_DEVICE_ID,
		RENKU_VENUS_PCI_CLASS_CODE, RENKU_VENUS_PCI_REVISION,
		RENKU_VENUS_PCI_SUBSYS_VID, RENKU_VENUS_PCI_SUBSYS_ID,
		VENUS_PCI_IRQ_LINE, VENUS_PCI_IRQ_PIN);
	if (dev->pci_dev == NULL)
		return VENUS_ERR_NOMEM;

	rc = pci_device_set_bar(dev->pci_dev, 0, bar0_gpa, VENUS_BAR0_SIZE,
		false, false);
	if (rc < 0)
		return rc;
	pci_device_set_bar_immutable(dev->pci_dev, 0, true);

	rc = pci_device_set_bar(dev->pci_dev, 2, shm_gpa, shm_size,
		true, true);
	if (rc < 0)
		return rc;
	pci_device_set_bar_immutable(dev->pci_dev, 2, true);

	rc = pci_device_set_bar(dev->pci_dev, 4, dev->bar4_gpa, dev->bar4_size,
		true, true);
	if (rc < 0)
		return rc;
	pci_device_set_bar_immutable(dev->pci_dev, 4, true);

	pci_device_enable_msi_cap(dev->pci_dev);
	return 0;
}


void
venus_pci_dev_set_watchdog_cb(struct venus_pci_dev *dev,
	venus_watchdog_cb_t cb)
{
	if (dev == NULL)
		return;
	pthread_mutex_lock(&dev->lock);
	dev->watchdog_cb = cb;
	pthread_mutex_unlock(&dev->lock);
}


void
venus_pci_dev_set_slot_allocator(struct venus_pci_dev *dev,
	venus_slot_alloc_cb_t alloc_cb, venus_slot_free_cb_t free_cb,
	uint64_t client_slot_size)
{
	if (dev == NULL)
		return;
	pthread_mutex_lock(&dev->lock);
	dev->slot_alloc_cb = alloc_cb;
	dev->slot_free_cb = free_cb;
	if (client_slot_size >= (256ULL * 1024ULL) &&
	    (client_slot_size & (VENUS_PAGE_SIZE - 1ULL)) == 0 &&
	    client_slot_size * VENUS_MAX_CLIENT_CHANNELS <= dev->bar4_size) {
		dev->client_slot_size = client_slot_size;
	}
	pthread_mutex_unlock(&dev->lock);
}


static int
venus_free_slot_mem(struct venus_pci_dev *dev, uint32_t ch_id,
	const struct venus_broker_slot *copy)
{
	venus_slot_free_cb_t free_cb = (dev->slot_free_cb != NULL)
		? dev->slot_free_cb : venus_posix_slot_free;
	return free_cb(dev->opaque, ch_id, copy->gpa, copy->size,
		copy->hva, copy->area_id, copy->shm_fd, copy->iommu_mapped);
}


void
venus_pci_dev_destroy(struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return;
	venus_pci_dev_stop_ctrl_server(dev);

	/* Reclaim any remaining BAR4 per-client slots (vCPU/ctrl stopped). */
	for (uint32_t ch = 1; ch < VENUS_MAX_CHANNELS; ch++) {
		if (dev->slots[ch].state != VENUS_SLOT_FREE &&
		    dev->slots[ch].state != VENUS_SLOT_QUARANTINED &&
		    dev->slots[ch].hva != NULL) {
			struct venus_broker_slot copy = dev->slots[ch];
			dev->slots[ch].hva = NULL;
			dev->slots[ch].area_id = -1;
			dev->slots[ch].shm_fd = -1;
			if (venus_free_slot_mem(dev, ch, &copy) < 0) {
				dev->slots[ch].state = VENUS_SLOT_QUARANTINED;
				dev->dma_uncertain = true;
				if (dev->watchdog_cb != NULL)
					dev->watchdog_cb(dev->opaque, true);
			} else {
				dev->slots[ch].state = VENUS_SLOT_FREE;
			}
		}
	}
	dev->closing_slot_count = 0;
	pthread_mutex_destroy(&dev->lock);
	pthread_mutex_destroy(&dev->state_write_lock);
}


static void
venus_pci_dev_kick_guest_internal(struct venus_pci_dev *dev, bool coalesce,
	uint64_t coalesce_us)
{
	uint64_t msi_addr = 0;
	uint32_t msi_data = 0;
	bool use_msi = false;
	bool fire_msi = false;

	pthread_mutex_lock(&dev->lock);
	bool already_pending = (dev->irq_status & VENUS_IRQ_H2G_RING) != 0;
	uint64_t now_us = coalesce ? venus_monotonic_us() : 0;
	bool throttled = coalesce && already_pending && dev->last_kick_us != 0 &&
		now_us >= dev->last_kick_us &&
		(now_us - dev->last_kick_us) < coalesce_us;

	dev->irq_status |= VENUS_IRQ_H2G_RING;
	dev->h2g_irq_count++;

	if ((dev->irq_mask & VENUS_IRQ_H2G_RING) != 0) {
		use_msi = pci_device_get_msi(dev->pci_dev, &msi_addr, &msi_data);
		if (!use_msi) {
			venus_update_intx_locked(dev);
		} else if (!throttled) {
			fire_msi = true;
			dev->last_kick_us = coalesce ? now_us : venus_monotonic_us();
		}
	}
	pthread_mutex_unlock(&dev->lock);

	if (fire_msi && dev->msi_cb != NULL)
		dev->msi_cb(dev->opaque, msi_addr, msi_data);
}


void
venus_pci_dev_kick_guest(struct venus_pci_dev *dev)
{
	venus_pci_dev_kick_guest_internal(dev, false, 0);
}


void
venus_pci_dev_set_host_suspend(struct venus_pci_dev *dev, bool suspend)
{
	if (dev == NULL)
		return;
	pthread_mutex_lock(&dev->lock);
	if (suspend)
		dev->status |= VENUS_STATUS_HOST_SUSPEND;
	else
		dev->status &= ~VENUS_STATUS_HOST_SUSPEND;
	pthread_mutex_unlock(&dev->lock);
	venus_pci_dev_kick_guest(dev);
}


bool
venus_pci_dev_guest_is_suspended(const struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return false;
	struct venus_pci_dev *mdev = (struct venus_pci_dev *)dev;
	pthread_mutex_lock(&mdev->lock);
	bool suspended = (mdev->status & VENUS_STATUS_GUEST_SUSPENDED) != 0;
	pthread_mutex_unlock(&mdev->lock);
	return suspended;
}


bool
venus_pci_dev_guest_is_ready(const struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return false;
	struct venus_pci_dev *mdev = (struct venus_pci_dev *)dev;
	pthread_mutex_lock(&mdev->lock);
	bool ready = (mdev->status & VENUS_STATUS_GUEST_READY) != 0;
	if (!ready && mdev->shm_hva != NULL) {
		const struct venus_shm_header *hdr =
			(const struct venus_shm_header *)mdev->shm_hva;
		ready = (venus_atomic_load_acq(&hdr->guest_status)
			& VENUS_STATUS_GUEST_READY) != 0;
	}
	pthread_mutex_unlock(&mdev->lock);
	return ready;
}


bool
venus_pci_dev_match_bar0(const struct venus_pci_dev *dev, uint64_t gpa,
	uint32_t *offset_out)
{
	if (dev == NULL || dev->pci_dev == NULL)
		return false;
	if (!pci_device_mem_enabled(dev->pci_dev))
		return false;
	uint64_t base = pci_device_get_bar_base(dev->pci_dev, 0);
	if (base == 0 || gpa < base || gpa >= base + VENUS_BAR0_SIZE)
		return false;
	if (offset_out != NULL)
		*offset_out = (uint32_t)(gpa - base);
	return true;
}


uint32_t
venus_pci_dev_mmio_read(struct venus_pci_dev *dev, uint32_t offset)
{
	uint32_t val = 0;

	pthread_mutex_lock(&dev->lock);
	uint64_t shm_gpa = dev->shm_gpa;
	uint64_t bar4_gpa = dev->bar4_gpa;
	switch (offset & ~3U) {
		case VENUS_REG_MAGIC:
			val = VENUS_SHM_MAGIC;
			break;
		case VENUS_REG_VERSION:
			val = VENUS_PROTOCOL_VERSION;
			break;
		case VENUS_REG_STATUS:
			val = dev->status;
			break;
		case VENUS_REG_FEATURES:
			val = dev->features;
			break;
		case VENUS_REG_SHM_GPA_LO:
			val = (uint32_t)(shm_gpa & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_SHM_GPA_HI:
			val = (uint32_t)((shm_gpa >> 32) & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_SHM_SIZE_LO:
			val = (uint32_t)(dev->shm_size & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_SHM_SIZE_HI:
			val = (uint32_t)((dev->shm_size >> 32) & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_IRQ_STATUS:
			val = dev->irq_status;
			break;
		case VENUS_REG_IRQ_MASK:
			val = dev->irq_mask;
			break;
		case VENUS_REG_BAR4_GPA_LO:
			val = (uint32_t)(bar4_gpa & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_BAR4_GPA_HI:
			val = (uint32_t)((bar4_gpa >> 32) & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_BAR4_SIZE_LO:
			val = (uint32_t)(dev->bar4_size & 0xFFFFFFFFULL);
			break;
		case VENUS_REG_BAR4_SIZE_HI:
			val = (uint32_t)((dev->bar4_size >> 32) & 0xFFFFFFFFULL);
			break;
		default:
			val = 0;
			break;
	}
	pthread_mutex_unlock(&dev->lock);
	return val;
}


void
venus_pci_dev_mmio_write(struct venus_pci_dev *dev, uint32_t offset,
	uint32_t val)
{
	pthread_mutex_lock(&dev->lock);
	switch (offset & ~3U) {
		case VENUS_REG_STATUS:
			if ((val & VENUS_STATUS_RESET) != 0) {
				dev->irq_status = 0;
				dev->status &= VENUS_STATUS_HOST_OWNED_MASK;
				dev->status |= VENUS_STATUS_HOST_READY;
				dev->guest_seen_ready = false;
				venus_update_intx_locked(dev);
			} else {
				dev->status = (dev->status & VENUS_STATUS_HOST_OWNED_MASK)
					| (val & VENUS_STATUS_GUEST_OWNED_MASK);
				if ((val & VENUS_STATUS_GUEST_READY) != 0)
					dev->guest_seen_ready = true;
			}
			break;

		case VENUS_REG_DOORBELL_G2H:
			dev->g2h_doorbell_count++;
			venus_notify_host_clients_locked(dev, val);
			break;

		case VENUS_REG_DOORBELL_H2G_ACK:
			dev->irq_status &= ~val;
			venus_update_intx_locked(dev);
			break;

		case VENUS_REG_IRQ_MASK:
			dev->irq_mask = val & VENUS_IRQ_H2G_RING;
			venus_update_intx_locked(dev);
			break;

		default:
			break;
	}
	pthread_mutex_unlock(&dev->lock);
}


static int
venus_send_attach_rsp(int fd, const struct venus_ctrl_msg *rsp, int shm_fd)
{
	struct iovec iov;
	struct msghdr msgh;
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} cmsg_buf;

	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = (void *)rsp;
	iov.iov_len = sizeof(*rsp);
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;

	if (shm_fd >= 0 && rsp->status == VENUS_OK) {
		memset(&cmsg_buf, 0, sizeof(cmsg_buf));
		msgh.msg_control = cmsg_buf.buf;
		msgh.msg_controllen = sizeof(cmsg_buf.buf);
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &shm_fd, sizeof(int));
	}

	ssize_t n;
	do {
		n = sendmsg(fd, &msgh, MSG_NOSIGNAL | MSG_DONTWAIT);
	} while (n < 0 && errno == EINTR);
	return (n == (ssize_t)sizeof(*rsp)) ? VENUS_OK : venus_from_errno(errno);
}


static bool
venus_get_peer_cred(int fd, uint32_t *pid_out, uint32_t *uid_out)
{
	struct ucred cred;
	socklen_t len = sizeof(cred);
	memset(&cred, 0, sizeof(cred));
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
	    len != sizeof(cred))
		return false;
	*pid_out = (uint32_t)cred.pid;
	*uid_out = (uint32_t)cred.uid;
	return true;
}


static void
venus_reap_closing_slots(struct venus_pci_dev *dev)
{
	struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;
	struct venus_channel_dir *dir = (hdr != NULL) ? &hdr->channel_dir : NULL;
	uint64_t now_ms = venus_monotonic_ms();

	for (uint32_t ch = 1; ch < VENUS_MAX_CHANNELS; ch++) {
		struct venus_broker_slot to_free;
		bool ready_to_free = false;
		bool trip_closing_watchdog = false;
		venus_watchdog_cb_t wd_cb = NULL;
		void *wd_opaque = NULL;

		pthread_mutex_lock(&dev->lock);
		if (dev->slots[ch].state == VENUS_SLOT_CLOSING) {
			bool guest_done = !dev->guest_seen_ready;
			if (!guest_done && dir != NULL) {
				uint32_t gs = venus_atomic_load_acq(
					&dir->slots[ch].guest_state);
				uint32_t gg = venus_atomic_load_acq(
					&dir->slots[ch].guest_gen);
				if (gs == VENUS_CHAN_GUEST_DETACHED &&
				    gg == dev->slots[ch].generation) {
					guest_done = true;
				}
			}
			if (guest_done) {
				to_free = dev->slots[ch];
				dev->slots[ch].hva = NULL;
				dev->slots[ch].area_id = -1;
				dev->slots[ch].shm_fd = -1;
				dev->slots[ch].iommu_mapped = false;
				dev->slots[ch].closing_since_ms = 0;
				dev->slots[ch].state = VENUS_SLOT_ALLOCATING;
				if (dev->closing_slot_count > 0)
					dev->closing_slot_count--;
				ready_to_free = true;
			} else if (dev->guest_seen_ready &&
			           dev->closing_timeout_ms > 0 &&
			           dev->slots[ch].closing_since_ms > 0 &&
			           now_ms >= dev->slots[ch].closing_since_ms &&
			           (now_ms - dev->slots[ch].closing_since_ms) >= dev->closing_timeout_ms &&
			           !dev->closing_timeout_tripped) {
				dev->closing_timeout_tripped = true;
				trip_closing_watchdog = true;
				wd_cb = dev->watchdog_cb;
				wd_opaque = dev->opaque;
			}
		}
		pthread_mutex_unlock(&dev->lock);

		if (trip_closing_watchdog && wd_cb != NULL)
			wd_cb(wd_opaque, false);

		if (ready_to_free) {
			int frc = venus_free_slot_mem(dev, ch, &to_free);
			bool trip_dma_watchdog = false;
			pthread_mutex_lock(&dev->lock);
			if (frc < 0) {
				/*
				 * DMA revocation was refused: quarantine slot permanently so
				 * its GPA/IOMMU range is never re-exposed to another client.
				 */
				dev->slots[ch].state = VENUS_SLOT_QUARANTINED;
				dev->dma_uncertain = true;
				trip_dma_watchdog = true;
				wd_cb = dev->watchdog_cb;
				wd_opaque = dev->opaque;
			} else {
				if (dir != NULL) {
					dir->slots[ch].flags = 0;
					dir->slots[ch].bar4_offset = 0;
					dir->slots[ch].shm_size = 0;
					dir->slots[ch].shm_gpa = 0;
					dir->slots[ch].peer_pid = 0;
					dir->slots[ch].peer_uid = 0;
					venus_atomic_store_rel(&dir->slots[ch].host_state,
						VENUS_CHAN_STATE_FREE);
				}
				dev->slots[ch].state = VENUS_SLOT_FREE;
			}
			pthread_mutex_unlock(&dev->lock);
			if (trip_dma_watchdog && wd_cb != NULL)
				wd_cb(wd_opaque, true);
		}
	}
}


static void
venus_disconnect_client_idx(struct venus_pci_dev *dev, int idx)
{
	int fd_to_close = -1;
	bool need_kick = false;
	struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;
	struct venus_channel_dir *dir = (hdr != NULL) ? &hdr->channel_dir : NULL;

	pthread_mutex_lock(&dev->lock);
	struct venus_broker_client *c = &dev->clients[idx];
	fd_to_close = c->fd;
	c->fd = -1;
	bool was_attached = c->attached;
	bool was_capture = was_attached &&
		((c->granted_flags & VENUS_CHAN_FLAG_CAPTURE) != 0);
	uint64_t privacy_sid = c->privacy_session_id;
	uint32_t ch = c->channel_id;
	uint32_t gen = c->generation;
	c->attached = false;
	c->channel_id = 0;
	c->generation = 0;
	c->granted_flags = 0;
	c->connect_ms = 0;
	c->capture_since_sec = 0;
	c->privacy_session_id = 0;
	c->peer_image_path[0] = '\0';
	c->rx_len = 0;

	if (dev->kms_owner_idx == idx)
		dev->kms_owner_idx = -1;

	if (was_attached) {
		if (ch == 0) {
			/* kms_owner_idx already cleared above. */
		} else if (ch < VENUS_MAX_CHANNELS &&
		           dev->slots[ch].state == VENUS_SLOT_ACTIVE &&
		           dev->slots[ch].generation == gen) {
			dev->slots[ch].state = VENUS_SLOT_CLOSING;
			dev->slots[ch].closing_since_ms = venus_monotonic_ms();
			dev->closing_slot_count++;
			if (dir != NULL) {
				venus_atomic_store_rel(&dir->slots[ch].host_state,
					VENUS_CHAN_STATE_CLOSING);
				/* Wait-free atomic bit clear (no CAS loop on guest BAR2 SHM) */
				atomic_fetch_and_explicit(&dir->active_mask,
					~(1U << ch), memory_order_acq_rel);
			}
			need_kick = true;
		}
	}
	pthread_mutex_unlock(&dev->lock);

	if (fd_to_close >= 0)
		close(fd_to_close);
	if (need_kick) {
		venus_pci_dev_kick_guest(dev);
		venus_reap_closing_slots(dev);
	}
	if (was_capture)
		venus_publish_capture_state(dev);
	if (privacy_sid != 0)
		venus_privacy_session_end(privacy_sid);
}


static void
venus_rollback_allocating_slot(struct venus_pci_dev *dev, uint32_t ch,
	void *slot_hva, uint64_t slot_gpa, uint64_t slot_size,
	int32_t slot_area, int slot_fd, bool slot_iommu)
{
	struct venus_broker_slot tmp;
	memset(&tmp, 0, sizeof(tmp));
	tmp.hva = slot_hva;
	tmp.gpa = slot_gpa;
	tmp.size = slot_size;
	tmp.area_id = slot_area;
	tmp.shm_fd = slot_fd;
	tmp.iommu_mapped = slot_iommu;

	int frc = (slot_hva != NULL) ? venus_free_slot_mem(dev, ch, &tmp) : 0;
	venus_watchdog_cb_t wd_cb = NULL;
	void *wd_opaque = NULL;
	pthread_mutex_lock(&dev->lock);
	if (frc < 0) {
		dev->slots[ch].state = VENUS_SLOT_QUARANTINED;
		dev->dma_uncertain = true;
		wd_cb = dev->watchdog_cb;
		wd_opaque = dev->opaque;
	} else {
		dev->slots[ch].state = VENUS_SLOT_FREE;
	}
	dev->slots[ch].peer_pid = 0;
	pthread_mutex_unlock(&dev->lock);
	if (wd_cb != NULL)
		wd_cb(wd_opaque, true);
}


static void
venus_handle_attach_req(struct venus_pci_dev *dev, int idx, int cfd,
	const struct venus_ctrl_msg *req)
{
	struct venus_ctrl_msg rsp;
	memset(&rsp, 0, sizeof(rsp));
	rsp.magic = VENUS_CTRL_MAGIC;
	rsp.type = VENUS_CTRL_ATTACH_RSP;
	rsp.area_id = -1;

	/* Reap any detached BAR4 slots before allocating. */
	venus_reap_closing_slots(dev);

	pthread_mutex_lock(&dev->lock);
	struct venus_broker_client *c = &dev->clients[idx];
	if (c->fd != cfd || c->attached) {
		pthread_mutex_unlock(&dev->lock);
		rsp.status = VENUS_ERR_INVALID;
		(void)venus_send_attach_rsp(cfd, &rsp, -1);
		venus_disconnect_client_idx(dev, idx);
		return;
	}
	uint32_t peer_pid = c->peer_pid;
	uint32_t peer_uid = c->peer_uid;
	bool allow_test_kms = dev->allow_test_kms_auth;
	bool allow_test_audio = dev->allow_test_audio_auth;
	bool allow_test_capture = dev->allow_test_capture_auth;

	if (req->channel_class != VENUS_CHAN_CLASS_CLIENT_NORMAL &&
	    req->channel_class != VENUS_CHAN_CLASS_KMS_REALTIME &&
	    req->channel_class != VENUS_CHAN_CLASS_AUDIO &&
	    req->channel_class != VENUS_CHAN_CLASS_CAPTURE) {
		pthread_mutex_unlock(&dev->lock);
		rsp.status = VENUS_ERR_INVALID;
		(void)venus_send_attach_rsp(cfd, &rsp, -1);
		venus_disconnect_client_idx(dev, idx);
		return;
	}

	uint32_t granted_flags = 0;
	bool want_ch0 = false;
	bool is_internal_power = false;
	uint32_t my_pid = (uint32_t)getpid();
	uint32_t my_uid = (uint32_t)geteuid();
	char capture_peer_path[VENUS_CAPTURE_MAX_PATH_LEN];
	capture_peer_path[0] = '\0';
	bool capture_used_privacy_server = false;

	if (req->channel_class == VENUS_CHAN_CLASS_KMS_REALTIME) {
		if (peer_uid != 0U && peer_uid != my_uid) {
			pthread_mutex_unlock(&dev->lock);
			rsp.status = VENUS_ERR_PERM;
			(void)venus_send_attach_rsp(cfd, &rsp, -1);
			venus_disconnect_client_idx(dev, idx);
			return;
		}
		if (peer_pid == my_pid) {
			if (allow_test_kms && dev->kms_owner_idx < 0) {
				want_ch0 = true;
				granted_flags = VENUS_CHAN_FLAG_KMS;
			} else {
				/*
				 * Internal gpu_microvm power/policy thread always uses an
				 * isolated privileged BAR4 slot so it never races with
				 * app_server for Channel 0.
				 */
				want_ch0 = false;
				is_internal_power = true;
				granted_flags = VENUS_CHAN_FLAG_PRIVILEGED;
			}
		} else {
			/* Verify peer executable image is /boot/system/servers/app_server */
			pthread_mutex_unlock(&dev->lock);
			bool is_app_server = (peer_uid == 0U) &&
				venus_peer_matches_image(peer_pid,
					"/boot/system/servers/app_server");
			pthread_mutex_lock(&dev->lock);
			if (!dev->ctrl_running || dev->clients[idx].fd != cfd) {
				pthread_mutex_unlock(&dev->lock);
				return;
			}
			if (!is_app_server || dev->clients[idx].attached ||
			    dev->kms_owner_idx >= 0) {
				pthread_mutex_unlock(&dev->lock);
				rsp.status = VENUS_ERR_PERM;
				(void)venus_send_attach_rsp(cfd, &rsp, -1);
				venus_disconnect_client_idx(dev, idx);
				return;
			}
			want_ch0 = true;
			granted_flags = VENUS_CHAN_FLAG_KMS;
		}
	} else if (req->channel_class == VENUS_CHAN_CLASS_AUDIO) {
		pthread_mutex_unlock(&dev->lock);
		bool is_audio_auth = allow_test_audio ||
			(peer_uid == 0U && (peer_pid == my_pid ||
				venus_peer_matches_image(peer_pid,
					"/boot/system/servers/media_addon_server")));
		pthread_mutex_lock(&dev->lock);
		if (!dev->ctrl_running || dev->clients[idx].fd != cfd) {
			pthread_mutex_unlock(&dev->lock);
			return;
		}
		if (!is_audio_auth || dev->clients[idx].attached) {
			pthread_mutex_unlock(&dev->lock);
			rsp.status = VENUS_ERR_PERM;
			(void)venus_send_attach_rsp(cfd, &rsp, -1);
			venus_disconnect_client_idx(dev, idx);
			return;
		}
		granted_flags = VENUS_CHAN_FLAG_AUDIO;
	} else if (req->channel_class == VENUS_CHAN_CLASS_CAPTURE) {
		char policy_path[VENUS_CAPTURE_MAX_PATH_LEN];
		char test_peer[VENUS_CAPTURE_MAX_PATH_LEN];
		if (dev->capture_policy_path[0] != '\0') {
			snprintf(policy_path, sizeof(policy_path), "%s",
				dev->capture_policy_path);
		} else {
			snprintf(policy_path, sizeof(policy_path), "%s",
				VENUS_CAPTURE_POLICY_DEFAULT_PATH);
		}
		snprintf(test_peer, sizeof(test_peer), "%s",
			dev->test_capture_peer_path);
		pthread_mutex_unlock(&dev->lock);

		bool has_path = false;
		if (test_peer[0] != '\0' && peer_pid == my_pid) {
			snprintf(capture_peer_path, sizeof(capture_peer_path), "%s",
				test_peer);
			has_path = true;
		} else {
			has_path = venus_get_peer_image_path(peer_pid,
				capture_peer_path, sizeof(capture_peer_path));
		}

		bool haiku_team_uid_ok = true;
#ifdef __HAIKU__
		if (test_peer[0] == '\0') {
			team_info ti;
			haiku_team_uid_ok = (get_team_info((team_id)peer_pid, &ti) == B_OK &&
				ti.uid == 0);
		}
#endif
		bool require_root = (geteuid() == 0);
		bool is_capture_auth = false;
		bool use_privacy_server = (!allow_test_capture && test_peer[0] == '\0' &&
			dev->capture_policy_path[0] == '\0' &&
			venus_privacy_server_available());
		capture_used_privacy_server = use_privacy_server;
		if (allow_test_capture) {
			is_capture_auth = true;
		} else if (test_peer[0] != '\0' && peer_pid == my_pid) {
			is_capture_auth = venus_capture_policy_check_file(policy_path,
				capture_peer_path, require_root);
		} else if (peer_uid == 0U && haiku_team_uid_ok && peer_pid == my_pid) {
			is_capture_auth = true;
		} else if (use_privacy_server && peer_uid == 0U && haiku_team_uid_ok) {
			is_capture_auth = venus_privacy_check_screen_recording(peer_pid, true);
		} else if (peer_uid == 0U && haiku_team_uid_ok && has_path) {
			is_capture_auth = venus_capture_policy_check_file(policy_path,
				capture_peer_path, require_root);
		}

		pthread_mutex_lock(&dev->lock);
		if (!dev->ctrl_running || dev->clients[idx].fd != cfd) {
			pthread_mutex_unlock(&dev->lock);
			return;
		}
		if (!is_capture_auth || dev->clients[idx].attached) {
			bool publish_denied = false;
			if (!is_capture_auth && has_path &&
			    venus_capture_path_is_valid_app(capture_peer_path)) {
				venus_record_denied_capture_locked(dev,
					capture_peer_path, peer_pid, venus_realtime_sec());
				publish_denied = true;
			}
			pthread_mutex_unlock(&dev->lock);
			if (publish_denied)
				venus_publish_capture_state(dev);
			rsp.status = VENUS_ERR_PERM;
			(void)venus_send_attach_rsp(cfd, &rsp, -1);
			venus_disconnect_client_idx(dev, idx);
			return;
		}
		granted_flags = VENUS_CHAN_FLAG_CAPTURE;
	}

	if (want_ch0) {
		uint64_t bar2_gpa = dev->shm_gpa;
		int32_t bar2_area = dev->shm_area_id;
		uint64_t bar2_size = dev->shm_size;
		int sfd = dev->shm_fd;
		struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;

		/* Reserve Channel 0 ownership before releasing dev->lock for any reset wait. */
		dev->kms_owner_idx = idx;

		bool need_reset = dev->ch0_ever_attached ||
			(hdr != NULL &&
			 (venus_atomic_load_acq(&hdr->guest_status) & VENUS_STATUS_ERROR) != 0U);
		uint32_t reset_gen = 0U;
		if (need_reset && hdr != NULL &&
		    hdr->channel_dir.magic == VENUS_CHAN_DIR_MAGIC) {
			reset_gen = dev->slots[0].generation + 1U;
			if (reset_gen == 0U)
				reset_gen = 1U;
			dev->slots[0].generation = reset_gen;
			venus_atomic_store_rel(&hdr->channel_dir.slots[0].generation,
				reset_gen);
			venus_atomic_store_rel(&hdr->channel_dir.slots[0].host_state,
				VENUS_CHAN_STATE_ACTIVE);
		}

		if (reset_gen != 0U) {
			pthread_mutex_unlock(&dev->lock);
			venus_pci_dev_kick_guest(dev);

			/* Wait (bounded 500ms) for guestd to drain kms_worker, reset
			 * Channel 0 rings/fault state, and acknowledge guest_gen == reset_gen
			 * before handing BAR2 to the reconnecting app_server. */
			const uint64_t reset_timeout_ms = 500ULL;
			uint64_t start_ms = venus_monotonic_ms();
			bool rekicked = false;
			while (venus_atomic_load_acq(&hdr->channel_dir.slots[0].guest_gen)
			       != reset_gen) {
				uint64_t now_ms = venus_monotonic_ms();
				uint64_t elapsed = (now_ms >= start_ms) ? (now_ms - start_ms) : 0ULL;
				if (elapsed >= reset_timeout_ms)
					break;
				if (!rekicked && elapsed >= 100ULL) {
					venus_pci_dev_kick_guest(dev);
					rekicked = true;
				}
				usleep(2000);
			}

			pthread_mutex_lock(&dev->lock);
			if (!dev->ctrl_running || dev->clients[idx].fd != cfd ||
			    dev->kms_owner_idx != idx) {
				if (dev->kms_owner_idx == idx)
					dev->kms_owner_idx = -1;
				pthread_mutex_unlock(&dev->lock);
				return;
			}
		}

		dev->ch0_ever_attached = true;
		c = &dev->clients[idx];
		c->attached = true;
		c->channel_id = 0;
		c->generation = dev->slots[0].generation;
		c->granted_flags = granted_flags;
		if (hdr != NULL) {
			hdr->channel_dir.slots[0].peer_pid = peer_pid;
			hdr->channel_dir.slots[0].peer_uid = peer_uid;
		}
		pthread_mutex_unlock(&dev->lock);

		int32_t peer_area = bar2_area;
#ifdef __HAIKU__
		if (bar2_area >= 0) {
			peer_area = venus_grant_area_to_peer(bar2_area, peer_pid);
			if (peer_area < 0) {
				rsp.status = VENUS_ERR_ACCES;
				(void)venus_send_attach_rsp(cfd, &rsp, -1);
				venus_disconnect_client_idx(dev, idx);
				return;
			}
		}
#endif
		rsp.status = VENUS_OK;
		rsp.area_id = peer_area;
		rsp.shm_size = bar2_size;
		rsp.shm_gpa = bar2_gpa;
		rsp.channel_id = 0;
		rsp.channel_class = granted_flags;
		if (venus_send_attach_rsp(cfd, &rsp, sfd) != VENUS_OK)
			venus_disconnect_client_idx(dev, idx);
		return;
	}

	/* Enforce per-PID BAR4 slot quota for normal unprivileged clients. */
	if (!is_internal_power && granted_flags == 0) {
		uint32_t pid_slots = 0;
		for (uint32_t i = 1; i < VENUS_MAX_CHANNELS - 1U; i++) {
			if (dev->slots[i].state != VENUS_SLOT_FREE &&
			    dev->slots[i].state != VENUS_SLOT_QUARANTINED &&
			    dev->slots[i].peer_pid == peer_pid) {
				pid_slots++;
			}
		}
		if (pid_slots >= VENUS_MAX_SLOTS_PER_PID) {
			pthread_mutex_unlock(&dev->lock);
			rsp.status = VENUS_ERR_NOSPC;
			(void)venus_send_attach_rsp(cfd, &rsp, -1);
			venus_disconnect_client_idx(dev, idx);
			return;
		}
	}

	/*
	 * Reserve the last BAR4 slot (VENUS_MAX_CHANNELS - 1) exclusively for the
	 * internal gpu_microvm power/policy thread so normal clients cannot starve
	 * host suspend/resume or dGPU policy updates.
	 */
	uint32_t ch = 0;
	uint32_t power_slot = VENUS_MAX_CHANNELS - 1U;
	if (is_internal_power && dev->slots[power_slot].state == VENUS_SLOT_FREE) {
		ch = power_slot;
		dev->slots[power_slot].state = VENUS_SLOT_ALLOCATING;
		dev->slots[power_slot].peer_pid = peer_pid;
	} else {
		uint32_t limit = is_internal_power ? VENUS_MAX_CHANNELS : power_slot;
		for (uint32_t i = 1; i < limit; i++) {
			if (dev->slots[i].state == VENUS_SLOT_FREE) {
				ch = i;
				dev->slots[i].state = VENUS_SLOT_ALLOCATING;
				dev->slots[i].peer_pid = peer_pid;
				break;
			}
		}
	}
	if (ch == 0) {
		pthread_mutex_unlock(&dev->lock);
		rsp.status = VENUS_ERR_NOSPC;
		(void)venus_send_attach_rsp(cfd, &rsp, -1);
		venus_disconnect_client_idx(dev, idx);
		return;
	}

	uint64_t slot_size = dev->client_slot_size;
	/* Always use host-immutable BAR4 base GPA (never guest-writable PCI config) */
	uint64_t bar4_base = dev->bar4_gpa;
	uint64_t bar4_offset = (uint64_t)(ch - 1U) * slot_size;
	uint64_t slot_gpa = bar4_base + bar4_offset;
	venus_slot_alloc_cb_t alloc_cb = (dev->slot_alloc_cb != NULL)
		? dev->slot_alloc_cb : venus_posix_slot_alloc;
	pthread_mutex_unlock(&dev->lock);

	/* Allocate isolated per-client SHM outside dev->lock! */
	void *slot_hva = NULL;
	int32_t slot_area = -1;
	int slot_fd = -1;
	bool slot_iommu = false;
	int arc = alloc_cb(dev->opaque, ch, slot_gpa, slot_size,
		&slot_hva, &slot_area, &slot_fd, &slot_iommu);
	if (arc == VENUS_OK) {
		arc = venus_shm_init(slot_hva, slot_size, VENUS_CLIENT_RING_SIZE);
		if (arc != VENUS_OK) {
			venus_rollback_allocating_slot(dev, ch, slot_hva, slot_gpa,
				slot_size, slot_area, slot_fd, slot_iommu);
			rsp.status = arc;
			(void)venus_send_attach_rsp(cfd, &rsp, -1);
			venus_disconnect_client_idx(dev, idx);
			return;
		}
	}

	if (arc != VENUS_OK) {
		pthread_mutex_lock(&dev->lock);
		dev->slots[ch].state = VENUS_SLOT_FREE;
		dev->slots[ch].peer_pid = 0;
		pthread_mutex_unlock(&dev->lock);
		rsp.status = arc;
		(void)venus_send_attach_rsp(cfd, &rsp, -1);
		venus_disconnect_client_idx(dev, idx);
		return;
	}

	/* Verify broker & client are still live before transferring any Haiku area
	 * into peer_pid so we never orphan an area on shutdown/slot reuse. */
	pthread_mutex_lock(&dev->lock);
	if (!dev->ctrl_running || dev->clients[idx].fd != cfd) {
		pthread_mutex_unlock(&dev->lock);
		venus_rollback_allocating_slot(dev, ch, slot_hva, slot_gpa,
			slot_size, slot_area, slot_fd, slot_iommu);
		return;
	}

	int32_t peer_slot_area = slot_area;
#ifdef __HAIKU__
	if (slot_area >= 0) {
		pthread_mutex_unlock(&dev->lock);
		peer_slot_area = venus_grant_area_to_peer(slot_area, peer_pid);
		pthread_mutex_lock(&dev->lock);
		if (peer_slot_area < 0 || !dev->ctrl_running || dev->clients[idx].fd != cfd) {
			bool still_live = (dev->ctrl_running && dev->clients[idx].fd == cfd);
			pthread_mutex_unlock(&dev->lock);
			venus_rollback_allocating_slot(dev, ch, slot_hva, slot_gpa,
				slot_size, slot_area, slot_fd, slot_iommu);
			if (still_live) {
				rsp.status = VENUS_ERR_ACCES;
				(void)venus_send_attach_rsp(cfd, &rsp, -1);
				venus_disconnect_client_idx(dev, idx);
			}
			return;
		}
	}
#endif

	uint32_t gen = dev->slots[ch].generation + 1U;
	if (gen == 0U)
		gen = 1U;
	dev->slots[ch].state = VENUS_SLOT_ACTIVE;
	dev->slots[ch].generation = gen;
	dev->slots[ch].flags = granted_flags;
	dev->slots[ch].peer_pid = peer_pid;
	dev->slots[ch].peer_uid = peer_uid;
	dev->slots[ch].closing_since_ms = 0;
	dev->slots[ch].hva = slot_hva;
	dev->slots[ch].gpa = slot_gpa;
	dev->slots[ch].size = slot_size;
	dev->slots[ch].area_id = slot_area;
	dev->slots[ch].shm_fd = slot_fd;
	dev->slots[ch].iommu_mapped = slot_iommu;

	struct venus_shm_header *hdr = (struct venus_shm_header *)dev->shm_hva;
	if (hdr != NULL) {
		struct venus_channel_slot *ds = &hdr->channel_dir.slots[ch];
		ds->channel_id = ch;
		ds->flags = granted_flags;
		ds->bar4_offset = bar4_offset;
		ds->shm_size = slot_size;
		ds->shm_gpa = slot_gpa;
		ds->peer_pid = peer_pid;
		ds->peer_uid = peer_uid;
		venus_atomic_store_rel(&ds->generation, gen);
		venus_atomic_store_rel(&ds->host_state, VENUS_CHAN_STATE_ACTIVE);
		venus_atomic_fetch_or_acq_rel(&hdr->channel_dir.active_mask,
			(1U << ch));
	}

	dev->clients[idx].attached = true;
	dev->clients[idx].channel_id = ch;
	dev->clients[idx].generation = gen;
	dev->clients[idx].granted_flags = granted_flags;
	if ((granted_flags & VENUS_CHAN_FLAG_CAPTURE) != 0) {
		snprintf(dev->clients[idx].peer_image_path,
			sizeof(dev->clients[idx].peer_image_path), "%s",
			capture_peer_path);
		dev->clients[idx].capture_since_sec = venus_realtime_sec();
		venus_remove_denied_capture_locked(dev, capture_peer_path);
	}

	rsp.status = VENUS_OK;
	rsp.area_id = peer_slot_area;
	rsp.shm_size = slot_size;
	rsp.shm_gpa = slot_gpa;
	rsp.channel_id = ch;
	rsp.channel_class = granted_flags;
	pthread_mutex_unlock(&dev->lock);

	if ((granted_flags & VENUS_CHAN_FLAG_CAPTURE) != 0) {
		venus_publish_capture_state(dev);
		if (capture_used_privacy_server) {
			uint64_t sid = 0;
			if (venus_privacy_session_begin(peer_pid, &sid) && sid != 0) {
				bool keep = false;
				pthread_mutex_lock(&dev->lock);
				if (dev->ctrl_running && dev->clients[idx].fd == cfd &&
				    dev->clients[idx].attached &&
				    dev->clients[idx].generation == gen) {
					dev->clients[idx].privacy_session_id = sid;
					keep = true;
				}
				pthread_mutex_unlock(&dev->lock);
				if (!keep)
					venus_privacy_session_end(sid);
			}
		}
	}

	venus_pci_dev_kick_guest(dev);
	if (venus_send_attach_rsp(cfd, &rsp, slot_fd) != VENUS_OK)
		venus_disconnect_client_idx(dev, idx);
}


static void
venus_apply_capture_policy_reload(struct venus_pci_dev *dev)
{
	struct capture_check_item {
		int idx;
		int fd;
		uint32_t gen;
		uint32_t peer_pid;
		char path[VENUS_CAPTURE_MAX_PATH_LEN];
	};
	struct capture_check_item active_items[VENUS_MAX_BROKER_CONNS];
	size_t active_count = 0;
	char denied_paths[VENUS_CAPTURE_MAX_DENIED][VENUS_CAPTURE_MAX_PATH_LEN];
	size_t denied_count = 0;
	char policy_path[VENUS_CAPTURE_MAX_PATH_LEN];
	bool allow_test_capture = false;
	bool has_test_peer = false;
	uint32_t my_pid = (uint32_t)getpid();

	pthread_mutex_lock(&dev->lock);
	dev->policy_reload_pending = false;
	allow_test_capture = dev->allow_test_capture_auth;
	has_test_peer = (dev->test_capture_peer_path[0] != '\0');
	if (dev->capture_policy_path[0] != '\0') {
		snprintf(policy_path, sizeof(policy_path), "%s",
			dev->capture_policy_path);
	} else {
		snprintf(policy_path, sizeof(policy_path), "%s",
			VENUS_CAPTURE_POLICY_DEFAULT_PATH);
	}
	for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
		const struct venus_broker_client *c = &dev->clients[i];
		if (c->fd < 0 || !c->attached)
			continue;
		if ((c->granted_flags & VENUS_CHAN_FLAG_CAPTURE) == 0)
			continue;
		if (c->peer_image_path[0] == '\0')
			continue;
		if (!has_test_peer && c->peer_pid == my_pid)
			continue;
		active_items[active_count].idx = (int)i;
		active_items[active_count].fd = c->fd;
		active_items[active_count].gen = c->generation;
		active_items[active_count].peer_pid = c->peer_pid;
		snprintf(active_items[active_count].path,
			sizeof(active_items[active_count].path), "%s",
			c->peer_image_path);
		active_count++;
	}
	denied_count = dev->recent_denied_count;
	if (denied_count > VENUS_CAPTURE_MAX_DENIED)
		denied_count = VENUS_CAPTURE_MAX_DENIED;
	for (size_t i = 0; i < denied_count; i++) {
		snprintf(denied_paths[i], sizeof(denied_paths[i]), "%s",
			dev->recent_denied[i].path);
	}
	pthread_mutex_unlock(&dev->lock);

	bool require_root = (geteuid() == 0);
	bool use_privacy_server = (!allow_test_capture && !has_test_peer &&
		dev->capture_policy_path[0] == '\0' &&
		venus_privacy_server_available());

	if (!allow_test_capture) {
		for (size_t i = 0; i < active_count; i++) {
			bool still_allowed = use_privacy_server
				? venus_privacy_check_screen_recording(
					active_items[i].peer_pid, false)
				: venus_capture_policy_check_file(policy_path,
					active_items[i].path, require_root);
			if (still_allowed)
				continue;
			bool should_disconnect = false;
			pthread_mutex_lock(&dev->lock);
			const struct venus_broker_client *c =
				&dev->clients[active_items[i].idx];
			if (c->fd == active_items[i].fd && c->attached &&
			    c->generation == active_items[i].gen &&
			    (c->granted_flags & VENUS_CHAN_FLAG_CAPTURE) != 0) {
				should_disconnect = true;
			}
			pthread_mutex_unlock(&dev->lock);
			if (should_disconnect)
				venus_disconnect_client_idx(dev, active_items[i].idx);
		}
	}

	/* Remove apps from recent_denied once the user has allowed them. */
	if (!use_privacy_server) {
		for (size_t i = 0; i < denied_count; i++) {
			if (venus_capture_policy_check_file(policy_path, denied_paths[i],
				require_root)) {
				pthread_mutex_lock(&dev->lock);
				venus_remove_denied_capture_locked(dev, denied_paths[i]);
				pthread_mutex_unlock(&dev->lock);
			}
		}
	}

	venus_publish_capture_state(dev);

	pthread_mutex_lock(&dev->lock);
	dev->policy_reload_done_seq++;
	pthread_mutex_unlock(&dev->lock);
}


void
venus_pci_dev_request_reload_capture_policy(struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return;

	pthread_mutex_lock(&dev->lock);
	if (dev->ctrl_running) {
		dev->policy_reload_pending = true;
		venus_wake_ctrl_locked(dev);
	}
	pthread_mutex_unlock(&dev->lock);
}


void
venus_pci_dev_reload_capture_policy(struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return;

	pthread_mutex_lock(&dev->lock);
	if (!dev->ctrl_running) {
		pthread_mutex_unlock(&dev->lock);
		venus_publish_capture_state(dev);
		return;
	}
	uint64_t start_seq = dev->policy_reload_done_seq;
	dev->policy_reload_pending = true;
	venus_wake_ctrl_locked(dev);
	pthread_mutex_unlock(&dev->lock);

	/* Bounded wait so revocation completes before returning, without deadlock. */
	for (int attempt = 0; attempt < 50; attempt++) {
		pthread_mutex_lock(&dev->lock);
		bool done = !dev->ctrl_running ||
			(dev->policy_reload_done_seq != start_seq);
		pthread_mutex_unlock(&dev->lock);
		if (done)
			break;
		struct timespec ts;
		ts.tv_sec = 0;
		ts.tv_nsec = 10 * 1000 * 1000;
		nanosleep(&ts, NULL);
	}
}


static void *
venus_ctrl_server_thread(void *arg)
{
	struct venus_pci_dev *dev = (struct venus_pci_dev *)arg;

	/* Route SIGINT/SIGTERM/SIGHUP to the main/signal handler thread */
	sigset_t sigmask;
	sigemptyset(&sigmask);
	sigaddset(&sigmask, SIGINT);
	sigaddset(&sigmask, SIGTERM);
	sigaddset(&sigmask, SIGHUP);
	(void)pthread_sigmask(SIG_BLOCK, &sigmask, NULL);

	for (;;) {
		struct pollfd pfds[2 + VENUS_MAX_BROKER_CONNS];
		int client_map[2 + VENUS_MAX_BROKER_CONNS];
		nfds_t nfds = 0;
		int wake_idx = -1;
		int listen_idx = -1;
		uint32_t closing_cnt = 0;

		pthread_mutex_lock(&dev->lock);
		bool running = dev->ctrl_running;
		int wfd = dev->wake_pipe[0];
		int lfd = dev->listen_fd;
		closing_cnt = dev->closing_slot_count;

		if (!running) {
			pthread_mutex_unlock(&dev->lock);
			break;
		}

		if (wfd >= 0) {
			wake_idx = (int)nfds;
			pfds[nfds].fd = wfd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			client_map[nfds] = -1;
			nfds++;
		}
		if (lfd >= 0) {
			listen_idx = (int)nfds;
			pfds[nfds].fd = lfd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			client_map[nfds] = -1;
			nfds++;
		}
		bool has_unattached = false;
		for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
			if (dev->clients[i].fd >= 0) {
				pfds[nfds].fd = dev->clients[i].fd;
				pfds[nfds].events = POLLIN;
				pfds[nfds].revents = 0;
				client_map[nfds] = (int)i;
				nfds++;
				if (!dev->clients[i].attached)
					has_unattached = true;
			}
		}
		pthread_mutex_unlock(&dev->lock);

		int poll_ms = (closing_cnt > 0) ? 20
			: (has_unattached ? 250 : ((wfd >= 0) ? -1 : 50));
		int rc = poll(pfds, nfds, poll_ms);
		if (closing_cnt > 0)
			venus_reap_closing_slots(dev);

		if (rc > 0 && wake_idx >= 0 && (pfds[wake_idx].revents & POLLIN) != 0) {
			char drain[32];
			ssize_t dn = read(wfd, drain, sizeof(drain));
			(void)dn;
			venus_reap_closing_slots(dev);
		}

		bool reload_pending = false;
		pthread_mutex_lock(&dev->lock);
		reload_pending = dev->policy_reload_pending;
		pthread_mutex_unlock(&dev->lock);
		if (reload_pending) {
			venus_apply_capture_policy_reload(dev);
			continue;
		}

		if (has_unattached) {
			uint64_t now_ms = venus_monotonic_ms();
			for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
				bool expired = false;
				pthread_mutex_lock(&dev->lock);
				if (dev->clients[i].fd >= 0 && !dev->clients[i].attached &&
				    dev->clients[i].connect_ms > 0 &&
				    now_ms >= dev->clients[i].connect_ms &&
				    (now_ms - dev->clients[i].connect_ms) >= VENUS_BROKER_HANDSHAKE_TIMEOUT_MS) {
					expired = true;
				}
				pthread_mutex_unlock(&dev->lock);
				if (expired)
					venus_disconnect_client_idx(dev, (int)i);
			}
		}

		if (rc <= 0)
			continue;

		if (listen_idx >= 0 && (pfds[listen_idx].revents & POLLIN) != 0) {
			for (;;) {
				int nfd = accept(lfd, NULL, NULL);
				if (nfd < 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				uint32_t pid = 0, uid = 0;
				if (!venus_get_peer_cred(nfd, &pid, &uid)) {
					close(nfd);
					continue;
				}
				struct timeval tv;
				tv.tv_sec = 1;
				tv.tv_usec = 0;
				(void)setsockopt(nfd, SOL_SOCKET, SO_RCVTIMEO,
					&tv, sizeof(tv));
				(void)setsockopt(nfd, SOL_SOCKET, SO_SNDTIMEO,
					&tv, sizeof(tv));
				(void)fcntl(nfd, F_SETFD, FD_CLOEXEC);

				bool is_self = (pid == (uint32_t)getpid());
				bool is_app_srv = (!is_self && uid == 0U &&
					venus_peer_matches_image(pid,
						"/boot/system/servers/app_server"));
				int reserved_slot = is_app_srv ? 0 : (is_self ? 1 : -1);
				int evict_fd = -1;
				uint64_t accept_ms = venus_monotonic_ms();

				pthread_mutex_lock(&dev->lock);
				int free_idx = -1;
				if (dev->ctrl_running) {
					uint32_t pid_conns = 0;
					for (uint32_t i = VENUS_RESERVED_BROKER_CONNS;
					     i < VENUS_MAX_BROKER_CONNS; i++) {
						if (dev->clients[i].fd >= 0 &&
						    dev->clients[i].peer_pid == pid)
							pid_conns++;
					}

					if (reserved_slot >= 0 &&
					    dev->clients[reserved_slot].fd < 0) {
						free_idx = reserved_slot;
					} else if (pid_conns < VENUS_MAX_CONNS_PER_PID) {
						for (uint32_t i = VENUS_RESERVED_BROKER_CONNS;
						     i < VENUS_MAX_BROKER_CONNS; i++) {
							if (dev->clients[i].fd < 0) {
								free_idx = (int)i;
								break;
							}
						}
					}

					/*
					 * If a privileged peer's reserved slot is held by an
					 * unattached idle socket from the same PID, recycle that
					 * idle slot so a fresh handshake cannot self-starve.
					 */
					if (free_idx < 0 && reserved_slot >= 0 &&
					    dev->clients[reserved_slot].fd >= 0 &&
					    !dev->clients[reserved_slot].attached &&
					    dev->clients[reserved_slot].peer_pid == pid) {
						evict_fd = dev->clients[reserved_slot].fd;
						free_idx = reserved_slot;
					}
				}
				if (free_idx >= 0) {
					struct venus_broker_client *nc = &dev->clients[free_idx];
					memset(nc, 0, sizeof(*nc));
					nc->fd = nfd;
					nc->peer_pid = pid;
					nc->peer_uid = uid;
					nc->connect_ms = accept_ms;
				}
				pthread_mutex_unlock(&dev->lock);
				if (evict_fd >= 0)
					close(evict_fd);
				if (free_idx < 0)
					close(nfd);
			}
		}

		for (nfds_t p = 0; p < nfds; p++) {
			int idx = client_map[p];
			if (idx < 0 || pfds[p].revents == 0)
				continue;

			int cfd = pfds[p].fd;
			if ((pfds[p].revents & (POLLERR | POLLNVAL)) != 0 ||
			    ((pfds[p].revents & POLLHUP) != 0 &&
			     (pfds[p].revents & POLLIN) == 0)) {
				venus_disconnect_client_idx(dev, idx);
				continue;
			}

			/* Non-blocking incremental frame read prevents slowloris DoS */
			struct venus_broker_client *bc = &dev->clients[idx];
			bool kick_pending = false;
			bool kick_is_kms = false;
			bool disconnected = false;

			for (uint32_t burst = 0; burst < 64U; burst++) {
				size_t want = sizeof(struct venus_ctrl_msg) - bc->rx_len;
				ssize_t n = recv(cfd, bc->rx_buf + bc->rx_len, want, MSG_DONTWAIT);
				if (n == 0) {
					venus_disconnect_client_idx(dev, idx);
					disconnected = true;
					break;
				}
				if (n < 0) {
					if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
						break;
					venus_disconnect_client_idx(dev, idx);
					disconnected = true;
					break;
				}
				bc->rx_len += (size_t)n;
				if (bc->rx_len < sizeof(struct venus_ctrl_msg))
					break;

				struct venus_ctrl_msg msg;
				memcpy(&msg, bc->rx_buf, sizeof(msg));
				bc->rx_len = 0;
				if (msg.magic != VENUS_CTRL_MAGIC) {
					venus_disconnect_client_idx(dev, idx);
					disconnected = true;
					break;
				}

				if (msg.type == VENUS_CTRL_ATTACH_REQ) {
					venus_handle_attach_req(dev, idx, cfd, &msg);
					break;
				} else if (msg.type == VENUS_CTRL_KICK_GUEST) {
					pthread_mutex_lock(&dev->lock);
					bool is_attached = (dev->clients[idx].fd == cfd &&
						dev->clients[idx].attached);
					bool is_kms = (is_attached && dev->clients[idx].channel_id == 0);
					pthread_mutex_unlock(&dev->lock);
					if (!is_attached) {
						venus_disconnect_client_idx(dev, idx);
						disconnected = true;
						break;
					}
					kick_pending = true;
					if (is_kms)
						kick_is_kms = true;
				} else {
					venus_disconnect_client_idx(dev, idx);
					disconnected = true;
					break;
				}
			}

			if (!disconnected && kick_pending) {
				venus_pci_dev_kick_guest_internal(dev, true,
					kick_is_kms ? 50ULL : 250ULL);
			}
		}
	}

	return NULL;
}


#ifdef __HAIKU__
struct venus_privacy_revoked_event_wire {
	uint32_t magic;
	uint32_t version;
	int32_t capability;
	uint32_t team_count;
	int32_t teams[32];
	char path[512];
};

static void *
venus_privacy_revoke_thread(void *arg)
{
	struct venus_pci_dev *dev = (struct venus_pci_dev *)arg;
	int32_t port = dev->privacy_notify_port;
	if (venus_privacy_subscribe_revoked(port) == VENUS_PRIVACY_B_UNSUPPORTED)
		return NULL;

	for (;;) {
		port_message_info msg_info;
		status_t info_rc = get_port_message_info_etc(port, &msg_info,
			B_RELATIVE_TIMEOUT, 30000000LL);
		if (info_rc == B_INTERRUPTED)
			continue;
		if (info_rc == B_TIMED_OUT) {
			if (venus_privacy_subscribe_revoked(port) == VENUS_PRIVACY_B_UNSUPPORTED)
				break;
			continue;
		}
		if (info_rc != B_OK)
			break;

		int32_t code = 0;
		struct venus_privacy_revoked_event_wire ev;
		memset(&ev, 0, sizeof(ev));
		ssize_t n = read_port_etc(port, &code, &ev, sizeof(ev),
			B_RELATIVE_TIMEOUT, 0);
		if (n == B_INTERRUPTED || n == B_TIMED_OUT)
			continue;
		if (n < 0)
			break;
		if (!venus_privacy_is_verified_server_team(msg_info.sender_team))
			continue;
		/* PRIVACY_EVENT_REVOKED = 'PRrv' (0x50527276), magic = 'RPV1' (0x52505631) */
		if ((uint32_t)code != 0x50527276U ||
		    (size_t)n < sizeof(ev) ||
		    ev.magic != 0x52505631U ||
		    ev.version != 1U ||
		    ev.capability != 0) {
			continue;
		}
		venus_pci_dev_request_reload_capture_policy(dev);
	}
	venus_privacy_unsubscribe(port);
	return NULL;
}
#endif


int
venus_pci_dev_start_ctrl_server(struct venus_pci_dev *dev,
	const char *socket_path)
{
	struct sockaddr_un addr;

	if (dev == NULL)
		return VENUS_ERR_INVALID;
	if (socket_path == NULL || socket_path[0] == '\0')
		socket_path = VENUS_CTRL_DEFAULT_SOCKET;
	if (strlen(socket_path) >= sizeof(addr.sun_path))
		return VENUS_ERR_NAMETOOLONG;

	int dir_rc = venus_ensure_socket_dir(socket_path);
	if (dir_rc < 0)
		return dir_rc;

	{
		struct stat sst;
		if (lstat(socket_path, &sst) == 0) {
			if (!S_ISSOCK(sst.st_mode) || sst.st_uid != geteuid())
				return VENUS_ERR_PERM;
			unlink(socket_path);
		}
	}
	dev->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (dev->listen_fd < 0)
		return venus_from_errno(errno);

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

	mode_t prev_umask = umask(0177);
	int bind_rc = bind(dev->listen_fd, (struct sockaddr *)&addr, sizeof(addr));
	int bind_err = errno;
	umask(prev_umask);
	if (bind_rc < 0) {
		int err = venus_from_errno(bind_err);
		close(dev->listen_fd);
		dev->listen_fd = -1;
		return err;
	}
#ifdef __HAIKU__
	/*
	 * Haiku's AF_UNIX bind() does not apply process umask to the socket node;
	 * enforce 0600 without following symlinks via fchmodat(AT_SYMLINK_NOFOLLOW).
	 */
	{
		struct stat sst;
		if (lstat(socket_path, &sst) != 0 || !S_ISSOCK(sst.st_mode) ||
		    fchmodat(AT_FDCWD, socket_path, 0600, AT_SYMLINK_NOFOLLOW) != 0) {
			int err = venus_from_errno(errno ? errno : EPERM);
			close(dev->listen_fd);
			dev->listen_fd = -1;
			if (lstat(socket_path, &sst) == 0 && S_ISSOCK(sst.st_mode))
				unlink(socket_path);
			return err;
		}
	}
#endif
	if (listen(dev->listen_fd, 16) < 0) {
		int err = venus_from_errno(errno);
		close(dev->listen_fd);
		dev->listen_fd = -1;
		unlink(socket_path);
		return err;
	}
	(void)fcntl(dev->listen_fd, F_SETFD, FD_CLOEXEC);
	{
		int lfl = fcntl(dev->listen_fd, F_GETFL, 0);
		if (lfl >= 0)
			(void)fcntl(dev->listen_fd, F_SETFL, lfl | O_NONBLOCK);
	}

	if (pipe(dev->wake_pipe) == 0) {
		for (int i = 0; i < 2; i++) {
			int fl = fcntl(dev->wake_pipe[i], F_GETFL, 0);
			if (fl >= 0)
				(void)fcntl(dev->wake_pipe[i], F_SETFL, fl | O_NONBLOCK);
			(void)fcntl(dev->wake_pipe[i], F_SETFD, FD_CLOEXEC);
		}
	} else {
		dev->wake_pipe[0] = -1;
		dev->wake_pipe[1] = -1;
	}

	snprintf(dev->socket_path, sizeof(dev->socket_path), "%s", socket_path);
	if (dev->capture_state_path[0] == '\0') {
		const char *slash = strrchr(socket_path, '/');
		if (slash != NULL && slash > socket_path) {
			size_t dir_len = (size_t)(slash - socket_path);
			if (dir_len + sizeof("/capture_state.json") <=
			    sizeof(dev->capture_state_path)) {
				snprintf(dev->capture_state_path,
					sizeof(dev->capture_state_path),
					"%.*s/capture_state.json", (int)dir_len, socket_path);
			}
		}
	}
	venus_publish_capture_state(dev);
	pthread_mutex_lock(&dev->lock);
	dev->ctrl_running = true;
	pthread_mutex_unlock(&dev->lock);
	if (pthread_create(&dev->ctrl_thread, NULL, venus_ctrl_server_thread,
		dev) != 0) {
		pthread_mutex_lock(&dev->lock);
		dev->ctrl_running = false;
		pthread_mutex_unlock(&dev->lock);
		if (dev->wake_pipe[0] >= 0) {
			close(dev->wake_pipe[0]);
			dev->wake_pipe[0] = -1;
		}
		if (dev->wake_pipe[1] >= 0) {
			close(dev->wake_pipe[1]);
			dev->wake_pipe[1] = -1;
		}
		close(dev->listen_fd);
		dev->listen_fd = -1;
		unlink(socket_path);
		return VENUS_ERR_AGAIN;
	}
	dev->ctrl_started = true;
#ifdef __HAIKU__
	dev->privacy_notify_port = -1;
	dev->privacy_thread_started = false;
	if (venus_privacy_server_available()) {
		dev->privacy_notify_port = create_port(16, "gpu_microvm privacy revoke");
		if (dev->privacy_notify_port >= 0) {
			if (pthread_create(&dev->privacy_thread, NULL,
				venus_privacy_revoke_thread, dev) == 0) {
				dev->privacy_thread_started = true;
			} else {
				delete_port(dev->privacy_notify_port);
				dev->privacy_notify_port = -1;
			}
		}
	}
#endif
	return VENUS_OK;
}


void
venus_pci_dev_stop_ctrl_server(struct venus_pci_dev *dev)
{
	if (dev == NULL)
		return;
#ifdef __HAIKU__
	if (dev->privacy_notify_port >= 0)
		close_port(dev->privacy_notify_port);
	if (dev->privacy_thread_started) {
		pthread_join(dev->privacy_thread, NULL);
		dev->privacy_thread_started = false;
	}
	if (dev->privacy_notify_port >= 0) {
		delete_port(dev->privacy_notify_port);
		dev->privacy_notify_port = -1;
	}
#endif
	if (dev->ctrl_started) {
		pthread_mutex_lock(&dev->lock);
		dev->ctrl_running = false;
		/*
		 * Immediately signal EOF to all host clients and unblock poll/recv.
		 * Perform shutdown() under dev->lock so ctrl_thread cannot close
		 * and recycle client fds concurrently.
		 */
		for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
			if (dev->clients[i].fd >= 0)
				(void)shutdown(dev->clients[i].fd, SHUT_RDWR);
		}
		if (dev->listen_fd >= 0)
			(void)shutdown(dev->listen_fd, SHUT_RDWR);
		int wfd = dev->wake_pipe[1];
		pthread_mutex_unlock(&dev->lock);

		if (wfd >= 0) {
			char b = 1;
			ssize_t wn = write(wfd, &b, 1);
			(void)wn;
		}
		pthread_join(dev->ctrl_thread, NULL);
		dev->ctrl_started = false;
	}
	pthread_mutex_lock(&dev->lock);
	for (uint32_t i = 0; i < VENUS_MAX_BROKER_CONNS; i++) {
		if (dev->clients[i].fd >= 0) {
			close(dev->clients[i].fd);
			dev->clients[i].fd = -1;
		}
		dev->clients[i].attached = false;
	}
	dev->kms_owner_idx = -1;
	if (dev->listen_fd >= 0) {
		close(dev->listen_fd);
		dev->listen_fd = -1;
	}
	if (dev->wake_pipe[0] >= 0) {
		close(dev->wake_pipe[0]);
		dev->wake_pipe[0] = -1;
	}
	if (dev->wake_pipe[1] >= 0) {
		close(dev->wake_pipe[1]);
		dev->wake_pipe[1] = -1;
	}
	pthread_mutex_unlock(&dev->lock);
	if (dev->socket_path[0] != '\0') {
		struct stat sst;
		if (lstat(dev->socket_path, &sst) == 0 && S_ISSOCK(sst.st_mode)
		    && sst.st_uid == geteuid()) {
			unlink(dev->socket_path);
		}
		dev->socket_path[0] = '\0';
	}
	venus_publish_capture_state(dev);
}
