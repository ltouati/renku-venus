/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Thin ABI-safe C wrapper exposing opaque handles for venus_pci_dev, pci_bus,
 * and boot_probe to the Rust gpu_microvm host without duplicating platform-
 * dependent pthread_mutex_t struct layouts in Rust.
 */

#ifndef __HAIKU__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "boot_probe.h"
#include "pci_bus.h"
#include "venus_pci_dev.h"

#include <graphics/venus/venus_hybrid_policy.h>
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>
#include <graphics/venus/venus_safemode.h>

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct gpu_microvm_auto_result {
	char kernel_path[512];
	char initrd_path[512];
	char cmdline[576];
	uint32_t pt_count;
	struct microvm_pt_bdf pt_devs[MICROVM_MAX_PT_DEVICES];
	bool has_igd_host_id;
	uint16_t igd_host_vid;
	uint16_t igd_host_did;
	bool has_igd_lpc_id;
	uint16_t igd_lpc_vid;
	uint16_t igd_lpc_did;
};

bool
gpu_microvm_resolve_auto(struct gpu_microvm_auto_result *out, bool verbose,
	bool log_reason)
{
	if (out != NULL)
		memset(out, 0, sizeof(*out));

	struct microvm_probe_state probe;
	enum microvm_iommu_status iommu;
	if (microvm_probe_host(&probe, &iommu) != 0) {
		if (log_reason)
			fprintf(stderr, "gpu_microvm: auto-probe: PCI enumeration unavailable\n");
		return false;
	}
	if (iommu != MICROVM_IOMMU_AVAILABLE) {
		if (log_reason)
			fprintf(stderr, "gpu_microvm: auto-probe: NVMM IOMMU unavailable\n");
		return false;
	}

	struct microvm_hybrid_selection sel;
	if (!microvm_probe_select_hybrid(&probe, &sel)) {
		if (log_reason)
			fprintf(stderr, "gpu_microvm: auto-probe: no supported GPU topology\n");
		return false;
	}
	const char *vendor = microvm_profile_name(sel.primary_profile);
	if (vendor == NULL)
		return false;

	char kpath[512];
	char ipath[512];
	bool is_modular = false;
	bool attach_dgpu = false;
	if (sel.has_dgpu
		&& microvm_guest_profile_resolve_in(MICROVM_GUEST_DIR, "hybrid",
			kpath, sizeof(kpath), ipath, sizeof(ipath), &is_modular)
		&& microvm_probe_pci_eligible(&sel.dgpu.address)) {
		attach_dgpu = true;
	} else if (!microvm_guest_profile_resolve_in(MICROVM_GUEST_DIR, vendor,
			kpath, sizeof(kpath), ipath, sizeof(ipath), &is_modular)) {
		if (log_reason)
			fprintf(stderr, "gpu_microvm: auto-probe: guest image for '%s' not installed\n", vendor);
		return false;
	}
	if (!microvm_probe_pci_eligible(&sel.primary.address)) {
		if (log_reason)
			fprintf(stderr, "gpu_microvm: auto-probe: GPU %02x:%02x.%u failed IOMMU preflight\n",
				sel.primary.address.bus, sel.primary.address.dev, sel.primary.address.func);
		return false;
	}
	if (out == NULL)
		return true;

	snprintf(out->kernel_path, sizeof(out->kernel_path), "%s", kpath);
	snprintf(out->initrd_path, sizeof(out->initrd_path), "%s", ipath);
	out->pt_devs[0] = sel.primary.address;
	out->pt_count = 1;

	struct microvm_pci_function hda;
	int dgpu_idx = -1;
	int dgpu_hda_idx = -1;
	if (out->pt_count < MICROVM_MAX_PT_DEVICES
		&& microvm_probe_find_companion_audio_for(&probe, &sel.primary,
			sel.primary_profile, &hda)
		&& microvm_probe_pci_eligible(&hda.address)) {
		out->pt_devs[out->pt_count++] = hda.address;
	}
	if (attach_dgpu && out->pt_count < MICROVM_MAX_PT_DEVICES) {
		dgpu_idx = (int)out->pt_count;
		out->pt_devs[out->pt_count++] = sel.dgpu.address;
	}
	if (attach_dgpu && dgpu_idx >= 0 && out->pt_count < MICROVM_MAX_PT_DEVICES
		&& microvm_probe_find_companion_audio_for(&probe, &sel.dgpu,
			sel.dgpu_profile, &hda)
		&& microvm_probe_pci_eligible(&hda.address)) {
		dgpu_hda_idx = (int)out->pt_count;
		out->pt_devs[out->pt_count++] = hda.address;
	}

	char base_cmd[512];
	base_cmd[0] = '\0';
	if (attach_dgpu && dgpu_idx >= 0) {
		uint8_t dgpu_slot = (uint8_t)(2U + (unsigned int)dgpu_idx);
		int dgpu_hda_slot = (dgpu_hda_idx >= 0) ? (int)(2U + (unsigned int)dgpu_hda_idx) : -1;
		(void)microvm_build_hybrid_cmdline(sel.primary_profile, sel.dgpu_profile,
			dgpu_slot, dgpu_hda_slot, base_cmd, sizeof(base_cmd));
	}
	if (base_cmd[0] == '\0') {
		const char *def = microvm_profile_default_cmdline(sel.primary_profile);
		if (def != NULL)
			snprintf(base_cmd, sizeof(base_cmd), "%s", def);
	}
	if (verbose && strstr(base_cmd, "earlyprintk=") == NULL) {
		snprintf(out->cmdline, sizeof(out->cmdline), "%s earlyprintk=serial,ttyS0,115200", base_cmd);
	} else {
		snprintf(out->cmdline, sizeof(out->cmdline), "%s", base_cmd);
	}

	if (sel.primary_profile == MICROVM_GPU_INTEL) {
		out->has_igd_host_id = true;
		out->igd_host_vid = 0x8086;
		out->igd_host_did = probe.intel_host_id;
		out->has_igd_lpc_id = true;
		out->igd_lpc_vid = 0x8086;
		out->igd_lpc_did = probe.intel_lpc_id;
	}
	return true;
}

bool
gpu_microvm_print_probe(void)
{
	struct microvm_probe_state probe;
	enum microvm_iommu_status iommu;
	if (microvm_probe_host(&probe, &iommu) != 0) {
		fprintf(stderr, "gpu_microvm: PCI enumeration unavailable\n");
		return false;
	}
	const char *iommu_text = "unknown (NVMM query failed)";
	if (iommu == MICROVM_IOMMU_AVAILABLE)
		iommu_text = "available";
	else if (iommu == MICROVM_IOMMU_UNAVAILABLE)
		iommu_text = "unavailable";
	printf("PCI display controllers: %u; NVMM IOMMU: %s\n",
		probe.display_count, iommu_text);
	for (unsigned int i = 0; i < probe.display_count && i < MICROVM_PROBE_MAX_DISPLAYS; i++) {
		const struct microvm_pci_function *gpu = &probe.displays[i];
		printf("Display %04x:%02x:%02x.%u (%04x:%04x)\n",
			gpu->address.segment, gpu->address.bus, gpu->address.dev,
			gpu->address.func, gpu->vendor_id, gpu->device_id);
	}
	return iommu == MICROVM_IOMMU_AVAILABLE;
}

struct venus_bridge_ctx {
	struct pci_bus bus;
	struct venus_pci_dev dev;
	bool initialized;
};

bool
gpu_microvm_disabled_by_safe_mode(void)
{
	return venus_disabled_by_safe_mode();
}

struct venus_bridge_ctx *
venus_bridge_create(uint64_t bar0_gpa, uint64_t shm_gpa, uint64_t shm_size,
	void *shm_hva, int32_t shm_area_id, int shm_fd,
	venus_msi_cb_t msi_cb, venus_intx_cb_t intx_cb, void *opaque)
{
	struct venus_bridge_ctx *ctx =
		(struct venus_bridge_ctx *)calloc(1, sizeof(*ctx));
	if (ctx == NULL)
		return NULL;

	pci_bus_init(&ctx->bus);
	if (venus_pci_dev_init(&ctx->dev, &ctx->bus, bar0_gpa, shm_gpa, shm_size,
			shm_hva, shm_area_id, shm_fd, msi_cb, intx_cb, opaque) != 0) {
		pci_bus_destroy(&ctx->bus);
		free(ctx);
		return NULL;
	}
	ctx->initialized = true;
	return ctx;
}

void
venus_bridge_set_slot_allocator(struct venus_bridge_ctx *ctx,
	venus_slot_alloc_cb_t alloc_cb, venus_slot_free_cb_t free_cb,
	uint64_t client_slot_size)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_set_slot_allocator(&ctx->dev, alloc_cb, free_cb,
			client_slot_size);
}

void
venus_bridge_set_watchdog_cb(struct venus_bridge_ctx *ctx,
	venus_watchdog_cb_t cb)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_set_watchdog_cb(&ctx->dev, cb);
}

int
venus_bridge_start_ctrl_server(struct venus_bridge_ctx *ctx,
	const char *socket_path)
{
	if (ctx == NULL || !ctx->initialized)
		return -22;
	return venus_pci_dev_start_ctrl_server(&ctx->dev, socket_path);
}

void
venus_bridge_stop_ctrl_server(struct venus_bridge_ctx *ctx)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_stop_ctrl_server(&ctx->dev);
}

void
venus_bridge_reload_capture_policy(struct venus_bridge_ctx *ctx)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_request_reload_capture_policy(&ctx->dev);
}

void
venus_bridge_signal_write_byte(int fd)
{
	if (fd < 0)
		return;
	int saved_errno = errno;
	unsigned char b = 1;
	ssize_t r = write(fd, &b, 1);
	(void)r;
	errno = saved_errno;
}

void
venus_bridge_kick_guest(struct venus_bridge_ctx *ctx)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_kick_guest(&ctx->dev);
}

void
venus_bridge_set_host_suspend(struct venus_bridge_ctx *ctx, bool suspend)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_set_host_suspend(&ctx->dev, suspend);
}

bool
venus_bridge_guest_is_suspended(const struct venus_bridge_ctx *ctx)
{
	if (ctx == NULL || !ctx->initialized)
		return false;
	return venus_pci_dev_guest_is_suspended(&ctx->dev);
}

bool
venus_bridge_guest_is_ready(const struct venus_bridge_ctx *ctx)
{
	if (ctx == NULL || !ctx->initialized)
		return false;
	return venus_pci_dev_guest_is_ready(&ctx->dev);
}

int
venus_bridge_nvmm_set_s3_state(uint32_t machid, bool quiesced)
{
#ifdef __HAIKU__
	typedef int (*fn_t)(void *mach, bool quiesced);
	static fn_t s_fn = NULL;
	static int s_state = 0;
	if (__atomic_load_n(&s_state, __ATOMIC_ACQUIRE) == 0) {
		fn_t fn = (fn_t)dlsym(RTLD_DEFAULT, "nvmm_machine_set_s3_state");
		__atomic_store_n(&s_fn, fn, __ATOMIC_RELEASE);
		__atomic_store_n(&s_state, 1, __ATOMIC_RELEASE);
	}
	fn_t fn = __atomic_load_n(&s_fn, __ATOMIC_ACQUIRE);
	if (fn == NULL)
		return -ENOSYS;
	struct {
		uint32_t machid;
		void *pages;
		void *areas;
	} mach_stub;
	memset(&mach_stub, 0, sizeof(mach_stub));
	mach_stub.machid = machid;
	errno = 0;
	if (fn(&mach_stub, quiesced) != 0)
		return errno != 0 ? -errno : -EIO;
	return 0;
#else
	(void)machid;
	(void)quiesced;
	return -ENOSYS;
#endif
}

uint32_t
venus_bridge_mmio_read(struct venus_bridge_ctx *ctx, uint32_t offset)
{
	if (ctx == NULL || !ctx->initialized)
		return 0xFFFFFFFFU;
	return venus_pci_dev_mmio_read(&ctx->dev, offset);
}

void
venus_bridge_mmio_write(struct venus_bridge_ctx *ctx, uint32_t offset,
	uint32_t val)
{
	if (ctx != NULL && ctx->initialized)
		venus_pci_dev_mmio_write(&ctx->dev, offset, val);
}

uint32_t
venus_bridge_pci_read(struct venus_bridge_ctx *ctx, uint32_t offset, size_t len)
{
	if (ctx == NULL || !ctx->initialized || offset >= 256U || len == 0 || len > 4)
		return 0xFFFFFFFFU;
	uint32_t addr = 0x80000000U | (VENUS_PCI_SLOT << 11) | (offset & 0xFCU);
	uint8_t addr_bytes[4] = {
		(uint8_t)(addr & 0xFFU),
		(uint8_t)((addr >> 8) & 0xFFU),
		(uint8_t)((addr >> 16) & 0xFFU),
		(uint8_t)((addr >> 24) & 0xFFU),
	};
	pci_bus_io_write(&ctx->bus, 0xCF8U, 4, addr_bytes);
	uint8_t out[4] = { 0, 0, 0, 0 };
	pci_bus_io_read(&ctx->bus, (uint16_t)(0xCFCU + (offset & 3U)), len, out);
	return (uint32_t)out[0]
		| ((uint32_t)out[1] << 8)
		| ((uint32_t)out[2] << 16)
		| ((uint32_t)out[3] << 24);
}

void
venus_bridge_pci_write(struct venus_bridge_ctx *ctx, uint32_t offset,
	uint32_t val, size_t len)
{
	if (ctx == NULL || !ctx->initialized || offset >= 256U || len == 0 || len > 4)
		return;
	uint32_t addr = 0x80000000U | (VENUS_PCI_SLOT << 11) | (offset & 0xFCU);
	uint8_t addr_bytes[4] = {
		(uint8_t)(addr & 0xFFU),
		(uint8_t)((addr >> 8) & 0xFFU),
		(uint8_t)((addr >> 16) & 0xFFU),
		(uint8_t)((addr >> 24) & 0xFFU),
	};
	uint8_t val_bytes[4] = {
		(uint8_t)(val & 0xFFU),
		(uint8_t)((val >> 8) & 0xFFU),
		(uint8_t)((val >> 16) & 0xFFU),
		(uint8_t)((val >> 24) & 0xFFU),
	};
	pci_bus_io_write(&ctx->bus, 0xCF8U, 4, addr_bytes);
	pci_bus_io_write(&ctx->bus, (uint16_t)(0xCFCU + (offset & 3U)), len, val_bytes);
}

struct venus_kdl_fb_info {
	uint32_t seq;
	uint32_t valid;
	uint32_t bar_index;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t depth;
	uint64_t bar_offset;
};

bool
venus_bridge_read_kdl_scanout(const struct venus_bridge_ctx *ctx,
	uint32_t last_seq, struct venus_kdl_fb_info *out)
{
	if (ctx == NULL || !ctx->initialized || ctx->dev.shm_hva == NULL || out == NULL)
		return false;
	const struct venus_shm_header *khdr =
		(const struct venus_shm_header *)ctx->dev.shm_hva;
	uint32_t kseq = venus_atomic_load_acq(&khdr->kdl_scanout.seq);
	if (kseq == last_seq || (kseq & 1U) != 0)
		return false;
	struct venus_kdl_scanout_snapshot ksnap;
	uint32_t read_seq = 0;
	if (!venus_kdl_scanout_read(&khdr->kdl_scanout, &ksnap, &read_seq))
		return false;
	out->seq = read_seq;
	out->valid = ksnap.valid;
	out->bar_index = ksnap.bar_index;
	out->bar_offset = ksnap.bar_offset;
	out->width = ksnap.width;
	out->height = ksnap.height;
	out->stride = ksnap.stride;
	out->depth = ksnap.depth;
	return true;
}

bool
venus_bridge_dma_uncertain(const struct venus_bridge_ctx *ctx)
{
	if (ctx == NULL || !ctx->initialized)
		return false;
	struct venus_pci_dev *dev = (struct venus_pci_dev *)&ctx->dev;
	pthread_mutex_lock(&dev->lock);
	bool uncertain = dev->dma_uncertain;
	pthread_mutex_unlock(&dev->lock);
	return uncertain;
}

void
venus_bridge_destroy(struct venus_bridge_ctx *ctx)
{
	if (ctx == NULL)
		return;
	if (ctx->initialized) {
		venus_pci_dev_destroy(&ctx->dev);
		pci_bus_destroy(&ctx->bus);
		ctx->initialized = false;
	}
	free(ctx);
}
