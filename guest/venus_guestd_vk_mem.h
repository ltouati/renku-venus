/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Pure Vulkan memory type selection helpers for venus_guestd.
 * Kept standalone so host unit tests can verify discrete-GPU (ReBAR BAR1 vs
 * GART system RAM) and integrated-GPU memory selection directly under ASan/UBSan.
 */

#ifndef _VENUS_GUESTD_VK_MEM_H_
#define _VENUS_GUESTD_VK_MEM_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VENUS_VK_MEM_DEVICE_LOCAL	0x00000001U
#define VENUS_VK_MEM_HOST_VISIBLE	0x00000002U
#define VENUS_VK_MEM_HOST_COHERENT	0x00000004U
#define VENUS_VK_MEM_HOST_CACHED	0x00000008U

struct venus_vk_mem_type {
	uint32_t propertyFlags;
	uint32_t heapIndex;
};

struct venus_vk_mem_heap {
	uint64_t size;
	uint32_t flags;
};

struct venus_vk_mem_props {
	uint32_t memoryTypeCount;
	struct venus_vk_mem_type memoryTypes[32];
	uint32_t memoryHeapCount;
	struct venus_vk_mem_heap memoryHeaps[16];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct venus_vk_mem_type) == 8,
	"venus_vk_mem_type must match VkMemoryType");
_Static_assert(sizeof(struct venus_vk_mem_heap) == 16,
	"venus_vk_mem_heap must match VkMemoryHeap");
_Static_assert(sizeof(struct venus_vk_mem_props) == 520,
	"venus_vk_mem_props must match VkPhysicalDeviceMemoryProperties");
#endif

static inline uint32_t
venus_vk_find_memory_type_ex(const struct venus_vk_mem_props *props,
	uint32_t type_filter, uint32_t required, uint32_t forbidden)
{
	if (props == NULL)
		return UINT32_MAX;
	uint32_t count = props->memoryTypeCount;
	if (count > 32U)
		count = 32U;
	for (uint32_t i = 0; i < count; i++) {
		if ((type_filter & (1U << i)) == 0U)
			continue;
		uint32_t flags = props->memoryTypes[i].propertyFlags;
		if ((flags & required) == required && (flags & forbidden) == 0U)
			return i;
	}
	return UINT32_MAX;
}

/*
 * Select the best CPU-accessible Vulkan memory type for host-written /
 * host-read staging, underlay SSBO, and SHM-fallback upload buffers.
 *
 * On discrete GPUs with Resizable BAR (e.g. NVIDIA NVK 8 GiB BAR1), memory
 * type 0 is typically DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT (BAR1 VRAM).
 * Under nested virtualization (QEMU vfio-pci UC- BAR1), CPU writes into BAR1
 * drop to ~40-160 MB/s instead of WB system RAM (~40 GB/s).
 *
 * Priority order:
 *   1. HOST_VISIBLE | HOST_COHERENT | HOST_CACHED without DEVICE_LOCAL (dGPU GART WB)
 *   2. HOST_VISIBLE | HOST_COHERENT | HOST_CACHED (iGPU unified WB RAM)
 *   3. HOST_VISIBLE | HOST_COHERENT without DEVICE_LOCAL (dGPU GART WC, avoids BAR1)
 *   4. HOST_VISIBLE | HOST_COHERENT (last-resort fallback)
 */
static inline uint32_t
venus_vk_find_host_staging_memory_type(const struct venus_vk_mem_props *props,
	uint32_t type_filter)
{
	const uint32_t vis_coh = VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	const uint32_t vis_coh_cached = vis_coh | VENUS_VK_MEM_HOST_CACHED;

	uint32_t mt = venus_vk_find_memory_type_ex(props, type_filter,
		vis_coh_cached, VENUS_VK_MEM_DEVICE_LOCAL);
	if (mt != UINT32_MAX)
		return mt;

	mt = venus_vk_find_memory_type_ex(props, type_filter, vis_coh_cached, 0U);
	if (mt != UINT32_MAX)
		return mt;

	mt = venus_vk_find_memory_type_ex(props, type_filter,
		vis_coh, VENUS_VK_MEM_DEVICE_LOCAL);
	if (mt != UINT32_MAX)
		return mt;

	return venus_vk_find_memory_type_ex(props, type_filter, vis_coh, 0U);
}

/*
 * On discrete GPUs with ReBAR (e.g. NVIDIA NVK: [0: DEV_LOCAL, 1: DEV_LOCAL|
 * HOST_VISIBLE|HOST_COHERENT BAR1, 2: HOST_VISIBLE|HOST_COHERENT|HOST_CACHED
 * GART]), strip HOST_VISIBLE|HOST_COHERENT|HOST_CACHED from BAR1 memory types
 * when BOTH a pure DEVICE_LOCAL type AND a non-DEVICE_LOCAL HOST_VISIBLE|
 * HOST_COHERENT (GART) type exist.
 *
 * This keeps all GPU-only textures/FBOs in VRAM (type 0) while ensuring
 * Venus/Zink 3D clients allocate CPU-mapped buffers in WB GART RAM instead of
 * UC- BAR1 VRAM (which drops to ~40 MB/s under nested QEMU vfio-pci).
 * Integrated GPUs (no non-DEVICE_LOCAL host-visible type) are untouched.
 *
 * Returns the number of BAR1 memory types masked.
 */
static inline uint32_t
venus_vk_mask_dgpu_bar1_host_visible(struct venus_vk_mem_props *props)
{
	if (props == NULL)
		return 0U;
	uint32_t count = props->memoryTypeCount;
	if (count > 32U)
		count = 32U;

	const uint32_t vis_coh = VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	uint32_t has_pure_dev_local = 0U;
	uint32_t has_sysmem_host_vis = 0U;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t f = props->memoryTypes[i].propertyFlags;
		if ((f & VENUS_VK_MEM_DEVICE_LOCAL) != 0U &&
		    (f & VENUS_VK_MEM_HOST_VISIBLE) == 0U)
			has_pure_dev_local = 1U;
		if ((f & VENUS_VK_MEM_DEVICE_LOCAL) == 0U &&
		    (f & vis_coh) == vis_coh)
			has_sysmem_host_vis = 1U;
	}

	if (!has_pure_dev_local || !has_sysmem_host_vis)
		return 0U;

	uint32_t masked = 0U;
	const uint32_t host_bits = VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT | VENUS_VK_MEM_HOST_CACHED;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t f = props->memoryTypes[i].propertyFlags;
		if ((f & VENUS_VK_MEM_DEVICE_LOCAL) != 0U &&
		    (f & VENUS_VK_MEM_HOST_VISIBLE) != 0U) {
			props->memoryTypes[i].propertyFlags = f & ~host_bits;
			masked++;
		}
	}
	return masked;
}

#ifdef __cplusplus
}
#endif

#endif /* _VENUS_GUESTD_VK_MEM_H_ */
