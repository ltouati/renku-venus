/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Host unit test for venus_guestd Vulkan host-staging memory type selection
 * (preferring GART HOST_CACHED system RAM over BAR1 DEVICE_LOCAL VRAM on
 * discrete GPUs such as NVIDIA NVK with ReBAR).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../guest/venus_guestd_vk_mem.h"

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
	} \
} while (0)

static void
test_nvk_dgpu_rebar(void)
{
	/*
	 * Discrete NVIDIA GPU with 8 GiB ReBAR (NVK):
	 *   type 0: DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT (BAR1 VRAM)
	 *   type 1: DEVICE_LOCAL (VRAM)
	 *   type 2: HOST_VISIBLE | HOST_COHERENT (GART WC)
	 *   type 3: HOST_VISIBLE | HOST_COHERENT | HOST_CACHED (GART WB)
	 */
	struct venus_vk_mem_props props;
	memset(&props, 0, sizeof(props));
	props.memoryTypeCount = 4;
	props.memoryTypes[0].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	props.memoryTypes[0].heapIndex = 0;
	props.memoryTypes[1].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL;
	props.memoryTypes[1].heapIndex = 0;
	props.memoryTypes[2].propertyFlags = VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT;
	props.memoryTypes[2].heapIndex = 1;
	props.memoryTypes[3].propertyFlags = VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT | VENUS_VK_MEM_HOST_CACHED;
	props.memoryTypes[3].heapIndex = 1;

	uint32_t mt = venus_vk_find_host_staging_memory_type(&props, 0xFU);
	CHECK(mt == 3U, "NVK ReBAR must select GART HOST_CACHED (type 3), not BAR1 (type 0)");

	/* If type 3 is masked out by type_filter, must still avoid BAR1 (pick GART WC type 2) */
	mt = venus_vk_find_host_staging_memory_type(&props, 0x7U);
	CHECK(mt == 2U, "NVK without HOST_CACHED must select non-DEVICE_LOCAL GART (type 2) over BAR1");

	/* Only BAR1 allowed -> falls back to type 0 */
	mt = venus_vk_find_host_staging_memory_type(&props, 0x1U);
	CHECK(mt == 0U, "BAR1-only filter falls back to type 0");

	/* Only pure DEVICE_LOCAL allowed -> UINT32_MAX */
	mt = venus_vk_find_host_staging_memory_type(&props, 0x2U);
	CHECK(mt == UINT32_MAX, "non-host-visible filter returns UINT32_MAX");
}

static void
test_dgpu_bar1_cached_still_prefers_gart(void)
{
	struct venus_vk_mem_props props;
	memset(&props, 0, sizeof(props));
	props.memoryTypeCount = 2;
	props.memoryTypes[0].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT
		| VENUS_VK_MEM_HOST_CACHED;
	props.memoryTypes[1].propertyFlags = VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT | VENUS_VK_MEM_HOST_CACHED;

	uint32_t mt = venus_vk_find_host_staging_memory_type(&props, 0x3U);
	CHECK(mt == 1U, "prefers non-DEVICE_LOCAL HOST_CACHED over DEVICE_LOCAL HOST_CACHED");
}

static void
test_igpu_unified_ram(void)
{
	/*
	 * Integrated GPU (Intel ANV / AMD APU): all types are DEVICE_LOCAL.
	 *   type 0: DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT (WC)
	 *   type 1: DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT | HOST_CACHED (WB)
	 */
	struct venus_vk_mem_props props;
	memset(&props, 0, sizeof(props));
	props.memoryTypeCount = 2;
	props.memoryTypes[0].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	props.memoryTypes[1].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT
		| VENUS_VK_MEM_HOST_CACHED;

	uint32_t mt = venus_vk_find_host_staging_memory_type(&props, 0x3U);
	CHECK(mt == 1U, "iGPU unified RAM selects DEVICE_LOCAL HOST_CACHED (type 1)");
}

static void
test_edge_cases(void)
{
	struct venus_vk_mem_props empty;
	memset(&empty, 0, sizeof(empty));
	CHECK(venus_vk_find_host_staging_memory_type(NULL, 0xFFFFFFFFU) == UINT32_MAX,
		"NULL props returns UINT32_MAX");
	CHECK(venus_vk_find_host_staging_memory_type(&empty, 0xFFFFFFFFU) == UINT32_MAX,
		"empty props returns UINT32_MAX");
}

static void
test_mask_dgpu_bar1_host_visible(void)
{
	/* NVK RTX 3050: [0: 0x1 DEV_LOCAL, 1: 0x7 BAR1, 2: 0xe GART WB] */
	struct venus_vk_mem_props nvk;
	memset(&nvk, 0, sizeof(nvk));
	nvk.memoryTypeCount = 3;
	nvk.memoryTypes[0].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL;
	nvk.memoryTypes[1].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	nvk.memoryTypes[2].propertyFlags = VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT | VENUS_VK_MEM_HOST_CACHED;

	CHECK(venus_vk_mask_dgpu_bar1_host_visible(&nvk) == 1U,
		"NVK masks 1 BAR1 HOST_VISIBLE type");
	CHECK(nvk.memoryTypes[0].propertyFlags == VENUS_VK_MEM_DEVICE_LOCAL,
		"NVK type 0 remains DEVICE_LOCAL");
	CHECK(nvk.memoryTypes[1].propertyFlags == VENUS_VK_MEM_DEVICE_LOCAL,
		"NVK type 1 (BAR1) has HOST_VISIBLE|HOST_COHERENT stripped");
	CHECK(nvk.memoryTypes[2].propertyFlags == (VENUS_VK_MEM_HOST_VISIBLE
		| VENUS_VK_MEM_HOST_COHERENT | VENUS_VK_MEM_HOST_CACHED),
		"NVK type 2 (GART WB) remains intact");

	/* Intel iGPU: all types are DEVICE_LOCAL -> must NOT be modified */
	struct venus_vk_mem_props igpu;
	memset(&igpu, 0, sizeof(igpu));
	igpu.memoryTypeCount = 2;
	igpu.memoryTypes[0].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT;
	igpu.memoryTypes[1].propertyFlags = VENUS_VK_MEM_DEVICE_LOCAL
		| VENUS_VK_MEM_HOST_VISIBLE | VENUS_VK_MEM_HOST_COHERENT
		| VENUS_VK_MEM_HOST_CACHED;

	CHECK(venus_vk_mask_dgpu_bar1_host_visible(&igpu) == 0U,
		"iGPU unified RAM must not be masked");
	CHECK((igpu.memoryTypes[0].propertyFlags & VENUS_VK_MEM_HOST_VISIBLE) != 0U,
		"iGPU type 0 stays HOST_VISIBLE");
	CHECK((igpu.memoryTypes[1].propertyFlags & VENUS_VK_MEM_HOST_VISIBLE) != 0U,
		"iGPU type 1 stays HOST_VISIBLE");

	CHECK(venus_vk_mask_dgpu_bar1_host_visible(NULL) == 0U,
		"NULL props returns 0");
}

int
main(void)
{
	test_nvk_dgpu_rebar();
	test_dgpu_bar1_cached_still_prefers_gart();
	test_igpu_unified_ram();
	test_edge_cases();
	test_mask_dgpu_bar1_host_visible();

	printf("venus_guestd_vk_mem_test: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
