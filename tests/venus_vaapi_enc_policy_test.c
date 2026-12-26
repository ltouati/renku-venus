/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Unit tests for VA-API hardware encoder rate-control/VBV policy (Haswell i965
 * MFC overflow mitigation & bounded surface pool) and KMS DMA-BUF import
 * surface lifecycle across repeated frames and modesets.
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <graphics/venus/venus_protocol.h>
#include "../guest/venus_vaapi_policy.h"

#define MOCK_INVALID_SURFACE	0xFFFFFFFFU

struct mock_surface_tracker {
	uint32_t next_id;
	uint32_t active_count;
	uint32_t total_created;
	uint32_t total_destroyed;
	uint32_t max_active;
};

static uint32_t
mock_create_surface(struct mock_surface_tracker *t)
{
	if (++t->next_id == 0 || t->next_id == MOCK_INVALID_SURFACE)
		t->next_id = 1U;
	t->active_count++;
	t->total_created++;
	if (t->active_count > t->max_active)
		t->max_active = t->active_count;
	return t->next_id;
}

static void
mock_destroy_surface(void *user, uint32_t surf_id)
{
	struct mock_surface_tracker *t = (struct mock_surface_tracker *)user;
	assert(surf_id != MOCK_INVALID_SURFACE);
	assert(t->active_count > 0);
	t->active_count--;
	t->total_destroyed++;
}

static bool
mock_import_frame(struct venus_vaapi_dmabuf_import_slot slots[VENUS_VAAPI_ENC_IMPORT_SLOTS],
	struct mock_surface_tracker *t,
	uint32_t slot_idx, uint32_t gen,
	uint32_t w, uint32_t h, uint32_t fourcc, uint64_t mod,
	bool has_new_fd, uint32_t *out_surf)
{
	assert(slot_idx < VENUS_VAAPI_ENC_IMPORT_SLOTS);
	venus_vaapi_dmabuf_cache_invalidate_stale(slots, MOCK_INVALID_SURFACE,
		slot_idx, w, h, fourcc, mod, gen, has_new_fd, mock_destroy_surface, t);

	struct venus_vaapi_dmabuf_import_slot *imp = &slots[slot_idx];
	if (!has_new_fd) {
		if (imp->valid && imp->surface_id != MOCK_INVALID_SURFACE &&
		    imp->generation == gen && imp->width == w && imp->height == h) {
			*out_surf = imp->surface_id;
			return true;
		}
		return false;
	}

	if (imp->valid && imp->surface_id != MOCK_INVALID_SURFACE) {
		mock_destroy_surface(t, imp->surface_id);
		imp->surface_id = MOCK_INVALID_SURFACE;
		imp->valid = false;
	}

	uint32_t surf = mock_create_surface(t);
	imp->surface_id = surf;
	imp->generation = gen;
	imp->width = w;
	imp->height = h;
	imp->drm_fourcc = fourcc;
	imp->drm_modifier = mod;
	imp->valid = true;
	*out_surf = surf;
	return true;
}

static void
test_i965_rc_policy(void)
{
	struct venus_vaapi_enc_rc_params rc;
	memset(&rc, 0, sizeof(rc));

	/* Haswell i965 with LOW_LATENCY + 2880x1800 -> 1728x1072 downscale */
	venus_vaapi_compute_enc_rc_params(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		4000U, VENUS_VIDEO_ENC_FLAG_LOW_LATENCY,
		2880U, 1800U, 1728U, 1072U, &rc);

	assert(rc.is_i965);
	/* Must use VBR (not CBR) on i965 to avoid gen7.5 MFC "Unrepairable overflow!" */
	assert(rc.use_vbr);
	assert(rc.use_fast_vpp_scale);
	assert(rc.hw_frames_pool_size <= 4U && rc.hw_frames_pool_size >= 2U);
	assert(rc.bit_rate == 4000000LL);
	assert(rc.rc_max_rate >= rc.bit_rate * 2LL);
	assert(rc.rc_buffer_size >= (int32_t)(rc.bit_rate * 2LL));
	assert(rc.rc_initial_buffer_occupancy > 0 &&
		rc.rc_initial_buffer_occupancy <= rc.rc_buffer_size);
	assert(rc.qmin >= 16 && rc.qmin <= 24);
	assert(rc.qmax >= 40 && rc.qmax <= 51);

	/* Low bitrate floor on i965: VBV buffer must still be >= 256 KiB (2 Mbit) */
	venus_vaapi_compute_enc_rc_params(
		"Intel i965 driver for Intel(R) Haswell Desktop",
		500U, VENUS_VIDEO_ENC_FLAG_LOW_LATENCY,
		1920U, 1080U, 1280U, 720U, &rc);
	assert(rc.is_i965);
	assert(rc.rc_buffer_size >= 2 * 1024 * 1024);

	/* Modern Intel iHD driver with LOW_LATENCY keeps CBR */
	venus_vaapi_compute_enc_rc_params(
		"Intel iHD driver for Intel(R) Gen Graphics - 24.1.0",
		8000U, VENUS_VIDEO_ENC_FLAG_LOW_LATENCY,
		2880U, 1800U, 1920U, 1080U, &rc);
	assert(!rc.is_i965);
	assert(!rc.use_vbr);
	assert(rc.hw_frames_pool_size <= 4U && rc.hw_frames_pool_size >= 2U);
	assert(rc.rc_max_rate == rc.bit_rate);
	assert(rc.rc_buffer_size >= (int32_t)rc.bit_rate);

	/* Modern driver without LOW_LATENCY uses VBR + HQ scaling when downscaling */
	venus_vaapi_compute_enc_rc_params(
		"Mesa Gallium driver 24.0.0 for AMD Radeon",
		8000U, 0U,
		2880U, 1800U, 1920U, 1080U, &rc);
	assert(!rc.is_i965);
	assert(rc.use_vbr);
	assert(!rc.use_fast_vpp_scale);
}

static void
test_dmabuf_import_lifecycle_and_modesets(void)
{
	struct venus_vaapi_dmabuf_import_slot slots[VENUS_VAAPI_ENC_IMPORT_SLOTS];
	struct mock_surface_tracker t;
	memset(slots, 0, sizeof(slots));
	memset(&t, 0, sizeof(t));
	for (uint32_t i = 0; i < VENUS_VAAPI_ENC_IMPORT_SLOTS; i++)
		slots[i].surface_id = MOCK_INVALID_SURFACE;

	const uint32_t XRGB8 = 0x34325258U;
	const uint32_t XRGB10 = 0x30335258U;

	/* 1. Initial 2880x1800 triple-buffered KMS scanout (generations 1, 2, 3) */
	uint32_t sent_gen[3] = { 0, 0, 0 };
	for (int frame = 0; frame < 300; frame++) {
		uint32_t slot = (uint32_t)(frame % 3);
		uint32_t gen = slot + 1U;
		bool need_fd = (sent_gen[slot] != gen);
		uint32_t surf = MOCK_INVALID_SURFACE;
		assert(mock_import_frame(slots, &t, slot, gen,
			2880U, 1800U, XRGB8, 0ULL, need_fd, &surf));
		assert(surf != MOCK_INVALID_SURFACE);
		sent_gen[slot] = gen;
		assert(t.active_count <= 3U);
	}
	assert(t.total_created == 3U);
	assert(t.active_count == 3U);

	/* 2. Modeset 2880x1800 -> 2048x1280 (generations 4, 5, 6):
	 * First frame of new mode must immediately destroy ALL 3 old 2880x1800 surfaces! */
	uint32_t surf = MOCK_INVALID_SURFACE;
	assert(mock_import_frame(slots, &t, 0U, 4U,
		2048U, 1280U, XRGB8, 0ULL, true, &surf));
	assert(t.active_count == 1U);
	assert(t.total_destroyed == 3U);

	for (int frame = 1; frame < 300; frame++) {
		uint32_t slot = (uint32_t)(frame % 3);
		uint32_t gen = 4U + slot;
		bool need_fd = (slot > 0 && frame < 3);
		assert(mock_import_frame(slots, &t, slot, gen,
			2048U, 1280U, XRGB8, 0ULL, need_fd, &surf));
		assert(t.active_count <= 3U);
	}
	assert(t.active_count == 3U);
	assert(t.max_active == 3U);

	/* 3. Same-resolution modeset (2048x1280 8-bit -> 10-bit, generations 7, 8, 9):
	 * Must immediately destroy all 3 old 8-bit surfaces! */
	assert(mock_import_frame(slots, &t, 0U, 7U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(t.active_count == 1U);

	/* Populate slots 1 & 2 for 10-bit */
	assert(mock_import_frame(slots, &t, 1U, 8U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(mock_import_frame(slots, &t, 2U, 9U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(t.active_count == 3U);

	/* 4. Same-resolution, same-format modeset (e.g. DPMS off/on) where slot 0
	 * gets a new generation (7 -> 10): must immediately purge all 3 old slots! */
	assert(mock_import_frame(slots, &t, 0U, 10U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(t.active_count == 1U);

	/* 5. Out-of-order slot arrival within the same modeset batch (slot 2 gen=12
	 * before slot 1 gen=11): must NOT falsely evict slot 2! */
	assert(mock_import_frame(slots, &t, 2U, 12U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(t.active_count == 2U);
	assert(mock_import_frame(slots, &t, 1U, 11U,
		2048U, 1280U, XRGB10, 0ULL, true, &surf));
	assert(t.active_count == 3U);
	/* Cached lookup of slot 2 (gen=12) without new fd must still succeed! */
	assert(mock_import_frame(slots, &t, 2U, 12U,
		2048U, 1280U, XRGB10, 0ULL, false, &surf));
	assert(t.active_count == 3U);

	/* 6. Session teardown: zero leaked surfaces */
	venus_vaapi_dmabuf_cache_clear(slots, MOCK_INVALID_SURFACE,
		mock_destroy_surface, &t);
	assert(t.active_count == 0U);
	assert(t.total_created == t.total_destroyed);
}

static void
test_dmabuf_import_mode_selection(void)
{
	const uint32_t prime1 = VENUS_VAAPI_MEM_TYPE_DRM_PRIME;
	const uint32_t prime2 = VENUS_VAAPI_MEM_TYPE_DRM_PRIME_2;
	const uint32_t va_native = 0x00000001U;

	/* Intel Haswell i965_drv_video.so silently ignores DRM_PRIME_2 and
	 * allocates a blank zeroed native BO (all-black frames). It MUST select
	 * DRM_PRIME v1 for linear zero-offset scanout buffers and NEVER DRM_PRIME_2. */
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		va_native | prime1, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_1);
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		0U, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_1);
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		va_native | prime1 | prime2, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_1);

	/* Non-zero offset or non-linear modifier cannot be represented cleanly
	 * via DRM_PRIME v1 on i965; must reject rather than fall back to DRM_PRIME_2. */
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		va_native | prime1, 4096U, 0ULL) == VENUS_VAAPI_IMPORT_NONE);
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
		va_native | prime1, 0U, 0x0100000000000001ULL) == VENUS_VAAPI_IMPORT_NONE);

	/* Modern Intel iHD / Mesa Gallium advertising DRM_PRIME_2 use DRM_PRIME_2
	 * for both linear and modified/offset DMA-BUFs. */
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel iHD driver for Intel(R) Gen Graphics - 24.1.0",
		va_native | prime1 | prime2, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_2);
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Mesa Gallium driver 24.0.0 for AMD Radeon",
		va_native | prime1 | prime2, 4096U, 0x0200000000000001ULL)
		== VENUS_VAAPI_IMPORT_DRM_PRIME_2);

	/* Any other driver advertising DRM_PRIME without DRM_PRIME_2 selects v1
	 * for linear zero-offset buffers, and rejects non-zero offset/modifier. */
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Legacy VA-API Driver 1.0",
		va_native | prime1, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_1);
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Legacy VA-API Driver 1.0",
		va_native | prime1, 64U, 0ULL) == VENUS_VAAPI_IMPORT_NONE);

	/* Unknown/unqueried mem_types on non-i965 driver defaults to DRM_PRIME_2. */
	assert(venus_vaapi_select_dmabuf_import_mode(
		"Intel iHD driver for Intel(R) Gen Graphics - 24.1.0",
		0U, 0U, 0ULL) == VENUS_VAAPI_IMPORT_DRM_PRIME_2);

	/* Regression model of upstream i965_CreateSurfaces2(): passing DRM_PRIME_2
	 * silently allocates an all-zero native surface, whereas DRM_PRIME v1
	 * binds the real DMA-BUF pixels (non-black). */
	uint8_t dmabuf_pixels[64];
	memset(dmabuf_pixels, 0x7CU, sizeof(dmabuf_pixels));
	uint8_t imported_pixels[64];
	memset(imported_pixels, 0, sizeof(imported_pixels));

	enum venus_vaapi_dmabuf_import_mode haswell_mode =
		venus_vaapi_select_dmabuf_import_mode(
			"Intel i965 driver for Intel(R) Haswell Mobile - 2.4.1",
			va_native | prime1, 0U, 0ULL);
	if (haswell_mode == VENUS_VAAPI_IMPORT_DRM_PRIME_1)
		memcpy(imported_pixels, dmabuf_pixels, sizeof(imported_pixels));
	/* If DRM_PRIME_2 had been selected, imported_pixels would stay all-zero. */
	uint32_t sum = 0U;
	for (size_t i = 0; i < sizeof(imported_pixels); i++)
		sum += imported_pixels[i];
	assert(sum == 0x7CU * sizeof(imported_pixels));
}

int
main(void)
{
	test_i965_rc_policy();
	test_dmabuf_import_lifecycle_and_modesets();
	test_dmabuf_import_mode_selection();
	printf("PASS: VA-API encoder policy and DMA-BUF surface lifecycle tests passed\n");
	return 0;
}
