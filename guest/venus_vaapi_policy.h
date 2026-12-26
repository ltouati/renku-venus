/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Pure, dependency-free VA-API encoder policy and KMS DMA-BUF import cache
 * helpers shared between libvenus_vaapi.so (guest/venus_vaapi_helper.c) and
 * host-side ASan/UBSan unit tests.
 */

#ifndef _RENKU_VENUS_VAAPI_POLICY_H_
#define _RENKU_VENUS_VAAPI_POLICY_H_

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <graphics/venus/venus_protocol.h>

#define VENUS_VAAPI_ENC_IMPORT_SLOTS	4U
/* With max_b_frames=0, async_depth=1, and synchronous send+receive per frame,
 * 3 NV12 surfaces in hw_frames_ctx provide 1 active + 1 queued + 1 spare while
 * cutting pinned shmem usage by >60% on iGPU microVMs compared to 8 surfaces. */
#define VENUS_VAAPI_ENC_POOL_SIZE	3U

/* Matches VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME / _2 from <va/va_drmcommon.h>. */
#define VENUS_VAAPI_MEM_TYPE_DRM_PRIME		0x20000000U
#define VENUS_VAAPI_MEM_TYPE_DRM_PRIME_2	0x40000000U

enum venus_vaapi_dmabuf_import_mode {
	VENUS_VAAPI_IMPORT_NONE		= 0,
	VENUS_VAAPI_IMPORT_DRM_PRIME_2	= 1,
	VENUS_VAAPI_IMPORT_DRM_PRIME_1	= 2,
};

struct venus_vaapi_enc_rc_params {
	bool is_i965;
	bool use_vbr;            /* true => "VBR", false => "CBR" */
	bool use_fast_vpp_scale; /* true => VA_FILTER_SCALING_FAST */
	uint32_t hw_frames_pool_size;
	int64_t bit_rate;
	int64_t rc_max_rate;
	int32_t rc_buffer_size;
	int32_t rc_initial_buffer_occupancy;
	int32_t qmin;
	int32_t qmax;
};

static inline bool
venus_vaapi_is_i965_driver(const char *driver_name)
{
	return (driver_name != NULL && strstr(driver_name, "i965") != NULL);
}

static inline enum venus_vaapi_dmabuf_import_mode
venus_vaapi_select_dmabuf_import_mode(const char *driver_name,
	uint32_t vpp_mem_types, uint32_t offset, uint64_t drm_modifier)
{
	/* Intel gen7.5/legacy i965_drv_video.so (intel-vaapi-driver) does not
	 * recognize VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2 in
	 * i965_CreateSurfaces2(): it silently leaves memory_type as
	 * I965_SURFACE_MEM_NATIVE, allocates a blank zeroed BO, ignores the
	 * DMA-BUF fd, and returns VA_STATUS_SUCCESS (producing all-black frames).
	 * Always use DRM_PRIME v1 (VASurfaceAttribExternalBuffers) on i965 and
	 * on any driver advertising DRM_PRIME without DRM_PRIME_2. */
	if (venus_vaapi_is_i965_driver(driver_name)) {
		return (offset == 0U && drm_modifier == 0ULL)
			? VENUS_VAAPI_IMPORT_DRM_PRIME_1
			: VENUS_VAAPI_IMPORT_NONE;
	}

	if (vpp_mem_types != 0U) {
		if ((vpp_mem_types & VENUS_VAAPI_MEM_TYPE_DRM_PRIME_2) != 0U)
			return VENUS_VAAPI_IMPORT_DRM_PRIME_2;
		if ((vpp_mem_types & VENUS_VAAPI_MEM_TYPE_DRM_PRIME) != 0U) {
			return (offset == 0U && drm_modifier == 0ULL)
				? VENUS_VAAPI_IMPORT_DRM_PRIME_1
				: VENUS_VAAPI_IMPORT_NONE;
		}
	}

	return VENUS_VAAPI_IMPORT_DRM_PRIME_2;
}

static inline void
venus_vaapi_compute_enc_rc_params(const char *driver_name,
	uint32_t bitrate_kbps, uint32_t flags,
	uint32_t src_w, uint32_t src_h, uint32_t enc_w, uint32_t enc_h,
	struct venus_vaapi_enc_rc_params *out)
{
	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));
	if (bitrate_kbps == 0)
		bitrate_kbps = 4000U;

	bool is_i965 = venus_vaapi_is_i965_driver(driver_name);
	bool low_latency = (flags & VENUS_VIDEO_ENC_FLAG_LOW_LATENCY) != 0;
	int64_t bit_rate = (int64_t)bitrate_kbps * 1000LL;

	out->is_i965 = is_i965;
	out->hw_frames_pool_size = VENUS_VAAPI_ENC_POOL_SIZE;
	out->bit_rate = bit_rate;
	out->use_fast_vpp_scale = is_i965 || low_latency ||
		(src_w == enc_w && src_h == enc_h);

	if (is_i965) {
		/* Intel gen7.5 (Haswell) i965_drv_video.so MFC rate control hits
		 * "Unrepairable overflow!" on crisp high-detail desktop IDRs under
		 * tight CBR/VBV constraints. Use VBR with 2x peak headroom, a >=2s
		 * (>=2 Mbit) HRD VBV buffer, and bounded QP [18, 46]. */
		out->use_vbr = true;
		int64_t max_rate = bit_rate * 2LL;
		if (max_rate > 500000000LL)
			max_rate = 500000000LL;
		out->rc_max_rate = max_rate;

		int64_t vbv_buf = bit_rate * 2LL;
		if (vbv_buf < 2LL * 1024LL * 1024LL)
			vbv_buf = 2LL * 1024LL * 1024LL;
		if (vbv_buf > INT32_MAX)
			vbv_buf = INT32_MAX;
		out->rc_buffer_size = (int32_t)vbv_buf;
		out->rc_initial_buffer_occupancy = (int32_t)((vbv_buf * 3LL) / 4LL);
		out->qmin = 18;
		out->qmax = 46;
	} else {
		out->use_vbr = !low_latency;
		int64_t max_rate = out->use_vbr ? ((bit_rate * 3LL) / 2LL) : bit_rate;
		if (max_rate > 500000000LL)
			max_rate = 500000000LL;
		out->rc_max_rate = max_rate;

		int64_t vbv_buf = bit_rate;
		if (vbv_buf < 65536LL)
			vbv_buf = 65536LL;
		if (vbv_buf > INT32_MAX)
			vbv_buf = INT32_MAX;
		out->rc_buffer_size = (int32_t)vbv_buf;
		out->rc_initial_buffer_occupancy = (int32_t)((vbv_buf * 3LL) / 4LL);
		out->qmin = 0;
		out->qmax = 0;
	}
}

struct venus_vaapi_dmabuf_import_slot {
	uint32_t surface_id;
	uint32_t generation;
	uint32_t width;
	uint32_t height;
	uint32_t drm_fourcc;
	uint64_t drm_modifier;
	bool valid;
};

typedef void (*venus_vaapi_destroy_surface_fn)(void *user, uint32_t surface_id);

static inline void
venus_vaapi_dmabuf_cache_clear(
	struct venus_vaapi_dmabuf_import_slot slots[VENUS_VAAPI_ENC_IMPORT_SLOTS],
	uint32_t invalid_surface_id,
	venus_vaapi_destroy_surface_fn destroy_cb,
	void *user)
{
	for (uint32_t i = 0; i < VENUS_VAAPI_ENC_IMPORT_SLOTS; i++) {
		if (slots[i].valid && slots[i].surface_id != invalid_surface_id &&
		    destroy_cb != NULL) {
			destroy_cb(user, slots[i].surface_id);
		}
		memset(&slots[i], 0, sizeof(slots[i]));
		slots[i].surface_id = invalid_surface_id;
	}
}

static inline void
venus_vaapi_dmabuf_cache_invalidate_stale(
	struct venus_vaapi_dmabuf_import_slot slots[VENUS_VAAPI_ENC_IMPORT_SLOTS],
	uint32_t invalid_surface_id,
	uint32_t slot_idx,
	uint32_t width, uint32_t height,
	uint32_t drm_fourcc, uint64_t drm_modifier,
	uint32_t generation, bool has_new_fd,
	venus_vaapi_destroy_surface_fn destroy_cb,
	void *user)
{
	/* If the incoming slot already holds a different generation, a modeset
	 * replaced the entire scanout ring; clear all sibling slots immediately. */
	if (has_new_fd && slot_idx < VENUS_VAAPI_ENC_IMPORT_SLOTS &&
	    slots[slot_idx].valid && slots[slot_idx].generation != generation) {
		venus_vaapi_dmabuf_cache_clear(slots, invalid_surface_id,
			destroy_cb, user);
		return;
	}

	for (uint32_t i = 0; i < VENUS_VAAPI_ENC_IMPORT_SLOTS; i++) {
		if (!slots[i].valid)
			continue;
		bool dim_changed = (slots[i].width != width || slots[i].height != height);
		bool fmt_changed = (slots[i].drm_fourcc != drm_fourcc ||
			slots[i].drm_modifier != drm_modifier);
		bool gen_jumped = false;
		if (has_new_fd && generation != 0 && slots[i].generation != 0) {
			uint32_t fwd = generation - slots[i].generation;
			uint32_t rev = slots[i].generation - generation;
			uint32_t dist = (fwd < rev) ? fwd : rev;
			gen_jumped = (dist >= VENUS_VAAPI_ENC_IMPORT_SLOTS);
		}
		if (dim_changed || fmt_changed || gen_jumped) {
			venus_vaapi_dmabuf_cache_clear(slots, invalid_surface_id,
				destroy_cb, user);
			break;
		}
	}
}

#endif /* _RENKU_VENUS_VAAPI_POLICY_H_ */
