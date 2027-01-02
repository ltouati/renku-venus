/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Pure underlay SSBO cache, nonzero-alpha scan, single-hop direct copy,
 * per-underlay slice partitioning, and fullscreen direct bypass helpers
 * shared between venus_guestd_kms.h and host unit tests (single source of truth).
 */
#ifndef VENUS_UNDERLAY_UTIL_H
#define VENUS_UNDERLAY_UTIL_H


#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#if defined(__SSE2__)
#	include <emmintrin.h>
#endif

#include <graphics/venus/venus_kms_wire.h>


#ifdef __cplusplus
extern "C" {
#endif

struct venus_underlay_rect {
	uint32_t	x;
	uint32_t	y;
	uint32_t	w;
	uint32_t	h;
};

/* Returns true iff axis-aligned rectangles [a] and [b] overlap (non-empty). */
static inline bool
venus_rects_intersect(uint32_t ax, uint32_t ay, uint32_t aw, uint32_t ah,
	uint32_t bx, uint32_t by, uint32_t bw, uint32_t bh)
{
	if (aw == 0U || ah == 0U || bw == 0U || bh == 0U)
		return false;
	uint64_t ax1 = (uint64_t)ax + (uint64_t)aw;
	uint64_t ay1 = (uint64_t)ay + (uint64_t)ah;
	uint64_t bx1 = (uint64_t)bx + (uint64_t)bw;
	uint64_t by1 = (uint64_t)by + (uint64_t)bh;
	return (uint64_t)ax < bx1 && (uint64_t)bx < ax1
		&& (uint64_t)ay < by1 && (uint64_t)by < ay1;
}

/*
 * Clips a signed overlay destination rect to [0, target_w) x [0, target_h).
 * Returns false if the clipped rectangle is empty or arguments are invalid.
 */
static inline bool
venus_clip_overlay_rect(int32_t dst_x, int32_t dst_y, uint32_t dst_w,
	uint32_t dst_h, uint32_t target_w, uint32_t target_h,
	struct venus_underlay_rect* out)
{
	if (out == NULL || dst_w == 0U || dst_h == 0U
		|| target_w == 0U || target_h == 0U) {
		return false;
	}
	int64_t x0 = (int64_t)dst_x;
	int64_t y0 = (int64_t)dst_y;
	int64_t x1 = x0 + (int64_t)dst_w;
	int64_t y1 = y0 + (int64_t)dst_h;
	if (x0 < 0)
		x0 = 0;
	if (y0 < 0)
		y0 = 0;
	if (x1 > (int64_t)target_w)
		x1 = (int64_t)target_w;
	if (y1 > (int64_t)target_h)
		y1 = (int64_t)target_h;
	if (x0 >= x1 || y0 >= y1)
		return false;
	out->x = (uint32_t)x0;
	out->y = (uint32_t)y0;
	out->w = (uint32_t)(x1 - x0);
	out->h = (uint32_t)(y1 - y0);
	return true;
}

/*
 * Returns true when a cached underlay desktop SSBO slice can be reused
 * without re-copying from BAR2 SHM:
 *   - cache is valid for the same output and exact slice rect, AND
 *   - this frame is not a full desktop upload, AND
 *   - either overlay_only is set (zero 2D desktop changes anywhere), OR
 *     the 2D desktop dirty rect (dx, dy, dw, dh) is disjoint from the slice.
 */
static inline bool
venus_underlay_cache_hit(bool cache_valid, uint32_t cache_out_id,
	uint32_t out_id, uint32_t cache_ux0, uint32_t cache_uy0,
	uint32_t cache_uw, uint32_t cache_uh, uint32_t ux0, uint32_t uy0,
	uint32_t uw, uint32_t uh, bool full_upload, bool overlay_only,
	uint32_t dx, uint32_t dy, uint32_t dw, uint32_t dh)
{
	if (!cache_valid || full_upload || cache_out_id != out_id)
		return false;
	if (cache_ux0 != ux0 || cache_uy0 != uy0
		|| cache_uw != uw || cache_uh != uh) {
		return false;
	}
	if (overlay_only)
		return true;
	return !venus_rects_intersect(dx, dy, dw, dh, ux0, uy0, uw, uh);
}

/*
 * Copies the BGRA8888 sub-rect [ux0..ux0+uw) x [uy0..uy0+uh) from desktop SHM
 * into dst_rgba (tightly packed uw*4 stride) in a single fused pass without
 * reading back from dst_rgba (critical when dst_rgba is WC GPU SSBO memory),
 * returning true iff at least one pixel has a non-zero alpha byte.
 */
static inline bool
venus_underlay_copy_scan_alpha(const uint8_t* shm_src, uint32_t desktop_stride,
	uint32_t ux0, uint32_t uy0, uint32_t uw, uint32_t uh, uint8_t* dst_rgba)
{
	if (shm_src == NULL || dst_rgba == NULL || uw == 0U || uh == 0U)
		return false;
	uint32_t alpha_or = 0U;
	const size_t row_bytes = (size_t)uw * 4U;
#if defined(__SSE2__)
	__m128i alpha_vec = _mm_setzero_si128();
#endif
	for (uint32_t y = 0U; y < uh; y++) {
		const uint8_t* srow = shm_src
			+ (size_t)(uy0 + y) * (size_t)desktop_stride
			+ (size_t)ux0 * 4U;
		uint8_t* drow = dst_rgba + (size_t)y * row_bytes;
		uint32_t x = 0U;
#if defined(__SSE2__)
		for (; x + 4U <= uw; x += 4U) {
			__m128i v;
			memcpy(&v, srow + (size_t)x * 4U, sizeof(v));
			memcpy(drow + (size_t)x * 4U, &v, sizeof(v));
			alpha_vec = _mm_or_si128(alpha_vec, v);
		}
#endif
		for (; x < uw; x++) {
			uint32_t px;
			memcpy(&px, srow + (size_t)x * 4U, sizeof(px));
			memcpy(drow + (size_t)x * 4U, &px, sizeof(px));
			alpha_or |= px;
		}
	}
#if defined(__SSE2__)
	uint32_t lanes[4];
	memcpy(lanes, &alpha_vec, sizeof(lanes));
	alpha_or |= lanes[0] | lanes[1] | lanes[2] | lanes[3];
#endif
	return (alpha_or & 0xFF000000U) != 0U;
}

/*
 * Returns true when an overlay/underlay can bypass the 3D rasterizer/sampler
 * CmdBlitImage path and use a pure single-hop transfer copy
 * (CmdCopyBufferToImage directly into destination, or CmdCopyImage):
 *   - 1:1 unscaled (src == dst, non-zero)
 *   - fully inside destination bounds (no negative/edge clipping)
 *   - native BGRA8888 (no RGBA->BGRA swizzle) and opaque (no alpha blend)
 */
static inline bool
venus_overlay_can_direct_copy(uint32_t src_w, uint32_t src_h,
	int32_t dst_x, int32_t dst_y, uint32_t dst_w, uint32_t dst_h,
	uint32_t target_w, uint32_t target_h, uint32_t flags)
{
	if (src_w == 0U || src_h == 0U || dst_w == 0U || dst_h == 0U)
		return false;
	if (src_w != dst_w || src_h != dst_h)
		return false;
	if (dst_x < 0 || dst_y < 0)
		return false;
	if ((uint64_t)dst_x + (uint64_t)dst_w > (uint64_t)target_w
		|| (uint64_t)dst_y + (uint64_t)dst_h > (uint64_t)target_h) {
		return false;
	}
	if ((flags & (VENUS_KMS_OVERLAY_FMT_RGBA8888
			| VENUS_KMS_OVERLAY_ALPHA_BLEND)) != 0U) {
		return false;
	}
	return true;
}

/*
 * Partitions input underlay rectangles into pairwise-disjoint slices:
 *   - Disjoint windows remain separate slices so empty desktop wallpaper
 *     between them is never copied into the SSBO or blended by the shader.
 *   - Any overlapping pair is merged into its bounding union (repeated to
 *     fixpoint) so no pixel can ever be SRC_OVER blended twice.
 */
static inline uint32_t
venus_underlay_build_slices(const struct venus_underlay_rect* in_rects,
	uint32_t in_count, struct venus_underlay_rect* out_slices, uint32_t max_out)
{
	if (in_rects == NULL || out_slices == NULL || in_count == 0U || max_out == 0U)
		return 0U;

	uint32_t count = 0U;
	for (uint32_t i = 0U; i < in_count; i++) {
		if (in_rects[i].w == 0U || in_rects[i].h == 0U)
			continue;
		if (count < max_out) {
			out_slices[count++] = in_rects[i];
		} else {
			/* Overflow fallback: merge into last slice */
			struct venus_underlay_rect* dst = &out_slices[count - 1U];
			uint32_t x0 = dst->x < in_rects[i].x ? dst->x : in_rects[i].x;
			uint32_t y0 = dst->y < in_rects[i].y ? dst->y : in_rects[i].y;
			uint64_t x1_a = (uint64_t)dst->x + (uint64_t)dst->w;
			uint64_t x1_b = (uint64_t)in_rects[i].x + (uint64_t)in_rects[i].w;
			uint64_t y1_a = (uint64_t)dst->y + (uint64_t)dst->h;
			uint64_t y1_b = (uint64_t)in_rects[i].y + (uint64_t)in_rects[i].h;
			uint64_t mw = (x1_a > x1_b ? x1_a : x1_b) - (uint64_t)x0;
			uint64_t mh = (y1_a > y1_b ? y1_a : y1_b) - (uint64_t)y0;
			dst->x = x0;
			dst->y = y0;
			dst->w = mw > UINT32_MAX ? UINT32_MAX : (uint32_t)mw;
			dst->h = mh > UINT32_MAX ? UINT32_MAX : (uint32_t)mh;
		}
	}

	bool merged = true;
	while (merged && count > 1U) {
		merged = false;
		for (uint32_t i = 0U; i < count && !merged; i++) {
			for (uint32_t j = i + 1U; j < count; j++) {
				if (venus_rects_intersect(out_slices[i].x, out_slices[i].y,
						out_slices[i].w, out_slices[i].h,
						out_slices[j].x, out_slices[j].y,
						out_slices[j].w, out_slices[j].h)) {
					uint32_t x0 = out_slices[i].x < out_slices[j].x
						? out_slices[i].x : out_slices[j].x;
					uint32_t y0 = out_slices[i].y < out_slices[j].y
						? out_slices[i].y : out_slices[j].y;
					uint64_t x1_a = (uint64_t)out_slices[i].x +
						(uint64_t)out_slices[i].w;
					uint64_t x1_b = (uint64_t)out_slices[j].x +
						(uint64_t)out_slices[j].w;
					uint64_t y1_a = (uint64_t)out_slices[i].y +
						(uint64_t)out_slices[i].h;
					uint64_t y1_b = (uint64_t)out_slices[j].y +
						(uint64_t)out_slices[j].h;
					uint64_t mw = (x1_a > x1_b ? x1_a : x1_b) - (uint64_t)x0;
					uint64_t mh = (y1_a > y1_b ? y1_a : y1_b) - (uint64_t)y0;
					out_slices[i].x = x0;
					out_slices[i].y = y0;
					out_slices[i].w = mw > UINT32_MAX ? UINT32_MAX : (uint32_t)mw;
					out_slices[i].h = mh > UINT32_MAX ? UINT32_MAX : (uint32_t)mh;
					out_slices[j] = out_slices[count - 1U];
					count--;
					merged = true;
					break;
				}
			}
		}
	}
	return count;
}

/*
 * Returns true when a single unobstructed fullscreen underlay can bypass the
 * intermediate scanout_img and render directly into the DMA-BUF flip_slot->img,
 * cutting fullscreen VRAM copy bandwidth in half.
 */
static inline bool
venus_can_fullscreen_direct_bypass(bool dmabuf_ready, bool exact_1x,
	bool is_10bit, bool want_crc, uint32_t underlay_count,
	uint32_t top_overlay_count, bool has_nonzero_alpha,
	int32_t dst_x, int32_t dst_y, uint32_t dst_w, uint32_t dst_h,
	uint32_t desktop_w, uint32_t desktop_h)
{
	if (!dmabuf_ready || !exact_1x || is_10bit || want_crc)
		return false;
	if (underlay_count != 1U || top_overlay_count != 0U || has_nonzero_alpha)
		return false;
	return dst_x == 0 && dst_y == 0
		&& dst_w == desktop_w && dst_h == desktop_h
		&& desktop_w > 0U && desktop_h > 0U;
}

/*
 * Returns true when both Vulkan SYNC_FD fence export and DRM atomic primary
 * plane IN_FENCE_FD are ready on an already-modeset output.
 */
static inline bool
venus_kms_can_use_explicit_in_fence(bool vk_has_sync_fd,
	bool drm_atomic_ready, bool drm_atomic_modeset_done,
	uint32_t prop_plane_in_fence_fd)
{
	return vk_has_sync_fd && drm_atomic_ready && drm_atomic_modeset_done &&
		prop_plane_in_fence_fd != 0U;
}

/*
 * Returns true when a KMS GPU present can submit asynchronously without
 * waiting on the Vulkan submit fence before drmModeAtomicCommit.
 * Plain Vulkan DMA-BUF exports (VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT)
 * do NOT attach implicit dma_resv write fences on drivers like Intel hasvk/anv:
 * flipping asynchronously without an explicit DRM IN_FENCE_FD lets KMS scan out
 * a triple-buffer slot before CmdCopyImage completes (visible as 2-3 frame
 * backward jumps on the physical display). Only allow async submit when an
 * explicit IN_FENCE_FD is attached to the atomic commit.
 */
static inline bool
venus_kms_can_async_submit(bool dmabuf_ready, bool has_explicit_in_fence,
	bool want_crc, bool want_readback_to_drm)
{
	return dmabuf_ready && has_explicit_in_fence && !want_crc && !want_readback_to_drm;
}

#ifdef __cplusplus
}
#endif

#endif	/* VENUS_UNDERLAY_UTIL_H */
