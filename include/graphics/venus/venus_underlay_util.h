/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Pure underlay SSBO cache & nonzero-alpha scan helpers shared between
 * venus_guestd_kms.h and host unit tests (single source of truth).
 */
#ifndef VENUS_UNDERLAY_UTIL_H
#define VENUS_UNDERLAY_UTIL_H


#include <stdbool.h>
#include <stdint.h>
#include <string.h>


#ifdef __cplusplus
extern "C" {
#endif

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
 * Returns true when the cached underlay desktop SSBO for (cache_*) can be
 * reused without re-copying from BAR2 SHM:
 *   - cache is valid for the same output and exact underlay bounding box, AND
 *   - this frame is not a full desktop upload, AND
 *   - the 2D desktop dirty rect (dx, dy, dw, dh) is disjoint from the box.
 */
static inline bool
venus_underlay_cache_hit(bool cache_valid, uint32_t cache_out_id,
	uint32_t out_id, uint32_t cache_ux0, uint32_t cache_uy0,
	uint32_t cache_uw, uint32_t cache_uh, uint32_t ux0, uint32_t uy0,
	uint32_t uw, uint32_t uh, bool full_upload,
	uint32_t dx, uint32_t dy, uint32_t dw, uint32_t dh)
{
	if (!cache_valid || full_upload || cache_out_id != out_id)
		return false;
	if (cache_ux0 != ux0 || cache_uy0 != uy0
		|| cache_uw != uw || cache_uh != uh) {
		return false;
	}
	return !venus_rects_intersect(dx, dy, dw, dh, ux0, uy0, uw, uh);
}

/*
 * Copies the BGRA8888 sub-rect [ux0..ux0+uw) x [uy0..uy0+uh) from desktop SHM
 * into dst_rgba (tightly packed uw*4 stride) in a single pass, returning true
 * iff at least one pixel has a non-zero alpha byte (top byte of LE uint32).
 *
 * When this returns false, every pixel over the underlay is punched 0x00000000
 * transparent, so premultiplied SRC_OVER is the identity and the GPU fragment
 * shader render pass can be skipped completely.
 */
static inline bool
venus_underlay_copy_scan_alpha(const uint8_t* shm_src, uint32_t desktop_stride,
	uint32_t ux0, uint32_t uy0, uint32_t uw, uint32_t uh, uint8_t* dst_rgba)
{
	if (shm_src == NULL || dst_rgba == NULL || uw == 0U || uh == 0U)
		return false;
	uint32_t alpha_or = 0U;
	const size_t row_bytes = (size_t)uw * 4U;
	for (uint32_t y = 0U; y < uh; y++) {
		const uint8_t* srow = shm_src
			+ (size_t)(uy0 + y) * (size_t)desktop_stride
			+ (size_t)ux0 * 4U;
		uint8_t* drow = dst_rgba + (size_t)y * row_bytes;
		memcpy(drow, srow, row_bytes);
		const uint32_t* px = (const uint32_t*)drow;
		for (uint32_t x = 0U; x < uw; x++)
			alpha_or |= px[x];
	}
	return (alpha_or & 0xFF000000U) != 0U;
}

#ifdef __cplusplus
}
#endif

#endif	/* VENUS_UNDERLAY_UTIL_H */
