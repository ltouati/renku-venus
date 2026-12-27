/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * L1-resident single-pass page-tiled sync helpers for exact HOST3D blobs.
 * Kept standalone so host unit tests can verify upload/readback invariants
 * directly under ASan/UBSan.
 */

#ifndef _VENUS_EXACT_SYNC_H_
#define _VENUS_EXACT_SYNC_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Guest -> GPU ('U', before vkQueueSubmit):
 * Fast-skip untouched 64 KiB chunks in a single memcmp call, then scan and
 * copy dirty chunks in a single L1-resident 4 KiB page pass so `shm_base` and
 * `ref_base` remain hot in L1d between memcmp and memcpy. Preserves the
 * single-snapshot invariant (shm -> ref, then ref -> gpu).
 */
static inline uint64_t
venus_exact_sync_upload_pages(uint8_t *gpu_base, uint8_t *ref_base,
	const uint8_t *shm_base, size_t size)
{
	if (gpu_base == NULL || ref_base == NULL || shm_base == NULL || size == 0U)
		return 0ULL;

	uint64_t dirty_bytes = 0ULL;
	for (size_t off = 0U; off < size; off += 65536U) {
		size_t chunk = (size - off < 65536U) ? (size - off) : 65536U;
		if (memcmp(shm_base + off, ref_base + off, chunk) == 0)
			continue;
		size_t chunk_end = off + chunk;
		for (size_t p = off; p < chunk_end; p += 4096U) {
			size_t len = (chunk_end - p < 4096U) ? (chunk_end - p) : 4096U;
			if (memcmp(shm_base + p, ref_base + p, len) != 0) {
				memcpy(ref_base + p, shm_base + p, len);
				memcpy(gpu_base + p, ref_base + p, len);
				dirty_bytes += (uint64_t)len;
			}
		}
	}
	return dirty_bytes;
}

/*
 * GPU -> Guest ('R' / 'r', after fence/wait on CACHED blobs only):
 * Fast-skip untouched 64 KiB chunks, then scan and copy dirty chunks in a
 * single L1-resident 4 KiB page pass (12 KiB working set across gpu + ref +
 * shm fits inside 32 KiB L1d). Only copies pages where the guest has NOT
 * concurrently dirtied shm_base (shm == ref), preserving the single-snapshot
 * invariant (gpu -> ref, then ref -> shm).
 */
static inline uint64_t
venus_exact_sync_readback_pages(uint8_t *shm_base, uint8_t *ref_base,
	const uint8_t *gpu_base, size_t size)
{
	if (shm_base == NULL || ref_base == NULL || gpu_base == NULL || size == 0U)
		return 0ULL;

	uint64_t dirty_bytes = 0ULL;
	for (size_t off = 0U; off < size; off += 65536U) {
		size_t chunk = (size - off < 65536U) ? (size - off) : 65536U;
		if (memcmp(gpu_base + off, ref_base + off, chunk) == 0)
			continue;
		size_t chunk_end = off + chunk;
		for (size_t p = off; p < chunk_end; p += 4096U) {
			size_t len = (chunk_end - p < 4096U) ? (chunk_end - p) : 4096U;
			if (memcmp(gpu_base + p, ref_base + p, len) != 0 &&
			    memcmp(shm_base + p, ref_base + p, len) == 0) {
				memcpy(ref_base + p, gpu_base + p, len);
				memcpy(shm_base + p, ref_base + p, len);
				dirty_bytes += (uint64_t)len;
			}
		}
	}
	return dirty_bytes;
}

#ifdef __cplusplus
}
#endif

#endif /* _VENUS_EXACT_SYNC_H_ */
