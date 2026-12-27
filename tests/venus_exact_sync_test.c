/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Unit tests for L1-resident page-tiled exact_sync helpers in
 * guest/venus_exact_sync.h.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "venus_exact_sync.h"

static int g_failures = 0;

#define CHECK(cond, msg, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

static void
test_upload_clean_and_partial(void)
{
	const size_t sz = 4096U * 4U + 333U; /* unaligned tail */
	uint8_t *shm = (uint8_t *)calloc(1, sz);
	uint8_t *ref = (uint8_t *)calloc(1, sz);
	uint8_t *gpu = (uint8_t *)calloc(1, sz);
	CHECK(shm != NULL && ref != NULL && gpu != NULL, "alloc");

	/* Clean blob: 0 dirty bytes */
	uint64_t dirty = venus_exact_sync_upload_pages(gpu, ref, shm, sz);
	CHECK(dirty == 0ULL, "clean upload dirty expected 0 got %llu", (unsigned long long)dirty);

	/* Dirty page 1 and unaligned tail page 4 */
	shm[4096U + 17U] = 0x5AU;
	shm[4096U * 4U + 332U] = 0xA5U;
	dirty = venus_exact_sync_upload_pages(gpu, ref, shm, sz);
	CHECK(dirty == 4096ULL + 333ULL, "partial upload dirty expected 4429 got %llu",
		(unsigned long long)dirty);
	CHECK(memcmp(gpu, shm, sz) == 0, "gpu matches shm after upload");
	CHECK(memcmp(ref, shm, sz) == 0, "ref matches shm after upload");

	/* Second pass must be clean */
	dirty = venus_exact_sync_upload_pages(gpu, ref, shm, sz);
	CHECK(dirty == 0ULL, "second upload dirty expected 0 got %llu", (unsigned long long)dirty);

	free(shm);
	free(ref);
	free(gpu);
}

static void
test_readback_and_concurrent_guest_guard(void)
{
	const size_t sz = 4096U * 3U + 128U;
	uint8_t *shm = (uint8_t *)calloc(1, sz);
	uint8_t *ref = (uint8_t *)calloc(1, sz);
	uint8_t *gpu = (uint8_t *)calloc(1, sz);
	CHECK(shm != NULL && ref != NULL && gpu != NULL, "alloc");

	/* Clean readback */
	uint64_t dirty = venus_exact_sync_readback_pages(shm, ref, gpu, sz);
	CHECK(dirty == 0ULL, "clean readback dirty expected 0 got %llu", (unsigned long long)dirty);

	/* Page 0: GPU wrote 0x11, guest untouched -> must copy to shm & ref */
	memset(gpu, 0x11, 4096U);
	/* Page 1: GPU wrote 0x22, guest ALSO concurrently wrote 0x99 -> must NOT clobber shm! */
	memset(gpu + 4096U, 0x22, 4096U);
	shm[4096U + 42U] = 0x99U;
	/* Tail page 3 (128 bytes): GPU wrote 0x33, guest untouched -> must copy */
	memset(gpu + 4096U * 3U, 0x33, 128U);

	dirty = venus_exact_sync_readback_pages(shm, ref, gpu, sz);
	CHECK(dirty == 4096ULL + 128ULL, "readback dirty expected 4224 got %llu",
		(unsigned long long)dirty);
	CHECK(shm[0] == 0x11U && ref[0] == 0x11U, "page 0 synced from gpu");
	CHECK(shm[4096U + 42U] == 0x99U, "page 1 guest write preserved");
	CHECK(ref[4096U + 42U] == 0x00U, "page 1 ref preserved so next U uploads guest write");
	CHECK(shm[4096U * 3U + 127U] == 0x33U && ref[4096U * 3U + 127U] == 0x33U,
		"tail page synced from gpu");

	free(shm);
	free(ref);
	free(gpu);
}

static void
test_full_4mib_upload_and_readback(void)
{
	const size_t sz = 4U * 1024U * 1024U;
	uint8_t *shm = (uint8_t *)calloc(1, sz);
	uint8_t *ref = (uint8_t *)calloc(1, sz);
	uint8_t *gpu = (uint8_t *)calloc(1, sz);
	CHECK(shm != NULL && ref != NULL && gpu != NULL, "alloc 4MiB");

	memset(shm, 0x3CU, sz);
	uint64_t u_dirty = venus_exact_sync_upload_pages(gpu, ref, shm, sz);
	CHECK(u_dirty == sz, "4MiB upload dirty expected %zu got %llu",
		sz, (unsigned long long)u_dirty);
	CHECK(memcmp(gpu, shm, sz) == 0 && memcmp(ref, shm, sz) == 0, "4MiB upload intact");

	memset(gpu, 0xC3U, sz);
	uint64_t r_dirty = venus_exact_sync_readback_pages(shm, ref, gpu, sz);
	CHECK(r_dirty == sz, "4MiB readback dirty expected %zu got %llu",
		sz, (unsigned long long)r_dirty);
	CHECK(memcmp(shm, gpu, sz) == 0 && memcmp(ref, gpu, sz) == 0, "4MiB readback intact");

	free(shm);
	free(ref);
	free(gpu);
}

static void
test_multi_64k_chunk_sparse_dirty(void)
{
	const size_t sz = 65536U * 3U + 5000U; /* 3 full 64KiB chunks + 5000B tail */
	uint8_t *shm = (uint8_t *)calloc(1, sz);
	uint8_t *ref = (uint8_t *)calloc(1, sz);
	uint8_t *gpu = (uint8_t *)calloc(1, sz);
	CHECK(shm != NULL && ref != NULL && gpu != NULL, "alloc sparse");

	/* Chunk 0 clean; chunk 1 dirty at page 2; chunk 2 clean; tail dirty at byte 4500 */
	shm[65536U + 4096U * 2U + 13U] = 0x7EU;
	shm[65536U * 3U + 4500U] = 0xE7U;
	uint64_t u_dirty = venus_exact_sync_upload_pages(gpu, ref, shm, sz);
	CHECK(u_dirty == 4096ULL + (5000ULL - 4096ULL),
		"sparse upload dirty expected 5000 got %llu", (unsigned long long)u_dirty);
	CHECK(memcmp(gpu, shm, sz) == 0 && memcmp(ref, shm, sz) == 0, "sparse upload intact");

	/* Sparse readback: chunk 2 page 1 dirty on gpu, tail page 0 dirty on gpu */
	gpu[65536U * 2U + 4096U + 7U] = 0x42U;
	gpu[65536U * 3U + 99U] = 0x24U;
	uint64_t r_dirty = venus_exact_sync_readback_pages(shm, ref, gpu, sz);
	CHECK(r_dirty == 4096ULL * 2ULL,
		"sparse readback dirty expected 8192 got %llu", (unsigned long long)r_dirty);
	CHECK(memcmp(shm, gpu, sz) == 0 && memcmp(ref, gpu, sz) == 0, "sparse readback intact");

	free(shm);
	free(ref);
	free(gpu);
}

int
main(void)
{
	test_upload_clean_and_partial();
	test_readback_and_concurrent_guest_guard();
	test_full_4mib_upload_and_readback();
	test_multi_64k_chunk_sparse_dirty();

	if (g_failures > 0) {
		fprintf(stderr, "venus_exact_sync_test: %d failure(s)\n", g_failures);
		return 1;
	}
	printf("venus_exact_sync_test: ALL PASS\n");
	return 0;
}
