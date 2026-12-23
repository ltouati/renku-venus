/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Host unit test for microvm_pit_ch2 (8254 PIT Channel 2 on ports 0x42/0x43/0x61)
 * used by Linux x86_64 TSC calibration (quick_pit_calibrate and
 * pit_hpet_ptimer_calibrate_cpu).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../vmm/gpu_microvm/vmm_nvmm.h"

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
test_initial_state(void)
{
	struct microvm_pit_ch2 pit;
	microvm_pit_ch2_init(&pit);

	uint8_t p61 = microvm_pit_ch2_read_port61(&pit, 1000000ULL);
	CHECK((p61 & 0x20U) != 0U, "disarmed PIT2 reports OUT=1 on port 0x61");
}

static void
test_mode0_50ms_calibration(void)
{
	/* Linux pit_hpet_ptimer_calibrate_cpu() sequence: 50 ms countdown */
	struct microvm_pit_ch2 pit;
	microvm_pit_ch2_init(&pit);

	const uint64_t t0 = 1000000000ULL;
	const uint16_t latch_50ms = 59659U; /* 1193182 / 20 */

	microvm_pit_ch2_write_port61(&pit, 0x01U, t0); /* gate=1, speaker=0 */
	microvm_pit_ch2_write_ctrl(&pit, 0xB0U, t0);   /* ch2, lobyte/hibyte, mode 0 */
	CHECK((microvm_pit_ch2_read_port61(&pit, t0) & 0x20U) == 0U,
		"mode 0 control write clears OUT immediately");

	microvm_pit_ch2_write_data(&pit, (uint8_t)(latch_50ms & 0xFFU), t0);
	microvm_pit_ch2_write_data(&pit, (uint8_t)(latch_50ms >> 8), t0);

	CHECK((microvm_pit_ch2_read_port61(&pit, t0) & 0x20U) == 0U,
		"OUT remains 0 immediately after reload");

	/* At 25 ms: still counting down, latched count ~29829 */
	const uint64_t t25 = t0 + 25000000ULL;
	CHECK((microvm_pit_ch2_read_port61(&pit, t25) & 0x20U) == 0U,
		"OUT remains 0 at 25 ms");

	microvm_pit_ch2_write_ctrl(&pit, 0x80U, t25); /* counter latch ch2 */
	uint8_t lo = microvm_pit_ch2_read_data(&pit, t25 + 1000ULL);
	uint8_t hi = microvm_pit_ch2_read_data(&pit, t25 + 2000ULL);
	uint16_t count = (uint16_t)(((uint16_t)hi << 8) | lo);
	CHECK(count >= 29825U && count <= 29835U,
		"latched count at 25 ms is ~half of 50 ms reload");

	/* At 50 ms + 10 us: OUT must be 1 */
	const uint64_t t50 = t0 + 50010000ULL;
	uint8_t p61_done = microvm_pit_ch2_read_port61(&pit, t50);
	CHECK((p61_done & 0x20U) != 0U, "OUT goes high after 50 ms");
	CHECK((p61_done & 0x03U) == 0x01U, "port 0x61 preserves gate/speaker bits");
}

static void
test_quick_pit_calibrate_and_large_uptime(void)
{
	/* Linux quick_pit_calibrate(): reload 0xFFFF, read monotonic countdown at huge uptime */
	struct microvm_pit_ch2 pit;
	microvm_pit_ch2_init(&pit);

	/* ~1000 days in nanoseconds (~8.64e16 ns) to ensure no 64-bit multiplication overflow */
	const uint64_t t0 = 86400000000000000ULL;
	microvm_pit_ch2_write_port61(&pit, 0x01U, t0);
	microvm_pit_ch2_write_ctrl(&pit, 0xB0U, t0);
	microvm_pit_ch2_write_data(&pit, 0xFFU, t0);
	microvm_pit_ch2_write_data(&pit, 0xFFU, t0);

	uint16_t prev = 0xFFFFU;
	for (uint64_t ms = 1; ms <= 10; ms++) {
		uint64_t tn = t0 + ms * 1000000ULL;
		microvm_pit_ch2_write_ctrl(&pit, 0x80U, tn);
		uint8_t lo = microvm_pit_ch2_read_data(&pit, tn);
		uint8_t hi = microvm_pit_ch2_read_data(&pit, tn);
		uint16_t cur = (uint16_t)(((uint16_t)hi << 8) | lo);
		CHECK(cur < prev, "PIT2 counter decreases monotonically");
		prev = cur;
	}
	/* After 10 ms (~11932 ticks), expected ~53603 */
	CHECK(prev >= 53595U && prev <= 53610U,
		"PIT2 counter matches 1193182 Hz at 10 ms even at large uptime");
}

static void
test_gate_low_and_zero_reload(void)
{
	struct microvm_pit_ch2 pit;
	microvm_pit_ch2_init(&pit);

	const uint64_t t0 = 500000000ULL;
	microvm_pit_ch2_write_port61(&pit, 0x00U, t0); /* gate=0 */
	microvm_pit_ch2_write_ctrl(&pit, 0xB0U, t0);
	microvm_pit_ch2_write_data(&pit, 0x00U, t0);   /* reload 0 -> 65536 ticks (~54.9 ms) */
	microvm_pit_ch2_write_data(&pit, 0x00U, t0);

	/* While gate is 0, counter must not expire even after 100 ms */
	CHECK((microvm_pit_ch2_read_port61(&pit, t0 + 100000000ULL) & 0x20U) == 0U,
		"PIT2 does not expire while gate is low");

	/* Raising gate starts the countdown */
	const uint64_t t_gate = t0 + 100000000ULL;
	microvm_pit_ch2_write_port61(&pit, 0x01U, t_gate);
	CHECK((microvm_pit_ch2_read_port61(&pit, t_gate + 50000000ULL) & 0x20U) == 0U,
		"reload=0 (65536 ticks = 54.9ms) has not expired at 50 ms");
	CHECK((microvm_pit_ch2_read_port61(&pit, t_gate + 56000000ULL) & 0x20U) != 0U,
		"reload=0 (65536 ticks = 54.9ms) expires by 56 ms");
}

static void
test_tsc_khz_from_delta(void)
{
	/* 4.300584 GHz over 10 ms = 43,005,840 cycles over 10,000,000 ns */
	uint32_t khz = microvm_tsc_khz_from_delta(43005840ULL, 10000000ULL);
	CHECK(khz == 4300584U, "exact 4.300584 GHz over 10 ms");

	/* 2.4 GHz over 20 ms = 48,000,000 cycles over 20,000,000 ns */
	khz = microvm_tsc_khz_from_delta(48000000ULL, 20000000ULL);
	CHECK(khz == 2400000U, "exact 2.4 GHz over 20 ms");

	/* Invalid / zero / out-of-range inputs return 0 */
	CHECK(microvm_tsc_khz_from_delta(0ULL, 10000000ULL) == 0U, "zero cycles -> 0");
	CHECK(microvm_tsc_khz_from_delta(43005840ULL, 0ULL) == 0U, "zero ns -> 0");
	CHECK(microvm_tsc_khz_from_delta(100ULL, 10000000ULL) == 0U, "below 100 MHz -> 0");
}

static void
test_mtrr_msrs(void)
{
	uint64_t v = 0xDEADULL;
	CHECK(microvm_mtrr_msr_read(0x000000FEU, &v) && v == 0x400ULL,
		"MTRRcap: VCNT=0, no fixed ranges, WC supported");
	v = 0;
	CHECK(microvm_mtrr_msr_read(0x000002FFU, &v) && v == 0x806ULL,
		"MTRRdefType: enabled, default write-back");
	v = 0xBEEFULL;
	CHECK(!microvm_mtrr_msr_read(0x00000277U, &v) && v == 0xBEEFULL,
		"non-MTRR MSR untouched");
	CHECK(!microvm_mtrr_msr_read(0x000002FFU, NULL), "NULL out rejected");
}

static void
test_vmware_gethz(void)
{
	uint32_t eax = 0, ebx = 0, ecx = 0;
	/* 4291815 kHz = 4,291,815,000 Hz (fits in 32 bits -> ebx=0) */
	CHECK(microvm_vmware_gethz(4291815U, 0x564D5868U, 45U, &eax, &ebx, &ecx),
		"valid VMWARE_CMD_GETHZ succeeds");
	CHECK(((uint64_t)ebx << 32 | eax) == 4291815000ULL, "exact 4.291815 GHz");
	CHECK(ecx == 1000000000U, "1 GHz bus clock");

	/* 5000000 kHz = 5,000,000,000 Hz (> 32 bits -> ebx=1) */
	CHECK(microvm_vmware_gethz(5000000U, 0x564D5868U, 45U, &eax, &ebx, &ecx),
		"5 GHz splits cleanly across eax/ebx");
	CHECK(((uint64_t)ebx << 32 | eax) == 5000000000ULL, "exact 5.0 GHz");

	/* Wrong magic or cmd or zero tsc_khz rejected */
	CHECK(!microvm_vmware_gethz(4291815U, 0x12345678U, 45U, &eax, &ebx, &ecx),
		"bad magic rejected");
	CHECK(!microvm_vmware_gethz(4291815U, 0x564D5868U, 10U, &eax, &ebx, &ecx),
		"non-GETHZ cmd rejected");
	CHECK(!microvm_vmware_gethz(0U, 0x564D5868U, 45U, &eax, &ebx, &ecx),
		"zero tsc_khz rejected");
}

int
main(void)
{
	test_initial_state();
	test_mode0_50ms_calibration();
	test_quick_pit_calibrate_and_large_uptime();
	test_gate_low_and_zero_reload();
	test_tsc_khz_from_delta();
	test_mtrr_msrs();
	test_vmware_gethz();

	printf("venus_vmm_pit_test: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
