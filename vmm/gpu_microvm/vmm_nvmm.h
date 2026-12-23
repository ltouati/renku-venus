/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 */

#ifndef _GPU_MICROVM_VMM_NVMM_H_
#define _GPU_MICROVM_VMM_NVMM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MICROVM_MAX_PT_DEVICES		4U
#define MICROVM_MAX_ACPI_TABLES		4U

struct microvm_pt_bdf {
	uint16_t segment;
	uint8_t bus;
	uint8_t dev;
	uint8_t func;
};

struct microvm_config {
	const char *kernel_path;
	const char *initrd_path;
	const char *cmdline;
	const char *socket_path;
	uint64_t ram_size;	/* Bytes (default 512 MiB) */
	uint64_t shm_size;	/* Bytes, power of two (default 64 MiB) */
	uint32_t num_vcpus;	/* Default 1 */
	uint32_t pt_count;
	struct microvm_pt_bdf pt_devs[MICROVM_MAX_PT_DEVICES];
	uint32_t acpi_table_count;
	const char *acpi_tables[MICROVM_MAX_ACPI_TABLES];
	bool has_vfct_bdf;
	struct microvm_pt_bdf vfct_bdf;
	bool has_igd_host_id;
	uint16_t igd_host_vid;
	uint16_t igd_host_did;
	bool has_igd_lpc_id;
	uint16_t igd_lpc_vid;
	uint16_t igd_lpc_did;
	const char *igd_opregion_path;
	uint32_t watchdog_sec;	/* Guest heartbeat stall timeout in seconds (0 = off) */
	bool verbose;
};

#define MICROVM_EXIT_OK			0
#define MICROVM_EXIT_ERROR		1
#define MICROVM_EXIT_WATCHDOG		2
#define MICROVM_EXIT_GUEST_CRASH	3
#define MICROVM_EXIT_PASSTHROUGH_STARTUP	4
#define MICROVM_EXIT_DMA_UNCERTAIN	5

#define MICROVM_MAX_SHM_MB		256ULL

/* Overflow-free 24-bit 3.579545 MHz ACPI PM_TMR counter from (sec, nsec). */
static inline uint32_t
microvm_pmtmr_ticks(uint64_t sec, uint64_t nsec)
{
	uint64_t sec_ticks = (sec & 0x00FFFFFFULL) * 3579545ULL;
	uint64_t nsec_ticks = ((nsec % 1000000000ULL) * 3579545ULL) / 1000000000ULL;
	return (uint32_t)((sec_ticks + nsec_ticks) & 0x00FFFFFFULL);
}

/*
 * Minimal 8254 PIT Channel 2 (ports 0x42/0x43/0x61, 1.193182 MHz) for Linux
 * x86_64 TSC calibration (quick_pit_calibrate / pit_hpet_ptimer_calibrate_cpu).
 * Without PIT Ch2, Linux marks TSC unstable on AMD/nopv guests and falls back
 * to acpi_pm (port 0x608), causing thousands of nested VMEXITs/sec.
 */
#define MICROVM_PIT_HZ			1193182ULL

struct microvm_pit_ch2 {
	uint64_t start_ns;
	uint32_t reload;
	uint16_t latched_val;
	uint8_t reload_lo;
	uint8_t speaker_bits;
	bool gate;
	bool armed;
	bool out_high;
	bool write_hi;
	bool read_hi;
	bool latched;
};

static inline void
microvm_pit_ch2_init(struct microvm_pit_ch2 *pit)
{
	pit->start_ns = 0ULL;
	pit->reload = 65536U;
	pit->latched_val = 0U;
	pit->reload_lo = 0U;
	pit->speaker_bits = 0U;
	pit->gate = false;
	pit->armed = false;
	pit->out_high = true;
	pit->write_hi = false;
	pit->read_hi = false;
	pit->latched = false;
}

static inline uint64_t
microvm_pit_ch2_elapsed_ticks(uint64_t start_ns, uint64_t now_ns)
{
	if (now_ns <= start_ns)
		return 0ULL;
	uint64_t dt_ns = now_ns - start_ns;
	uint64_t dt_sec = dt_ns / 1000000000ULL;
	uint64_t dt_rem = dt_ns % 1000000000ULL;
	return dt_sec * MICROVM_PIT_HZ + (dt_rem * MICROVM_PIT_HZ) / 1000000000ULL;
}

static inline uint16_t
microvm_pit_ch2_current_count(const struct microvm_pit_ch2 *pit, uint64_t now_ns)
{
	if (!pit->armed || !pit->gate)
		return (uint16_t)(pit->reload & 0xFFFFU);
	uint64_t elapsed = microvm_pit_ch2_elapsed_ticks(pit->start_ns, now_ns);
	if (elapsed >= (uint64_t)pit->reload)
		return 0U;
	return (uint16_t)(((uint64_t)pit->reload - elapsed) & 0xFFFFU);
}

static inline void
microvm_pit_ch2_write_ctrl(struct microvm_pit_ch2 *pit, uint8_t cmd, uint64_t now_ns)
{
	if ((cmd & 0xC0U) != 0x80U)
		return; /* Only Channel 2 */
	uint8_t access = (cmd >> 4) & 0x03U;
	if (access == 0U) {
		/* Counter Latch Command */
		pit->latched_val = microvm_pit_ch2_current_count(pit, now_ns);
		pit->latched = true;
		pit->read_hi = false;
		return;
	}
	pit->armed = false;
	pit->out_high = false;
	pit->write_hi = false;
	pit->read_hi = false;
	pit->latched = false;
}

static inline void
microvm_pit_ch2_write_data(struct microvm_pit_ch2 *pit, uint8_t val, uint64_t now_ns)
{
	if (!pit->write_hi) {
		pit->reload_lo = val;
		pit->write_hi = true;
	} else {
		uint32_t r = ((uint32_t)val << 8) | (uint32_t)pit->reload_lo;
		pit->reload = (r == 0U) ? 65536U : r;
		pit->write_hi = false;
		pit->armed = true;
		pit->out_high = false;
		pit->start_ns = now_ns;
	}
}

static inline uint8_t
microvm_pit_ch2_read_data(struct microvm_pit_ch2 *pit, uint64_t now_ns)
{
	uint16_t cur = pit->latched ? pit->latched_val
		: microvm_pit_ch2_current_count(pit, now_ns);
	if (!pit->read_hi) {
		pit->read_hi = true;
		return (uint8_t)(cur & 0xFFU);
	}
	pit->read_hi = false;
	pit->latched = false;
	return (uint8_t)((cur >> 8) & 0xFFU);
}

static inline void
microvm_pit_ch2_write_port61(struct microvm_pit_ch2 *pit, uint8_t val, uint64_t now_ns)
{
	bool new_gate = (val & 0x01U) != 0U;
	pit->speaker_bits = val & 0x03U;
	if (new_gate && !pit->gate)
		pit->start_ns = now_ns;
	pit->gate = new_gate;
}

static inline uint8_t
microvm_pit_ch2_read_port61(const struct microvm_pit_ch2 *pit, uint64_t now_ns)
{
	bool out = pit->out_high;
	if (pit->armed) {
		out = pit->gate &&
			microvm_pit_ch2_elapsed_ticks(pit->start_ns, now_ns)
				>= (uint64_t)pit->reload;
	}
	return (uint8_t)(pit->speaker_bits | (out ? 0x20U : 0x00U));
}

/*
 * Overflow-free TSC frequency in kHz from a (dt_tsc, dt_ns) calibration sample.
 * Returns 0 if the sample is invalid or outside [100 MHz, 20 GHz].
 */
static inline uint32_t
microvm_tsc_khz_from_delta(uint64_t dt_tsc, uint64_t dt_ns)
{
	if (dt_tsc == 0ULL || dt_ns == 0ULL)
		return 0U;
	/* khz = dt_tsc * 1,000,000 / dt_ns without 64-bit overflow */
	uint64_t q = dt_tsc / dt_ns;
	if (q > 20ULL)
		return 0U;
	uint64_t r = dt_tsc % dt_ns;
	uint64_t rem_khz = (r <= UINT64_MAX / 1000000ULL)
		? (r * 1000000ULL) / dt_ns
		: (r / (dt_ns / 1000000ULL));
	uint64_t khz = q * 1000000ULL + rem_khz;
	if (khz < 100000ULL || khz > 20000000ULL)
		return 0U;
	return (uint32_t)khz;
}

/*
 * Minimal guest MTRR emulation: MTRRs enabled, no variable/fixed ranges,
 * default type write-back.  Without MTRRs Linux PAT downgrades every WB
 * mapping of non-RAM physical ranges (BAR2/BAR4 shared memory, dma-buf
 * slices) to UC-, which measured ~200 MB/s instead of ~26 GB/s.  Guest MTRRs
 * are not enforced by hardware under nested paging (host memory types win),
 * so reporting WB is safe for real MMIO which Linux still maps UC-/WC via PAT.
 */
#define MICROVM_MSR_MTRRCAP		0x000000FEU
#define MICROVM_MSR_MTRR_DEF_TYPE	0x000002FFU

static inline bool
microvm_mtrr_msr_read(uint32_t msr, uint64_t *val)
{
	if (val == NULL)
		return false;
	switch (msr) {
		case MICROVM_MSR_MTRRCAP:
			*val = 1ULL << 10;		/* WC supported, VCNT=0, FIX=0 */
			return true;
		case MICROVM_MSR_MTRR_DEF_TYPE:
			*val = (1ULL << 11) | 0x06ULL;	/* E=1, default type WB */
			return true;
		default:
			return false;
	}
}

/*
 * Minimal VMware backdoor GETHZ (port 0x5658, cmd 45) for Linux
 * vmware_platform_setup() TSC & LAPIC bus frequency discovery.
 */
#define MICROVM_VMWARE_PORT		0x5658U
#define MICROVM_VMWARE_MAGIC		0x564D5868U
#define MICROVM_VMWARE_CMD_GETHZ	45U
#define MICROVM_LAPIC_BUS_HZ		1000000000U

static inline bool
microvm_vmware_gethz(uint32_t tsc_khz, uint32_t in_eax, uint32_t in_ecx,
	uint32_t *out_eax, uint32_t *out_ebx, uint32_t *out_ecx)
{
	if (tsc_khz == 0U || in_eax != MICROVM_VMWARE_MAGIC ||
	    (in_ecx & 0xFFFFU) != MICROVM_VMWARE_CMD_GETHZ ||
	    out_eax == NULL || out_ebx == NULL || out_ecx == NULL)
		return false;
	uint64_t tsc_hz = (uint64_t)tsc_khz * 1000ULL;
	*out_eax = (uint32_t)(tsc_hz & 0xFFFFFFFFULL);
	*out_ebx = (uint32_t)(tsc_hz >> 32);
	*out_ecx = MICROVM_LAPIC_BUS_HZ;
	return true;
}

int microvm_run_nvmm(const struct microvm_config *cfg);

#ifdef __cplusplus
}
#endif

#endif /* _GPU_MICROVM_VMM_NVMM_H_ */
