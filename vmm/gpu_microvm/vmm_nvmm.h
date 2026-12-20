/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 */

#ifndef _GPU_MICROVM_VMM_NVMM_H_
#define _GPU_MICROVM_VMM_NVMM_H_

#include <stdbool.h>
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

int microvm_run_nvmm(const struct microvm_config *cfg);

#ifdef __cplusplus
}
#endif

#endif /* _GPU_MICROVM_VMM_NVMM_H_ */
