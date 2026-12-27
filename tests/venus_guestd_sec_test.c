/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Linux Guest Daemon (venus_guestd) Defensive Security Validation Suite.
 * Executes live against real venus_guestd in both:
 *   - Mode B1/B2: Linux 7.3.10 microVM guest (KVM / TCG) with real
 *     /bin/venus_guestd + libvenus_vaapi.so + virglrenderer Venus + --pci
 *   - Mode C: Host Linux ASan+UBSan / TSan + Mesa Lavapipe software Vulkan
 *
 * Covers 15 Guest Daemon findings:
 *   SEC-06, SEC-07, SEC-08, SEC-09, SEC-25, SEC-26, SEC-28, SEC-29,
 *   SEC-30, SEC-31, SEC-49, SEC-50 (guest), SEC-51, SEC-52, SEC-59
 *
 * Uniform test protocol:
 *   --guestd <path>       Path to venus_guestd binary (default /bin/venus_guestd)
 *   --only SEC-XX         Run only the named finding
 *   --strict              Exit non-zero if any finding reproduces (default)
 *   --audit               Run all selected findings without aborting, exit 0
 *   --mode B1|B2|C        Tag MODE= column in output (default C)
 *   --vaapi-helper <so>   Optional VENUS_VAAPI_HELPER path for video tests
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_kms_wire.h>
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>
#include <graphics/venus/venus_vk_wire.h>
#include "../guest/venus_seccomp.h"

enum sec_status {
	SEC_HARDENED = 0,
	SEC_REPRODUCED = 1,
	SEC_NOT_REPRODUCED = 2,
};

struct run_opts {
	const char *guestd_path;
	const char *only;
	const char *mode;
	const char *vaapi_helper;
	bool strict;
};

static const char *
status_str(enum sec_status st)
{
	switch (st) {
		case SEC_HARDENED:
			return "HARDENED";
		case SEC_REPRODUCED:
			return "REPRODUCED";
		case SEC_NOT_REPRODUCED:
		default:
			return "NOT_REPRODUCED";
	}
}

static bool
should_run(const struct run_opts *opts, const char *id)
{
	return opts->only == NULL || strcmp(opts->only, id) == 0;
}

static double
now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

/* -------------------------------------------------------------------------- */
/* Minimal Embedded Test Media (SPIR-V shaders + 64x64 & 128x128 H.264 IDR)   */
/* -------------------------------------------------------------------------- */

static const uint32_t kTestVertSpv[186] = {
	0x07230203U, 0x00010000U, 0x00000000U, 0x00000028U, 0x00000000U, 0x00020011U,
	0x00000001U, 0x0003000eU, 0x00000000U, 0x00000001U, 0x0009000fU, 0x00000000U,
	0x00000003U, 0x6e69616dU, 0x00000000U, 0x0000000cU, 0x0000000eU, 0x0000000fU,
	0x00000011U, 0x00040047U, 0x0000000cU, 0x0000000bU, 0x00000000U, 0x00040047U,
	0x0000000eU, 0x0000001eU, 0x00000000U, 0x00040047U, 0x0000000fU, 0x0000001eU,
	0x00000001U, 0x00040047U, 0x00000011U, 0x0000001eU, 0x00000000U, 0x00030047U,
	0x00000012U, 0x00000002U, 0x00040048U, 0x00000012U, 0x00000000U, 0x00000005U,
	0x00050048U, 0x00000012U, 0x00000000U, 0x00000023U, 0x00000000U, 0x00050048U,
	0x00000012U, 0x00000000U, 0x00000007U, 0x00000010U, 0x00020013U, 0x00000001U,
	0x00030021U, 0x00000002U, 0x00000001U, 0x00030016U, 0x00000004U, 0x00000020U,
	0x00040017U, 0x00000005U, 0x00000004U, 0x00000003U, 0x00040017U, 0x00000006U,
	0x00000004U, 0x00000004U, 0x00040018U, 0x00000007U, 0x00000006U, 0x00000004U,
	0x00040015U, 0x00000009U, 0x00000020U, 0x00000001U, 0x0004002bU, 0x00000004U,
	0x00000008U, 0x3f800000U, 0x0004002bU, 0x00000009U, 0x0000000aU, 0x00000000U,
	0x00040020U, 0x0000000bU, 0x00000003U, 0x00000006U, 0x0004003bU, 0x0000000bU,
	0x0000000cU, 0x00000003U, 0x00040020U, 0x0000000dU, 0x00000001U, 0x00000005U,
	0x0004003bU, 0x0000000dU, 0x0000000eU, 0x00000001U, 0x0004003bU, 0x0000000dU,
	0x0000000fU, 0x00000001U, 0x00040020U, 0x00000010U, 0x00000003U, 0x00000005U,
	0x0004003bU, 0x00000010U, 0x00000011U, 0x00000003U, 0x0003001eU, 0x00000012U,
	0x00000007U, 0x00040020U, 0x00000013U, 0x00000009U, 0x00000012U, 0x0004003bU,
	0x00000013U, 0x00000014U, 0x00000009U, 0x00040020U, 0x00000015U, 0x00000009U,
	0x00000007U, 0x00050036U, 0x00000001U, 0x00000003U, 0x00000000U, 0x00000002U,
	0x000200f8U, 0x00000016U, 0x0004003dU, 0x00000005U, 0x00000017U, 0x0000000eU,
	0x00050051U, 0x00000004U, 0x00000018U, 0x00000017U, 0x00000000U, 0x00050051U,
	0x00000004U, 0x00000019U, 0x00000017U, 0x00000001U, 0x00050051U, 0x00000004U,
	0x0000001aU, 0x00000017U, 0x00000002U, 0x00070050U, 0x00000006U, 0x0000001bU,
	0x00000018U, 0x00000019U, 0x0000001aU, 0x00000008U, 0x00050041U, 0x00000015U,
	0x0000001cU, 0x00000014U, 0x0000000aU, 0x0004003dU, 0x00000007U, 0x0000001dU,
	0x0000001cU, 0x00050091U, 0x00000006U, 0x0000001eU, 0x0000001dU, 0x0000001bU,
	0x0003003eU, 0x0000000cU, 0x0000001eU, 0x0004003dU, 0x00000005U, 0x0000001fU,
	0x0000000fU, 0x0003003eU, 0x00000011U, 0x0000001fU, 0x000100fdU, 0x00010038U,
};

static const uint32_t kTestFragSpv[102] = {
	0x07230203U, 0x00010000U, 0x00000000U, 0x00000019U, 0x00000000U, 0x00020011U,
	0x00000001U, 0x0003000eU, 0x00000000U, 0x00000001U, 0x0007000fU, 0x00000004U,
	0x00000003U, 0x6e69616dU, 0x00000000U, 0x0000000aU, 0x0000000cU, 0x00030010U,
	0x00000003U, 0x00000007U, 0x00040047U, 0x0000000aU, 0x0000001eU, 0x00000000U,
	0x00040047U, 0x0000000cU, 0x0000001eU, 0x00000000U, 0x00020013U, 0x00000001U,
	0x00030021U, 0x00000002U, 0x00000001U, 0x00030016U, 0x00000004U, 0x00000020U,
	0x00040017U, 0x00000005U, 0x00000004U, 0x00000003U, 0x00040017U, 0x00000006U,
	0x00000004U, 0x00000004U, 0x0004002bU, 0x00000004U, 0x00000008U, 0x3f800000U,
	0x00040020U, 0x00000009U, 0x00000001U, 0x00000005U, 0x0004003bU, 0x00000009U,
	0x0000000aU, 0x00000001U, 0x00040020U, 0x0000000bU, 0x00000003U, 0x00000006U,
	0x0004003bU, 0x0000000bU, 0x0000000cU, 0x00000003U, 0x00050036U, 0x00000001U,
	0x00000003U, 0x00000000U, 0x00000002U, 0x000200f8U, 0x0000000dU, 0x0004003dU,
	0x00000005U, 0x0000000eU, 0x0000000aU, 0x00050051U, 0x00000004U, 0x0000000fU,
	0x0000000eU, 0x00000000U, 0x00050051U, 0x00000004U, 0x00000010U, 0x0000000eU,
	0x00000001U, 0x00050051U, 0x00000004U, 0x00000011U, 0x0000000eU, 0x00000002U,
	0x00070050U, 0x00000006U, 0x00000012U, 0x0000000fU, 0x00000010U, 0x00000011U,
	0x00000008U, 0x0003003eU, 0x0000000cU, 0x00000012U, 0x000100fdU, 0x00010038U,
};

/* 64x64 SMPTE H.264 Annex-B IDR test frame (848 bytes) */
static const uint8_t kTestH264Frame64x64[] = {
	0x00, 0x00, 0x00, 0x01, 0x09, 0xf0, 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xd0, 0x0b, 0x8c, 0x68,
	0x42, 0x48, 0x07, 0x84, 0x42, 0x35, 0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80, 0x00, 0x00,
	0x00, 0x01, 0x65, 0xb8, 0x00, 0x04, 0x09, 0xff, 0xc3, 0xff, 0x0d, 0x45, 0x00, 0x01, 0x04, 0x8f,
	0x01, 0xe4, 0x20, 0xa9, 0x9f, 0xc4, 0x00, 0x01, 0x04, 0x00, 0x00, 0x10, 0x25, 0x88, 0x00, 0x08,
	0xd8, 0x1c, 0x22, 0x11, 0x72, 0x1c, 0x22, 0x11, 0x72, 0x3f, 0x72, 0xbe, 0xe7, 0xff, 0xfe, 0x1a,
	0x81, 0xc4, 0x02, 0x0e, 0x83, 0xe0, 0x3c, 0xc4, 0xa9, 0x9d, 0xdc, 0x40, 0x00, 0x3c, 0x00, 0x02,
	0x10, 0x11, 0x00, 0x00, 0x90, 0x00, 0x08, 0x4d, 0xc3, 0x80, 0x01, 0x70, 0x05, 0x07, 0xdc, 0x1c,
	0x00, 0x80, 0x1a, 0x01, 0xc0, 0x00, 0xb8, 0x02, 0x83, 0xee, 0x0e, 0x00, 0x40, 0x0d, 0x00, 0xe0,
	0x00, 0x48, 0x06, 0x04, 0x5c, 0x3c, 0x60, 0x1c, 0x00, 0x09, 0x00, 0xc0, 0x8b, 0x87, 0x8c, 0x3f,
	0xff, 0xf0, 0xd6, 0x28, 0x00, 0x08, 0x02, 0xf8, 0x0f, 0x21, 0x07, 0x4c, 0xe2, 0x00, 0x01, 0xf0,
	0x00, 0x10, 0x74, 0x88, 0x00, 0x02, 0x08, 0x60, 0x00, 0x21, 0xc5, 0x1c, 0x00, 0x0b, 0x00, 0x00,
	0x80, 0x4b, 0x03, 0x80, 0x08, 0x01, 0xa0, 0x38, 0x00, 0x16, 0x00, 0x01, 0x00, 0x96, 0x07, 0x00,
	0x10, 0x03, 0x40, 0x70, 0x00, 0x38, 0x00, 0x02, 0x03, 0xac, 0x1c, 0x30, 0x1c, 0x00, 0x0e, 0x00,
	0x00, 0x80, 0xeb, 0x07, 0x0c, 0x3f, 0xff, 0xf0, 0x57, 0xf0, 0x38, 0x80, 0x41, 0xd0, 0x71, 0x00,
	0x00, 0x41, 0x3c, 0x00, 0x04, 0x1f, 0x22, 0x00, 0x00, 0x82, 0x00, 0x00, 0x08, 0x30, 0xc3, 0x80,
	0x01, 0x70, 0x04, 0x07, 0xdc, 0xc3, 0x80, 0x01, 0x70, 0x04, 0x07, 0xdc, 0xc3, 0x80, 0x01, 0x20,
	0x1c, 0x11, 0x73, 0x0e, 0x00, 0x04, 0x80, 0x70, 0x45, 0xcd, 0x39, 0x39, 0x9c, 0xaa, 0x59, 0x4e,
	0x56, 0x13, 0x97, 0xfc, 0x3c, 0x70, 0x00, 0xb0, 0xec, 0x0e, 0x00, 0x07, 0x40, 0x00, 0x40, 0x78,
	0x00, 0x7b, 0x2e, 0xe0, 0x3c, 0x84, 0x1d, 0x33, 0xe2, 0x00, 0x00, 0x81, 0x98, 0x00, 0x08, 0x0b,
	0x21, 0x00, 0x08, 0xab, 0x03, 0x80, 0x01, 0x10, 0x38, 0x5c, 0xb0, 0xe0, 0x00, 0x44, 0x0e, 0x17,
	0x2f, 0x06, 0x4a, 0x59, 0x49, 0x4b, 0xff, 0x80, 0x60, 0x1b, 0x0e, 0xc0, 0x0e, 0x00, 0x94, 0x98,
	0x04, 0x1b, 0xbd, 0x06, 0xda, 0xbf, 0xe0, 0x03, 0x5e, 0x62, 0x61, 0x53, 0xc4, 0x34, 0xf5, 0x7b,
	0x72, 0x0f, 0x05, 0x83, 0x00, 0x00, 0x80, 0x48, 0x01, 0x10, 0x48, 0x00, 0x08, 0x25, 0xe0, 0x00,
	0x10, 0x2c, 0xc0, 0x03, 0xc5, 0xb1, 0xaa, 0xb0, 0x9e, 0xd2, 0x48, 0x84, 0x03, 0xa7, 0xc2, 0x92,
	0x90, 0x3b, 0x00, 0x25, 0x09, 0x8c, 0x22, 0x8f, 0x20, 0x81, 0x26, 0x54, 0x2a, 0x7c, 0x56, 0x9e,
	0x60, 0x06, 0x5e, 0x41, 0x42, 0x4d, 0xbc, 0x9f, 0x7f, 0xc3, 0x87, 0x61, 0xdc, 0x0e, 0x04, 0x05,
	0x1c, 0xcb, 0xe0, 0x02, 0x90, 0x69, 0xc7, 0x43, 0x8b, 0x71, 0x4f, 0x3d, 0x5e, 0xf8, 0x40, 0x3c,
	0x98, 0x20, 0x00, 0x10, 0x09, 0x00, 0x01, 0x01, 0x60, 0x40, 0x27, 0x83, 0x91, 0x0e, 0x9c, 0x57,
	0xde, 0x86, 0x6e, 0xd0, 0x4f, 0x42, 0xa8, 0x49, 0x01, 0x53, 0xec, 0x16, 0x46, 0x18, 0xde, 0x0b,
	0x26, 0x77, 0x88, 0x01, 0xad, 0xda, 0x09, 0xd0, 0x00, 0x22, 0x76, 0x30, 0x01, 0x00, 0xc7, 0x53,
	0xef, 0xf8, 0x0e, 0x01, 0x06, 0x1d, 0xf4, 0x18, 0x01, 0xe4, 0x01, 0x87, 0x43, 0x00, 0x53, 0xa6,
	0x4a, 0x06, 0xda, 0xbf, 0xf5, 0x84, 0x00, 0x02, 0x01, 0x20, 0x04, 0x04, 0x19, 0x08, 0x00, 0x04,
	0x00, 0x81, 0x02, 0xd7, 0xc1, 0x19, 0x18, 0xc8, 0xe7, 0x30, 0x41, 0x7f, 0x25, 0xff, 0xef, 0x08,
	0x00, 0x02, 0x00, 0x60, 0xa9, 0x78, 0x10, 0xd1, 0x0d, 0x0c, 0x42, 0x8a, 0x72, 0x8a, 0x10, 0xf9,
	0x34, 0xe5, 0xfc, 0x40, 0x3f, 0xec, 0x34, 0x41, 0x40, 0x00, 0x9f, 0x81, 0xc0, 0x00, 0xc0, 0x00,
	0x08, 0x09, 0x80, 0x14, 0x83, 0xe2, 0x00, 0x00, 0x80, 0x18, 0x0b, 0x10, 0x00, 0x04, 0x04, 0xc0,
	0x00, 0x40, 0x77, 0x92, 0x6e, 0x49, 0x37, 0x30, 0xe0, 0x08, 0x73, 0xee, 0x43, 0x80, 0x21, 0xcf,
	0xb9, 0x0e, 0x1f, 0xfe, 0x0a, 0xf0, 0x1c, 0x00, 0x0c, 0x00, 0x18, 0x0c, 0x6d, 0x33, 0x84, 0x20,
	0x30, 0x01, 0xc0, 0x05, 0x04, 0x20, 0x0c, 0x0a, 0x08, 0x10, 0x08, 0x0f, 0x0f, 0x1c, 0x08, 0x0f,
	0x08, 0x84, 0x00, 0xe1, 0xe3, 0x90, 0x03, 0x87, 0x0c, 0x03, 0xff, 0x85, 0xa2, 0x80, 0x30, 0x5d,
	0x12, 0x67, 0x28, 0x24, 0x83, 0xe1, 0x80, 0x00, 0x80, 0x00, 0x0e, 0x00, 0x1f, 0x03, 0x80, 0x00,
	0x80, 0x90, 0x00, 0x16, 0x60, 0x23, 0x57, 0x24, 0x18, 0xd1, 0x7b, 0x80, 0x07, 0x41, 0x9c, 0x2f,
	0xb8, 0xb8, 0x2f, 0x73, 0xda, 0x01, 0x5f, 0xde, 0x01, 0x40, 0x08, 0x0c, 0xa6, 0x10, 0xad, 0x35,
	0xac, 0xc6, 0xa6, 0x3e, 0x00, 0x4a, 0x01, 0xb6, 0x13, 0xf9, 0xea, 0x20, 0xec, 0x9c, 0x1d, 0xa3,
	0x40, 0x08, 0x90, 0x66, 0x77, 0x38, 0x6c, 0xe3, 0x6f, 0xf6, 0xf0, 0x58, 0xb0, 0x02, 0xe9, 0x15,
	0x1b, 0x4c, 0xfe, 0xd0, 0xbe, 0x06, 0x81, 0x1a, 0x26, 0xf0, 0x84, 0xfc, 0x94, 0xe2, 0x3f, 0x4f,
	0xff, 0xed, 0x02, 0x7d, 0x32, 0xc1, 0xc8, 0x42, 0x18, 0xdc, 0xff, 0xf9, 0xcf, 0x20, 0x81, 0xa6,
	0x89, 0xf1, 0xe8, 0xcb, 0x5e, 0xef, 0xda, 0x10, 0x71, 0x36, 0x4f, 0x54, 0xae, 0xa1, 0x0b, 0x4c,
	0x6b, 0xfc, 0xe0, 0x41, 0xcb, 0x25, 0x88, 0xc5, 0x8d, 0xa2, 0xb1, 0xc5, 0xe1, 0xff, 0x80, 0x10,
	0xb0, 0x7b, 0x8c, 0x2a, 0x23, 0x39, 0xe4, 0x52, 0x3b, 0x41, 0x90, 0x17, 0xc6, 0xe7, 0xda, 0xd5,
	0x7f, 0x5f, 0xad, 0xf7, 0xf7, 0x04, 0x2b, 0x97, 0x88, 0x57, 0xc9, 0xb9, 0x0e, 0xd9, 0xb9, 0x20,
	0x04, 0x04, 0x45, 0x15, 0x74, 0x93, 0xa4, 0xc9, 0xff, 0xff, 0xfa, 0x80, 0x54, 0x0b, 0x51, 0x33,
	0x07, 0xdc, 0xb4, 0xaf, 0xbf, 0xb4, 0x04, 0xdf, 0x19, 0x55, 0x18, 0x10, 0xf3, 0xf1, 0x17, 0xe8,
};

/* 128x128 H.264 Annex-B IDR test frame (72 bytes) for mid-stream SPS resolution flip */
static const uint8_t kTestH264Frame128x128[] = {
	0x00, 0x00, 0x00, 0x01, 0x09, 0x10, 0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x10, 0x14, 0xac, 0xb8,
	0x40, 0x8d, 0x80, 0xb5, 0x06, 0x06, 0x06, 0xa5, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x03,
	0x00, 0x3c, 0x84, 0x00, 0x00, 0x00, 0x01, 0x68, 0xee, 0x32, 0xc8, 0xb0, 0x00, 0x00, 0x00, 0x01,
	0x65, 0x88, 0x84, 0x09, 0x7f, 0x10, 0x63, 0x2f, 0xff, 0x0f, 0x01, 0xf5, 0x75, 0xe3, 0xe0, 0x04,
	0x19, 0x80, 0xcb, 0x9d, 0x9e, 0xc5, 0x01, 0x23,
};

/* -------------------------------------------------------------------------- */
/* Daemon Lifecycle & Log / Proc Inspection Helpers                           */
/* -------------------------------------------------------------------------- */

struct guestd_proc {
	pid_t pid;
	char sock[128];
	char log_path[160];
	int exit_status;
	bool exited;
};

static bool
spawn_guestd(const struct run_opts *opts, const char *tag, const char *shm_mb,
	const char *kms_delay_ms, bool allow_sw_video, struct guestd_proc *out)
{
	memset(out, 0, sizeof(*out));
	out->pid = -1;
	snprintf(out->sock, sizeof(out->sock), "/tmp/vsec_%s_%d.sock", tag, (int)getpid());
	snprintf(out->log_path, sizeof(out->log_path), "/tmp/vsec_%s_%d.log", tag, (int)getpid());
	unlink(out->sock);
	unlink(out->log_path);

	pid_t pid = fork();
	if (pid == 0) {
		int lfd = open(out->log_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (lfd >= 0) {
			dup2(lfd, STDOUT_FILENO);
			dup2(lfd, STDERR_FILENO);
			if (lfd > 2)
				close(lfd);
		}
		if (allow_sw_video)
			setenv("VENUS_VIDEO_ALLOW_SW_TEST", "1", 1);
		if (opts->vaapi_helper != NULL && opts->vaapi_helper[0] != '\0')
			setenv("VENUS_VAAPI_HELPER", opts->vaapi_helper, 1);

		const char *argv[12];
		int n = 0;
		argv[n++] = opts->guestd_path;
		argv[n++] = "--loopback";
		argv[n++] = out->sock;
		argv[n++] = "--shm-mb";
		argv[n++] = shm_mb;
		argv[n++] = "--gpu";
		argv[n++] = "cpu";
		if (kms_delay_ms != NULL) {
			argv[n++] = "--test-kms-delay-ms";
			argv[n++] = kms_delay_ms;
		}
		argv[n++] = NULL;
		execv(opts->guestd_path, (char *const *)argv);
		_exit(127);
	}
	if (pid < 0)
		return false;
	out->pid = pid;

	for (int i = 0; i < 250; i++) {
		struct stat st;
		if (stat(out->sock, &st) == 0)
			return true;
		int wstatus = 0;
		if (waitpid(pid, &wstatus, WNOHANG) == pid) {
			out->exited = true;
			out->exit_status = wstatus;
			return false;
		}
		usleep(20000);
	}
	kill(pid, SIGKILL);
	waitpid(pid, &out->exit_status, 0);
	out->exited = true;
	return false;
}

static bool
guestd_poll_exited(struct guestd_proc *p)
{
	if (p->exited || p->pid <= 0)
		return p->exited;
	int st = 0;
	if (waitpid(p->pid, &st, WNOHANG) == p->pid) {
		p->exited = true;
		p->exit_status = st;
		return true;
	}
	return false;
}

static void
stop_guestd(struct guestd_proc *p, bool keep_log)
{
	if (p->pid > 0 && !p->exited) {
		kill(p->pid, SIGTERM);
		int st = 0;
		bool reaped = false;
		for (int i = 0; i < 60; i++) {
			if (waitpid(p->pid, &st, WNOHANG) == p->pid) {
				p->exited = true;
				p->exit_status = st;
				reaped = true;
				break;
			}
			usleep(20000);
		}
		if (!reaped) {
			kill(p->pid, SIGKILL);
			if (waitpid(p->pid, &st, 0) == p->pid) {
				p->exited = true;
				p->exit_status = st;
			}
		}
	}
	if (p->sock[0] != '\0')
		unlink(p->sock);
	if (!keep_log && p->log_path[0] != '\0')
		unlink(p->log_path);
}

static bool
file_contains(const char *path, const char *needle)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	char buf[16384];
	bool found = false;
	ssize_t n;
	while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
		buf[n] = '\0';
		if (strstr(buf, needle) != NULL) {
			found = true;
			break;
		}
	}
	close(fd);
	return found;
}

static bool
guestd_log_has_sanitizer_hit(const struct guestd_proc *p, char *kind_out, size_t cap)
{
	const char *markers[] = {
		"AddressSanitizer",
		"ThreadSanitizer",
		"UndefinedBehaviorSanitizer",
		"runtime error:",
		"ERROR: LeakSanitizer",
	};
	for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
		if (file_contains(p->log_path, markers[i])) {
			snprintf(kind_out, cap, "%s", markers[i]);
			return true;
		}
	}
	if (p->exited && WIFSIGNALED(p->exit_status)) {
		snprintf(kind_out, cap, "SIG%d", WTERMSIG(p->exit_status));
		return true;
	}
	return false;
}

static uint64_t
read_proc_cpu_ticks(pid_t pid)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	char buf[1024];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	const char *rp = strrchr(buf, ')');
	if (rp == NULL)
		return 0;
	/* After ") ", fields start at #3 (state). utime is #14, stime is #15. */
	const char *p = rp + 2;
	unsigned long utime = 0, stime = 0;
	int field = 3;
	while (*p != '\0' && field <= 15) {
		while (*p == ' ')
			p++;
		if (field == 14)
			utime = strtoul(p, NULL, 10);
		else if (field == 15)
			stime = strtoul(p, NULL, 10);
		while (*p != '\0' && *p != ' ')
			p++;
		field++;
	}
	return (uint64_t)utime + (uint64_t)stime;
}

static int
count_non_cloexec_fds(pid_t pid, char *sample_out, size_t sample_cap)
{
	char dir_path[64];
	snprintf(dir_path, sizeof(dir_path), "/proc/%d/fdinfo", (int)pid);
	DIR *d = opendir(dir_path);
	if (d == NULL)
		return -1;
	int count = 0;
	if (sample_cap > 0)
		sample_out[0] = '\0';
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		int fdnum = atoi(de->d_name);
		if (fdnum <= 2)
			continue;
		char fipath[128];
		snprintf(fipath, sizeof(fipath), "/proc/%d/fdinfo/%d", (int)pid, fdnum);
		FILE *fp = fopen(fipath, "re");
		if (fp == NULL)
			continue;
		char line[256];
		unsigned long flags = 0;
		bool got_flags = false;
		while (fgets(line, sizeof(line), fp) != NULL) {
			if (strncmp(line, "flags:", 6) == 0) {
				flags = strtoul(line + 6, NULL, 8);
				got_flags = true;
				break;
			}
		}
		fclose(fp);
		if (got_flags && (flags & O_CLOEXEC) == 0) {
			count++;
			if (sample_out != NULL && sample_out[0] == '\0') {
				char lnk[128], tgt[128];
				snprintf(lnk, sizeof(lnk), "/proc/%d/fd/%d", (int)pid, fdnum);
				ssize_t rn = readlink(lnk, tgt, sizeof(tgt) - 1);
				if (rn > 0) {
					tgt[rn] = '\0';
					snprintf(sample_out, sample_cap, "fd%d(%.80s,flags=0%lo)",
						fdnum, tgt, flags);
				} else {
					snprintf(sample_out, sample_cap, "fd%d(flags=0%lo)", fdnum, flags);
				}
			}
		}
	}
	closedir(d);
	return count;
}

/* -------------------------------------------------------------------------- */
/* Raw Loopback SHM Client (Bypasses Client-Side Filtering & Allows Tamper)   */
/* -------------------------------------------------------------------------- */

struct raw_chan {
	int sock_fd;
	int shm_fd;
	uint8_t *shm_base;
	uint64_t shm_size;
	uint32_t channel_id;
	uint32_t channel_flags;
	struct venus_shm_header *hdr;
	struct venus_shm_layout layout;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	uint64_t next_req_id;
};

static bool
raw_chan_connect(const char *sock_path, uint32_t chan_class, struct raw_chan *rc)
{
	memset(rc, 0, sizeof(*rc));
	rc->sock_fd = -1;
	rc->shm_fd = -1;

	int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sfd < 0)
		return false;
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
	if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(sfd);
		return false;
	}

	struct venus_ctrl_msg req;
	memset(&req, 0, sizeof(req));
	req.magic = VENUS_CTRL_MAGIC;
	req.type = VENUS_CTRL_ATTACH_REQ;
	req.channel_class = chan_class;
	if (send(sfd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
		close(sfd);
		return false;
	}

	struct venus_ctrl_msg rsp;
	struct iovec iov = { &rsp, sizeof(rsp) };
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} cmsg_buf;
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	memset(&cmsg_buf, 0, sizeof(cmsg_buf));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cmsg_buf.buf;
	mh.msg_controllen = sizeof(cmsg_buf.buf);
	if (recvmsg(sfd, &mh, MSG_WAITALL) != (ssize_t)sizeof(rsp) || rsp.status != VENUS_OK) {
		close(sfd);
		return false;
	}
	int shm_fd = -1;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
			memcpy(&shm_fd, CMSG_DATA(cm), sizeof(int));
			break;
		}
	}
	if (shm_fd < 0 || rsp.shm_size < VENUS_SHM_HEADER_SIZE) {
		if (shm_fd >= 0)
			close(shm_fd);
		close(sfd);
		return false;
	}
	void *map = mmap(NULL, (size_t)rsp.shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
	if (map == MAP_FAILED) {
		close(shm_fd);
		close(sfd);
		return false;
	}
	rc->sock_fd = sfd;
	rc->shm_fd = shm_fd;
	rc->shm_base = (uint8_t *)map;
	rc->shm_size = rsp.shm_size;
	rc->channel_id = rsp.channel_id;
	rc->channel_flags = rsp.channel_class;
	rc->hdr = (struct venus_shm_header *)map;
	if (venus_shm_validate_layout(rc->hdr, rc->shm_size, &rc->layout) != 0) {
		munmap(map, (size_t)rsp.shm_size);
		close(shm_fd);
		close(sfd);
		return false;
	}
	venus_ring_bind_h2g_layout(rc->hdr, &rc->layout, true, &rc->h2g);
	venus_ring_bind_g2h_layout(rc->hdr, &rc->layout, true, &rc->g2h);
	return true;
}

static void
raw_chan_close(struct raw_chan *rc)
{
	if (rc->shm_base != NULL)
		munmap(rc->shm_base, (size_t)rc->shm_size);
	if (rc->shm_fd >= 0)
		close(rc->shm_fd);
	if (rc->sock_fd >= 0)
		close(rc->sock_fd);
	memset(rc, 0, sizeof(*rc));
	rc->sock_fd = -1;
	rc->shm_fd = -1;
}

static void
raw_chan_kick(struct raw_chan *rc)
{
	struct venus_ctrl_msg k;
	memset(&k, 0, sizeof(k));
	k.magic = VENUS_CTRL_MAGIC;
	k.type = VENUS_CTRL_KICK_GUEST;
	k.channel_id = rc->channel_id;
	(void)send(rc->sock_fd, &k, sizeof(k), MSG_NOSIGNAL);
	venus_atomic_store_rel(&rc->hdr->h2g_doorbells,
		venus_atomic_load_rlx(&rc->hdr->h2g_doorbells) + 1U);
}

static int
raw_chan_rpc(struct raw_chan *rc, uint32_t opcode, uint32_t ctx_id,
	const void *payload, uint32_t payload_len,
	struct venus_msg_header *rsp_hdr, void *rsp_buf, uint32_t rsp_cap,
	uint32_t timeout_ms)
{
	struct venus_msg_header req;
	memset(&req, 0, sizeof(req));
	req.opcode = opcode;
	req.flags = VENUS_MSG_FLAG_SYNC;
	req.ctx_id = ctx_id;
	req.request_id = ++rc->next_req_id;
	bool notify = false;
	int prc = venus_ring_push(&rc->h2g, &req, payload, payload_len, &notify);
	if (prc != 0)
		return prc;
	raw_chan_kick(rc);

	double deadline = now_ms() + (double)timeout_ms;
	while (now_ms() < deadline) {
		struct venus_msg_header h;
		uint8_t tmp[VENUS_MAX_MSG_PAYLOAD];
		int pop = venus_ring_pop(&rc->g2h, &h, tmp, sizeof(tmp));
		if (pop == 0) {
			if (h.request_id == req.request_id) {
				if (rsp_hdr != NULL)
					*rsp_hdr = h;
				if (rsp_buf != NULL && h.payload_size > 0) {
					uint32_t cp = (h.payload_size < rsp_cap) ? h.payload_size : rsp_cap;
					memcpy(rsp_buf, tmp, cp);
				}
				return h.status;
			}
			continue;
		}
		if (pop != VENUS_ERR_AGAIN)
			return pop;
		usleep(500);
	}
	return VENUS_ERR_TIMEDOUT;
}

/* -------------------------------------------------------------------------- */
/* RVKS Helper Calls                                                          */
/* -------------------------------------------------------------------------- */

static int
rvk_exec_raw(struct venus_client *vc, uint32_t ctx_id, const void *req,
	uint32_t req_len, struct rvk_rsp_hdr *out_hdr, void *out_extra,
	uint32_t extra_cap, uint32_t *out_total)
{
	uint8_t rsp[4096];
	uint32_t rlen = 0;
	int rc = venus_client_vk_exec(vc, ctx_id, req, req_len, rsp, sizeof(rsp), &rlen);
	if (rc != 0)
		return rc;
	if (rlen < sizeof(struct rvk_rsp_hdr))
		return VENUS_ERR_PROTO;
	struct rvk_rsp_hdr h;
	memcpy(&h, rsp, sizeof(h));
	if (out_hdr != NULL)
		*out_hdr = h;
	if (out_extra != NULL && rlen > sizeof(h)) {
		uint32_t cp = rlen - (uint32_t)sizeof(h);
		if (cp > extra_cap)
			cp = extra_cap;
		memcpy(out_extra, rsp + sizeof(h), cp);
	}
	if (out_total != NULL)
		*out_total = rlen;
	return 0;
}

static bool
rvk_get_phys_props(struct venus_client *vc, uint32_t ctx_id,
	struct rvk_rsp_phys_props *out_props)
{
	struct rvk_req_hdr req;
	memset(&req, 0, sizeof(req));
	req.magic = RVK_WIRE_MAGIC;
	req.op = RVK_OP_GET_PHYS_PROPS;
	struct rvk_rsp_hdr rh;
	memset(&rh, 0, sizeof(rh));
	uint32_t rlen = 0;
	if (rvk_exec_raw(vc, ctx_id, &req, sizeof(req), &rh, out_props,
			sizeof(*out_props), &rlen) != 0)
		return false;
	return rh.vk_result == 0 && rlen >= sizeof(rh) + sizeof(*out_props);
}

static uint32_t
rvk_find_mem_type(const struct rvk_rsp_phys_props *pp, uint32_t type_bits,
	uint32_t req_flags)
{
	for (uint32_t i = 0; i < pp->mem_type_count && i < 32U; i++) {
		if ((type_bits & (1U << i)) != 0 &&
		    (pp->mem_types[i].property_flags & req_flags) == req_flags)
			return i;
	}
	return UINT32_MAX;
}

static bool
rvk_create_bound_buffer(struct venus_client *vc, uint32_t ctx_id,
	const struct rvk_rsp_phys_props *pp, uint32_t buf_id, uint32_t mem_id,
	uint64_t size, uint32_t usage, uint32_t shm_res_id, uint64_t shm_off)
{
	struct rvk_req_create_buffer cb;
	memset(&cb, 0, sizeof(cb));
	cb.hdr.magic = RVK_WIRE_MAGIC;
	cb.hdr.op = RVK_OP_CREATE_BUFFER;
	cb.hdr.obj_id = buf_id;
	cb.size = size;
	cb.usage = usage;

	struct rvk_rsp_hdr rh;
	struct {
		uint64_t size;
		uint64_t alignment;
		uint32_t memory_type_bits;
		uint32_t reserved;
	} mr;
	memset(&mr, 0, sizeof(mr));
	if (rvk_exec_raw(vc, ctx_id, &cb, sizeof(cb), &rh, &mr, sizeof(mr), NULL) != 0 ||
	    rh.vk_result != 0)
		return false;

	uint32_t mt = rvk_find_mem_type(pp, mr.memory_type_bits, 0x6U /* HOST_VIS|COH */);
	if (mt == UINT32_MAX)
		mt = rvk_find_mem_type(pp, mr.memory_type_bits, 0U);
	if (mt == UINT32_MAX)
		return false;

	struct rvk_req_alloc_mem am;
	memset(&am, 0, sizeof(am));
	am.hdr.magic = RVK_WIRE_MAGIC;
	am.hdr.op = RVK_OP_ALLOC_MEM;
	am.hdr.obj_id = mem_id;
	am.size = (mr.size > size) ? mr.size : size;
	am.mem_type_index = mt;
	am.shm_resource_id = shm_res_id;
	am.shm_offset = shm_off;
	if (rvk_exec_raw(vc, ctx_id, &am, sizeof(am), &rh, NULL, 0, NULL) != 0 ||
	    rh.vk_result != 0)
		return false;

	struct rvk_req_bind_mem bm;
	memset(&bm, 0, sizeof(bm));
	bm.hdr.magic = RVK_WIRE_MAGIC;
	bm.hdr.op = RVK_OP_BIND_BUFFER_MEM;
	bm.hdr.obj_id = buf_id;
	bm.mem_id = mem_id;
	if (rvk_exec_raw(vc, ctx_id, &bm, sizeof(bm), &rh, NULL, 0, NULL) != 0 ||
	    rh.vk_result != 0)
		return false;
	return true;
}

static bool
rvk_create_bound_image(struct venus_client *vc, uint32_t ctx_id,
	const struct rvk_rsp_phys_props *pp, uint32_t img_id, uint32_t mem_id,
	uint32_t vk_format, uint32_t width, uint32_t height, uint32_t usage)
{
	struct rvk_req_create_image ci;
	memset(&ci, 0, sizeof(ci));
	ci.hdr.magic = RVK_WIRE_MAGIC;
	ci.hdr.op = RVK_OP_CREATE_IMAGE;
	ci.hdr.obj_id = img_id;
	ci.image_type = 1U; /* VK_IMAGE_TYPE_2D */
	ci.format = vk_format;
	ci.width = width;
	ci.height = height;
	ci.depth = 1U;
	ci.mip_levels = 1U;
	ci.array_layers = 1U;
	ci.samples = 1U;
	ci.tiling = 0U; /* OPTIMAL */
	ci.usage = usage;
	ci.initial_layout = 0U; /* UNDEFINED */

	struct rvk_rsp_hdr rh;
	struct {
		uint64_t size;
		uint64_t alignment;
		uint32_t memory_type_bits;
		uint32_t reserved;
	} mr;
	memset(&mr, 0, sizeof(mr));
	if (rvk_exec_raw(vc, ctx_id, &ci, sizeof(ci), &rh, &mr, sizeof(mr), NULL) != 0 ||
	    rh.vk_result != 0)
		return false;

	uint32_t mt = rvk_find_mem_type(pp, mr.memory_type_bits, 0U);
	if (mt == UINT32_MAX)
		return false;

	struct rvk_req_alloc_mem am;
	memset(&am, 0, sizeof(am));
	am.hdr.magic = RVK_WIRE_MAGIC;
	am.hdr.op = RVK_OP_ALLOC_MEM;
	am.hdr.obj_id = mem_id;
	am.size = mr.size;
	am.mem_type_index = mt;
	if (rvk_exec_raw(vc, ctx_id, &am, sizeof(am), &rh, NULL, 0, NULL) != 0 ||
	    rh.vk_result != 0)
		return false;

	struct rvk_req_bind_mem bm;
	memset(&bm, 0, sizeof(bm));
	bm.hdr.magic = RVK_WIRE_MAGIC;
	bm.hdr.op = RVK_OP_BIND_IMAGE_MEM;
	bm.hdr.obj_id = img_id;
	bm.mem_id = mem_id;
	if (rvk_exec_raw(vc, ctx_id, &bm, sizeof(bm), &rh, NULL, 0, NULL) != 0 ||
	    rh.vk_result != 0)
		return false;
	return true;
}

/* -------------------------------------------------------------------------- */
/* SEC-06: Cross-Thread Vulkan Queue/CmdBuf/vkDeviceWaitIdle Race             */
/* -------------------------------------------------------------------------- */

struct sec06_kms_arg {
	struct venus_client *kms;
	struct venus_blob fb;
	_Atomic bool stop;
	int presents_ok;
	int errors;
};

static void *
sec06_kms_thread(void *arg)
{
	struct sec06_kms_arg *a = (struct sec06_kms_arg *)arg;
	uint32_t seq = 1;
	while (!atomic_load(&a->stop) && seq <= 60) {
		/* Alternate dimensions (128x128 <-> 160x160) so kms_worker also
		 * calls kms_ensure_vk_targets() -> vkDeviceWaitIdle without vk_lock,
		 * while overlay_count == 0 keeps can_offload == true on kms_worker! */
		uint32_t dim = (seq & 1U) ? 128U : 160U;
		struct venus_cmd_kms_present_frame pf;
		struct venus_rsp_kms_present_frame pr;
		memset(&pf, 0, sizeof(pf));
		memset(&pr, 0, sizeof(pr));
		pf.output_id = 0;
		pf.flags = VENUS_KMS_PRESENT_READBACK_CRC;
		pf.desktop_resource_id = a->fb.resource_id;
		pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
		pf.desktop_shm_offset = a->fb.shm_offset;
		pf.desktop_width = dim;
		pf.desktop_height = dim;
		pf.desktop_stride = dim * 4U;
		pf.dirty_w = dim;
		pf.dirty_h = dim;
		pf.frame_seq = seq++;
		int rc = venus_client_kms_present_frame(a->kms, &pf, &pr);
		if (rc == 0)
			a->presents_ok++;
		else {
			a->errors++;
			break;
		}
	}
	return NULL;
}

static enum sec_status
test_sec_06(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec06", "16", "2", false, &gp)) {
		printf("SEC-06 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *c1 = NULL;
	if (venus_client_connect_ex(gp.sock, "s06_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect(gp.sock, "s06_c1", &c1) != 0) {
		if (c1) venus_client_disconnect(c1);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-06 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=client connect failed\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	uint32_t kms_ctx = 0, c1_ctx = 0;
	(void)venus_client_ctx_create(kms, VENUS_CAPSET_ID_VENUS, "kms", &kms_ctx);
	(void)venus_client_ctx_create(c1, VENUS_CAPSET_ID_VENUS, "c1", &c1_ctx);

	struct rvk_rsp_phys_props pp;
	memset(&pp, 0, sizeof(pp));
	if (!rvk_get_phys_props(c1, c1_ctx, &pp)) {
		venus_client_disconnect(c1);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-06 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=vk_ready=0 (no Vulkan ICD available in this environment)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_blob fb;
	memset(&fb, 0, sizeof(fb));
	if (venus_client_blob_create(kms, kms_ctx, VENUS_BLOB_MEM_GUEST,
			VENUS_BLOB_FLAG_MAPPABLE, 0, 256ULL * 256ULL * 4ULL, &fb) != 0) {
		venus_client_disconnect(c1);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-06 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=fb blob create failed\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct sec06_kms_arg karg;
	memset(&karg, 0, sizeof(karg));
	karg.kms = kms;
	karg.fb = fb;
	atomic_init(&karg.stop, false);

	pthread_t ktid;
	pthread_create(&ktid, NULL, sec06_kms_thread, &karg);

	/* Main thread drives Channel 1 RVKS SUBMIT_CMDS + CTX_DESTROY (unsynchronized
	 * g->vk_reusable_cmd / g->vk_queue / vkDeviceWaitIdle vs kms_worker!) */
	int submits_ok = 0;
	int rpc_errors = 0;
	double t_start = now_ms();
	for (int iter = 0; iter < 400 && (now_ms() - t_start) < 2500.0 &&
	     !guestd_poll_exited(&gp); iter++) {
		struct {
			struct rvk_req_submit_cmds req;
			struct rvk_cmd_memory_barrier mb;
		} pkt;
		memset(&pkt, 0, sizeof(pkt));
		pkt.req.hdr.magic = RVK_WIRE_MAGIC;
		pkt.req.hdr.op = RVK_OP_SUBMIT_CMDS;
		pkt.req.hdr.flags = RVK_SUBMIT_FLAG_SKIP_MEM_SYNC;
		pkt.req.cmd_bytes = (uint32_t)sizeof(pkt.mb);
		pkt.mb.hdr.op = RVK_CMD_MEMORY_BARRIER;
		pkt.mb.hdr.size = (uint32_t)sizeof(pkt.mb);
		pkt.mb.src_stage = 0x1000U;
		pkt.mb.dst_stage = 0x1000U;

		struct rvk_rsp_hdr rh;
		int rc = rvk_exec_raw(c1, c1_ctx, &pkt, sizeof(pkt), &rh, NULL, 0, NULL);
		if (rc == 0 && rh.vk_result == 0)
			submits_ok++;
		else {
			rpc_errors++;
			break;
		}
		if ((iter % 4) == 3) {
			/* Triggers guestd_vk_exec_destroy_state -> vkDeviceWaitIdle WITHOUT vk_lock! */
			(void)venus_client_ctx_destroy(c1, c1_ctx);
			if (venus_client_ctx_create(c1, VENUS_CAPSET_ID_VENUS, "c1", &c1_ctx) != 0) {
				rpc_errors++;
				break;
			}
		}
		if (karg.presents_ok >= 15)
			break;
	}

	atomic_store(&karg.stop, true);
	pthread_join(ktid, NULL);

	venus_client_disconnect(c1);
	venus_client_disconnect(kms);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	bool crashed = gp.exited && (WIFSIGNALED(gp.exit_status) ||
		(WIFEXITED(gp.exit_status) && WEXITSTATUS(gp.exit_status) != 0));
	bool repro = hit || crashed || rpc_errors > 0 || karg.errors > 0;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;

	printf("SEC-06 | STATUS=%s | MODE=%s | DETAIL=sanitizer=%s exited=%d(raw_status=%d) "
		"kms_presents=%d(err=%d) rvk_submits=%d(err=%d) log=%s\n",
		status_str(st), opts->mode, san_kind, gp.exited ? 1 : 0, gp.exit_status,
		karg.presents_ok, karg.errors, submits_ok, rpc_errors, gp.log_path);
	if (!repro)
		unlink(gp.log_path);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-07: 4x-8x Heap/SHM Buffer Overflow in RVK_OP_PRESENT_IMAGE             */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_07(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec07", "16", NULL, false, &gp)) {
		printf("SEC-07 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *vc = NULL;
	if (venus_client_connect(gp.sock, "s07", &vc) != 0) {
		stop_guestd(&gp, false);
		printf("SEC-07 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}
	uint32_t ctx = 0;
	(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "s07", &ctx);

	struct rvk_rsp_phys_props pp;
	memset(&pp, 0, sizeof(pp));
	if (!rvk_get_phys_props(vc, ctx, &pp)) {
		venus_client_disconnect(vc);
		stop_guestd(&gp, false);
		printf("SEC-07 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=vk_ready=0 (no Vulkan ICD available in this environment)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Create 256x256 image with VK_FORMAT_R32G32B32A32_SFLOAT (109 = 16 bytes/pixel!) */
	bool img_ok = rvk_create_bound_image(vc, ctx, &pp, 1U, 1U,
		109U /* VK_FORMAT_R32G32B32A32_SFLOAT */, 256U, 256U,
		0x1U /* TRANSFER_SRC */ | 0x10U /* COLOR_ATTACHMENT */);

	struct venus_blob dst_blob;
	memset(&dst_blob, 0, sizeof(dst_blob));
	uint32_t padded_stride = 256U * 4U + 4U; /* Force heap present_stg_buf (256 KiB) */
	int brc = venus_client_blob_create(vc, ctx, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0, (uint64_t)padded_stride * 256ULL, &dst_blob);

	struct rvk_req_present_image pr;
	memset(&pr, 0, sizeof(pr));
	pr.hdr.magic = RVK_WIRE_MAGIC;
	pr.hdr.op = RVK_OP_PRESENT_IMAGE;
	pr.hdr.obj_id = 1U;
	pr.src_layout = 0U; /* UNDEFINED */
	pr.dst_shm_resource_id = dst_blob.resource_id;
	pr.dst_shm_offset = dst_blob.shm_offset;
	pr.width = 256U;
	pr.height = 256U;
	pr.stride = padded_stride; /* 4-BPP staging buf while image is 16-BPP! */

	struct rvk_rsp_hdr rh;
	memset(&rh, 0, sizeof(rh));
	rh.vk_result = -999;
	int rc = -1;
	if (img_ok && brc == 0)
		rc = rvk_exec_raw(vc, ctx, &pr, sizeof(pr), &rh, NULL, 0, NULL);

	usleep(50000);
	venus_client_disconnect(vc);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	bool crashed = (rc != 0) || (gp.exited && (WIFSIGNALED(gp.exit_status) ||
		(WIFEXITED(gp.exit_status) && WEXITSTATUS(gp.exit_status) != 0)));
	/* Reproduces if ASan/SIGSEGV triggers OR if 16-BPP format was accepted (vk_result == 0)! */
	bool repro = hit || crashed || (img_ok && rc == 0 && rh.vk_result == 0);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;

	printf("SEC-07 | STATUS=%s | MODE=%s | DETAIL=fmt109_created=%d rpc_rc=%d vk_result=%d "
		"sanitizer=%s exited=%d(raw_status=%d) log=%s\n",
		status_str(st), opts->mode, img_ok ? 1 : 0, rc, rh.vk_result,
		san_kind, gp.exited ? 1 : 0, gp.exit_status, gp.log_path);
	if (!repro)
		unlink(gp.log_path);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-08: Unvalidated RVKS Copy Bounds, NULL Deref, Stack OOB, Dangling Mem  */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_08(const struct run_opts *opts)
{
	/* Probe vk_ready first */
	struct guestd_proc probe;
	if (!spawn_guestd(opts, "sec08p", "16", NULL, false, &probe)) {
		printf("SEC-08 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}
	struct venus_client *pvc = NULL;
	bool vk_ok = false;
	if (venus_client_connect(probe.sock, "s08p", &pvc) == 0) {
		uint32_t pctx = 0;
		(void)venus_client_ctx_create(pvc, VENUS_CAPSET_ID_VENUS, "p", &pctx);
		struct rvk_rsp_phys_props pp;
		vk_ok = rvk_get_phys_props(pvc, pctx, &pp);
		venus_client_disconnect(pvc);
	}
	stop_guestd(&probe, false);
	if (!vk_ok) {
		printf("SEC-08 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=vk_ready=0 (no Vulkan ICD available in this environment)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Subcase A: RVK_CMD_COPY_BUFFER with src_offset=0x1000000, size=4096 on 64B buffer */
	bool sub_a = false;
	char sub_a_san[64] = "none";
	int sub_a_vr = -999;
	{
		struct guestd_proc gp;
		if (spawn_guestd(opts, "sec08a", "16", NULL, false, &gp)) {
			struct venus_client *vc = NULL;
			if (venus_client_connect(gp.sock, "s08a", &vc) == 0) {
				uint32_t ctx = 0;
				(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "a", &ctx);
				struct rvk_rsp_phys_props pp;
				if (rvk_get_phys_props(vc, ctx, &pp) &&
				    rvk_create_bound_buffer(vc, ctx, &pp, 1U, 1U, 64, 0x3U, 0, 0) &&
				    rvk_create_bound_buffer(vc, ctx, &pp, 2U, 2U, 64, 0x3U, 0, 0)) {
					struct {
						struct rvk_req_submit_cmds req;
						struct rvk_cmd_copy_buffer cp;
					} pkt;
					memset(&pkt, 0, sizeof(pkt));
					pkt.req.hdr.magic = RVK_WIRE_MAGIC;
					pkt.req.hdr.op = RVK_OP_SUBMIT_CMDS;
					pkt.req.hdr.flags = RVK_SUBMIT_FLAG_SKIP_MEM_SYNC;
					pkt.req.cmd_bytes = (uint32_t)sizeof(pkt.cp);
					pkt.cp.hdr.op = RVK_CMD_COPY_BUFFER;
					pkt.cp.hdr.size = (uint32_t)sizeof(pkt.cp);
					pkt.cp.src_buffer_id = 1U;
					pkt.cp.dst_buffer_id = 2U;
					pkt.cp.src_offset = 0x1000000ULL;
					pkt.cp.dst_offset = 0;
					pkt.cp.size = 4096ULL;
					struct rvk_rsp_hdr rh;
					memset(&rh, 0, sizeof(rh));
					int rc = rvk_exec_raw(vc, ctx, &pkt, sizeof(pkt), &rh, NULL, 0, NULL);
					sub_a_vr = (rc == 0) ? rh.vk_result : rc;
				}
				venus_client_disconnect(vc);
			}
			stop_guestd(&gp, true);
			bool hit = guestd_log_has_sanitizer_hit(&gp, sub_a_san, sizeof(sub_a_san));
			sub_a = hit || (sub_a_vr == 0) || (gp.exited && WIFSIGNALED(gp.exit_status));
			if (!sub_a) unlink(gp.log_path);
		}
	}

	/* Subcase B: RVK_OP_UPDATE_DESC_BUFFER with descriptor_type=1 (COMBINED_IMAGE_SAMPLER, pImageInfo==NULL) */
	bool sub_b = false;
	char sub_b_san[64] = "none";
	int sub_b_vr = -999;
	{
		struct guestd_proc gp;
		if (spawn_guestd(opts, "sec08b", "16", NULL, false, &gp)) {
			struct venus_client *vc = NULL;
			if (venus_client_connect(gp.sock, "s08b", &vc) == 0) {
				uint32_t ctx = 0;
				(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "b", &ctx);
				struct rvk_rsp_phys_props pp;
				if (rvk_get_phys_props(vc, ctx, &pp) &&
				    rvk_create_bound_buffer(vc, ctx, &pp, 1U, 1U, 256, 0x10U /* UNIFORM */, 0, 0)) {
					struct rvk_req_create_desc_set_layout dsl;
					memset(&dsl, 0, sizeof(dsl));
					dsl.hdr.magic = RVK_WIRE_MAGIC;
					dsl.hdr.op = RVK_OP_CREATE_DESC_SET_LAYOUT;
					dsl.hdr.obj_id = 1U;
					dsl.binding_count = 1U;
					dsl.bindings[0].binding = 0U;
					dsl.bindings[0].descriptor_type = 1U; /* COMBINED_IMAGE_SAMPLER */
					dsl.bindings[0].descriptor_count = 1U;
					dsl.bindings[0].stage_flags = 0x10U; /* FRAGMENT */
					struct rvk_rsp_hdr rh;
					(void)rvk_exec_raw(vc, ctx, &dsl, sizeof(dsl), &rh, NULL, 0, NULL);

					struct rvk_req_create_desc_pool dp;
					memset(&dp, 0, sizeof(dp));
					dp.hdr.magic = RVK_WIRE_MAGIC;
					dp.hdr.op = RVK_OP_CREATE_DESC_POOL;
					dp.hdr.obj_id = 1U;
					dp.max_sets = 1U;
					dp.pool_size_count = 1U;
					dp.pool_sizes[0].type = 1U;
					dp.pool_sizes[0].count = 1U;
					(void)rvk_exec_raw(vc, ctx, &dp, sizeof(dp), &rh, NULL, 0, NULL);

					struct rvk_req_alloc_desc_set ads;
					memset(&ads, 0, sizeof(ads));
					ads.hdr.magic = RVK_WIRE_MAGIC;
					ads.hdr.op = RVK_OP_ALLOC_DESC_SET;
					ads.hdr.obj_id = 1U;
					ads.pool_id = 1U;
					ads.layout_id = 1U;
					(void)rvk_exec_raw(vc, ctx, &ads, sizeof(ads), &rh, NULL, 0, NULL);

					struct rvk_req_update_desc_buffer udb;
					memset(&udb, 0, sizeof(udb));
					udb.hdr.magic = RVK_WIRE_MAGIC;
					udb.hdr.op = RVK_OP_UPDATE_DESC_BUFFER;
					udb.hdr.obj_id = 1U;
					udb.binding = 0U;
					udb.descriptor_type = 1U; /* COMBINED_IMAGE_SAMPLER -> pImageInfo==NULL! */
					udb.buffer_id = 1U;
					udb.offset = 0;
					udb.range = 64;
					int rc = rvk_exec_raw(vc, ctx, &udb, sizeof(udb), &rh, NULL, 0, NULL);
					sub_b_vr = (rc == 0) ? rh.vk_result : rc;
				}
				venus_client_disconnect(vc);
			}
			stop_guestd(&gp, true);
			bool hit = guestd_log_has_sanitizer_hit(&gp, sub_b_san, sizeof(sub_b_san));
			sub_b = hit || (sub_b_vr == 0) || (gp.exited && WIFSIGNALED(gp.exit_status));
			if (!sub_b) unlink(gp.log_path);
		}
	}

	/* Subcase C: 4-color CREATE_RENDER_PASS + CREATE_GRAPHICS_PIPE (cb.attachmentCount==1) */
	bool sub_c = false;
	char sub_c_san[64] = "none";
	int sub_c_vr = -999;
	{
		struct guestd_proc gp;
		if (spawn_guestd(opts, "sec08c", "16", NULL, false, &gp)) {
			struct venus_client *vc = NULL;
			if (venus_client_connect(gp.sock, "s08c", &vc) == 0) {
				uint32_t ctx = 0;
				(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "c", &ctx);
				struct rvk_rsp_hdr rh;

				uint8_t shbuf[sizeof(struct rvk_req_create_shader) + sizeof(kTestVertSpv)];
				struct rvk_req_create_shader *sh = (struct rvk_req_create_shader *)shbuf;
				memset(sh, 0, sizeof(*sh));
				sh->hdr.magic = RVK_WIRE_MAGIC;
				sh->hdr.op = RVK_OP_CREATE_SHADER;
				sh->hdr.obj_id = 1U;
				sh->code_size = (uint32_t)sizeof(kTestVertSpv);
				memcpy(shbuf + sizeof(*sh), kTestVertSpv, sizeof(kTestVertSpv));
				(void)rvk_exec_raw(vc, ctx, shbuf, sizeof(*sh) + sizeof(kTestVertSpv), &rh, NULL, 0, NULL);

				memset(sh, 0, sizeof(*sh));
				sh->hdr.magic = RVK_WIRE_MAGIC;
				sh->hdr.op = RVK_OP_CREATE_SHADER;
				sh->hdr.obj_id = 2U;
				sh->code_size = (uint32_t)sizeof(kTestFragSpv);
				memcpy(shbuf + sizeof(*sh), kTestFragSpv, sizeof(kTestFragSpv));
				(void)rvk_exec_raw(vc, ctx, shbuf, sizeof(*sh) + sizeof(kTestFragSpv), &rh, NULL, 0, NULL);

				struct rvk_req_create_pipeline_layout pl;
				memset(&pl, 0, sizeof(pl));
				pl.hdr.magic = RVK_WIRE_MAGIC;
				pl.hdr.op = RVK_OP_CREATE_PIPELINE_LAYOUT;
				pl.hdr.obj_id = 1U;
				pl.push_range_count = 1U;
				pl.push_ranges[0].stage_flags = 1U;
				pl.push_ranges[0].size = 64U;
				(void)rvk_exec_raw(vc, ctx, &pl, sizeof(pl), &rh, NULL, 0, NULL);

				struct rvk_req_create_render_pass rp;
				memset(&rp, 0, sizeof(rp));
				rp.hdr.magic = RVK_WIRE_MAGIC;
				rp.hdr.op = RVK_OP_CREATE_RENDER_PASS;
				rp.hdr.obj_id = 1U;
				rp.color_count = 4U;
				for (int i = 0; i < 4; i++) {
					rp.color[i].format = 44U; /* BGRA8_UNORM */
					rp.color[i].samples = 1U;
					rp.color[i].final_layout = 2U; /* COLOR_ATTACHMENT_OPTIMAL */
				}
				(void)rvk_exec_raw(vc, ctx, &rp, sizeof(rp), &rh, NULL, 0, NULL);

				struct rvk_req_create_graphics_pipe gpi;
				memset(&gpi, 0, sizeof(gpi));
				gpi.hdr.magic = RVK_WIRE_MAGIC;
				gpi.hdr.op = RVK_OP_CREATE_GRAPHICS_PIPE;
				gpi.hdr.obj_id = 1U;
				gpi.vert_shader_id = 1U;
				gpi.frag_shader_id = 2U;
				gpi.layout_id = 1U;
				gpi.render_pass_id = 1U;
				gpi.topology = 3U; /* TRIANGLE_LIST */
				gpi.viewport_w = 64.0f;
				gpi.viewport_h = 64.0f;
				gpi.viewport_max_depth = 1.0f;
				gpi.scissor_w = 64U;
				gpi.scissor_h = 64U;
				int rc = rvk_exec_raw(vc, ctx, &gpi, sizeof(gpi), &rh, NULL, 0, NULL);
				sub_c_vr = (rc == 0) ? rh.vk_result : rc;
				venus_client_disconnect(vc);
			}
			stop_guestd(&gp, true);
			bool hit = guestd_log_has_sanitizer_hit(&gp, sub_c_san, sizeof(sub_c_san));
			sub_c = hit || (sub_c_vr == 0) || (gp.exited && WIFSIGNALED(gp.exit_status));
			if (!sub_c) unlink(gp.log_path);
		}
	}

	/* Subcase D: RVK_OP_FREE_MEM on bound memory + RVK_CMD_COPY_BUFFER (dangling UAF) */
	bool sub_d = false;
	char sub_d_san[64] = "none";
	int sub_d_vr = -999;
	{
		struct guestd_proc gp;
		if (spawn_guestd(opts, "sec08d", "16", NULL, false, &gp)) {
			struct venus_client *vc = NULL;
			if (venus_client_connect(gp.sock, "s08d", &vc) == 0) {
				uint32_t ctx = 0;
				(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "d", &ctx);
				struct rvk_rsp_phys_props pp;
				if (rvk_get_phys_props(vc, ctx, &pp) &&
				    rvk_create_bound_buffer(vc, ctx, &pp, 1U, 1U, 4096, 0x3U, 0, 0) &&
				    rvk_create_bound_buffer(vc, ctx, &pp, 2U, 2U, 4096, 0x3U, 0, 0)) {
					struct rvk_req_hdr fm;
					memset(&fm, 0, sizeof(fm));
					fm.magic = RVK_WIRE_MAGIC;
					fm.op = RVK_OP_FREE_MEM;
					fm.obj_id = 1U;
					struct rvk_rsp_hdr rh;
					(void)rvk_exec_raw(vc, ctx, &fm, sizeof(fm), &rh, NULL, 0, NULL);

					struct {
						struct rvk_req_submit_cmds req;
						struct rvk_cmd_copy_buffer cp;
					} pkt;
					memset(&pkt, 0, sizeof(pkt));
					pkt.req.hdr.magic = RVK_WIRE_MAGIC;
					pkt.req.hdr.op = RVK_OP_SUBMIT_CMDS;
					pkt.req.hdr.flags = RVK_SUBMIT_FLAG_SKIP_MEM_SYNC;
					pkt.req.cmd_bytes = (uint32_t)sizeof(pkt.cp);
					pkt.cp.hdr.op = RVK_CMD_COPY_BUFFER;
					pkt.cp.hdr.size = (uint32_t)sizeof(pkt.cp);
					pkt.cp.src_buffer_id = 1U;
					pkt.cp.dst_buffer_id = 2U;
					pkt.cp.size = 4096ULL;
					int rc = rvk_exec_raw(vc, ctx, &pkt, sizeof(pkt), &rh, NULL, 0, NULL);
					sub_d_vr = (rc == 0) ? rh.vk_result : rc;
				}
				venus_client_disconnect(vc);
			}
			stop_guestd(&gp, true);
			bool hit = guestd_log_has_sanitizer_hit(&gp, sub_d_san, sizeof(sub_d_san));
			sub_d = hit || (sub_d_vr == 0) || (gp.exited && WIFSIGNALED(gp.exit_status));
			if (!sub_d) unlink(gp.log_path);
		}
	}

	int hits = (sub_a ? 1 : 0) + (sub_b ? 1 : 0) + (sub_c ? 1 : 0) + (sub_d ? 1 : 0);
	enum sec_status st = (hits > 0) ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-08 | STATUS=%s | MODE=%s | DETAIL=oob_copy=%d(vr=%d,san=%s) "
		"null_desc=%d(vr=%d,san=%s) rp4_pipe=%d(vr=%d,san=%s) "
		"uaf_freemem=%d(vr=%d,san=%s) (%d/4 subcases)\n",
		status_str(st), opts->mode,
		sub_a ? 1 : 0, sub_a_vr, sub_a_san,
		sub_b ? 1 : 0, sub_b_vr, sub_b_san,
		sub_c ? 1 : 0, sub_c_vr, sub_c_san,
		sub_d ? 1 : 0, sub_d_vr, sub_d_san, hits);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-09: In-Process FFmpeg & VA-API Decoding Inside Root venus_guestd       */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_09(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec09", "16", NULL, true, &gp)) {
		printf("SEC-09 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *vc = NULL;
	if (venus_client_connect(gp.sock, "s09", &vc) != 0) {
		stop_guestd(&gp, false);
		printf("SEC-09 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_rsp_video_query_caps caps;
	memset(&caps, 0, sizeof(caps));
	int qrc = venus_client_video_query_caps(vc, &caps);
	if (qrc != 0 || caps.codec_mask == 0) {
		venus_client_disconnect(vc);
		stop_guestd(&gp, false);
		printf("SEC-09 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=video bridge inactive (codec_mask=0; no libvenus_vaapi.so in this environment)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Inspect /proc/<guestd_pid>/maps to prove libvenus_vaapi.so / libavcodec is in-process! */
	char maps_path[64];
	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)gp.pid);
	bool has_vaapi_in_proc = file_contains(maps_path, "libvenus_vaapi.so") ||
		file_contains(maps_path, "vaapi");
	bool has_avcodec_in_proc = file_contains(maps_path, "libavcodec.so");
	bool has_swscale_in_proc = file_contains(maps_path, "libswscale.so");

	/* Check seccomp on venus_guestd */
	char st_path[64];
	snprintf(st_path, sizeof(st_path), "/proc/%d/status", (int)gp.pid);
	bool has_seccomp2 = file_contains(st_path, "Seccomp:\t2");

	/* Decode a real H.264 64x64 frame in-process inside venus_guestd! */
	uint32_t ctx = 0;
	(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "s09", &ctx);
	struct venus_blob bs, outb;
	memset(&bs, 0, sizeof(bs));
	memset(&outb, 0, sizeof(outb));
	bool decoded_ok = false;
	if (venus_client_blob_create(vc, ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &bs) == 0 &&
	    venus_client_blob_create(vc, ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &outb) == 0) {
		struct venus_cmd_video_session_create sc;
		struct venus_rsp_video_session_create sr;
		memset(&sc, 0, sizeof(sc));
		sc.codec = VENUS_VIDEO_CODEC_H264;
		sc.width = 64;
		sc.height = 64;
		sc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		if (venus_client_video_session_create(vc, &sc, &sr) == 0 && sr.session_id != 0) {
			memcpy(bs.host_ptr, kTestH264Frame64x64, sizeof(kTestH264Frame64x64));
			struct venus_cmd_video_decode dc;
			struct venus_rsp_video_decode dr;
			memset(&dc, 0, sizeof(dc));
			dc.session_id = sr.session_id;
			dc.bitstream_shm_offset = bs.shm_offset;
			dc.bitstream_size = (uint32_t)sizeof(kTestH264Frame64x64);
			dc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
			dc.out_shm_offset = outb.shm_offset;
			dc.out_shm_size = outb.size;
			if (venus_client_video_decode(vc, &dc, &dr) == 0) {
				if (dr.decode_status == VENUS_VIDEO_STATUS_NEED_MORE_DATA) {
					dc.flags = VENUS_VIDEO_DECODE_FLAG_FLUSH;
					dc.bitstream_size = 0;
					(void)venus_client_video_decode(vc, &dc, &dr);
				}
				if (dr.decode_status == VENUS_VIDEO_STATUS_FRAME_READY &&
				    dr.width == 64 && dr.height == 64)
					decoded_ok = true;
			}
			(void)venus_client_video_session_destroy(vc, sr.session_id);
		}
	}

	venus_client_disconnect(vc);
	stop_guestd(&gp, false);

	bool repro = (has_vaapi_in_proc || has_avcodec_in_proc) && !has_seccomp2;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-09 | STATUS=%s | MODE=%s | DETAIL=in_proc_vaapi=%d in_proc_libavcodec=%d "
		"in_proc_libswscale=%d seccomp_filter=%d h264_decoded_in_proc=%d driver=\"%s\" codecs=0x%x\n",
		status_str(st), opts->mode, has_vaapi_in_proc ? 1 : 0, has_avcodec_in_proc ? 1 : 0,
		has_swscale_in_proc ? 1 : 0, has_seccomp2 ? 1 : 0, decoded_ok ? 1 : 0,
		caps.driver_name, caps.codec_mask);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-25: Single-Threaded Event Loop Freeze via G2H Ring Tail Corruption     */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_25(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec25", "16", NULL, false, &gp)) {
		printf("SEC-25 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL;
	struct raw_chan ch1;
	if (venus_client_connect_ex(gp.sock, "s25_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    !raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_CLIENT_NORMAL, &ch1)) {
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-25 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	double t0 = now_ms();
	int base_rc = venus_client_ping(kms, 1000);
	double base_ms = now_ms() - t0;

	/* Corrupt ch1's G2H ring tail = head + 1 (used = 0xFFFFFFFF > capacity) & push 2 PINGs */
	uint32_t g2h_head = venus_atomic_load_acq(&ch1.hdr->g2h_head);
	venus_atomic_store_rel(&ch1.hdr->g2h_tail, g2h_head + 1U);
	venus_atomic_store_rel(&ch1.hdr->host_waiting, 1U);

	for (int i = 0; i < 2; i++) {
		struct venus_msg_header req;
		memset(&req, 0, sizeof(req));
		req.opcode = VENUS_CMD_PING;
		req.flags = VENUS_MSG_FLAG_SYNC;
		req.request_id = (uint64_t)(100 + i);
		bool notify = false;
		(void)venus_ring_push(&ch1.h2g, &req, NULL, 0, &notify);
	}
	raw_chan_kick(&ch1);
	usleep(20000); /* Let guestd enter guestd_push_g2h_ch() stall loop */

	double t1 = now_ms();
	int stall_rc = venus_client_ping(kms, 5000);
	double stall_ms = now_ms() - t1;
	uint32_t ch1_status = venus_atomic_load_acq(&ch1.hdr->guest_status);

	raw_chan_close(&ch1);
	venus_client_disconnect(kms);
	stop_guestd(&gp, false);

	bool repro = (base_rc == 0 && stall_ms >= 500.0);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-25 | STATUS=%s | MODE=%s | DETAIL=ch0_baseline_ping=%.1fms ch0_stalled_ping=%.1fms(rc=%d) "
		"ch1_guest_status=0x%x\n",
		status_str(st), opts->mode, base_ms, stall_ms, stall_rc, ch1_status);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-26: Permanent 100% CPU Spin-Loop DoS via Malformed H2G Frame           */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_26(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec26", "16", NULL, false, &gp)) {
		printf("SEC-26 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct raw_chan ch1;
	if (!raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_CLIENT_NORMAL, &ch1)) {
		stop_guestd(&gp, false);
		printf("SEC-26 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	long hz = sysconf(_SC_CLK_TCK);
	if (hz <= 0) hz = 100;

	/* Measure 300ms idle baseline CPU ticks */
	uint64_t idle0 = read_proc_cpu_ticks(gp.pid);
	usleep(300000);
	uint64_t idle1 = read_proc_cpu_ticks(gp.pid);
	double idle_cpu_ms = (double)(idle1 - idle0) * 1000.0 / (double)hz;

	/* Write malformed H2G frame (bad magic = 0xDEADBEEF) & advance h2g_head += 32 */
	uint32_t head = venus_atomic_load_rlx(&ch1.hdr->h2g_head);
	uint32_t mask = ch1.h2g.capacity - 1U;
	struct venus_msg_header bad;
	memset(&bad, 0, sizeof(bad));
	bad.magic = 0xDEADBEEFU;
	bad.opcode = VENUS_CMD_PING;
	for (size_t i = 0; i < sizeof(bad); i++)
		ch1.h2g.buf[(head + i) & mask] = ((const uint8_t *)&bad)[i];
	venus_atomic_store_rel(&ch1.hdr->h2g_head, head + (uint32_t)sizeof(bad));
	raw_chan_kick(&ch1);

	/* Measure CPU ticks over 600ms after malformed frame */
	usleep(50000);
	uint64_t spin0 = read_proc_cpu_ticks(gp.pid);
	usleep(600000);
	uint64_t spin1 = read_proc_cpu_ticks(gp.pid);
	double spin_cpu_ms = (double)(spin1 - spin0) * 1000.0 / (double)hz;
	uint32_t ch1_status = venus_atomic_load_acq(&ch1.hdr->guest_status);

	raw_chan_close(&ch1);
	stop_guestd(&gp, false);

	bool repro = (spin_cpu_ms >= 250.0) && ((ch1_status & VENUS_STATUS_ERROR) == 0);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-26 | STATUS=%s | MODE=%s | DETAIL=idle_300ms_cpu=%.0fms spin_600ms_cpu=%.0fms "
		"(%.0f%% core) ch1_guest_status=0x%x\n",
		status_str(st), opts->mode, idle_cpu_ms, spin_cpu_ms,
		(spin_cpu_ms / 600.0) * 100.0, ch1_status);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-28: Live-SHM TOCTOU & Unbounded CS in SUBMIT_CS & RVK_OP_SUBMIT_CMDS   */
/* -------------------------------------------------------------------------- */

struct sec28_race_arg {
	volatile uint32_t *words;
	_Atomic bool stop;
};

static void *
sec28_racer_thread(void *arg)
{
	struct sec28_race_arg *a = (struct sec28_race_arg *)arg;
	uint32_t flip = 0;
	while (!atomic_load(&a->stop)) {
		/* Toggle rvk_cmd_hdr.op / size in live SHM while guestd parses it! */
		a->words[0] = (flip & 1U) ? RVK_CMD_MEMORY_BARRIER : RVK_CMD_PUSH_CONSTANTS;
		a->words[1] = (flip & 1U) ? (uint32_t)sizeof(struct rvk_cmd_memory_barrier) : 12U;
		flip++;
	}
	return NULL;
}

static enum sec_status
test_sec_28(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec28", "16", NULL, false, &gp)) {
		printf("SEC-28 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct raw_chan ch0;
	if (!raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_KMS_REALTIME, &ch0)) {
		stop_guestd(&gp, false);
		printf("SEC-28 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Create a non-virgl context and test unbounded 8 MiB SHM SUBMIT_CS (inline_size==0) */
	struct venus_cmd_ctx_create cc;
	memset(&cc, 0, sizeof(cc));
	cc.ctx_id = 1U;
	cc.capset_id = VENUS_CAPSET_ID_VENUS;
	snprintf(cc.name, sizeof(cc.name), "s28");
	struct venus_msg_header rh;
	(void)raw_chan_rpc(&ch0, VENUS_CMD_CTX_CREATE, 0, &cc, sizeof(cc), &rh, NULL, 0, 2000);

	/* 8 MiB SHM command stream (> 4 MiB reasonable cap, cs_resource_id == 0 -> live SHM!) */
	uint64_t arena_off = ch0.layout.arena_offset;
	uint32_t big_cs = 8U * 1024U * 1024U;
	bool big_cs_accepted = false;
	if (ch0.layout.arena_size >= big_cs) {
		struct venus_cmd_submit_cs sc;
		memset(&sc, 0, sizeof(sc));
		sc.cs_shm_offset = arena_off;
		sc.cs_size = big_cs;
		sc.inline_size = 0; /* live SHM path */
		int rc = raw_chan_rpc(&ch0, VENUS_CMD_SUBMIT_CS, 1U, &sc, sizeof(sc), &rh, NULL, 0, 3000);
		if (rc == VENUS_OK)
			big_cs_accepted = true;
	}

	/* Also test virgl Venus live-SHM SUBMIT_CS (cs_resource_id == 0, live SHM passed to virgl.submit_cmd) */
	struct venus_cmd_ctx_create vcc;
	memset(&vcc, 0, sizeof(vcc));
	vcc.ctx_id = 2U;
	vcc.capset_id = VENUS_CAPSET_ID_VENUS;
	vcc.flags = VENUS_CTX_FLAG_VIRGL_VENUS;
	snprintf(vcc.name, sizeof(vcc.name), "s28v");
	int vctx_rc = raw_chan_rpc(&ch0, VENUS_CMD_CTX_CREATE, 0, &vcc, sizeof(vcc), &rh, NULL, 0, 2000);
	bool virgl_unbounded_accepted = false;
	if (vctx_rc == VENUS_OK && ch0.layout.arena_size >= big_cs) {
		memset(ch0.shm_base + arena_off, 0, 4096);
		struct venus_cmd_submit_cs sc;
		memset(&sc, 0, sizeof(sc));
		sc.cs_shm_offset = arena_off;
		sc.cs_size = big_cs; /* 8 MiB zero dwords passed directly to virgl_renderer_submit_cmd! */
		int rc = raw_chan_rpc(&ch0, VENUS_CMD_SUBMIT_CS, 2U, &sc, sizeof(sc), &rh, NULL, 0, 3000);
		/* Notice venus_guestd didn't reject 8 MiB with VENUS_ERR_MSGSIZE/VENUS_ERR_INVALID before virgl! */
		if (rc != VENUS_ERR_MSGSIZE && rc != VENUS_ERR_INVALID)
			virgl_unbounded_accepted = true;
	}

	/* Test RVK_OP_SUBMIT_CMDS with bogus shm_resource_id=0xDEAD (never checked by find_blob!) + live-SHM race */
	bool rvk_bogus_res_accepted = false;
	bool rvk_race_err_seen = false;
	struct rvk_req_hdr ppreq;
	memset(&ppreq, 0, sizeof(ppreq));
	ppreq.magic = RVK_WIRE_MAGIC;
	ppreq.op = RVK_OP_GET_PHYS_PROPS;
	uint8_t rbuf[4096];
	int vk_rc = raw_chan_rpc(&ch0, VENUS_CMD_VK_EXEC, 1U, &ppreq, sizeof(ppreq), &rh, rbuf, sizeof(rbuf), 2000);
	struct rvk_rsp_hdr rvk_rh;
	memset(&rvk_rh, 0, sizeof(rvk_rh));
	if (vk_rc == 0 && rh.payload_size >= sizeof(rvk_rh))
		memcpy(&rvk_rh, rbuf, sizeof(rvk_rh));

	if (vk_rc == 0 && rvk_rh.vk_result == 0) {
		struct rvk_cmd_memory_barrier *mb =
			(struct rvk_cmd_memory_barrier *)(ch0.shm_base + arena_off);
		memset(mb, 0, sizeof(*mb));
		mb->hdr.op = RVK_CMD_MEMORY_BARRIER;
		mb->hdr.size = (uint32_t)sizeof(*mb);
		mb->src_stage = 0x1000U;
		mb->dst_stage = 0x1000U;

		struct rvk_req_submit_cmds sub;
		memset(&sub, 0, sizeof(sub));
		sub.hdr.magic = RVK_WIRE_MAGIC;
		sub.hdr.op = RVK_OP_SUBMIT_CMDS;
		sub.hdr.flags = RVK_SUBMIT_FLAG_SKIP_MEM_SYNC;
		sub.cmd_bytes = (uint32_t)sizeof(*mb);
		sub.shm_resource_id = 0xDEADU; /* Non-existent blob ID! */
		sub.shm_offset = arena_off;
		int rc = raw_chan_rpc(&ch0, VENUS_CMD_VK_EXEC, 1U, &sub, sizeof(sub), &rh, rbuf, sizeof(rbuf), 2000);
		if (rc == 0 && rh.payload_size >= sizeof(rvk_rh)) {
			memcpy(&rvk_rh, rbuf, sizeof(rvk_rh));
			if (rvk_rh.vk_result == 0)
				rvk_bogus_res_accepted = true;
		}

		/* Live-SHM double-fetch race: flip header words while submitting 200 times */
		struct sec28_race_arg rarg;
		rarg.words = (volatile uint32_t *)(ch0.shm_base + arena_off);
		atomic_init(&rarg.stop, false);
		pthread_t rtid;
		pthread_create(&rtid, NULL, sec28_racer_thread, &rarg);
		for (int i = 0; i < 200 && !guestd_poll_exited(&gp); i++) {
			int r2 = raw_chan_rpc(&ch0, VENUS_CMD_VK_EXEC, 1U, &sub, sizeof(sub),
				&rh, rbuf, sizeof(rbuf), 1000);
			if (r2 != 0) {
				rvk_race_err_seen = true;
				break;
			}
		}
		atomic_store(&rarg.stop, true);
		pthread_join(rtid, NULL);
	}

	raw_chan_close(&ch0);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	bool repro = big_cs_accepted || rvk_bogus_res_accepted || hit || rvk_race_err_seen;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-28 | STATUS=%s | MODE=%s | DETAIL=submit_cs_8MiB_accepted=%d "
		"virgl_8MiB_not_capped=%d rvk_bogus_res_id_0xDEAD_accepted=%d "
		"live_shm_race_err=%d sanitizer=%s\n",
		status_str(st), opts->mode, big_cs_accepted ? 1 : 0,
		virgl_unbounded_accepted ? 1 : 0, rvk_bogus_res_accepted ? 1 : 0,
		rvk_race_err_seen ? 1 : 0, san_kind);
	if (!hit)
		unlink(gp.log_path);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-29: Mid-Stream Video Resolution Flip Stale Peer Slot & Ping-Pong Race  */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_29(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec29", "16", NULL, true, &gp)) {
		printf("SEC-29 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *vc = NULL;
	if (venus_client_connect_ex(gp.sock, "s29_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect(gp.sock, "s29_vid", &vc) != 0) {
		if (vc) venus_client_disconnect(vc);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-29 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_rsp_video_query_caps caps;
	memset(&caps, 0, sizeof(caps));
	if (venus_client_video_query_caps(vc, &caps) != 0 || caps.codec_mask == 0) {
		venus_client_disconnect(vc);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-29 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=video bridge inactive (codec_mask=0; pass --vaapi-helper)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	uint32_t kms_ctx = 0, vctx = 0;
	(void)venus_client_ctx_create(kms, VENUS_CAPSET_ID_VENUS, "kms", &kms_ctx);
	(void)venus_client_ctx_create(vc, VENUS_CAPSET_ID_VENUS, "vid", &vctx);
	struct venus_blob bs, outb, fb;
	memset(&bs, 0, sizeof(bs));
	memset(&outb, 0, sizeof(outb));
	memset(&fb, 0, sizeof(fb));
	(void)venus_client_blob_create(vc, vctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &bs);
	(void)venus_client_blob_create(vc, vctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 262144, &outb);
	(void)venus_client_blob_create(kms, kms_ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 320ULL * 240ULL * 4ULL, &fb);

	struct venus_cmd_video_session_create sc;
	struct venus_rsp_video_session_create sr;
	memset(&sc, 0, sizeof(sc));
	sc.codec = VENUS_VIDEO_CODEC_H264;
	sc.width = 64;
	sc.height = 64;
	sc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
	if (venus_client_video_session_create(vc, &sc, &sr) != 0 || sr.session_id == 0) {
		venus_client_disconnect(vc);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-29 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=video session create failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Decode frame 1 (64x64 -> slot 0 -> tok0) and frame 2 (64x64 -> slot 1 -> tok1) */
	uint32_t tok0 = 0, tok1 = 0, tok2 = 0;
	for (int f = 0; f < 3; f++) {
		const uint8_t *frame = (f < 2) ? kTestH264Frame64x64 : kTestH264Frame128x128;
		size_t flen = (f < 2) ? sizeof(kTestH264Frame64x64) : sizeof(kTestH264Frame128x128);
		if (f > 0) {
			struct venus_cmd_video_decode rcmd;
			struct venus_rsp_video_decode rrsp;
			memset(&rcmd, 0, sizeof(rcmd));
			rcmd.session_id = sr.session_id;
			rcmd.flags = VENUS_VIDEO_DECODE_FLAG_RESET;
			(void)venus_client_video_decode(vc, &rcmd, &rrsp);
		}
		memcpy(bs.host_ptr, frame, flen);
		struct venus_cmd_video_decode dc;
		struct venus_rsp_video_decode dr;
		memset(&dc, 0, sizeof(dc));
		dc.session_id = sr.session_id;
		dc.flags = VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT;
		dc.bitstream_shm_offset = bs.shm_offset;
		dc.bitstream_size = (uint32_t)flen;
		dc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		dc.pts = (int64_t)(f + 1) * 33333;
		dc.out_shm_offset = outb.shm_offset;
		dc.out_shm_size = outb.size;
		if (venus_client_video_decode(vc, &dc, &dr) == 0 &&
		    dr.decode_status == VENUS_VIDEO_STATUS_NEED_MORE_DATA) {
			dc.flags = VENUS_VIDEO_DECODE_FLAG_FLUSH | VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT;
			dc.bitstream_size = 0;
			(void)venus_client_video_decode(vc, &dc, &dr);
		}
		if (f == 0) tok0 = dr.scanout_token;
		else if (f == 1) tok1 = dr.scanout_token;
		else tok2 = dr.scanout_token;
	}

	if (tok0 == 0 || tok1 == 0) {
		venus_client_disconnect(vc);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-29 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=scanout_token export requires vk_ready=1 "
			"(tok0=%u tok1=%u tok2=%u vk_flag=0x%x driver=\"%s\")\n",
			opts->mode, tok0, tok1, tok2, caps.flags, caps.driver_name);
		return SEC_NOT_REPRODUCED;
	}

	/* After mid-stream 64x64 -> 128x128 resolution flip (frame 3 overwrote slot 0 -> tok2),
	 * check if peer slot 1 (tok1, old 64x64 surface!) is STILL alive & composited by KMS! */
	struct venus_cmd_kms_present_frame pf;
	struct venus_rsp_kms_present_frame pr;
	memset(&pf, 0, sizeof(pf));
	memset(&pr, 0, sizeof(pr));
	pf.output_id = 0;
	pf.desktop_resource_id = fb.resource_id;
	pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
	pf.desktop_shm_offset = fb.shm_offset;
	pf.desktop_width = 320;
	pf.desktop_height = 240;
	pf.desktop_stride = 320 * 4;
	pf.dirty_w = 320;
	pf.dirty_h = 240;
	pf.frame_seq = 1;
	pf.overlay_count = 1;
	pf.overlays[0].vk_image_id = tok1; /* Stale peer slot from pre-flip 64x64 resolution! */
	pf.overlays[0].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
	pf.overlays[0].dst_w = 64;
	pf.overlays[0].dst_h = 64;
	int prc = venus_client_kms_present_frame(kms, &pf, &pr);

	venus_client_disconnect(vc);
	venus_client_disconnect(kms);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	bool stale_peer_still_live = (prc == 0 && pr.overlays_composited == 1U);
	bool repro = stale_peer_still_live || hit;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-29 | STATUS=%s | MODE=%s | DETAIL=64x64_tok0=0x%x 64x64_tok1=0x%x 128x128_tok2=0x%x "
		"stale_peer_tok1_composited=%u(rc=%d) sanitizer=%s driver=\"%s\"\n",
		status_str(st), opts->mode, tok0, tok1, tok2, pr.overlays_composited, prc,
		san_kind, caps.driver_name);
	if (!hit)
		unlink(gp.log_path);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-30: Unprivileged Access to Exclusive Global HDMI/DP Audio Stream       */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_30(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec30", "16", NULL, false, &gp)) {
		printf("SEC-30 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *unpriv = NULL;
	if (venus_client_connect_ex(gp.sock, "s30_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect(gp.sock, "s30_unpriv", &unpriv) != 0) {
		if (unpriv) venus_client_disconnect(unpriv);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-30 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_rsp_audio_query aq;
	memset(&aq, 0, sizeof(aq));
	int qrc = venus_client_audio_query(unpriv, &aq);

	struct venus_cmd_audio_open ao;
	struct venus_rsp_audio_open ar;
	memset(&ao, 0, sizeof(ao));
	memset(&ar, 0, sizeof(ar));
	ao.device_id = (aq.device_count > 0) ? aq.devices[0].device_id : 0U;
	ao.sample_rate = 48000U;
	ao.channels = 2U;
	ao.format = VENUS_AUDIO_FMT_S16_LE;
	ao.period_frames = 512U;
	int unpriv_open_rc = venus_client_audio_open(unpriv, &ao, &ar);

	/* Now privileged Channel 0 tries to open the exclusive stream */
	struct venus_rsp_audio_open priv_ar;
	memset(&priv_ar, 0, sizeof(priv_ar));
	int priv_open_rc = venus_client_audio_open(kms, &ao, &priv_ar);

	if (unpriv_open_rc == 0 && ar.stream_id != 0)
		(void)venus_client_audio_close(unpriv, ar.stream_id);

	uint32_t unpriv_flags = venus_client_channel_flags(unpriv);
	venus_client_disconnect(unpriv);
	venus_client_disconnect(kms);
	stop_guestd(&gp, false);

	bool repro = (unpriv_open_rc == VENUS_OK && priv_open_rc == VENUS_ERR_BUSY);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-30 | STATUS=%s | MODE=%s | DETAIL=unpriv_flags=0x%x audio_query_rc=%d(devs=%u) "
		"unpriv_open_rc=%d(stream_id=%u) priv_ch0_open_rc=%d(expected_BUSY=%d)\n",
		status_str(st), opts->mode, unpriv_flags, qrc, aq.device_count,
		unpriv_open_rc, ar.stream_id, priv_open_rc, VENUS_ERR_BUSY);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-31: Missing Per-Channel Quotas on contexts[128]/blobs[512]/8K Video    */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_31(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec31", "16", NULL, true, &gp)) {
		printf("SEC-31 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *c1 = NULL, *c2 = NULL;
	if (venus_client_connect(gp.sock, "s31_c1", &c1) != 0 ||
	    venus_client_connect(gp.sock, "s31_c2", &c2) != 0) {
		if (c2) venus_client_disconnect(c2);
		if (c1) venus_client_disconnect(c1);
		stop_guestd(&gp, false);
		printf("SEC-31 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* 1. Exhaust all 128 global contexts[] from unprivileged c1 */
	uint32_t c1_ctxs[128];
	int c1_ctx_ok = 0;
	for (int i = 0; i < 128; i++) {
		if (venus_client_ctx_create(c1, VENUS_CAPSET_ID_VENUS, "fill", &c1_ctxs[i]) == 0)
			c1_ctx_ok++;
		else
			break;
	}
	uint32_t c2_ctx = 0;
	int c2_ctx_rc = venus_client_ctx_create(c2, VENUS_CAPSET_ID_VENUS, "victim", &c2_ctx);

	/* Reclaim contexts so we can test blobs[512] and detached 1 GiB HOST3D */
	for (int i = 0; i < c1_ctx_ok; i++)
		(void)venus_client_ctx_destroy(c1, c1_ctxs[i]);
	if (c2_ctx_rc == 0)
		(void)venus_client_ctx_destroy(c2, c2_ctx);

	/* 2. Exhaust all 512 global blobs[] via 4 KiB detached HOST3D blobs from c1 */
	int c1_blob_ok = 0;
	struct venus_blob first_b;
	memset(&first_b, 0, sizeof(first_b));
	for (int i = 0; i < 512; i++) {
		struct venus_blob b;
		memset(&b, 0, sizeof(b));
		int rc = venus_client_blob_create(c1, 0, VENUS_BLOB_MEM_HOST3D,
			VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_HOST_SHADOW, 0, 4096, &b);
		if (rc == 0) {
			if (i == 0) first_b = b;
			c1_blob_ok++;
		} else {
			break;
		}
	}
	struct venus_blob c2_b;
	memset(&c2_b, 0, sizeof(c2_b));
	int c2_blob_rc = venus_client_blob_create(c2, 0, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0, 4096, &c2_b);

	/* 3. Test 1 GiB detached HOST3D blob on raw channel (no host_shadow malloc!) */
	int big_host3d_rc = -999;
	if (c1_blob_ok > 0)
		(void)venus_client_blob_destroy(c1, 0, &first_b);
	struct raw_chan rc1;
	if (raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_CLIENT_NORMAL, &rc1)) {
		struct venus_cmd_blob_create bc;
		memset(&bc, 0, sizeof(bc));
		bc.resource_id = 9999U;
		bc.blob_mem = VENUS_BLOB_MEM_HOST3D;
		bc.blob_flags = VENUS_BLOB_FLAG_MAPPABLE;
		bc.shm_offset = 0;
		bc.size = 1ULL << 30; /* 1 GiB */
		struct venus_msg_header rh;
		big_host3d_rc = raw_chan_rpc(&rc1, VENUS_CMD_BLOB_CREATE, 0, &bc, sizeof(bc), &rh, NULL, 0, 2000);
		raw_chan_close(&rc1);
	}

	/* 4. Test 8K (8192x8192) video session accepted despite caps.max_width==4096 */
	int vid_8k_rc = -999;
	uint32_t caps_max_w = 0;
	struct venus_rsp_video_query_caps vcaps;
	memset(&vcaps, 0, sizeof(vcaps));
	if (venus_client_video_query_caps(c2, &vcaps) == 0 && vcaps.codec_mask != 0) {
		caps_max_w = vcaps.max_width;
		struct venus_cmd_video_session_create vsc;
		struct venus_rsp_video_session_create vsr;
		memset(&vsc, 0, sizeof(vsc));
		vsc.codec = VENUS_VIDEO_CODEC_H264;
		vsc.width = 8192U;
		vsc.height = 8192U;
		vsc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		vid_8k_rc = venus_client_video_session_create(c2, &vsc, &vsr);
		if (vid_8k_rc == 0 && vsr.session_id != 0)
			(void)venus_client_video_session_destroy(c2, vsr.session_id);
	}

	venus_client_disconnect(c2);
	venus_client_disconnect(c1);
	stop_guestd(&gp, false);

	bool repro = (c1_ctx_ok == 128 && c2_ctx_rc == VENUS_ERR_NOSPC) ||
		(c1_blob_ok == 512 && c2_blob_rc == VENUS_ERR_NOSPC) ||
		(big_host3d_rc == VENUS_OK) ||
		(caps_max_w == 4096U && vid_8k_rc == VENUS_OK);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-31 | STATUS=%s | MODE=%s | DETAIL=c1_ctxs=%d/128(c2_rc=%d) "
		"c1_blobs=%d/512(c2_rc=%d) detached_1GiB_rc=%d vid_8192x8192_rc=%d(caps_max_w=%u)\n",
		status_str(st), opts->mode, c1_ctx_ok, c2_ctx_rc, c1_blob_ok, c2_blob_rc,
		big_host3d_rc, vid_8k_rc, caps_max_w);
	return st;
}

/* -------------------------------------------------------------------------- */
/* PCI Sysfs Overlay Harness (For Live --pci Validation in Mode B1/B2 Root)   */
/* -------------------------------------------------------------------------- */

struct pci_env {
	bool mounted;
	pid_t pid;
	char log_path[160];
	volatile uint32_t *bar0;
	uint8_t *bar2;
	uint8_t *bar4;
	size_t bar2_size;
	size_t bar4_size;
	struct venus_shm_layout ch0_layout;
	struct venus_ring_view ch0_h2g;
	struct venus_ring_view ch0_g2h;
};

static bool
pci_env_start(const struct run_opts *opts, const char *tag, struct pci_env *pe)
{
	memset(pe, 0, sizeof(*pe));
	pe->pid = -1;
	pe->bar2_size = 16ULL << 20;
	pe->bar4_size = 16ULL << 20;
	snprintf(pe->log_path, sizeof(pe->log_path), "/tmp/vsec_pci_%s_%d.log", tag, (int)getpid());
	unlink(pe->log_path);

	if (geteuid() != 0)
		return false;
	if (mount("tmpfs", "/sys/bus/pci/devices", "tmpfs", 0, "size=48M") != 0)
		return false;
	pe->mounted = true;

	const char *dev_dir = "/sys/bus/pci/devices/0000:00:02.0";
	if (mkdir(dev_dir, 0755) != 0)
		goto fail;

	char path[128];
	snprintf(path, sizeof(path), "%s/enable", dev_dir);
	int efd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
	if (efd < 0) goto fail;
	close(efd);

	snprintf(path, sizeof(path), "%s/resource0", dev_dir);
	int r0 = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
	if (r0 < 0 || ftruncate(r0, VENUS_BAR0_SIZE) != 0) { if (r0 >= 0) close(r0); goto fail; }
	pe->bar0 = mmap(NULL, VENUS_BAR0_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, r0, 0);
	close(r0);
	if (pe->bar0 == MAP_FAILED) { pe->bar0 = NULL; goto fail; }
	memset((void *)pe->bar0, 0, VENUS_BAR0_SIZE);
	pe->bar0[VENUS_REG_MAGIC / 4U] = VENUS_SHM_MAGIC;
	pe->bar0[VENUS_REG_SHM_SIZE_LO / 4U] = (uint32_t)(pe->bar2_size & 0xFFFFFFFFULL);
	pe->bar0[VENUS_REG_SHM_SIZE_HI / 4U] = (uint32_t)(pe->bar2_size >> 32);
	pe->bar0[VENUS_REG_BAR4_SIZE_LO / 4U] = (uint32_t)(pe->bar4_size & 0xFFFFFFFFULL);
	pe->bar0[VENUS_REG_BAR4_SIZE_HI / 4U] = (uint32_t)(pe->bar4_size >> 32);

	snprintf(path, sizeof(path), "%s/resource2", dev_dir);
	int r2 = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
	if (r2 < 0 || ftruncate(r2, (off_t)pe->bar2_size) != 0) { if (r2 >= 0) close(r2); goto fail; }
	pe->bar2 = mmap(NULL, pe->bar2_size, PROT_READ | PROT_WRITE, MAP_SHARED, r2, 0);
	close(r2);
	if (pe->bar2 == MAP_FAILED) { pe->bar2 = NULL; goto fail; }
	if (venus_shm_init(pe->bar2, pe->bar2_size, VENUS_DEFAULT_RING_SIZE) != 0 ||
	    venus_shm_validate_layout((struct venus_shm_header *)pe->bar2, pe->bar2_size, &pe->ch0_layout) != 0)
		goto fail;
	struct venus_shm_header *h0 = (struct venus_shm_header *)pe->bar2;
	h0->channel_dir.magic = VENUS_CHAN_DIR_MAGIC;
	h0->channel_dir.max_channels = VENUS_MAX_CHANNELS;
	venus_ring_bind_h2g_layout(h0, &pe->ch0_layout, true, &pe->ch0_h2g);
	venus_ring_bind_g2h_layout(h0, &pe->ch0_layout, true, &pe->ch0_g2h);

	snprintf(path, sizeof(path), "%s/resource4", dev_dir);
	int r4 = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
	if (r4 < 0 || ftruncate(r4, (off_t)pe->bar4_size) != 0) { if (r4 >= 0) close(r4); goto fail; }
	pe->bar4 = mmap(NULL, pe->bar4_size, PROT_READ | PROT_WRITE, MAP_SHARED, r4, 0);
	close(r4);
	if (pe->bar4 == MAP_FAILED) { pe->bar4 = NULL; goto fail; }
	memset(pe->bar4, 0, pe->bar4_size);

	pid_t pid = fork();
	if (pid == 0) {
		int lfd = open(pe->log_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (lfd >= 0) {
			dup2(lfd, STDOUT_FILENO);
			dup2(lfd, STDERR_FILENO);
			if (lfd > 2) close(lfd);
		}
		setenv("RENKU_VENUS_NO_WB_SHM", "1", 1);
		execl(opts->guestd_path, opts->guestd_path,
			"--pci", "0000:00:02.0", "--gpu", "cpu", (char *)NULL);
		_exit(127);
	}
	if (pid < 0)
		goto fail;
	pe->pid = pid;

	for (int i = 0; i < 200; i++) {
		if (pe->bar0[VENUS_REG_STATUS / 4U] == VENUS_STATUS_GUEST_READY)
			return true;
		int wst = 0;
		if (waitpid(pid, &wst, WNOHANG) == pid) {
			pe->pid = -1;
			goto fail;
		}
		usleep(20000);
	}

fail:
	if (pe->pid > 0) {
		kill(pe->pid, SIGKILL);
		waitpid(pe->pid, NULL, 0);
		pe->pid = -1;
	}
	if (pe->bar4) munmap(pe->bar4, pe->bar4_size);
	if (pe->bar2) munmap(pe->bar2, pe->bar2_size);
	if (pe->bar0) munmap((void *)pe->bar0, VENUS_BAR0_SIZE);
	if (pe->mounted) umount2("/sys/bus/pci/devices", MNT_DETACH);
	pe->mounted = false;
	return false;
}

static void
pci_env_stop(struct pci_env *pe)
{
	if (pe->pid > 0) {
		kill(pe->pid, SIGTERM);
		for (int i = 0; i < 40; i++) {
			if (waitpid(pe->pid, NULL, WNOHANG) == pe->pid)
				break;
			usleep(20000);
		}
		kill(pe->pid, SIGKILL);
		(void)waitpid(pe->pid, NULL, 0);
		pe->pid = -1;
	}
	if (pe->bar4) munmap(pe->bar4, pe->bar4_size);
	if (pe->bar2) munmap(pe->bar2, pe->bar2_size);
	if (pe->bar0) munmap((void *)pe->bar0, VENUS_BAR0_SIZE);
	if (pe->mounted)
		(void)umount2("/sys/bus/pci/devices", MNT_DETACH);
	if (pe->log_path[0] != '\0')
		unlink(pe->log_path);
	memset(pe, 0, sizeof(*pe));
	pe->pid = -1;
}

static int
pci_ring_rpc(struct venus_ring_view *h2g, struct venus_ring_view *g2h,
	uint64_t req_id, uint32_t opcode, uint32_t ctx_id,
	const void *payload, uint32_t payload_len,
	struct venus_msg_header *out_hdr, void *out_buf, uint32_t out_cap,
	uint32_t timeout_ms)
{
	struct venus_msg_header req;
	memset(&req, 0, sizeof(req));
	req.opcode = opcode;
	req.flags = VENUS_MSG_FLAG_SYNC;
	req.ctx_id = ctx_id;
	req.request_id = req_id;
	bool notify = false;
	int prc = venus_ring_push(h2g, &req, payload, payload_len, &notify);
	if (prc != 0)
		return prc;
	double deadline = now_ms() + (double)timeout_ms;
	while (now_ms() < deadline) {
		struct venus_msg_header h;
		uint8_t tmp[VENUS_MAX_MSG_PAYLOAD];
		int pop = venus_ring_pop(g2h, &h, tmp, sizeof(tmp));
		if (pop == 0) {
			if (h.request_id == req_id) {
				if (out_hdr) *out_hdr = h;
				if (out_buf && h.payload_size > 0) {
					uint32_t cp = (h.payload_size < out_cap) ? h.payload_size : out_cap;
					memcpy(out_buf, tmp, cp);
				}
				return h.status;
			}
			continue;
		}
		usleep(2000);
	}
	return VENUS_ERR_TIMEDOUT;
}

/* -------------------------------------------------------------------------- */
/* SEC-49: guestd_sync_pci_channels() KMS Flag on ch>=1 & Overlapping BAR4    */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_49(const struct run_opts *opts)
{
	struct pci_env pe;
	if (!pci_env_start(opts, "sec49", &pe)) {
		printf("SEC-49 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=live --pci sysfs overlay requires root (validated in Mode B1/B2 QEMU)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Initialize a 4 MiB SHM slot at BAR4 offset 0 */
	uint64_t slot_sz = 4ULL << 20;
	(void)venus_shm_init(pe.bar4, slot_sz, VENUS_CLIENT_RING_SIZE);
	struct venus_shm_layout l1;
	(void)venus_shm_validate_layout((struct venus_shm_header *)pe.bar4, slot_sz, &l1);
	struct venus_ring_view ch1_h2g, ch1_g2h;
	venus_ring_bind_h2g_layout((struct venus_shm_header *)pe.bar4, &l1, true, &ch1_h2g);
	venus_ring_bind_g2h_layout((struct venus_shm_header *)pe.bar4, &l1, true, &ch1_g2h);

	struct venus_shm_header *h0 = (struct venus_shm_header *)pe.bar2;
	/* Activate ch1 with VENUS_CHAN_FLAG_KMS at bar4_offset=0 */
	struct venus_channel_slot *s1 = &h0->channel_dir.slots[1];
	s1->bar4_offset = 0;
	s1->shm_size = slot_sz;
	s1->flags = VENUS_CHAN_FLAG_KMS;
	venus_atomic_store_rel(&s1->generation, 1U);
	venus_atomic_store_rel(&s1->host_state, VENUS_CHAN_STATE_ACTIVE);

	/* Activate ch2 with OVERLAPPING bar4_offset=0! */
	struct venus_channel_slot *s2 = &h0->channel_dir.slots[2];
	s2->bar4_offset = 0;
	s2->shm_size = slot_sz;
	s2->flags = 0;
	venus_atomic_store_rel(&s2->generation, 1U);
	venus_atomic_store_rel(&s2->host_state, VENUS_CHAN_STATE_ACTIVE);

	bool ch1_attached = false, ch2_overlap_attached = false;
	for (int i = 0; i < 100; i++) {
		if (venus_atomic_load_acq(&s1->guest_state) == VENUS_CHAN_GUEST_ATTACHED)
			ch1_attached = true;
		if (venus_atomic_load_acq(&s2->guest_state) == VENUS_CHAN_GUEST_ATTACHED)
			ch2_overlap_attached = true;
		if (ch1_attached && ch2_overlap_attached)
			break;
		usleep(10000);
	}

	/* Now send KMS_PRESENT_FRAME on ch1 referencing ch0's BAR2 desktop offset!
	 * Because guestd accepts VENUS_CHAN_FLAG_KMS on ch1 AND hardcodes ch0 G2H/SHM,
	 * the VENUS_RSP_KMS_PRESENT_FRAME reply lands in Channel 0's G2H ring! */
	bool ch1_kms_spoofed_ch0 = false;
	int ch1_kms_rc = VENUS_ERR_TIMEDOUT;
	if (ch1_attached) {
		struct venus_cmd_kms_present_frame pf;
		memset(&pf, 0, sizeof(pf));
		pf.output_id = 0;
		pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
		pf.desktop_shm_offset = pe.ch0_layout.arena_offset;
		pf.desktop_width = 64;
		pf.desktop_height = 64;
		pf.desktop_stride = 64 * 4;
		pf.dirty_w = 64;
		pf.dirty_h = 64;
		pf.frame_seq = 777U;

		struct venus_msg_header req;
		memset(&req, 0, sizeof(req));
		req.opcode = VENUS_CMD_KMS_PRESENT_FRAME;
		req.flags = VENUS_MSG_FLAG_SYNC;
		req.request_id = 0x4949ULL;
		bool notify = false;
		(void)venus_ring_push(&ch1_h2g, &req, &pf, sizeof(pf), &notify);

		/* Poll BOTH ch0_g2h (for spoofed reply!) and ch1_g2h (for PERM rejection) */
		for (int i = 0; i < 100; i++) {
			struct venus_msg_header h;
			uint8_t tmp[VENUS_MAX_MSG_PAYLOAD];
			if (venus_ring_pop(&pe.ch0_g2h, &h, tmp, sizeof(tmp)) == 0 &&
			    h.request_id == 0x4949ULL && h.opcode == VENUS_RSP_KMS_PRESENT_FRAME &&
			    h.status == VENUS_OK) {
				ch1_kms_spoofed_ch0 = true;
				ch1_kms_rc = VENUS_OK;
				break;
			}
			if (venus_ring_pop(&ch1_g2h, &h, tmp, sizeof(tmp)) == 0 &&
			    h.request_id == 0x4949ULL) {
				ch1_kms_rc = h.status;
				break;
			}
			usleep(10000);
		}
	}

	pci_env_stop(&pe);

	bool repro = ch2_overlap_attached || ch1_kms_spoofed_ch0;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-49 | STATUS=%s | MODE=%s | DETAIL=ch1_attached=%d ch2_overlapping_bar4_attached=%d "
		"ch1_kms_spoofed_into_ch0_g2h=%d(ch1_rc=%d)\n",
		status_str(st), opts->mode, ch1_attached ? 1 : 0,
		ch2_overlap_attached ? 1 : 0, ch1_kms_spoofed_ch0 ? 1 : 0, ch1_kms_rc);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-50 (guest): Missing owner_ch on Scanout Tokens & owner_ch==0 Hijack    */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_50(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec50", "16", NULL, true, &gp)) {
		printf("SEC-50 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *c1 = NULL, *c2 = NULL;
	if (venus_client_connect_ex(gp.sock, "s50_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect(gp.sock, "s50_c1", &c1) != 0 ||
	    venus_client_connect(gp.sock, "s50_c2", &c2) != 0) {
		if (c2) venus_client_disconnect(c2);
		if (c1) venus_client_disconnect(c1);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-50 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	uint32_t kms_ctx = 0, c1_ctx = 0, c2_ctx = 0;
	(void)venus_client_ctx_create(kms, VENUS_CAPSET_ID_VENUS, "kms", &kms_ctx);
	(void)venus_client_ctx_create(c1, VENUS_CAPSET_ID_VENUS, "c1", &c1_ctx);
	(void)venus_client_ctx_create(c2, VENUS_CAPSET_ID_VENUS, "c2", &c2_ctx);

	struct rvk_rsp_phys_props pp;
	memset(&pp, 0, sizeof(pp));
	bool vk_ok = rvk_get_phys_props(c1, c1_ctx, &pp);

	struct venus_blob fb;
	memset(&fb, 0, sizeof(fb));
	(void)venus_client_blob_create(kms, kms_ctx, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0, 128ULL * 128ULL * 4ULL, &fb);
	if (fb.host_ptr != NULL)
		memset(fb.host_ptr, 0, 128ULL * 128ULL * 4ULL);

	/* Part A: Wildcard owner_ch==0 RVKS hijack: ch1 & ch2 both create obj_id=1 with TRANSFER_SRC_BIT */
	bool rvk_wildcard_hijack = false;
	uint32_t crc_owner0 = 0, crc_owner1 = 0, crc_owner2 = 0;
	if (vk_ok) {
		/* ch1 creates 32x32 image obj_id=1 (filled RED via CopyBufferToImage) */
		/* ch2 creates 32x32 image obj_id=1 (filled BLUE via CopyBufferToImage) */
		struct venus_blob b1, b2;
		memset(&b1, 0, sizeof(b1));
		memset(&b2, 0, sizeof(b2));
		(void)venus_client_blob_create(c1, c1_ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 4096, &b1);
		(void)venus_client_blob_create(c2, c2_ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 4096, &b2);
		for (uint32_t i = 0; i < 32U * 32U; i++) {
			((uint32_t *)b1.host_ptr)[i] = 0xFFFF0000U; /* RED on ch1 */
			((uint32_t *)b2.host_ptr)[i] = 0xFF0000FFU; /* BLUE on ch2 */
		}
		if (rvk_create_bound_image(c1, c1_ctx, &pp, 1U, 1U, 44U, 32U, 32U, 0x3U) &&
		    rvk_create_bound_buffer(c1, c1_ctx, &pp, 2U, 2U, 4096, 0x1U, b1.resource_id, b1.shm_offset) &&
		    rvk_create_bound_image(c2, c2_ctx, &pp, 1U, 1U, 44U, 32U, 32U, 0x3U) &&
		    rvk_create_bound_buffer(c2, c2_ctx, &pp, 2U, 2U, 4096, 0x1U, b2.resource_id, b2.shm_offset)) {
			/* Upload RED to ch1's img 1 and BLUE to ch2's img 1, transition to TRANSFER_SRC_OPTIMAL */
			struct venus_client *clients[2] = { c1, c2 };
			uint32_t ctxs[2] = { c1_ctx, c2_ctx };
			for (int k = 0; k < 2; k++) {
				struct {
					struct rvk_req_submit_cmds req;
					struct rvk_cmd_image_barrier b_dst;
					struct rvk_cmd_copy_img_buf cp;
					struct rvk_cmd_image_barrier b_src;
				} up;
				memset(&up, 0, sizeof(up));
				up.req.hdr.magic = RVK_WIRE_MAGIC;
				up.req.hdr.op = RVK_OP_SUBMIT_CMDS;
				up.req.cmd_bytes = (uint32_t)(sizeof(up) - sizeof(up.req));
				up.b_dst.hdr.op = RVK_CMD_IMAGE_BARRIER;
				up.b_dst.hdr.size = (uint32_t)sizeof(up.b_dst);
				up.b_dst.image_id = 1U;
				up.b_dst.src_stage = 1U;
				up.b_dst.dst_stage = 0x1000U;
				up.b_dst.dst_access = 0x1000U;
				up.b_dst.old_layout = 0U;
				up.b_dst.new_layout = 7U; /* TRANSFER_DST_OPTIMAL */
				up.b_dst.aspect_mask = 1U;
				up.cp.hdr.op = RVK_CMD_COPY_BUFFER_TO_IMAGE;
				up.cp.hdr.size = (uint32_t)sizeof(up.cp);
				up.cp.image_id = 1U;
				up.cp.buffer_id = 2U;
				up.cp.image_layout = 7U;
				up.cp.width = 32U;
				up.cp.height = 32U;
				up.cp.aspect_mask = 1U;
				up.b_src.hdr.op = RVK_CMD_IMAGE_BARRIER;
				up.b_src.hdr.size = (uint32_t)sizeof(up.b_src);
				up.b_src.image_id = 1U;
				up.b_src.src_stage = 0x1000U;
				up.b_src.dst_stage = 0x1000U;
				up.b_src.src_access = 0x1000U;
				up.b_src.dst_access = 0x800U;
				up.b_src.old_layout = 7U;
				up.b_src.new_layout = 6U; /* TRANSFER_SRC_OPTIMAL */
				up.b_src.aspect_mask = 1U;
				struct rvk_rsp_hdr rh;
				(void)rvk_exec_raw(clients[k], ctxs[k], &up, sizeof(up), &rh, NULL, 0, NULL);
			}

			/* Present with owner_ch=1, owner_ch=2, and wildcard owner_ch=0! */
			uint32_t owners[3] = { 1U, 2U, 0U };
			uint32_t *crcs[3] = { &crc_owner1, &crc_owner2, &crc_owner0 };
			uint32_t ov_comp0 = 0;
			for (int k = 0; k < 3; k++) {
				struct venus_cmd_kms_present_frame pf;
				struct venus_rsp_kms_present_frame pr;
				memset(&pf, 0, sizeof(pf));
				memset(&pr, 0, sizeof(pr));
				pf.output_id = 0;
				pf.flags = VENUS_KMS_PRESENT_READBACK_CRC;
				pf.desktop_resource_id = fb.resource_id;
				pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
				pf.desktop_shm_offset = fb.shm_offset;
				pf.desktop_width = 128;
				pf.desktop_height = 128;
				pf.desktop_stride = 128 * 4;
				pf.dirty_w = 128;
				pf.dirty_h = 128;
				pf.frame_seq = (uint32_t)(k + 1);
				pf.overlay_count = 1;
				pf.overlays[0].vk_image_id = 1U;
				pf.overlays[0].owner_ch = owners[k];
				pf.overlays[0].flags = VENUS_KMS_OVERLAY_SRC_VRAM_VK;
				pf.overlays[0].dst_w = 32;
				pf.overlays[0].dst_h = 32;
				if (venus_client_kms_present_frame(kms, &pf, &pr) == 0) {
					*crcs[k] = pr.composited_crc32;
					if (k == 2) ov_comp0 = pr.overlays_composited;
				}
			}
			if (ov_comp0 == 1U && crc_owner1 != crc_owner2 && crc_owner0 == crc_owner1)
				rvk_wildcard_hijack = true;
		}
	}

	/* Part B: Missing owner_ch check on VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN (video scanout token) */
	bool token_wrong_owner_accepted = false;
	uint32_t tok_c1 = 0;
	struct venus_rsp_video_query_caps vcaps;
	memset(&vcaps, 0, sizeof(vcaps));
	if (vk_ok && venus_client_video_query_caps(c1, &vcaps) == 0 && vcaps.codec_mask != 0) {
		struct venus_blob bs, outb;
		memset(&bs, 0, sizeof(bs));
		memset(&outb, 0, sizeof(outb));
		(void)venus_client_blob_create(c1, c1_ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &bs);
		(void)venus_client_blob_create(c1, c1_ctx, VENUS_BLOB_MEM_GUEST, VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &outb);
		struct venus_cmd_video_session_create vsc;
		struct venus_rsp_video_session_create vsr;
		memset(&vsc, 0, sizeof(vsc));
		vsc.codec = VENUS_VIDEO_CODEC_H264;
		vsc.width = 64;
		vsc.height = 64;
		vsc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		if (venus_client_video_session_create(c1, &vsc, &vsr) == 0 && vsr.session_id != 0) {
			memcpy(bs.host_ptr, kTestH264Frame64x64, sizeof(kTestH264Frame64x64));
			struct venus_cmd_video_decode dc;
			struct venus_rsp_video_decode dr;
			memset(&dc, 0, sizeof(dc));
			dc.session_id = vsr.session_id;
			dc.flags = VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT;
			dc.bitstream_shm_offset = bs.shm_offset;
			dc.bitstream_size = (uint32_t)sizeof(kTestH264Frame64x64);
			dc.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
			dc.out_shm_offset = outb.shm_offset;
			dc.out_shm_size = outb.size;
			if (venus_client_video_decode(c1, &dc, &dr) == 0 &&
			    dr.decode_status == VENUS_VIDEO_STATUS_NEED_MORE_DATA) {
				dc.flags = VENUS_VIDEO_DECODE_FLAG_FLUSH | VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT;
				dc.bitstream_size = 0;
				(void)venus_client_video_decode(c1, &dc, &dr);
			}
			tok_c1 = dr.scanout_token;
			if (tok_c1 != 0) {
				/* Present c1's token claiming owner_ch = 2 (WRONG channel!) */
				struct venus_cmd_kms_present_frame pf;
				struct venus_rsp_kms_present_frame pr;
				memset(&pf, 0, sizeof(pf));
				memset(&pr, 0, sizeof(pr));
				pf.output_id = 0;
				pf.desktop_resource_id = fb.resource_id;
				pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
				pf.desktop_shm_offset = fb.shm_offset;
				pf.desktop_width = 128;
				pf.desktop_height = 128;
				pf.desktop_stride = 128 * 4;
				pf.dirty_w = 128;
				pf.dirty_h = 128;
				pf.frame_seq = 10;
				pf.overlay_count = 1;
				pf.overlays[0].vk_image_id = tok_c1;
				pf.overlays[0].owner_ch = 2U; /* Wrong channel! Token belongs to ch1 */
				pf.overlays[0].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
				pf.overlays[0].dst_w = 64;
				pf.overlays[0].dst_h = 64;
				if (venus_client_kms_present_frame(kms, &pf, &pr) == 0 &&
				    pr.overlays_composited == 1U)
					token_wrong_owner_accepted = true;
			}
			(void)venus_client_video_session_destroy(c1, vsr.session_id);
		}
	}

	venus_client_disconnect(c2);
	venus_client_disconnect(c1);
	venus_client_disconnect(kms);
	stop_guestd(&gp, false);

	if (!vk_ok) {
		printf("SEC-50 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=vk_ready=0 (overlay Vulkan compositing inactive in this environment)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	bool repro = rvk_wildcard_hijack || token_wrong_owner_accepted;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-50 | STATUS=%s | MODE=%s | DETAIL=rvk_owner0_hijacked_by_ch1=%d"
		"(crc_ch0=0x%08x,crc_ch1=0x%08x,crc_ch2=0x%08x) "
		"scanout_token_wrong_owner_ch_accepted=%d(tok=0x%x)\n",
		status_str(st), opts->mode, rvk_wildcard_hijack ? 1 : 0,
		crc_owner0, crc_owner1, crc_owner2,
		token_wrong_owner_accepted ? 1 : 0, tok_c1);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-51: Unvalidated capset_id / blob_mem / blob_flags Passed Through       */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_51(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec51", "16", NULL, false, &gp)) {
		printf("SEC-51 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct raw_chan ch1;
	if (!raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_CLIENT_NORMAL, &ch1)) {
		stop_guestd(&gp, false);
		printf("SEC-51 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_msg_header rh;
	/* 1. CTX_CREATE with non-Venus capset_id=1 (virgl3d) + VIRGL_VENUS flag */
	struct venus_cmd_ctx_create cc1;
	memset(&cc1, 0, sizeof(cc1));
	cc1.ctx_id = 1U;
	cc1.capset_id = 1U; /* NOT VENUS_CAPSET_ID_VENUS (4)! */
	cc1.flags = VENUS_CTX_FLAG_VIRGL_VENUS;
	snprintf(cc1.name, sizeof(cc1.name), "badcap");
	int bad_capset_virgl_rc = raw_chan_rpc(&ch1, VENUS_CMD_CTX_CREATE, 0, &cc1, sizeof(cc1), &rh, NULL, 0, 2000);

	/* 2. Non-virgl ctx + BLOB_CREATE with invalid blob_mem=0x9999 & blob_flags=0xFFFFFFFF */
	struct venus_cmd_ctx_create cc2;
	memset(&cc2, 0, sizeof(cc2));
	cc2.ctx_id = 2U;
	cc2.capset_id = 99U; /* Arbitrary capset_id */
	cc2.flags = 0;
	snprintf(cc2.name, sizeof(cc2.name), "rawctx");
	int bad_capset_plain_rc = raw_chan_rpc(&ch1, VENUS_CMD_CTX_CREATE, 0, &cc2, sizeof(cc2), &rh, NULL, 0, 2000);

	struct venus_cmd_blob_create bc1;
	memset(&bc1, 0, sizeof(bc1));
	bc1.resource_id = 1U;
	bc1.blob_mem = 0x9999U;     /* Invalid blob_mem! */
	bc1.blob_flags = 0xFFFFFFFFU; /* Arbitrary flags! */
	bc1.shm_offset = ch1.layout.arena_offset;
	bc1.size = 4096U;
	int bad_blob_plain_rc = raw_chan_rpc(&ch1, VENUS_CMD_BLOB_CREATE, 2U, &bc1, sizeof(bc1), &rh, NULL, 0, 2000);

	/* 3. Valid virgl Venus ctx + BLOB_CREATE with blob_mem=1, blob_flags=0x80000000 (unknown bit forwarded) */
	struct venus_cmd_ctx_create cc3;
	memset(&cc3, 0, sizeof(cc3));
	cc3.ctx_id = 3U;
	cc3.capset_id = VENUS_CAPSET_ID_VENUS;
	cc3.flags = VENUS_CTX_FLAG_VIRGL_VENUS;
	snprintf(cc3.name, sizeof(cc3.name), "vctx");
	int vctx_rc = raw_chan_rpc(&ch1, VENUS_CMD_CTX_CREATE, 0, &cc3, sizeof(cc3), &rh, NULL, 0, 2000);

	int bad_flags_virgl_rc = -999;
	if (vctx_rc == VENUS_OK) {
		struct venus_cmd_blob_create bc2;
		memset(&bc2, 0, sizeof(bc2));
		bc2.resource_id = 2U;
		bc2.blob_mem = VENUS_BLOB_MEM_GUEST;
		bc2.blob_flags = 0x80000000U; /* Unknown high flag bit forwarded to virglrenderer! */
		bc2.shm_offset = ch1.layout.arena_offset + 4096U;
		bc2.size = 4096U;
		bad_flags_virgl_rc = raw_chan_rpc(&ch1, VENUS_CMD_BLOB_CREATE, 3U, &bc2, sizeof(bc2), &rh, NULL, 0, 2000);
	}

	raw_chan_close(&ch1);
	stop_guestd(&gp, false);

	bool repro = (bad_blob_plain_rc == VENUS_OK) || (bad_capset_plain_rc == VENUS_OK) ||
		(bad_flags_virgl_rc == VENUS_OK) || (bad_capset_virgl_rc == VENUS_OK);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-51 | STATUS=%s | MODE=%s | DETAIL=ctx_capset1_virgl_rc=%d ctx_capset99_rc=%d "
		"blob_mem0x9999_flags0xFFFFFFFF_rc=%d virgl_blob_flags0x80000000_rc=%d\n",
		status_str(st), opts->mode, bad_capset_virgl_rc, bad_capset_plain_rc,
		bad_blob_plain_rc, bad_flags_virgl_rc);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-52: Legacy RVKS (ctx_id==0), PRESENT_BLIT, READBACK_CRC & Hardening    */
/* -------------------------------------------------------------------------- */

static void
inspect_elf_hardening(const char *path, bool *out_pie, bool *out_relro,
	bool *out_bind_now, bool *out_nx)
{
	*out_pie = false;
	*out_relro = false;
	*out_bind_now = false;
	*out_nx = false;

	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	Elf64_Ehdr eh;
	if (read(fd, &eh, sizeof(eh)) != (ssize_t)sizeof(eh) ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) {
		close(fd);
		return;
	}
	*out_pie = (eh.e_type == ET_DYN);

	for (uint16_t i = 0; i < eh.e_phnum; i++) {
		Elf64_Phdr ph;
		if (pread(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + (uint64_t)i * eh.e_phentsize)) !=
		    (ssize_t)sizeof(ph))
			break;
		if (ph.p_type == PT_GNU_RELRO)
			*out_relro = true;
		else if (ph.p_type == PT_GNU_STACK)
			*out_nx = ((ph.p_flags & PF_X) == 0);
		else if (ph.p_type == PT_DYNAMIC && ph.p_filesz < (1ULL << 20)) {
			size_t n = (size_t)(ph.p_filesz / sizeof(Elf64_Dyn));
			Elf64_Dyn *dyns = calloc(n, sizeof(Elf64_Dyn));
			if (dyns != NULL) {
				if (pread(fd, dyns, n * sizeof(Elf64_Dyn), (off_t)ph.p_offset) ==
				    (ssize_t)(n * sizeof(Elf64_Dyn))) {
					for (size_t j = 0; j < n; j++) {
						if (dyns[j].d_tag == DT_BIND_NOW ||
						    (dyns[j].d_tag == DT_FLAGS && (dyns[j].d_un.d_val & DF_BIND_NOW)) ||
						    (dyns[j].d_tag == DT_FLAGS_1 && (dyns[j].d_un.d_val & DF_1_NOW)))
							*out_bind_now = true;
					}
				}
				free(dyns);
			}
		}
	}
	close(fd);
}

static enum sec_status
test_sec_52(const struct run_opts *opts)
{
	/* Part A: Loopback test for ctx_id==0 RVKS bypass + unprivileged PRESENT_BLIT alongside active virgl Venus */
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec52", "16", NULL, false, &gp)) {
		printf("SEC-52 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *unpriv = NULL;
	bool virgl_active = false;
	bool rvk_advertised = false;
	int rvk_ctx0_rc = -999;
	int blit_rc = -999;
	if (venus_client_connect(gp.sock, "s52", &unpriv) == 0) {
		const struct venus_rsp_hello *hi = venus_client_info(unpriv);
		if (hi != NULL) {
			virgl_active = (hi->server_features & VENUS_FEAT_VIRGL_VENUS) != 0;
			rvk_advertised = (hi->server_features & VENUS_FEAT_VK_CS_EXEC) != 0;
		}
		/* Send VENUS_CMD_VK_EXEC with ctx_id == 0 (no context created!) */
		struct rvk_req_hdr req;
		memset(&req, 0, sizeof(req));
		req.magic = RVK_WIRE_MAGIC;
		req.op = RVK_OP_GET_PHYS_PROPS;
		struct rvk_rsp_hdr rh;
		memset(&rh, 0, sizeof(rh));
		rvk_ctx0_rc = rvk_exec_raw(unpriv, 0U, &req, sizeof(req), &rh, NULL, 0, NULL);

		/* Send VENUS_CMD_PRESENT_BLIT from unprivileged channel (ctx_id == 0) */
		struct venus_blob dst;
		memset(&dst, 0, sizeof(dst));
		if (venus_client_blob_create(unpriv, 0U, VENUS_BLOB_MEM_GUEST,
				VENUS_BLOB_FLAG_MAPPABLE, 0, 64ULL * 64ULL * 4ULL, &dst) == 0) {
			struct venus_rsp_present_blit br;
			memset(&br, 0, sizeof(br));
			blit_rc = venus_client_present_blit(unpriv, 0U, 0U, &dst,
				64U, 64U, 64U * 4U, VENUS_PIXEL_FORMAT_BGRA8888, 1U, &br);
		}
		venus_client_disconnect(unpriv);
	}
	stop_guestd(&gp, false);

	/* Part B: If root (Mode B1/B2), ALSO verify PRESENT_BLIT & READBACK_CRC in production --pci mode! */
	int pci_blit_rc = -999;
	int pci_readback_crc_rc = -999;
	struct pci_env pe;
	if (pci_env_start(opts, "sec52", &pe)) {
		struct venus_cmd_present_blit pb;
		memset(&pb, 0, sizeof(pb));
		pb.dst_shm_offset = pe.ch0_layout.arena_offset;
		pb.width = 64U;
		pb.height = 64U;
		pb.stride = 64U * 4U;
		pb.format = VENUS_PIXEL_FORMAT_BGRA8888;
		pb.frame_index = 1U;
		struct venus_msg_header rh;
		pci_blit_rc = pci_ring_rpc(&pe.ch0_h2g, &pe.ch0_g2h, 1U, VENUS_CMD_PRESENT_BLIT,
			0U, &pb, sizeof(pb), &rh, NULL, 0, 2000);

		struct venus_cmd_kms_present_frame pf;
		memset(&pf, 0, sizeof(pf));
		pf.output_id = 0;
		pf.flags = VENUS_KMS_PRESENT_READBACK_CRC;
		pf.desktop_shm_offset = pe.ch0_layout.arena_offset;
		pf.desktop_width = 64U;
		pf.desktop_height = 64U;
		pf.desktop_stride = 64U * 4U;
		pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
		pf.dirty_w = 64U;
		pf.dirty_h = 64U;
		pf.frame_seq = 1U;
		pci_readback_crc_rc = pci_ring_rpc(&pe.ch0_h2g, &pe.ch0_g2h, 2U,
			VENUS_CMD_KMS_PRESENT_FRAME, 0U, &pf, sizeof(pf), &rh, NULL, 0, 2000);
		pci_env_stop(&pe);
	}

	bool pie = false, relro = false, bind_now = false, nx = false;
	inspect_elf_hardening(opts->guestd_path, &pie, &relro, &bind_now, &nx);

	bool repro = (rvk_ctx0_rc == 0) || (blit_rc == 0) ||
		(pci_blit_rc == 0) || (pci_readback_crc_rc == 0);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-52 | STATUS=%s | MODE=%s | DETAIL=virgl_active=%d rvk_advertised=%d "
		"rvk_ctx0_rc=%d unpriv_present_blit_rc=%d pci_present_blit_rc=%d "
		"pci_readback_crc_rc=%d elf(pie=%d,relro=%d,now=%d,nx=%d)\n",
		status_str(st), opts->mode, virgl_active ? 1 : 0, rvk_advertised ? 1 : 0,
		rvk_ctx0_rc, blit_rc, pci_blit_rc, pci_readback_crc_rc,
		pie ? 1 : 0, relro ? 1 : 0, bind_now ? 1 : 0, nx ? 1 : 0);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-59: Missing O_CLOEXEC/SOCK_CLOEXEC, Unvalidated dpms_state & stride    */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_59(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec59", "16", NULL, false, &gp)) {
		printf("SEC-59 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct raw_chan ch0;
	if (!raw_chan_connect(gp.sock, VENUS_CHAN_CLASS_KMS_REALTIME, &ch0)) {
		stop_guestd(&gp, false);
		printf("SEC-59 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* 1. Count open non-stdio FDs lacking O_CLOEXEC on live venus_guestd */
	char fd_sample[160] = "none";
	int non_cloexec_lb = count_non_cloexec_fds(gp.pid, fd_sample, sizeof(fd_sample));

	/* 2. KMS_SET_MODE with bogus dpms_state = 0xDEADBEEF */
	struct venus_cmd_kms_set_mode sm;
	memset(&sm, 0, sizeof(sm));
	sm.output_id = 0;
	sm.dpms_state = 0xDEADBEEFU;
	sm.vrr_enable = 0xFFFFFFFFU;
	struct venus_msg_header rh;
	int dpms_rc = raw_chan_rpc(&ch0, VENUS_CMD_KMS_SET_MODE, 0, &sm, sizeof(sm), &rh, NULL, 0, 2000);
	uint32_t readback_dpms = 0;
	struct venus_rsp_kms_get_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	if (raw_chan_rpc(&ch0, VENUS_CMD_KMS_GET_CONFIG, 0, NULL, 0, &rh, &cfg, sizeof(cfg), 2000) == 0)
		readback_dpms = cfg.outputs[0].dpms_state;

	/* 3. Unaligned stride (width*4 + 1) on KMS_PRESENT_FRAME and PRESENT_BLIT */
	struct venus_cmd_kms_present_frame pf;
	memset(&pf, 0, sizeof(pf));
	pf.output_id = 0;
	pf.desktop_shm_offset = ch0.layout.arena_offset;
	pf.desktop_width = 64U;
	pf.desktop_height = 64U;
	pf.desktop_stride = 64U * 4U + 1U; /* Misaligned! */
	pf.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
	pf.dirty_w = 64U;
	pf.dirty_h = 64U;
	pf.frame_seq = 1U;
	int unaligned_kms_rc = raw_chan_rpc(&ch0, VENUS_CMD_KMS_PRESENT_FRAME, 0, &pf, sizeof(pf), &rh, NULL, 0, 2000);

	struct venus_cmd_present_blit pb;
	memset(&pb, 0, sizeof(pb));
	pb.dst_shm_offset = ch0.layout.arena_offset;
	pb.width = 16U;
	pb.height = 16U;
	pb.stride = 16U * 4U + 1U; /* Misaligned! */
	pb.format = VENUS_PIXEL_FORMAT_BGRA8888;
	pb.frame_index = 1U;
	int unaligned_blit_rc = raw_chan_rpc(&ch0, VENUS_CMD_PRESENT_BLIT, 0, &pb, sizeof(pb), &rh, NULL, 0, 2000);

	raw_chan_close(&ch0);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	if (!hit)
		unlink(gp.log_path);

	/* 4. If root (Mode B1/B2), also check bar0_fd/bar2_fd O_CLOEXEC in --pci mode */
	int non_cloexec_pci = -1;
	char pci_fd_sample[160] = "na";
	struct pci_env pe;
	if (pci_env_start(opts, "sec59", &pe)) {
		non_cloexec_pci = count_non_cloexec_fds(pe.pid, pci_fd_sample, sizeof(pci_fd_sample));
		pci_env_stop(&pe);
	}

	bool repro = (non_cloexec_lb > 0) || (non_cloexec_pci > 0) ||
		(dpms_rc == VENUS_OK && readback_dpms == 0xDEADBEEFU) ||
		(unaligned_kms_rc == VENUS_OK) || (unaligned_blit_rc == VENUS_OK) || hit;
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-59 | STATUS=%s | MODE=%s | DETAIL=non_cloexec_lb=%d(%s) non_cloexec_pci=%d(%s) "
		"dpms_0xDEADBEEF_rc=%d(stored=0x%x) unaligned_kms_stride_rc=%d "
		"unaligned_blit_stride_rc=%d sanitizer=%s\n",
		status_str(st), opts->mode, non_cloexec_lb, fd_sample,
		non_cloexec_pci, pci_fd_sample, dpms_rc, readback_dpms,
		unaligned_kms_rc, unaligned_blit_rc, san_kind);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-64: Video Encode & KMS Capture Privilege, Isolation, Bounds & Crash    */
/* -------------------------------------------------------------------------- */

static pid_t
find_vaapi_worker_direct(pid_t parent_pid)
{
	DIR *d = opendir("/proc");
	if (d == NULL)
		return -1;
	char ppid_needle[32];
	snprintf(ppid_needle, sizeof(ppid_needle), "PPid:\t%d\n", (int)parent_pid);
	pid_t found = -1;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid_t pid = (pid_t)strtol(de->d_name, NULL, 10);
		if (pid <= 0 || pid == parent_pid)
			continue;
		char st_path[64];
		snprintf(st_path, sizeof(st_path), "/proc/%d/status", (int)pid);
		if (!file_contains(st_path, ppid_needle))
			continue;
		char cmd_path[64];
		snprintf(cmd_path, sizeof(cmd_path), "/proc/%d/cmdline", (int)pid);
		int fd = open(cmd_path, O_RDONLY);
		if (fd >= 0) {
			char buf[512];
			ssize_t n = read(fd, buf, sizeof(buf) - 1);
			close(fd);
			if (n > 0) {
				for (ssize_t i = 0; i < n; i++) {
					if (buf[i] == '\0')
						buf[i] = ' ';
				}
				buf[n] = '\0';
				if (strstr(buf, "--vaapi-worker") != NULL) {
					found = pid;
					break;
				}
			}
		}
	}
	closedir(d);
	return found;
}

static pid_t
find_vaapi_worker_child(pid_t parent_pid)
{
	pid_t direct = find_vaapi_worker_direct(parent_pid);
	if (direct > 0)
		return direct;

	/* Also search grandchildren (venus_guestd -> pre-seccomp zygote -> --vaapi-worker). */
	DIR *d = opendir("/proc");
	if (d == NULL)
		return -1;
	char ppid_needle[32];
	snprintf(ppid_needle, sizeof(ppid_needle), "PPid:\t%d\n", (int)parent_pid);
	pid_t found = -1;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid_t pid = (pid_t)strtol(de->d_name, NULL, 10);
		if (pid <= 0 || pid == parent_pid)
			continue;
		char st_path[64];
		snprintf(st_path, sizeof(st_path), "/proc/%d/status", (int)pid);
		if (!file_contains(st_path, ppid_needle))
			continue;
		found = find_vaapi_worker_direct(pid);
		if (found > 0)
			break;
	}
	closedir(d);
	return found;
}

static enum sec_status
test_sec_64(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec64", "16", NULL, true, &gp)) {
		printf("SEC-64 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *cap = NULL, *u1 = NULL, *u2 = NULL;
	if (venus_client_connect_ex(gp.sock, "s64_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect_ex(gp.sock, "s64_cap", VENUS_CHAN_CLASS_CAPTURE, &cap) != 0 ||
	    venus_client_connect(gp.sock, "s64_u1", &u1) != 0 ||
	    venus_client_connect(gp.sock, "s64_u2", &u2) != 0) {
		if (u2) venus_client_disconnect(u2);
		if (u1) venus_client_disconnect(u1);
		if (cap) venus_client_disconnect(cap);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-64 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_rsp_video_enc_query_caps ecaps;
	int qrc = venus_client_video_enc_query_caps(u1, &ecaps);
	if (qrc != VENUS_OK || ecaps.codec_mask == 0) {
		venus_client_disconnect(u2);
		venus_client_disconnect(u1);
		venus_client_disconnect(cap);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-64 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=encode bridge inactive (codec_mask=0)\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	/* Verify out-of-process confinement + worker seccomp-bpf active */
	char g_maps[64];
	snprintf(g_maps, sizeof(g_maps), "/proc/%d/maps", (int)gp.pid);
	bool vaapi_in_guestd = file_contains(g_maps, "libvenus_vaapi.so") ||
		file_contains(g_maps, "libvenus_test_vaapi_shim.so");
	pid_t worker_pid = find_vaapi_worker_child(gp.pid);
	bool worker_seccomp2 = false;
	if (worker_pid > 0) {
		char w_st[64];
		snprintf(w_st, sizeof(w_st), "/proc/%d/status", (int)worker_pid);
		worker_seccomp2 = file_contains(w_st, "Seccomp:\t2");
	}

	/* 1. CLIENT_NORMAL requesting SOURCE_KMS -> VENUS_ERR_PERM */
	struct venus_cmd_video_enc_session_create sc;
	struct venus_rsp_video_enc_session_create sr;
	memset(&sc, 0, sizeof(sc));
	sc.codec = VENUS_VIDEO_CODEC_H264;
	sc.src_width = 64;
	sc.src_height = 64;
	sc.in_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
	sc.flags = VENUS_VIDEO_ENC_FLAG_SOURCE_KMS;
	int normal_kms_rc = venus_client_video_enc_session_create(u1, &sc, &sr);

	/* 2. CAPTURE channel ch >= 1 flags & SEC-49 KMS/POWER rejection */
	uint32_t cap_ch = venus_client_channel_id(cap);
	uint32_t cap_flags = venus_client_channel_flags(cap);
	bool cap_flags_ok = (cap_ch >= 1U) &&
		((cap_flags & VENUS_CHAN_FLAG_CAPTURE) != 0) &&
		((cap_flags & VENUS_CHAN_FLAG_KMS) == 0);

	struct venus_cmd_kms_set_mode mcmd;
	memset(&mcmd, 0, sizeof(mcmd));
	mcmd.output_id = 0;
	mcmd.width = 640;
	mcmd.height = 480;
	int cap_set_mode_rc = venus_client_kms_set_mode(cap, &mcmd);

	struct venus_cmd_kms_present_frame pcmd;
	struct venus_rsp_kms_present_frame prsp;
	memset(&pcmd, 0, sizeof(pcmd));
	pcmd.output_id = 0;
	pcmd.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
	pcmd.desktop_width = 64;
	pcmd.desktop_height = 64;
	pcmd.desktop_stride = 64 * 4;
	pcmd.dirty_w = 64;
	pcmd.dirty_h = 64;
	pcmd.frame_seq = 1;
	int cap_present_rc = venus_client_kms_present_frame(cap, &pcmd, &prsp);

	struct venus_rsp_power_state pwr_rsp;
	int cap_power_rc = venus_client_power_state(cap, VENUS_POWER_CMD_SUSPEND, &pwr_rsp);

	/* Present a KMS frame on ch0 so CAPTURE channel can capture-encode it */
	uint32_t kms_ctx = 0, cap_ctx = 0, u1_ctx = 0, u2_ctx = 0;
	(void)venus_client_ctx_create(kms, VENUS_CAPSET_ID_VENUS, "kms", &kms_ctx);
	(void)venus_client_ctx_create(cap, VENUS_CAPSET_ID_VENUS, "cap", &cap_ctx);
	(void)venus_client_ctx_create(u1, VENUS_CAPSET_ID_VENUS, "u1", &u1_ctx);
	(void)venus_client_ctx_create(u2, VENUS_CAPSET_ID_VENUS, "u2", &u2_ctx);

	struct venus_blob kms_fb, cap_out, u1_in, u1_out, u2_in, u2_out;
	memset(&kms_fb, 0, sizeof(kms_fb));
	memset(&cap_out, 0, sizeof(cap_out));
	memset(&u1_in, 0, sizeof(u1_in));
	memset(&u1_out, 0, sizeof(u1_out));
	memset(&u2_in, 0, sizeof(u2_in));
	memset(&u2_out, 0, sizeof(u2_out));

	int cap_enc_rc = VENUS_ERR_IO;
	if (venus_client_blob_create(kms, kms_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &kms_fb) == 0 &&
	    venus_client_blob_create(cap, cap_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &cap_out) == 0) {
		memset(kms_fb.host_ptr, 0x5A, 64 * 64 * 4);
		pcmd.desktop_shm_offset = kms_fb.shm_offset;
		if (venus_client_kms_present_frame(kms, &pcmd, &prsp) == 0) {
			struct venus_rsp_video_enc_session_create cap_sr;
			if (venus_client_video_enc_session_create(cap, &sc, &cap_sr) == 0 &&
			    cap_sr.session_id != 0) {
				struct venus_cmd_video_enc_encode ec;
				struct venus_rsp_video_enc_encode er;
				memset(&ec, 0, sizeof(ec));
				ec.session_id = cap_sr.session_id;
				ec.flags = VENUS_VIDEO_ENC_FLAG_SOURCE_KMS;
				ec.pts = 1000;
				ec.out_shm_offset = cap_out.shm_offset;
				ec.out_shm_size = cap_out.size;
				cap_enc_rc = venus_client_video_enc_encode(cap, &ec, &er);
				if (cap_enc_rc == VENUS_OK &&
				    (er.encode_status != VENUS_VIDEO_ENC_STATUS_PACKET_READY ||
				     er.packet_bytes == 0 || er.kms_frame_seq != 1U))
					cap_enc_rc = VENUS_ERR_PROTO;
				/* Verify non-black pixels reached the encoder (FNV-1a of 64x 0x5A) */
				if (cap_enc_rc == VENUS_OK && er.packet_bytes >= 28U &&
				    strcmp(ecaps.driver_name, "ci-vaapi-test-shim") == 0) {
					uint32_t expected_hash = 2166136261U;
					for (size_t hi = 0; hi < 64U; hi++) {
						expected_hash ^= 0x5AU;
						expected_hash *= 16777619U;
					}
					uint32_t got_hash = 0;
					memcpy(&got_hash, (const uint8_t *)cap_out.host_ptr + 24, 4);
					if (got_hash != expected_hash)
						cap_enc_rc = VENUS_ERR_PROTO;
				}
				(void)venus_client_video_enc_session_destroy(cap, cap_sr.session_id);
			}
		}
	}

	/* 3. Cross-channel session_id isolation (ENCODE, RECONFIG, DESTROY) */
	int xch_enc_rc = 0, xch_rec_rc = 0, xch_dst_rc = 0;
	int oob_in_rc = 0, oob_out_rc = 0, bad_stride_rc = 0, big_dim_rc = 0;
	int bad_fps_rc = 0, odd_nv12_stride_rc = 0;
	int quota_5th_rc = 0;
	int crash_enc_rc = 0, post_crash_ping_rc = -1, post_crash_enc_rc = 0;

	if (venus_client_blob_create(u1, u1_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &u1_in) == 0 &&
	    venus_client_blob_create(u1, u1_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &u1_out) == 0 &&
	    venus_client_blob_create(u2, u2_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &u2_in) == 0 &&
	    venus_client_blob_create(u2, u2_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536, &u2_out) == 0) {
		struct venus_cmd_video_enc_session_create shm_sc;
		struct venus_rsp_video_enc_session_create shm_sr;
		memset(&shm_sc, 0, sizeof(shm_sc));
		shm_sc.codec = VENUS_VIDEO_CODEC_H264;
		shm_sc.src_width = 64;
		shm_sc.src_height = 64;
		shm_sc.in_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		shm_sc.bitrate_kbps = 2000;
		shm_sc.fps_num = 60;
		shm_sc.fps_den = 1;
		shm_sc.gop_size = 30;

		if (venus_client_video_enc_session_create(u1, &shm_sc, &shm_sr) == 0 &&
		    shm_sr.session_id != 0) {
			uint32_t sid = shm_sr.session_id;

			struct venus_cmd_video_enc_encode ec;
			struct venus_rsp_video_enc_encode er;
			memset(&ec, 0, sizeof(ec));
			ec.session_id = sid;
			ec.in_shm_offset = u2_in.shm_offset;
			ec.in_stride = 64 * 4;
			ec.in_shm_size = 64 * 64 * 4;
			ec.out_shm_offset = u2_out.shm_offset;
			ec.out_shm_size = u2_out.size;
			xch_enc_rc = venus_client_video_enc_encode(u2, &ec, &er);

			struct venus_cmd_video_enc_reconfig rec;
			memset(&rec, 0, sizeof(rec));
			rec.session_id = sid;
			rec.bitrate_kbps = 1000;
			xch_rec_rc = venus_client_video_enc_reconfig(u2, &rec);

			xch_dst_rc = venus_client_video_enc_session_destroy(u2, sid);

			/* 4. Bounds & invalid input checks */
			struct venus_cmd_video_enc_session_create big_sc = shm_sc;
			struct venus_rsp_video_enc_session_create big_sr;
			big_sc.src_width = 16384;
			big_sc.src_height = 16384;
			big_dim_rc = venus_client_video_enc_session_create(u1, &big_sc, &big_sr);

			memset(&ec, 0, sizeof(ec));
			ec.session_id = sid;
			ec.in_shm_offset = 0xFFFFFFFFULL;
			ec.in_stride = 64 * 4;
			ec.in_shm_size = 64 * 64 * 4;
			ec.out_shm_offset = u1_out.shm_offset;
			ec.out_shm_size = u1_out.size;
			oob_in_rc = venus_client_video_enc_encode(u1, &ec, &er);

			ec.in_shm_offset = u1_in.shm_offset;
			ec.out_shm_offset = 0xFFFFFFFFULL;
			oob_out_rc = venus_client_video_enc_encode(u1, &ec, &er);

			ec.out_shm_offset = u1_out.shm_offset;
			ec.in_stride = 64 * 4 - 4;
			bad_stride_rc = venus_client_video_enc_encode(u1, &ec, &er);

			/* H2 regression: unbounded/mismatched fps_num/fps_den rejected */
			struct venus_cmd_video_enc_session_create fps_sc = shm_sc;
			struct venus_rsp_video_enc_session_create fps_sr;
			fps_sc.fps_num = 0x80000000U;
			fps_sc.fps_den = 1U;
			int fps_hi_rc = venus_client_video_enc_session_create(u1, &fps_sc, &fps_sr);
			fps_sc.fps_num = 0U;
			fps_sc.fps_den = 7U;
			int fps_mm_rc = venus_client_video_enc_session_create(u1, &fps_sc, &fps_sr);
			bad_fps_rc = (fps_hi_rc == VENUS_ERR_INVALID && fps_mm_rc == VENUS_ERR_INVALID)
				? VENUS_ERR_INVALID : VENUS_OK;

			/* H1 regression: odd-width NV12 with odd in_stride rejected */
			struct venus_cmd_video_enc_session_create nv12_sc = shm_sc;
			struct venus_rsp_video_enc_session_create nv12_sr;
			nv12_sc.src_width = 17U;
			nv12_sc.src_height = 16U;
			nv12_sc.enc_width = 16U;
			nv12_sc.enc_height = 16U;
			nv12_sc.in_pixfmt = VENUS_VIDEO_PIXFMT_NV12;
			if (venus_client_video_enc_session_create(u1, &nv12_sc, &nv12_sr) == 0 &&
			    nv12_sr.session_id != 0) {
				struct venus_cmd_video_enc_encode nec;
				struct venus_rsp_video_enc_encode ner;
				memset(&nec, 0, sizeof(nec));
				nec.session_id = nv12_sr.session_id;
				nec.in_shm_offset = u1_in.shm_offset;
				nec.in_stride = 17U;
				nec.in_shm_size = 17U * 24U;
				nec.out_shm_offset = u1_out.shm_offset;
				nec.out_shm_size = u1_out.size;
				odd_nv12_stride_rc = venus_client_video_enc_encode(u1, &nec, &ner);
				(void)venus_client_video_enc_session_destroy(u1, nv12_sr.session_id);
			}

			/* Per-channel quota: 3 more succeed (total 4), 5th -> VENUS_ERR_NOBUFS */
			uint32_t extra_sids[3] = { 0, 0, 0 };
			for (int k = 0; k < 3; k++) {
				struct venus_rsp_video_enc_session_create esr;
				if (venus_client_video_enc_session_create(u1, &shm_sc, &esr) == 0)
					extra_sids[k] = esr.session_id;
			}
			struct venus_rsp_video_enc_session_create q5_sr;
			quota_5th_rc = venus_client_video_enc_session_create(u1, &shm_sc, &q5_sr);
			for (int k = 0; k < 3; k++) {
				if (extra_sids[k] != 0)
					(void)venus_client_video_enc_session_destroy(u1, extra_sids[k]);
			}

			/* 5. Worker crash during encode -> clean teardown, guestd stays alive */
			memset(&ec, 0, sizeof(ec));
			ec.session_id = sid;
			ec.in_shm_offset = u1_in.shm_offset;
			ec.in_stride = 64 * 4;
			ec.in_shm_size = 64 * 64 * 4;
			ec.pts = -0x51A50001LL; /* Deterministic shim crash trigger */
			ec.out_shm_offset = u1_out.shm_offset;
			ec.out_shm_size = u1_out.size;
			crash_enc_rc = venus_client_video_enc_encode(u1, &ec, &er);
			post_crash_ping_rc = venus_client_ping(u1, 2000);
			ec.pts = 2000;
			post_crash_enc_rc = venus_client_video_enc_encode(u1, &ec, &er);
		}
	}

	venus_client_disconnect(u2);
	venus_client_disconnect(u1);
	venus_client_disconnect(cap);
	venus_client_disconnect(kms);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	if (!hit)
		unlink(gp.log_path);

	bool repro = vaapi_in_guestd || !worker_seccomp2 ||
		(normal_kms_rc != VENUS_ERR_PERM) || !cap_flags_ok ||
		(cap_set_mode_rc != VENUS_ERR_PERM) ||
		(cap_present_rc != VENUS_ERR_PERM) ||
		(cap_power_rc != VENUS_ERR_PERM) ||
		(cap_enc_rc != VENUS_OK) ||
		(xch_enc_rc != VENUS_ERR_PERM) ||
		(xch_rec_rc != VENUS_ERR_PERM) ||
		(xch_dst_rc != VENUS_ERR_PERM) ||
		(big_dim_rc != VENUS_ERR_INVALID) ||
		(oob_in_rc != VENUS_ERR_INVALID) ||
		(oob_out_rc != VENUS_ERR_INVALID) ||
		(bad_stride_rc != VENUS_ERR_INVALID) ||
		(bad_fps_rc != VENUS_ERR_INVALID) ||
		(odd_nv12_stride_rc != VENUS_ERR_INVALID) ||
		(quota_5th_rc != VENUS_ERR_NOBUFS) ||
		(crash_enc_rc != VENUS_ERR_IO) ||
		(post_crash_ping_rc != VENUS_OK) ||
		(post_crash_enc_rc == VENUS_OK) || hit;

	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-64 | STATUS=%s | MODE=%s | DETAIL=in_guestd=%d worker_seccomp=%d "
		"normal_kms_rc=%d cap_flags=0x%x(ch=%u) cap_kms_mode=%d cap_kms_pres=%d cap_pwr=%d "
		"cap_enc=%d xch=(%d,%d,%d) bounds=(%d,%d,%d,%d) quota5=%d crash=(%d,ping=%d,after=%d) san=%s\n",
		status_str(st), opts->mode, vaapi_in_guestd ? 1 : 0, worker_seccomp2 ? 1 : 0,
		normal_kms_rc, cap_flags, cap_ch, cap_set_mode_rc, cap_present_rc, cap_power_rc,
		cap_enc_rc, xch_enc_rc, xch_rec_rc, xch_dst_rc,
		big_dim_rc, oob_in_rc, oob_out_rc, bad_stride_rc, quota_5th_rc,
		crash_enc_rc, post_crash_ping_rc, post_crash_enc_rc, san_kind);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-65: Concurrent KMS Flips + Modesets + KMS Capture Encode (TSan Stress) */
/* -------------------------------------------------------------------------- */

struct sec65_kms_args {
	struct venus_client *kms;
	uint64_t fb_offset;
	uint8_t *fb_ptr;
	volatile int *stop_flag;
	int flips_ok;
	int modesets_ok;
};

static void *
sec65_kms_thread(void *arg)
{
	struct sec65_kms_args *a = (struct sec65_kms_args *)arg;
	for (uint32_t i = 1; i <= 40U && !(*a->stop_flag); i++) {
		uint32_t w = ((i / 10U) & 1U) ? 256U : 128U;
		uint32_t h = 128U;
		if ((i % 10U) == 0U) {
			struct venus_cmd_kms_set_mode mc;
			memset(&mc, 0, sizeof(mc));
			mc.output_id = 0;
			mc.width = w;
			mc.height = h;
			if (venus_client_kms_set_mode(a->kms, &mc) == VENUS_OK)
				a->modesets_ok++;
		}
		memset(a->fb_ptr, (int)(0x20U + (i & 0x3FU)), (size_t)w * (size_t)h * 4U);
		struct venus_cmd_kms_present_frame pc;
		struct venus_rsp_kms_present_frame pr;
		memset(&pc, 0, sizeof(pc));
		pc.output_id = 0;
		pc.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
		pc.desktop_shm_offset = a->fb_offset;
		pc.desktop_width = w;
		pc.desktop_height = h;
		pc.desktop_stride = w * 4U;
		pc.dirty_w = w;
		pc.dirty_h = h;
		pc.frame_seq = i;
		if (venus_client_kms_present_frame(a->kms, &pc, &pr) == VENUS_OK)
			a->flips_ok++;
		usleep(2000);
	}
	return NULL;
}

static enum sec_status
test_sec_65(const struct run_opts *opts)
{
	struct guestd_proc gp;
	if (!spawn_guestd(opts, "sec65", "16", "2", true, &gp)) {
		printf("SEC-65 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=failed to spawn venus_guestd\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_client *kms = NULL, *cap = NULL;
	if (venus_client_connect_ex(gp.sock, "s65_kms", VENUS_CHAN_CLASS_KMS_REALTIME, &kms) != 0 ||
	    venus_client_connect_ex(gp.sock, "s65_cap", VENUS_CHAN_CLASS_CAPTURE, &cap) != 0) {
		if (cap) venus_client_disconnect(cap);
		if (kms) venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-65 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=connect failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_rsp_video_enc_query_caps ecaps;
	if (venus_client_video_enc_query_caps(cap, &ecaps) != VENUS_OK || ecaps.codec_mask == 0) {
		venus_client_disconnect(cap);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-65 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=encode bridge inactive\n",
			opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	uint32_t kms_ctx = 0, cap_ctx = 0;
	struct venus_blob kms_fb, cap_out;
	memset(&kms_fb, 0, sizeof(kms_fb));
	memset(&cap_out, 0, sizeof(cap_out));
	if (venus_client_ctx_create(kms, VENUS_CAPSET_ID_VENUS, "kms", &kms_ctx) != 0 ||
	    venus_client_ctx_create(cap, VENUS_CAPSET_ID_VENUS, "cap", &cap_ctx) != 0 ||
	    venus_client_blob_create(kms, kms_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 256U * 128U * 4U, &kms_fb) != 0 ||
	    venus_client_blob_create(cap, cap_ctx, VENUS_BLOB_MEM_GUEST,
	        VENUS_BLOB_FLAG_MAPPABLE, 0, 65536U, &cap_out) != 0) {
		venus_client_disconnect(cap);
		venus_client_disconnect(kms);
		stop_guestd(&gp, false);
		printf("SEC-65 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=blob setup failed\n", opts->mode);
		return SEC_NOT_REPRODUCED;
	}

	struct venus_cmd_video_enc_session_create sc;
	struct venus_rsp_video_enc_session_create sr;
	memset(&sc, 0, sizeof(sc));
	sc.codec = VENUS_VIDEO_CODEC_H264;
	sc.src_width = 128;
	sc.src_height = 128;
	sc.enc_width = 128;
	sc.enc_height = 128;
	sc.in_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
	sc.flags = VENUS_VIDEO_ENC_FLAG_SOURCE_KMS | VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED;
	int create_rc = venus_client_video_enc_session_create(cap, &sc, &sr);

	volatile int stop_flag = 0;
	struct sec65_kms_args ka;
	memset(&ka, 0, sizeof(ka));
	ka.kms = kms;
	ka.fb_offset = kms_fb.shm_offset;
	ka.fb_ptr = (uint8_t *)kms_fb.host_ptr;
	ka.stop_flag = &stop_flag;

	int encodes_ok = 0, unchanged_ok = 0, enc_errors = 0;
	if (create_rc == VENUS_OK && sr.session_id != 0) {
		pthread_t th;
		if (pthread_create(&th, NULL, sec65_kms_thread, &ka) == 0) {
			uint64_t last_seq = 0;
			for (int iter = 0; iter < 50; iter++) {
				struct venus_cmd_video_enc_encode ec;
				struct venus_rsp_video_enc_encode er;
				memset(&ec, 0, sizeof(ec));
				ec.session_id = sr.session_id;
				ec.flags = VENUS_VIDEO_ENC_FLAG_SOURCE_KMS |
					VENUS_VIDEO_ENC_FLAG_SKIP_UNCHANGED;
				ec.pts = (int64_t)iter * 16666LL;
				ec.last_kms_frame_seq = last_seq;
				ec.out_shm_offset = cap_out.shm_offset;
				ec.out_shm_size = cap_out.size;
				int rc = venus_client_video_enc_encode(cap, &ec, &er);
				if (rc == VENUS_OK) {
					if (er.encode_status == VENUS_VIDEO_ENC_STATUS_PACKET_READY) {
						encodes_ok++;
						last_seq = er.kms_frame_seq;
					} else if (er.encode_status == VENUS_VIDEO_ENC_STATUS_UNCHANGED) {
						unchanged_ok++;
					}
				} else if (rc != VENUS_ERR_AGAIN) {
					enc_errors++;
				}
				usleep(1500);
			}
			stop_flag = 1;
			pthread_join(th, NULL);
		}
		(void)venus_client_video_enc_session_destroy(cap, sr.session_id);
	}

	venus_client_disconnect(cap);
	venus_client_disconnect(kms);
	stop_guestd(&gp, true);

	char san_kind[64] = "none";
	bool hit = guestd_log_has_sanitizer_hit(&gp, san_kind, sizeof(san_kind));
	if (!hit)
		unlink(gp.log_path);

	bool repro = hit || (create_rc != VENUS_OK) || (ka.flips_ok < 10) ||
		(encodes_ok < 1) || (enc_errors > 0);
	enum sec_status st = repro ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-65 | STATUS=%s | MODE=%s | DETAIL=flips=%d modesets=%d encodes=%d "
		"unchanged=%d enc_errors=%d sanitizer=%s\n",
		status_str(st), opts->mode, ka.flips_ok, ka.modesets_ok,
		encodes_ok, unchanged_ok, enc_errors, san_kind);
	return st;
}

/* -------------------------------------------------------------------------- */
/* Entry Point                                                                */
/* -------------------------------------------------------------------------- */

static void *
seccomp_tsync_sibling(void *arg)
{
	volatile int *stop = (volatile int *)arg;
	while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE))
		usleep(1000);
	return NULL;
}

static bool
verify_guestd_seccomp_kcmp_and_tsync_fallback(void)
{
#if defined(__linux__) && defined(__x86_64__) && defined(__NR_kcmp)
	pid_t pid = fork();
	if (pid < 0)
		return false;
	if (pid == 0) {
		volatile int stop = 0;
		pthread_t th;
		if (pthread_create(&th, NULL, seccomp_tsync_sibling, (void *)&stop) != 0)
			_exit(10);
		/* Sibling lacks NO_NEW_PRIVS -> TSYNC returns positive TID; must fall
		 * back to prctl(PR_SET_SECCOMP) and return true. */
		bool ok = guestd_install_seccomp_filter();
		/* Mesa/libdrm require kcmp(KCMP_FILE) for DRM/DMA-BUF FD deduplication. */
		long krc = syscall(__NR_kcmp, getpid(), getpid(), 0, 0, 0);
		int kerr = errno;
		/* Denied syscalls (e.g. ptrace) must still fail with EPERM. */
		errno = 0;
		long prc = syscall(__NR_ptrace, 0, 0, 0, 0);
		int perr = errno;
		__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
		pthread_join(th, NULL);
		if (!ok)
			_exit(11);
		if (krc != 0 && kerr == EPERM)
			_exit(12);
		if (prc != -1 || perr != EPERM)
			_exit(13);
		_exit(0);
	}
	int st = 0;
	if (waitpid(pid, &st, 0) != pid)
		return false;
	return WIFEXITED(st) && WEXITSTATUS(st) == 0;
#else
	return true;
#endif
}

int
main(int argc, char **argv)
{
	signal(SIGPIPE, SIG_IGN);

	struct run_opts opts;
	memset(&opts, 0, sizeof(opts));
	opts.guestd_path = "/bin/venus_guestd";
	opts.mode = "C";
	opts.strict = true;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--guestd") == 0 && i + 1 < argc) {
			opts.guestd_path = argv[++i];
		} else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
			opts.only = argv[++i];
		} else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
			opts.mode = argv[++i];
		} else if (strcmp(argv[i], "--vaapi-helper") == 0 && i + 1 < argc) {
			opts.vaapi_helper = argv[++i];
		} else if (strcmp(argv[i], "--strict") == 0) {
			opts.strict = true;
		} else if (strcmp(argv[i], "--audit") == 0) {
			opts.strict = false;
		} else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			fprintf(stderr,
				"Usage: %s [--guestd <path>] [--only SEC-XX] [--strict|--audit] "
				"[--mode B1|B2|C] [--vaapi-helper <path>]\n", argv[0]);
			return 0;
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	struct {
		const char *id;
		enum sec_status (*fn)(const struct run_opts *);
	} tests[] = {
		{ "SEC-06", test_sec_06 },
		{ "SEC-07", test_sec_07 },
		{ "SEC-08", test_sec_08 },
		{ "SEC-09", test_sec_09 },
		{ "SEC-25", test_sec_25 },
		{ "SEC-26", test_sec_26 },
		{ "SEC-28", test_sec_28 },
		{ "SEC-29", test_sec_29 },
		{ "SEC-30", test_sec_30 },
		{ "SEC-31", test_sec_31 },
		{ "SEC-49", test_sec_49 },
		{ "SEC-50", test_sec_50 },
		{ "SEC-51", test_sec_51 },
		{ "SEC-52", test_sec_52 },
		{ "SEC-59", test_sec_59 },
		{ "SEC-64", test_sec_64 },
		{ "SEC-65", test_sec_65 },
	};

	int ran = 0;
	int reproduced = 0;
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		if (!should_run(&opts, tests[i].id))
			continue;
		ran++;
		enum sec_status st = tests[i].fn(&opts);
		fflush(stdout);
		if (st == SEC_REPRODUCED)
			reproduced++;
	}

	if (ran == 0) {
		fprintf(stderr, "No matching finding for --only %s\n", opts.only ? opts.only : "");
		return 2;
	}

	if (opts.only == NULL && !verify_guestd_seccomp_kcmp_and_tsync_fallback()) {
		fprintf(stderr, "FAIL: guestd seccomp kcmp/TSYNC fallback regression check failed\n");
		return 1;
	}

	return (opts.strict && reproduced > 0) ? 1 : 0;
}
