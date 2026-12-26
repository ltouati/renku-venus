/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * ABI-exact definitions of the RenkuOS accelerant extension hooks
 * (PRs #1743-#1747) using non-colliding names so venus_display.accelerant
 * compiles cleanly against both pre-merge and post-merge <Accelerant.h>.
 */
#ifndef VENUS_ACCEL_EXT_H
#define VENUS_ACCEL_EXT_H


#include <stddef.h>

#include <Accelerant.h>


/* Hook feature IDs (ABI-exact with RenkuOS/Source Accelerant.h) */
#define RENKU_ACC_UPDATE_CONNECTED_DISPLAYS		0x000001f0U
#define RENKU_ACC_FLUSH_REGION					0x10000000U
#define RENKU_ACC_SET_DAMAGE_REPORTING			0x10000001U
#define RENKU_ACC_GET_PRESENT_FEEDBACK			0x10000002U
#define RENKU_ACC_GET_COLOR_CAPABILITIES		0x10000100U
#define RENKU_ACC_SET_GAMMA_LUT					0x10000101U
#define RENKU_ACC_SET_COLOR_TRANSFORM			0x10000102U
#define RENKU_ACC_SET_HDR_METADATA				0x10000103U
#define RENKU_ACC_SUSPEND						0x10000200U
#define RENKU_ACC_RESUME						0x10000201U
#define RENKU_ACC_GET_LAYER_CAPABILITIES		0x10000300U
#define RENKU_ACC_VALIDATE_LAYER_BUFFER			0x10000301U
#define RENKU_ACC_COMMIT_LAYERS					0x10000302U
#define RENKU_ACC_CAPTURE_FRAME					0x10000303U

/* Colour capability flags */
#define RENKU_ACC_COLOR_GAMMA_LUT				0x01U
#define RENKU_ACC_COLOR_TRANSFORM				0x02U
#define RENKU_ACC_COLOR_HDR_METADATA			0x04U

/* Composition layer capability & per-layer flags */
#define RENKU_ACC_LAYER_CAP_ALPHA				0x01U
#define RENKU_ACC_LAYER_CAP_SCALING				0x02U
#define RENKU_ACC_LAYER_CAP_CLIP_REGION			0x04U
#define RENKU_ACC_LAYER_CAP_UNDERLAY			0x08U
#define RENKU_ACC_LAYER_CAP_DEFER_PRESENT		0x10U
#define RENKU_ACC_LAYER_CAP_CAPTURE				0x20U
#define RENKU_ACC_LAYER_FLAG_UNDERLAY			0x10U
#define RENKU_ACC_LAYER_FLAG_DEFER_PRESENT		0x20U

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	uint32		size;
	uint64		sequence;
	bigtime_t	flip_time;
	bigtime_t	refresh_interval;
} renku_acc_present_feedback;

typedef struct {
	uint32		size;
	uint32		flags;
	uint32		gamma_lut_entries;
} renku_acc_color_capabilities;

typedef struct {
	uint32		size;
	uint32		transfer_function;
	uint16		max_luminance;
	uint16		max_frame_average_luminance;
} renku_acc_hdr_metadata;

typedef uint64 renku_acc_buffer_handle;

typedef struct {
	uint32		size;
	uint32		max_layers;
	uint32		flags;
} renku_acc_layer_capabilities;

typedef struct {
	uint32					size;
	renku_acc_buffer_handle	buffer;
	fill_rect_params		source;
	fill_rect_params		destination;
	const fill_rect_params*	visible;
	uint32					visible_count;
	uint32					z_order;
	uint8					alpha;
	uint32					flags;
} renku_acc_layer;

typedef struct {
	uint32					size;
	void*					buffer;
	uint32					bytes_per_row;
	uint32					width;
	uint32					height;
	color_space				space;
	fill_rect_params		source;
	renku_acc_buffer_handle	layer_buffer;
	uint32					layer_flags;
} renku_acc_capture_request;

#define RENKU_ACC_CAPTURE_REQUEST_V1_SIZE \
	offsetof(renku_acc_capture_request, source)
#define RENKU_ACC_CAPTURE_REQUEST_V2_SIZE \
	offsetof(renku_acc_capture_request, layer_buffer)

#ifdef __cplusplus
}
#endif

#endif	/* VENUS_ACCEL_EXT_H */
