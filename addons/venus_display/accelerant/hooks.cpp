/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 */

#include "venus_accelerant.h"


extern "C" void*
get_accelerant_hook(uint32 feature, void* data)
{
	(void)data;

	switch (feature) {
		/* General */
		case B_INIT_ACCELERANT:
			return (void*)venus_init_accelerant;
		case B_UNINIT_ACCELERANT:
			return (void*)venus_uninit_accelerant;
		case B_CLONE_ACCELERANT:
			return (void*)venus_clone_accelerant;
		case B_ACCELERANT_CLONE_INFO_SIZE:
			return (void*)venus_accelerant_clone_info_size;
		case B_GET_ACCELERANT_CLONE_INFO:
			return (void*)venus_get_accelerant_clone_info;
		case B_GET_ACCELERANT_DEVICE_INFO:
			return (void*)venus_get_accelerant_device_info;
		case B_ACCELERANT_RETRACE_SEMAPHORE:
			return (void*)venus_accelerant_retrace_semaphore;

		/* Mode configuration */
		case B_ACCELERANT_MODE_COUNT:
			return (void*)venus_accelerant_mode_count;
		case B_GET_MODE_LIST:
			return (void*)venus_get_mode_list;
		case B_PROPOSE_DISPLAY_MODE:
			return (void*)venus_propose_display_mode;
		case B_GET_PREFERRED_DISPLAY_MODE:
			return (void*)venus_get_preferred_mode;
		case B_SET_DISPLAY_MODE:
			return (void*)venus_set_display_mode;
		case B_GET_DISPLAY_MODE:
			return (void*)venus_get_display_mode;
		case B_MOVE_DISPLAY:
			return (void*)venus_move_display_area;
		case B_GET_FRAME_BUFFER_CONFIG:
			return (void*)venus_get_frame_buffer_config;
		case B_GET_PIXEL_CLOCK_LIMITS:
			return (void*)venus_get_pixel_clock_limits;
		case B_GET_MONITOR_INFO:
			return (void*)venus_get_monitor_info;
		case RENKU_ACC_UPDATE_CONNECTED_DISPLAYS:
			return (void*)venus_update_connected_displays;

		/* DPMS & brightness */
		case B_DPMS_CAPABILITIES:
			return (void*)venus_dpms_capabilities;
		case B_DPMS_MODE:
			return (void*)venus_dpms_mode;
		case B_SET_DPMS_MODE:
			return (void*)venus_set_dpms_mode;
		case B_SET_BRIGHTNESS:
			return (void*)venus_set_brightness;
		case B_GET_BRIGHTNESS:
			return (void*)venus_get_brightness;

		/* Cursor */
		case B_SET_CURSOR_SHAPE:
			return (void*)venus_set_cursor_shape;
		case B_SET_CURSOR_BITMAP:
			return (void*)venus_set_cursor_bitmap;
		case B_MOVE_CURSOR:
			return (void*)venus_move_cursor;
		case B_SHOW_CURSOR:
			return (void*)venus_show_cursor;

		/* RenkuOS accelerant extensions (#1743-#1747) */
		case RENKU_ACC_FLUSH_REGION:
			return (void*)venus_flush_region;
		case RENKU_ACC_SET_DAMAGE_REPORTING:
			return (void*)venus_set_damage_reporting;
		case RENKU_ACC_GET_PRESENT_FEEDBACK:
			return (void*)venus_get_present_feedback;
		case RENKU_ACC_GET_COLOR_CAPABILITIES:
			return (void*)venus_get_color_capabilities;
		case RENKU_ACC_SET_GAMMA_LUT:
			return (void*)venus_set_gamma_lut;
		case RENKU_ACC_SET_COLOR_TRANSFORM:
			return (void*)venus_set_color_transform;
		case RENKU_ACC_SET_HDR_METADATA:
			return (void*)venus_set_hdr_metadata;
		case RENKU_ACC_SUSPEND:
			return (void*)venus_suspend;
		case RENKU_ACC_RESUME:
			return (void*)venus_resume;
		case RENKU_ACC_GET_LAYER_CAPABILITIES:
			return (void*)venus_get_layer_capabilities;
		case RENKU_ACC_VALIDATE_LAYER_BUFFER:
			return (void*)venus_validate_layer_buffer;
		case RENKU_ACC_COMMIT_LAYERS:
			return (void*)venus_commit_layers;
		case RENKU_ACC_CAPTURE_FRAME:
			return (void*)venus_capture_frame;
	}

	return NULL;
}
