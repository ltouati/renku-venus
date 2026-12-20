/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Shared kernel-driver <-> accelerant ABI for venus_display.
 */
#ifndef VENUS_DISPLAY_INFO_H
#define VENUS_DISPLAY_INFO_H


#include <Accelerant.h>
#include <Drivers.h>


#define VENUS_DISPLAY_DRIVER_NAME		"venus_display"
#define VENUS_DISPLAY_DEVICE_PATH		"graphics/venus_display"
#define VENUS_DISPLAY_ACCELERANT_NAME	"venus_display.accelerant"

struct venus_display_shared_info {
	area_id			frame_buffer_area;
	void*			frame_buffer;
	uint32			bytes_per_row;
	display_mode	current_mode;
	uint32			dpms_mode;
	float			brightness;
	char			driver_name[32];
	char			output_name[32];
};

enum {
	VENUS_DISPLAY_GET_PRIVATE_DATA = B_DEVICE_OP_CODES_END + 1,
	VENUS_DISPLAY_GET_DEVICE_NAME,
};


#endif	/* VENUS_DISPLAY_INFO_H */
