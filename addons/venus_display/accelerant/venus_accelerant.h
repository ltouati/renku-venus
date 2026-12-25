/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 */
#ifndef VENUS_ACCELERANT_H
#define VENUS_ACCELERANT_H


#include <Accelerant.h>
#include <OS.h>

#include "venus_accel_ext.h"
#include "venus_display_info.h"


#ifdef __cplusplus
extern "C" {
#endif

/* General */
status_t venus_init_accelerant(int fd);
ssize_t venus_accelerant_clone_info_size(void);
void venus_get_accelerant_clone_info(void* data);
status_t venus_clone_accelerant(void* data);
void venus_uninit_accelerant(void);
status_t venus_get_accelerant_device_info(accelerant_device_info* adi);
sem_id venus_accelerant_retrace_semaphore(void);

/* Mode configuration */
uint32 venus_accelerant_mode_count(void);
status_t venus_get_mode_list(display_mode* dm);
status_t venus_propose_display_mode(display_mode* target,
	const display_mode* low, const display_mode* high);
status_t venus_get_preferred_mode(display_mode* mode);
status_t venus_set_display_mode(display_mode* modeToSet);
status_t venus_get_display_mode(display_mode* currentMode);
status_t venus_move_display_area(uint16 hDisplayStart, uint16 vDisplayStart);
status_t venus_get_frame_buffer_config(frame_buffer_config* config);
status_t venus_get_pixel_clock_limits(display_mode* dm, uint32* low,
	uint32* high);
status_t venus_get_monitor_info(monitor_info* info);
bool venus_update_connected_displays(bool* internalPanelOn);

/* DPMS & brightness */
uint32 venus_dpms_capabilities(void);
uint32 venus_dpms_mode(void);
status_t venus_set_dpms_mode(uint32 flags);
status_t venus_set_brightness(float brightness);
status_t venus_get_brightness(float* brightness);

/* Hardware cursor */
status_t venus_set_cursor_shape(uint16 width, uint16 height, uint16 hotX,
	uint16 hotY, const uint8* andMask, const uint8* xorMask);
status_t venus_set_cursor_bitmap(uint16 width, uint16 height, uint16 hotX,
	uint16 hotY, color_space colorSpace, uint16 bytesPerRow,
	const uint8* bitmapData);
void venus_move_cursor(uint16 x, uint16 y);
void venus_show_cursor(bool isVisible);

/* RenkuOS accelerant extensions (#1743-#1747) */
void venus_flush_region(const fill_rect_params* rects, uint32 count);
void venus_set_damage_reporting(bool complete);
status_t venus_get_present_feedback(renku_acc_present_feedback* feedback);
status_t venus_get_color_capabilities(renku_acc_color_capabilities* caps);
status_t venus_set_gamma_lut(const uint16* red, const uint16* green,
	const uint16* blue, uint32 entries);
status_t venus_set_color_transform(const float* matrix);
status_t venus_set_hdr_metadata(const renku_acc_hdr_metadata* metadata);
status_t venus_suspend(void);
status_t venus_resume(void);
status_t venus_get_layer_capabilities(renku_acc_layer_capabilities* caps);
status_t venus_validate_layer_buffer(renku_acc_buffer_handle buffer,
	team_id team);
status_t venus_commit_layers(const renku_acc_layer* layers, uint32 count,
	uint64* _sequence);
status_t venus_capture_frame(const renku_acc_capture_request* request);

#ifdef __cplusplus
}
#endif

#endif	/* VENUS_ACCELERANT_H */
