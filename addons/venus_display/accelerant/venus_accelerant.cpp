/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Standard Haiku accelerant for Reverse Venus, implementing all standard
 * display/cursor/DPMS/brightness hooks plus the RenkuOS accelerant extensions
 * (damage reporting, present feedback, colour management, suspend/resume, and
 * atomic composition layers).
 */

#include "venus_accelerant.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <graphics/venus/venus_client.h>
#include <graphics/venus/venus_kms_wire.h>
#include <graphics/venus/venus_safemode.h>

#include "venus_display_logic.h"


struct venus_accelerant_state {
	int									device;
	bool								is_clone;
	area_id								shared_area;
	struct venus_display_shared_info*	shared_info;

	pthread_mutex_t						lock;
	struct venus_client*				client;
	uint32_t							ctx_id;
	uint32_t							output_index;
	struct venus_rsp_kms_get_config		kms_config;
	uint64_t							last_hotplug_seq;

	struct venus_blob					desktop_blob;
	uint32_t							width;
	uint32_t							height;
	uint32_t							stride;
	uint32_t							refresh_mhz;

	struct venus_blob					cursor_blob;
	bool								cursor_visible;
	int32_t								cursor_x;
	int32_t								cursor_y;
	int32_t								cursor_hot_x;
	int32_t								cursor_hot_y;
	uint32_t							cursor_w;
	uint32_t							cursor_h;

	uint32_t							dpms_mode;
	float								brightness;
	bool								suspended;

	struct venus_damage_state			damage;
	struct venus_present_tracker		present;
	uint64_t							frame_seq;
	struct venus_kms_overlay_rect		overlays[VENUS_KMS_MAX_OVERLAYS];
	uint32_t							overlay_count;

	sem_id								retrace_sem;
	sem_id								present_sem;
	thread_id							present_thread;
	int32								quit_flag;
};

static struct venus_accelerant_state* sState = NULL;


static void
kms_mode_to_display_mode(const struct venus_kms_mode& m, display_mode& out)
{
	memset(&out, 0, sizeof(out));
	out.space = B_RGB32;
	out.virtual_width = (uint16)m.width;
	out.virtual_height = (uint16)m.height;
	out.timing.h_display = (uint16)m.width;
	out.timing.v_display = (uint16)m.height;
	out.timing.h_sync_start = m.h_sync_start ? m.h_sync_start
		: (uint16)(m.width + 48);
	out.timing.h_sync_end = m.h_sync_end ? m.h_sync_end
		: (uint16)(m.width + 80);
	out.timing.h_total = m.h_total ? m.h_total : (uint16)(m.width + 160);
	out.timing.v_sync_start = m.v_sync_start ? m.v_sync_start
		: (uint16)(m.height + 3);
	out.timing.v_sync_end = m.v_sync_end ? m.v_sync_end
		: (uint16)(m.height + 9);
	out.timing.v_total = m.v_total ? m.v_total : (uint16)(m.height + 32);
	if (m.pixel_clock_khz > 0) {
		out.timing.pixel_clock = m.pixel_clock_khz;
	} else {
		uint64_t hz = m.refresh_mhz ? m.refresh_mhz : 60000ULL;
		out.timing.pixel_clock = (uint32)(((uint64_t)out.timing.h_total
			* (uint64_t)out.timing.v_total * hz) / 1000000ULL);
	}
	out.flags = B_8_BIT_DAC | B_HARDWARE_CURSOR | B_PARALLEL_ACCESS | B_DPMS;
}


static const struct venus_kms_output_info*
current_output_locked(const struct venus_accelerant_state* st)
{
	if (st == NULL || st->kms_config.output_count == 0
		|| st->output_index >= st->kms_config.output_count
		|| st->output_index >= VENUS_KMS_MAX_OUTPUTS) {
		return NULL;
	}
	return &st->kms_config.outputs[st->output_index];
}


static bool
ensure_desktop_blob_locked(struct venus_accelerant_state* st, uint32_t width,
	uint32_t height)
{
	uint64_t stride = (uint64_t)width * 4ULL;
	uint64_t needed = stride * (uint64_t)height;
	if (needed == 0 || needed > (64ULL << 20))
		return false;

	if (st->desktop_blob.resource_id != 0 && st->desktop_blob.size >= needed) {
		st->width = width;
		st->height = height;
		st->stride = (uint32_t)stride;
		if (st->shared_info != NULL) {
			st->shared_info->frame_buffer = st->desktop_blob.host_ptr;
			st->shared_info->bytes_per_row = st->stride;
		}
		return true;
	}

	if (st->desktop_blob.resource_id != 0) {
		(void)venus_client_blob_destroy(st->client, st->ctx_id,
			&st->desktop_blob);
		memset(&st->desktop_blob, 0, sizeof(st->desktop_blob));
	}

	if (venus_client_blob_create(st->client, st->ctx_id, VENUS_BLOB_MEM_GUEST,
			VENUS_BLOB_FLAG_MAPPABLE, 0, needed, &st->desktop_blob) != 0) {
		return false;
	}

	memset(st->desktop_blob.host_ptr, 0, (size_t)needed);
	st->width = width;
	st->height = height;
	st->stride = (uint32_t)stride;
	if (st->shared_info != NULL) {
		st->shared_info->frame_buffer = st->desktop_blob.host_ptr;
		st->shared_info->bytes_per_row = st->stride;
	}
	return true;
}


static void
present_once_locked(struct venus_accelerant_state* st, uint32_t dx, uint32_t dy,
	uint32_t dw, uint32_t dh)
{
	if (st->client == NULL || st->suspended
		|| st->desktop_blob.resource_id == 0 || st->width == 0
		|| st->height == 0) {
		return;
	}

	struct venus_cmd_kms_present_frame cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.output_id = st->output_index;
	cmd.flags = VENUS_KMS_PRESENT_VSYNC;
	cmd.desktop_resource_id = st->desktop_blob.resource_id;
	cmd.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
	cmd.desktop_shm_offset = st->desktop_blob.shm_offset;
	cmd.desktop_width = st->width;
	cmd.desktop_height = st->height;
	cmd.desktop_stride = st->stride;
	cmd.dirty_x = dx;
	cmd.dirty_y = dy;
	cmd.dirty_w = dw;
	cmd.dirty_h = dh;
	cmd.overlay_count = st->overlay_count;
	cmd.frame_seq = ++st->frame_seq;
	if (st->overlay_count > 0) {
		memcpy(cmd.overlays, st->overlays,
			st->overlay_count * sizeof(struct venus_kms_overlay_rect));
	}

	struct venus_rsp_kms_present_frame rsp;
	memset(&rsp, 0, sizeof(rsp));
	if (venus_client_kms_present_frame(st->client, &cmd, &rsp) == 0) {
		venus_present_record(&st->present, rsp.frame_seq ? rsp.frame_seq
			: cmd.frame_seq, rsp.vblank_time_ns, system_time(),
			st->refresh_mhz);
		if (st->retrace_sem >= 0) {
			int32 count = 0;
			if (get_sem_count(st->retrace_sem, &count) == B_OK && count <= 0)
				release_sem(st->retrace_sem);
		}
	}
}


static int32
present_thread_entry(void* arg)
{
	struct venus_accelerant_state* st = (struct venus_accelerant_state*)arg;

	while (atomic_get(&st->quit_flag) == 0) {
		bigtime_t timeout;
		bool complete;
		pthread_mutex_lock(&st->lock);
		complete = st->damage.reporting_complete;
		timeout = complete
			? 100000LL
			: venus_mode_refresh_interval_us(st->refresh_mhz);
		pthread_mutex_unlock(&st->lock);

		acquire_sem_etc(st->present_sem, 1, B_RELATIVE_TIMEOUT, timeout);
		if (atomic_get(&st->quit_flag) != 0)
			break;

		pthread_mutex_lock(&st->lock);
		uint32_t dx = 0, dy = 0, dw = 0, dh = 0;
		if (!st->suspended && venus_damage_consume(&st->damage,
				&dx, &dy, &dw, &dh)) {
			present_once_locked(st, dx, dy, dw, dh);
		}
		pthread_mutex_unlock(&st->lock);
	}

	return B_OK;
}


static status_t
init_shared_area(struct venus_accelerant_state* st, int fd)
{
	area_id sharedArea = -1;
	if (ioctl(fd, VENUS_DISPLAY_GET_PRIVATE_DATA, &sharedArea,
			sizeof(area_id)) != 0 || sharedArea < 0) {
		return B_ERROR;
	}

	st->shared_area = clone_area("venus_display shared clone",
		(void**)&st->shared_info, B_ANY_ADDRESS, B_READ_AREA | B_WRITE_AREA,
		sharedArea);
	if (st->shared_area < 0) {
		st->shared_info = NULL;
		return st->shared_area;
	}
	return B_OK;
}


/* ========================================================================== */
/* General accelerant hooks                                                   */
/* ========================================================================== */

status_t
venus_init_accelerant(int fd)
{
	if (venus_disabled_by_safe_mode())
		return B_NOT_ALLOWED;

	struct venus_accelerant_state* st
		= (struct venus_accelerant_state*)calloc(1, sizeof(*st));
	if (st == NULL)
		return B_NO_MEMORY;

	st->device = fd;
	st->is_clone = false;
	st->shared_area = -1;
	st->retrace_sem = -1;
	st->present_sem = -1;
	st->present_thread = -1;
	st->dpms_mode = B_DPMS_ON;
	st->brightness = 1.0f;
	st->refresh_mhz = 60000;
	pthread_mutex_init(&st->lock, NULL);
	venus_damage_init(&st->damage);

	status_t status = init_shared_area(st, fd);
	if (status != B_OK) {
		pthread_mutex_destroy(&st->lock);
		free(st);
		return status;
	}

	const char* sock = getenv("RENKU_VENUS_SOCKET");
	if (sock == NULL || sock[0] == '\0')
		sock = VENUS_CTRL_DEFAULT_SOCKET;

	/* Fast fail if microVM is neither ready nor currently booting. */
	struct stat sb;
	bool booting = (stat("/var/run/venus/renku-venus.booting", &sb) == 0);
	int maxAttempts = booting ? 80 : 2;
	int rc = -1;
	for (int i = 0; i < maxAttempts; i++) {
		rc = venus_client_connect_ex(sock, "venus_display.accelerant",
			VENUS_CHAN_CLASS_KMS_REALTIME, &st->client);
		if (rc == 0)
			break;
		if (i + 1 < maxAttempts)
			snooze(100000);
	}
	if (rc != 0 || st->client == NULL) {
		delete_area(st->shared_area);
		pthread_mutex_destroy(&st->lock);
		free(st);
		return B_ERROR;
	}

	if (venus_client_ctx_create(st->client, VENUS_CAPSET_ID_VENUS,
			"venus_display.accelerant", &st->ctx_id) != 0
		|| venus_client_kms_get_config(st->client, &st->kms_config) != 0
		|| st->kms_config.output_count == 0) {
		if (st->ctx_id != 0)
			(void)venus_client_ctx_destroy(st->client, st->ctx_id);
		venus_client_disconnect(st->client);
		delete_area(st->shared_area);
		pthread_mutex_destroy(&st->lock);
		free(st);
		return B_ERROR;
	}

	st->output_index = (st->kms_config.primary_output < st->kms_config.output_count)
		? st->kms_config.primary_output : 0;
	st->last_hotplug_seq = venus_client_kms_hotplug_seq(st->client);

	const struct venus_kms_output_info* out = current_output_locked(st);
	if (out != NULL) {
		uint32_t w = out->current_mode.width ? out->current_mode.width : 1280;
		uint32_t h = out->current_mode.height ? out->current_mode.height : 800;
		st->refresh_mhz = out->current_mode.refresh_mhz
			? out->current_mode.refresh_mhz : 60000;
		if (!ensure_desktop_blob_locked(st, w, h)) {
			(void)venus_client_ctx_destroy(st->client, st->ctx_id);
			venus_client_disconnect(st->client);
			delete_area(st->shared_area);
			pthread_mutex_destroy(&st->lock);
			free(st);
			return B_NO_MEMORY;
		}
		kms_mode_to_display_mode(out->current_mode,
			st->shared_info->current_mode);
		snprintf(st->shared_info->driver_name,
			sizeof(st->shared_info->driver_name), "%s",
			st->kms_config.driver_name);
		snprintf(st->shared_info->output_name,
			sizeof(st->shared_info->output_name), "%s", out->name);
	}

	(void)venus_client_blob_create(st->client, st->ctx_id, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0,
		(uint64_t)VENUS_KMS_MAX_CURSOR_DIM * VENUS_KMS_MAX_CURSOR_DIM * 4ULL,
		&st->cursor_blob);

	st->retrace_sem = create_sem(0, "venus_display retrace");
	st->present_sem = create_sem(0, "venus_display present");
	st->present_thread = spawn_thread(present_thread_entry,
		"venus_display present", B_DISPLAY_PRIORITY, st);
	if (st->present_thread >= 0)
		resume_thread(st->present_thread);

	sState = st;
	syslog(LOG_INFO, "venus_display.accelerant: initialized (%s, %ux%u)\n",
		st->kms_config.driver_name, st->width, st->height);
	return B_OK;
}


ssize_t
venus_accelerant_clone_info_size(void)
{
	return B_PATH_NAME_LENGTH;
}


void
venus_get_accelerant_clone_info(void* data)
{
	if (data == NULL || sState == NULL)
		return;
	if (ioctl(sState->device, VENUS_DISPLAY_GET_DEVICE_NAME, data,
			B_PATH_NAME_LENGTH) != 0) {
		strlcpy((char*)data, VENUS_DISPLAY_DEVICE_PATH, B_PATH_NAME_LENGTH);
	}
}


status_t
venus_clone_accelerant(void* data)
{
	if (data == NULL)
		return B_BAD_VALUE;

	char path[B_PATH_NAME_LENGTH + 8];
	snprintf(path, sizeof(path), "/dev/%s", (const char*)data);
	int fd = open(path, B_READ_WRITE | O_CLOEXEC);
	if (fd < 0)
		return errno;

	struct venus_accelerant_state* st
		= (struct venus_accelerant_state*)calloc(1, sizeof(*st));
	if (st == NULL) {
		close(fd);
		return B_NO_MEMORY;
	}

	st->device = fd;
	st->is_clone = true;
	st->shared_area = -1;
	st->retrace_sem = -1;
	st->present_sem = -1;
	st->present_thread = -1;
	pthread_mutex_init(&st->lock, NULL);

	status_t status = init_shared_area(st, fd);
	if (status != B_OK) {
		pthread_mutex_destroy(&st->lock);
		free(st);
		close(fd);
		return status;
	}

	sState = st;
	return B_OK;
}


void
venus_uninit_accelerant(void)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL)
		return;
	sState = NULL;

	if (!st->is_clone) {
		atomic_set(&st->quit_flag, 1);
		if (st->present_sem >= 0) {
			delete_sem(st->present_sem);
			st->present_sem = -1;
		}
		if (st->present_thread >= 0) {
			status_t res;
			wait_for_thread(st->present_thread, &res);
			st->present_thread = -1;
		}
		if (st->retrace_sem >= 0) {
			delete_sem(st->retrace_sem);
			st->retrace_sem = -1;
		}
		if (st->client != NULL) {
			if (st->cursor_blob.resource_id != 0) {
				(void)venus_client_blob_destroy(st->client, st->ctx_id,
					&st->cursor_blob);
			}
			if (st->desktop_blob.resource_id != 0) {
				(void)venus_client_blob_destroy(st->client, st->ctx_id,
					&st->desktop_blob);
			}
			if (st->ctx_id != 0)
				(void)venus_client_ctx_destroy(st->client, st->ctx_id);
			venus_client_disconnect(st->client);
			st->client = NULL;
		}
	}

	if (st->shared_area >= 0)
		delete_area(st->shared_area);
	if (st->is_clone && st->device >= 0)
		close(st->device);
	pthread_mutex_destroy(&st->lock);
	free(st);
}


status_t
venus_get_accelerant_device_info(accelerant_device_info* adi)
{
	if (adi == NULL || sState == NULL)
		return B_BAD_VALUE;

	adi->version = B_ACCELERANT_VERSION;
	strlcpy(adi->name, "RenkuOS Reverse Venus Display", sizeof(adi->name));
	strlcpy(adi->chipset,
		(sState->shared_info != NULL && sState->shared_info->driver_name[0])
			? sState->shared_info->driver_name : "venus-kms",
		sizeof(adi->chipset));
	strlcpy(adi->serial_no, "None", sizeof(adi->serial_no));
	adi->memory = 64 * 1024 * 1024;
	adi->dac_speed = 400;
	return B_OK;
}


sem_id
venus_accelerant_retrace_semaphore(void)
{
	return (sState != NULL) ? sState->retrace_sem : -1;
}


/* ========================================================================== */
/* Mode configuration                                                         */
/* ========================================================================== */

uint32
venus_accelerant_mode_count(void)
{
	if (sState == NULL)
		return 0;
	pthread_mutex_lock(&sState->lock);
	const struct venus_kms_output_info* out = current_output_locked(sState);
	uint32 count = (out != NULL) ? out->mode_count : 0;
	if (count == 0 && out != NULL && out->current_mode.width > 0)
		count = 1;
	pthread_mutex_unlock(&sState->lock);
	return count;
}


status_t
venus_get_mode_list(display_mode* dm)
{
	if (dm == NULL || sState == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&sState->lock);
	const struct venus_kms_output_info* out = current_output_locked(sState);
	if (out == NULL) {
		pthread_mutex_unlock(&sState->lock);
		return B_NO_INIT;
	}
	if (out->mode_count > 0) {
		uint32 n = out->mode_count;
		if (n > VENUS_KMS_MAX_MODES)
			n = VENUS_KMS_MAX_MODES;
		for (uint32 i = 0; i < n; i++)
			kms_mode_to_display_mode(out->modes[i], dm[i]);
	} else {
		kms_mode_to_display_mode(out->current_mode, dm[0]);
	}
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


status_t
venus_propose_display_mode(display_mode* target, const display_mode* low,
	const display_mode* high)
{
	(void)low;
	(void)high;
	if (target == NULL)
		return B_BAD_VALUE;
	target->space = B_RGB32;
	return B_OK;
}


status_t
venus_get_preferred_mode(display_mode* mode)
{
	if (mode == NULL || sState == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&sState->lock);
	const struct venus_kms_output_info* out = current_output_locked(sState);
	if (out == NULL) {
		pthread_mutex_unlock(&sState->lock);
		return B_NO_INIT;
	}
	bool found = false;
	for (uint32 i = 0; i < out->mode_count && i < VENUS_KMS_MAX_MODES; i++) {
		if ((out->modes[i].flags & 1U) != 0) {
			kms_mode_to_display_mode(out->modes[i], *mode);
			found = true;
			break;
		}
	}
	if (!found)
		kms_mode_to_display_mode(out->current_mode, *mode);
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


status_t
venus_set_display_mode(display_mode* modeToSet)
{
	if (modeToSet == NULL || sState == NULL || sState->client == NULL)
		return B_BAD_VALUE;

	pthread_mutex_lock(&sState->lock);
	uint32_t w = modeToSet->timing.h_display ? modeToSet->timing.h_display
		: modeToSet->virtual_width;
	uint32_t h = modeToSet->timing.v_display ? modeToSet->timing.v_display
		: modeToSet->virtual_height;
	if (w == 0 || h == 0 || w > 7680 || h > 4320) {
		pthread_mutex_unlock(&sState->lock);
		return B_BAD_VALUE;
	}

	uint32_t refresh_mhz = 60000;
	if (modeToSet->timing.h_total > 0 && modeToSet->timing.v_total > 0
		&& modeToSet->timing.pixel_clock > 0) {
		uint64_t mhz = ((uint64_t)modeToSet->timing.pixel_clock * 1000000ULL)
			/ ((uint64_t)modeToSet->timing.h_total
				* (uint64_t)modeToSet->timing.v_total);
		if (mhz >= 24000 && mhz <= 360000)
			refresh_mhz = (uint32_t)mhz;
	}

	if (!ensure_desktop_blob_locked(sState, w, h)) {
		pthread_mutex_unlock(&sState->lock);
		return B_NO_MEMORY;
	}

	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.output_id = sState->output_index;
	cmd.width = w;
	cmd.height = h;
	cmd.refresh_mhz = refresh_mhz;
	cmd.dpms_state = sState->dpms_mode;
	cmd.vrr_enable = 0xFFFFFFFFU;
	cmd.brightness_milli = 0;

	int rc = venus_client_kms_set_mode(sState->client, &cmd);
	if (rc != 0) {
		pthread_mutex_unlock(&sState->lock);
		return B_ERROR;
	}

	sState->refresh_mhz = refresh_mhz;
	modeToSet->space = B_RGB32;
	modeToSet->virtual_width = (uint16)w;
	modeToSet->virtual_height = (uint16)h;
	if (sState->shared_info != NULL)
		sState->shared_info->current_mode = *modeToSet;
	sState->damage.full_frame = true;
	pthread_mutex_unlock(&sState->lock);

	if (sState->present_sem >= 0)
		release_sem(sState->present_sem);
	return B_OK;
}


status_t
venus_get_display_mode(display_mode* currentMode)
{
	if (currentMode == NULL || sState == NULL || sState->shared_info == NULL)
		return B_BAD_VALUE;
	*currentMode = sState->shared_info->current_mode;
	return B_OK;
}


status_t
venus_get_frame_buffer_config(frame_buffer_config* config)
{
	if (config == NULL || sState == NULL || sState->shared_info == NULL)
		return B_BAD_VALUE;
	config->frame_buffer = sState->shared_info->frame_buffer;
	config->frame_buffer_dma = NULL;
	config->bytes_per_row = sState->shared_info->bytes_per_row;
	return (config->frame_buffer != NULL) ? B_OK : B_NO_INIT;
}


status_t
venus_get_pixel_clock_limits(display_mode* dm, uint32* low, uint32* high)
{
	(void)dm;
	if (low != NULL)
		*low = 25000;
	if (high != NULL)
		*high = 1200000;
	return B_OK;
}


status_t
venus_get_monitor_info(monitor_info* info)
{
	if (info == NULL || sState == NULL)
		return B_BAD_VALUE;
	memset(info, 0, sizeof(*info));
	info->version = 1;
	pthread_mutex_lock(&sState->lock);
	const struct venus_kms_output_info* out = current_output_locked(sState);
	if (out != NULL) {
		strlcpy(info->name, out->name, sizeof(info->name));
		info->width = (float)out->phys_width_mm / 10.0f;
		info->height = (float)out->phys_height_mm / 10.0f;
	}
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


bool
venus_update_connected_displays(bool* internalPanelOn)
{
	if (internalPanelOn != NULL)
		*internalPanelOn = true;
	if (sState == NULL || sState->client == NULL)
		return false;

	uint64_t seq = venus_client_kms_hotplug_seq(sState->client);
	pthread_mutex_lock(&sState->lock);
	if (seq == sState->last_hotplug_seq) {
		pthread_mutex_unlock(&sState->lock);
		return false;
	}
	sState->last_hotplug_seq = seq;
	struct venus_rsp_kms_get_config cfg;
	if (venus_client_kms_get_config(sState->client, &cfg) == 0
		&& cfg.output_count > 0) {
		sState->kms_config = cfg;
		sState->output_index = (cfg.primary_output < cfg.output_count)
			? cfg.primary_output : 0;
		pthread_mutex_unlock(&sState->lock);
		return true;
	}
	pthread_mutex_unlock(&sState->lock);
	return false;
}


/* ========================================================================== */
/* DPMS & brightness                                                          */
/* ========================================================================== */

uint32
venus_dpms_capabilities(void)
{
	return B_DPMS_ON | B_DPMS_STAND_BY | B_DPMS_SUSPEND | B_DPMS_OFF;
}


uint32
venus_dpms_mode(void)
{
	return (sState != NULL) ? sState->dpms_mode : B_DPMS_ON;
}


status_t
venus_set_dpms_mode(uint32 flags)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	pthread_mutex_lock(&sState->lock);
	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.output_id = sState->output_index;
	cmd.dpms_state = flags;
	cmd.vrr_enable = 0xFFFFFFFFU;
	int rc = venus_client_kms_set_mode(sState->client, &cmd);
	if (rc == 0) {
		sState->dpms_mode = flags;
		if (sState->shared_info != NULL)
			sState->shared_info->dpms_mode = flags;
	}
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_brightness(float brightness)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	pthread_mutex_lock(&sState->lock);
	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.output_id = sState->output_index;
	cmd.vrr_enable = 0xFFFFFFFFU;
	cmd.brightness_milli = venus_brightness_to_milli(brightness);
	int rc = venus_client_kms_set_mode(sState->client, &cmd);
	if (rc == 0) {
		sState->brightness = brightness;
		if (sState->shared_info != NULL)
			sState->shared_info->brightness = brightness;
	}
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_get_brightness(float* brightness)
{
	if (brightness == NULL || sState == NULL)
		return B_BAD_VALUE;
	*brightness = sState->brightness;
	return B_OK;
}


/* ========================================================================== */
/* Hardware cursor                                                            */
/* ========================================================================== */

static void
push_cursor_locked(struct venus_accelerant_state* st)
{
	if (st->client == NULL || st->cursor_blob.resource_id == 0)
		return;
	struct venus_cmd_kms_set_cursor cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.output_id = st->output_index;
	cmd.visible = st->cursor_visible ? 1U : 0U;
	cmd.x = st->cursor_x;
	cmd.y = st->cursor_y;
	cmd.hot_x = st->cursor_hot_x;
	cmd.hot_y = st->cursor_hot_y;
	cmd.width = st->cursor_w;
	cmd.height = st->cursor_h;
	cmd.cursor_resource_id = st->cursor_blob.resource_id;
	cmd.cursor_shm_offset = st->cursor_blob.shm_offset;
	(void)venus_client_kms_set_cursor(st->client, &cmd);
}


status_t
venus_set_cursor_shape(uint16 width, uint16 height, uint16 hotX, uint16 hotY,
	const uint8* andMask, const uint8* xorMask)
{
	if (sState == NULL || sState->cursor_blob.host_ptr == NULL
		|| andMask == NULL || xorMask == NULL
		|| width == 0 || height == 0
		|| width > VENUS_KMS_MAX_CURSOR_DIM
		|| height > VENUS_KMS_MAX_CURSOR_DIM) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&sState->lock);
	uint32* dst = (uint32*)sState->cursor_blob.host_ptr;
	memset(dst, 0, (size_t)VENUS_KMS_MAX_CURSOR_DIM
		* VENUS_KMS_MAX_CURSOR_DIM * 4);
	uint32 bytesPerRow = (width + 7U) / 8U;
	for (uint32 y = 0; y < height; y++) {
		for (uint32 x = 0; x < width; x++) {
			uint8 bit = (uint8)(0x80U >> (x & 7U));
			bool a = (andMask[y * bytesPerRow + (x >> 3)] & bit) != 0;
			bool xr = (xorMask[y * bytesPerRow + (x >> 3)] & bit) != 0;
			uint32 px = 0;
			if (a)
				px = xr ? 0xff000000U : 0xffffffffU;
			dst[y * width + x] = px;
		}
	}
	sState->cursor_w = width;
	sState->cursor_h = height;
	sState->cursor_hot_x = hotX;
	sState->cursor_hot_y = hotY;
	push_cursor_locked(sState);
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


status_t
venus_set_cursor_bitmap(uint16 width, uint16 height, uint16 hotX, uint16 hotY,
	color_space colorSpace, uint16 bytesPerRow, const uint8* bitmapData)
{
	if (sState == NULL || sState->cursor_blob.host_ptr == NULL
		|| bitmapData == NULL || colorSpace != B_RGBA32
		|| width == 0 || height == 0
		|| width > VENUS_KMS_MAX_CURSOR_DIM
		|| height > VENUS_KMS_MAX_CURSOR_DIM
		|| bytesPerRow < width * 4U) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&sState->lock);
	uint8* dst = (uint8*)sState->cursor_blob.host_ptr;
	for (uint32 y = 0; y < height; y++)
		memcpy(dst + y * width * 4U, bitmapData + y * bytesPerRow, width * 4U);
	sState->cursor_w = width;
	sState->cursor_h = height;
	sState->cursor_hot_x = hotX;
	sState->cursor_hot_y = hotY;
	push_cursor_locked(sState);
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


void
venus_move_cursor(uint16 x, uint16 y)
{
	if (sState == NULL)
		return;
	pthread_mutex_lock(&sState->lock);
	sState->cursor_x = x;
	sState->cursor_y = y;
	push_cursor_locked(sState);
	pthread_mutex_unlock(&sState->lock);
}


void
venus_show_cursor(bool isVisible)
{
	if (sState == NULL)
		return;
	pthread_mutex_lock(&sState->lock);
	sState->cursor_visible = isVisible;
	push_cursor_locked(sState);
	pthread_mutex_unlock(&sState->lock);
}


/* ========================================================================== */
/* RenkuOS accelerant extensions (#1743-#1747)                                */
/* ========================================================================== */

void
venus_flush_region(const fill_rect_params* rects, uint32 count)
{
	if (sState == NULL || rects == NULL || count == 0)
		return;

	struct venus_rect16 local[32];
	pthread_mutex_lock(&sState->lock);
	uint32 i = 0;
	while (i < count) {
		uint32 chunk = count - i;
		if (chunk > 32U)
			chunk = 32U;
		for (uint32 j = 0; j < chunk; j++) {
			local[j].left = rects[i + j].left;
			local[j].top = rects[i + j].top;
			local[j].right = rects[i + j].right;
			local[j].bottom = rects[i + j].bottom;
		}
		venus_damage_add_rects(&sState->damage, local, chunk,
			sState->width, sState->height);
		i += chunk;
	}
	pthread_mutex_unlock(&sState->lock);

	if (sState->present_sem >= 0)
		release_sem(sState->present_sem);
}


void
venus_set_damage_reporting(bool complete)
{
	if (sState == NULL)
		return;
	pthread_mutex_lock(&sState->lock);
	venus_damage_set_reporting(&sState->damage, complete);
	pthread_mutex_unlock(&sState->lock);

	if (sState->present_sem >= 0)
		release_sem(sState->present_sem);
}


status_t
venus_get_present_feedback(renku_acc_present_feedback* feedback)
{
	if (feedback == NULL || sState == NULL
		|| feedback->size < sizeof(renku_acc_present_feedback)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&sState->lock);
	feedback->sequence = sState->present.sequence;
	feedback->flip_time = sState->present.flip_time_us;
	feedback->refresh_interval = sState->present.refresh_interval_us
		? sState->present.refresh_interval_us
		: venus_mode_refresh_interval_us(sState->refresh_mhz);
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}


status_t
venus_get_color_capabilities(renku_acc_color_capabilities* caps)
{
	if (caps == NULL || sState == NULL
		|| caps->size < sizeof(renku_acc_color_capabilities)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&sState->lock);
	const struct venus_kms_output_info* out = current_output_locked(sState);
	uint32 flags = 0;
	if (out != NULL) {
		if ((out->flags & VENUS_KMS_OUT_GAMMA_LUT) != 0)
			flags |= RENKU_ACC_COLOR_GAMMA_LUT;
		if ((out->flags & VENUS_KMS_OUT_CTM) != 0)
			flags |= RENKU_ACC_COLOR_TRANSFORM;
		if ((out->flags & VENUS_KMS_OUT_HDR_CAPABLE) != 0)
			flags |= RENKU_ACC_COLOR_HDR_METADATA;
	}
	pthread_mutex_unlock(&sState->lock);

	caps->flags = flags;
	caps->gamma_lut_entries = (flags & RENKU_ACC_COLOR_GAMMA_LUT)
		? VENUS_KMS_GAMMA_LUT_ENTRIES : 0;
	return B_OK;
}


status_t
venus_set_gamma_lut(const uint16* red, const uint16* green, const uint16* blue,
	uint32 entries)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	struct venus_cmd_kms_set_color cmd;
	pthread_mutex_lock(&sState->lock);
	if (!venus_build_gamma_cmd(sState->output_index, red, green, blue, entries,
			&cmd)) {
		pthread_mutex_unlock(&sState->lock);
		return B_BAD_VALUE;
	}
	int rc = venus_client_kms_set_color(sState->client, &cmd);
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_color_transform(const float* matrix)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	struct venus_cmd_kms_set_color cmd;
	pthread_mutex_lock(&sState->lock);
	if (!venus_build_ctm_cmd(sState->output_index, matrix, &cmd)) {
		pthread_mutex_unlock(&sState->lock);
		return B_BAD_VALUE;
	}
	int rc = venus_client_kms_set_color(sState->client, &cmd);
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_hdr_metadata(const renku_acc_hdr_metadata* metadata)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;
	if (metadata != NULL && metadata->size < sizeof(renku_acc_hdr_metadata))
		return B_BAD_VALUE;

	struct venus_cmd_kms_set_color cmd;
	pthread_mutex_lock(&sState->lock);
	bool ok = venus_build_hdr_cmd(sState->output_index, metadata != NULL,
		metadata ? metadata->transfer_function : 0,
		metadata ? metadata->max_luminance : 0,
		metadata ? metadata->max_frame_average_luminance : 0,
		&cmd);
	if (!ok) {
		pthread_mutex_unlock(&sState->lock);
		return B_BAD_VALUE;
	}
	int rc = venus_client_kms_set_color(sState->client, &cmd);
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_suspend(void)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	pthread_mutex_lock(&sState->lock);
	struct venus_rsp_power_state rsp;
	memset(&rsp, 0, sizeof(rsp));
	int rc = venus_client_power_state(sState->client, VENUS_POWER_CMD_SUSPEND,
		&rsp);
	if (rc == 0)
		sState->suspended = true;
	pthread_mutex_unlock(&sState->lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_resume(void)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;

	pthread_mutex_lock(&sState->lock);
	struct venus_rsp_power_state rsp;
	memset(&rsp, 0, sizeof(rsp));
	int rc = venus_client_power_state(sState->client, VENUS_POWER_CMD_RESUME,
		&rsp);
	if (rc == 0) {
		sState->suspended = false;
		sState->damage.full_frame = true;
	}
	pthread_mutex_unlock(&sState->lock);

	if (rc == 0 && sState->present_sem >= 0)
		release_sem(sState->present_sem);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_get_layer_capabilities(renku_acc_layer_capabilities* caps)
{
	if (caps == NULL || sState == NULL
		|| caps->size < sizeof(renku_acc_layer_capabilities)) {
		return B_BAD_VALUE;
	}

	caps->max_layers = VENUS_KMS_MAX_OVERLAYS;
	caps->flags = RENKU_ACC_LAYER_CAP_ALPHA | RENKU_ACC_LAYER_CAP_SCALING
		| RENKU_ACC_LAYER_CAP_CLIP_REGION;
	return B_OK;
}


status_t
venus_validate_layer_buffer(renku_acc_buffer_handle buffer, team_id team)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;
	if (buffer == 0 || buffer > 0xFFFFFFFFULL || team < 0)
		return B_BAD_VALUE;

	uint32_t ch = venus_client_find_channel_for_pid(sState->client,
		(uint32_t)team);
	return (ch != 0) ? B_OK : B_PERMISSION_DENIED;
}


status_t
venus_commit_layers(const renku_acc_layer* layers, uint32 count,
	uint64* _sequence)
{
	if (sState == NULL || sState->client == NULL)
		return B_NO_INIT;
	if (count > VENUS_KMS_MAX_OVERLAYS)
		return B_BAD_VALUE;

	struct venus_layer_input inputs[VENUS_KMS_MAX_OVERLAYS];
	memset(inputs, 0, sizeof(inputs));
	for (uint32 i = 0; i < count; i++) {
		if (layers == NULL || layers[i].size < sizeof(renku_acc_layer))
			return B_BAD_VALUE;
		inputs[i].buffer = layers[i].buffer;
		inputs[i].source.left = layers[i].source.left;
		inputs[i].source.top = layers[i].source.top;
		inputs[i].source.right = layers[i].source.right;
		inputs[i].source.bottom = layers[i].source.bottom;
		inputs[i].destination.left = layers[i].destination.left;
		inputs[i].destination.top = layers[i].destination.top;
		inputs[i].destination.right = layers[i].destination.right;
		inputs[i].destination.bottom = layers[i].destination.bottom;
		inputs[i].z_order = layers[i].z_order;
		inputs[i].alpha = layers[i].alpha;
		inputs[i].flags = layers[i].flags;
		inputs[i].owner_ch = 0;
	}

	struct venus_kms_overlay_rect mapped[VENUS_KMS_MAX_OVERLAYS];
	uint32_t mappedCount = 0;
	if (!venus_map_layers_to_overlays(inputs, count, mapped, &mappedCount))
		return B_BAD_VALUE;

	pthread_mutex_lock(&sState->lock);
	sState->overlay_count = mappedCount;
	if (mappedCount > 0) {
		memcpy(sState->overlays, mapped,
			mappedCount * sizeof(struct venus_kms_overlay_rect));
	}
	present_once_locked(sState, 0, 0, 0, 0);
	if (_sequence != NULL)
		*_sequence = sState->present.sequence;
	pthread_mutex_unlock(&sState->lock);
	return B_OK;
}
