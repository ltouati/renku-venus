/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Standard Haiku accelerant for Reverse Venus, implementing all standard
 * display/cursor/DPMS/brightness hooks plus the RenkuOS accelerant extensions
 * (damage reporting, present feedback, colour management, suspend/resume, and
 * atomic composition layers).
 *
 * Locking hierarchy:
 *   ipc_lock -> state_lock  (NEVER acquire ipc_lock while holding state_lock)
 *   - ipc_lock serializes blocking venus_client_* RPCs and blob lifecycle.
 *   - state_lock is microsecond-only and protects damage, present feedback,
 *     overlay table, mode/DPMS/brightness metadata, and cursor coordinates so
 *     app_server hot paths (FLUSH_REGION, GET_PRESENT_FEEDBACK) never stall
 *     on VSync IPC.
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

	pthread_mutex_t						ipc_lock;
	pthread_mutex_t						state_lock;

	/* Protected by ipc_lock (allocated/destroyed on primary only) */
	struct venus_client*				client;
	struct venus_client*				fb_owner_client;
	uint32_t							ctx_id;
	struct venus_blob					desktop_blob;
	struct venus_blob					cursor_blob;
	struct venus_blob					capture_blob;
	uint32_t							cursor_pixels[VENUS_KMS_MAX_CURSOR_DIM
											* VENUS_KMS_MAX_CURSOR_DIM];
	bool								has_cursor_pixels;
	bool								has_gamma_lut;
	struct venus_cmd_kms_set_color		saved_gamma_cmd;
	bool								has_ctm;
	struct venus_cmd_kms_set_color		saved_ctm_cmd;

	/* Protected by state_lock */
	uint32_t							output_index;
	struct venus_rsp_kms_get_config		kms_config;
	uint64_t							last_hotplug_seq;

	void*								fb_backing_ptr;
	bool								needs_fb_copy;
	struct venus_reconnect_state		reconnect;
	void*								desktop_host_ptr;
	uint32_t							desktop_resource_id;
	uint64_t							desktop_shm_offset;
	uint32_t							width;
	uint32_t							height;
	uint32_t							stride;
	uint32_t							page_count;
	uint32_t							display_page;
	uint32_t							refresh_mhz;
	display_mode						current_mode;
	char								driver_name[32];
	char								output_name[32];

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
	bool								overlays_dirty;
	struct venus_owner_cache			owner_cache;

	sem_id								retrace_sem;
	sem_id								present_sem;
	thread_id							present_thread;
	int32								quit_flag;
};

static pthread_mutex_t sInitLock = PTHREAD_MUTEX_INITIALIZER;
static struct venus_accelerant_state* sState = NULL;


static void
sanitize_kms_config(struct venus_rsp_kms_get_config* cfg)
{
	if (cfg->output_count > VENUS_KMS_MAX_OUTPUTS)
		cfg->output_count = VENUS_KMS_MAX_OUTPUTS;
	cfg->driver_name[sizeof(cfg->driver_name) - 1] = '\0';
	for (uint32_t i = 0; i < cfg->output_count; i++) {
		if (cfg->outputs[i].mode_count > VENUS_KMS_MAX_MODES)
			cfg->outputs[i].mode_count = VENUS_KMS_MAX_MODES;
		cfg->outputs[i].name[sizeof(cfg->outputs[i].name) - 1] = '\0';
	}
}


static void
kms_mode_to_display_mode(const struct venus_kms_mode& m, display_mode& out)
{
	memset(&out, 0, sizeof(out));
	uint32_t w = venus_mode_dims_valid(m.width, m.height) ? m.width : 1280U;
	uint32_t h = venus_mode_dims_valid(m.width, m.height) ? m.height : 800U;

	out.space = B_RGB32;
	out.virtual_width = (uint16)w;
	out.virtual_height = (uint16)h;
	out.timing.h_display = (uint16)w;
	out.timing.v_display = (uint16)h;
	out.timing.h_sync_start = (m.h_sync_start >= w) ? m.h_sync_start
		: (uint16)(w + 48U);
	out.timing.h_sync_end = (m.h_sync_end >= out.timing.h_sync_start)
		? m.h_sync_end : (uint16)(w + 80U);
	out.timing.h_total = (m.h_total >= out.timing.h_sync_end)
		? m.h_total : (uint16)(w + 160U);
	out.timing.v_sync_start = (m.v_sync_start >= h) ? m.v_sync_start
		: (uint16)(h + 3U);
	out.timing.v_sync_end = (m.v_sync_end >= out.timing.v_sync_start)
		? m.v_sync_end : (uint16)(h + 9U);
	out.timing.v_total = (m.v_total >= out.timing.v_sync_end)
		? m.v_total : (uint16)(h + 32U);
	if (m.pixel_clock_khz > 0) {
		out.timing.pixel_clock = m.pixel_clock_khz;
	} else {
		uint64_t hz = (m.refresh_mhz >= 1000U && m.refresh_mhz <= 1000000U)
			? m.refresh_mhz : 60000ULL;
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


/* Publish read-only snapshot to shared_info for cloned teams (primary only). */
static void
publish_shared_snapshot_locked(struct venus_accelerant_state* st)
{
	if (st->is_clone || st->shared_info == NULL)
		return;
	st->shared_info->bytes_per_row = st->stride;
	st->shared_info->current_mode = st->current_mode;
	st->shared_info->dpms_mode = st->dpms_mode;
	st->shared_info->brightness = st->brightness;
	strlcpy(st->shared_info->driver_name, st->driver_name,
		sizeof(st->shared_info->driver_name));
	strlcpy(st->shared_info->output_name, st->output_name,
		sizeof(st->shared_info->output_name));
}


/* Caller MUST hold ipc_lock and NOT hold state_lock. */
static bool
ensure_desktop_blob_ipc_locked(struct venus_accelerant_state* st,
	uint32_t width, uint32_t height, uint32_t pageCount,
	struct venus_blob* outDeferredOldBlob = NULL)
{
	if (outDeferredOldBlob != NULL)
		memset(outDeferredOldBlob, 0, sizeof(*outDeferredOldBlob));
	if (!venus_mode_dims_valid(width, height) || pageCount == 0
		|| pageCount > 2U) {
		return false;
	}
	uint64_t stride = (uint64_t)width * 4ULL;
	uint64_t needed = stride * (uint64_t)height * (uint64_t)pageCount;
	if (needed == 0 || needed > VENUS_DESKTOP_MAX_BLOB_BYTES)
		return false;

	if (st->desktop_blob.resource_id != 0 && st->desktop_blob.size >= needed)
		return true;

	struct venus_blob nextBlob;
	memset(&nextBlob, 0, sizeof(nextBlob));
	if (venus_client_blob_create(st->client, st->ctx_id, VENUS_BLOB_MEM_GUEST,
			VENUS_BLOB_FLAG_MAPPABLE, 0, needed, &nextBlob) != 0
		|| nextBlob.host_ptr == NULL) {
		if (nextBlob.resource_id != 0)
			(void)venus_client_blob_destroy(st->client, st->ctx_id, &nextBlob);
		return false;
	}

	memset(nextBlob.host_ptr, 0, (size_t)needed);

	struct venus_blob oldBlob = st->desktop_blob;
	st->desktop_blob = nextBlob;

	pthread_mutex_lock(&st->state_lock);
	st->desktop_host_ptr = nextBlob.host_ptr;
	st->fb_backing_ptr = nextBlob.host_ptr;
	st->needs_fb_copy = false;
	st->desktop_resource_id = nextBlob.resource_id;
	st->desktop_shm_offset = nextBlob.shm_offset;
	pthread_mutex_unlock(&st->state_lock);

	if (oldBlob.resource_id != 0) {
		if (outDeferredOldBlob != NULL)
			*outDeferredOldBlob = oldBlob;
		else
			(void)venus_client_blob_destroy(st->client, st->ctx_id, &oldBlob);
	}
	return true;
}


/* Caller MUST hold ipc_lock and NOT hold state_lock. */
static bool
ensure_capture_blob_ipc_locked(struct venus_accelerant_state* st,
	uint64_t needed)
{
	if (needed == 0 || needed > VENUS_DISPLAY_CAPTURE_MAX_BYTES)
		return false;
	if (st->capture_blob.resource_id != 0 && st->capture_blob.size >= needed
		&& st->capture_blob.host_ptr != NULL) {
		return true;
	}

	struct venus_blob nextBlob;
	memset(&nextBlob, 0, sizeof(nextBlob));
	if (venus_client_blob_create(st->client, st->ctx_id, VENUS_BLOB_MEM_GUEST,
			VENUS_BLOB_FLAG_MAPPABLE, 0, needed, &nextBlob) != 0
		|| nextBlob.host_ptr == NULL) {
		if (nextBlob.resource_id != 0)
			(void)venus_client_blob_destroy(st->client, st->ctx_id, &nextBlob);
		return false;
	}

	struct venus_blob oldBlob = st->capture_blob;
	st->capture_blob = nextBlob;
	if (oldBlob.resource_id != 0)
		(void)venus_client_blob_destroy(st->client, st->ctx_id, &oldBlob);
	return true;
}


static void push_cursor_ipc_locked(struct venus_accelerant_state* st,
	bool force);

/*
 * Attempt live reconnect to a restarted gpu_microvm while preserving
 * st->fb_backing_ptr (which app_server holds via get_frame_buffer_config()).
 * Caller MUST hold ipc_lock and NOT hold state_lock.
 */
static bool
try_reconnect_ipc_locked(struct venus_accelerant_state* st)
{
	const char* sock = (geteuid() != 0) ? getenv("RENKU_VENUS_SOCKET") : NULL;
	if (sock == NULL || sock[0] != '/')
		sock = VENUS_CTRL_DEFAULT_SOCKET;

	struct venus_client* nextClient = NULL;
	if (venus_client_connect_ex(sock, "venus_display.accelerant",
			VENUS_CHAN_CLASS_KMS_REALTIME, &nextClient) != 0
		|| nextClient == NULL) {
		return false;
	}

	uint32_t nextCtx = 0;
	struct venus_rsp_kms_get_config nextCfg;
	memset(&nextCfg, 0, sizeof(nextCfg));
	if (venus_client_ctx_create(nextClient, VENUS_CAPSET_ID_VENUS,
			"venus_display.accelerant", &nextCtx) != 0
		|| venus_client_kms_get_config(nextClient, &nextCfg) != 0) {
		if (nextCtx != 0)
			(void)venus_client_ctx_destroy(nextClient, nextCtx);
		venus_client_disconnect(nextClient);
		return false;
	}
	sanitize_kms_config(&nextCfg);
	if (nextCfg.output_count == 0) {
		(void)venus_client_ctx_destroy(nextClient, nextCtx);
		venus_client_disconnect(nextClient);
		return false;
	}

	pthread_mutex_lock(&st->state_lock);
	uint32_t w = st->width;
	uint32_t h = st->height;
	uint32_t stride = st->stride;
	uint32_t pageCount = (st->page_count >= 2U) ? 2U : 1U;
	void* fbBacking = st->fb_backing_ptr;
	pthread_mutex_unlock(&st->state_lock);

	uint64_t needed = (uint64_t)stride * (uint64_t)h * (uint64_t)pageCount;
	if (needed == 0 || needed > VENUS_DESKTOP_MAX_BLOB_BYTES) {
		(void)venus_client_ctx_destroy(nextClient, nextCtx);
		venus_client_disconnect(nextClient);
		return false;
	}

	struct venus_blob nextDesktop;
	memset(&nextDesktop, 0, sizeof(nextDesktop));
	if (venus_client_blob_create(nextClient, nextCtx, VENUS_BLOB_MEM_GUEST,
			VENUS_BLOB_FLAG_MAPPABLE, 0, needed, &nextDesktop) != 0
		|| nextDesktop.host_ptr == NULL) {
		if (nextDesktop.resource_id != 0)
			(void)venus_client_blob_destroy(nextClient, nextCtx, &nextDesktop);
		(void)venus_client_ctx_destroy(nextClient, nextCtx);
		venus_client_disconnect(nextClient);
		return false;
	}

	if (fbBacking != NULL) {
		uint64_t pageBytes = (uint64_t)stride * (uint64_t)h;
		for (uint32_t p = 0; p < pageCount; p++) {
			(void)venus_copy_fb_dirty_rect(
				(uint8_t*)nextDesktop.host_ptr + p * pageBytes,
				(const uint8_t*)fbBacking + p * pageBytes,
				w, h, stride, 0, 0, w, h);
		}
	} else {
		memset(nextDesktop.host_ptr, 0, (size_t)needed);
	}

	struct venus_blob nextCursor;
	memset(&nextCursor, 0, sizeof(nextCursor));
	(void)venus_client_blob_create(nextClient, nextCtx, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0,
		(uint64_t)VENUS_KMS_MAX_CURSOR_DIM * VENUS_KMS_MAX_CURSOR_DIM * 4ULL,
		&nextCursor);
	if (nextCursor.host_ptr != NULL
		&& nextCursor.size >= sizeof(st->cursor_pixels)) {
		if (st->has_cursor_pixels) {
			memcpy(nextCursor.host_ptr, st->cursor_pixels,
				sizeof(st->cursor_pixels));
		} else {
			memset(nextCursor.host_ptr, 0, sizeof(st->cursor_pixels));
		}
	}

	/*
	 * Keep the original client alive in fb_owner_client so app_server's
	 * cached frame_buffer pointer stays mapped until destroy_state(). Any
	 * subsequent intermediate client can be disconnected immediately.
	 */
	struct venus_client* oldClient = st->client;
	uint32_t oldCtx = st->ctx_id;
	struct venus_blob oldCapture = st->capture_blob;
	struct venus_blob oldCursor = st->cursor_blob;
	struct venus_blob oldDesktop = st->desktop_blob;
	bool disconnectOld = false;

	if (st->fb_owner_client == NULL) {
		st->fb_owner_client = oldClient;
	} else if (oldClient != NULL && oldClient != st->fb_owner_client) {
		disconnectOld = true;
	}

	uint64_t nextHotplug = venus_client_kms_hotplug_seq(nextClient);

	/* Swap st->client under state_lock BEFORE disconnecting oldClient so
	 * concurrent venus_validate_layer_buffer() readers never dereference a
	 * freed client pointer. */
	pthread_mutex_lock(&st->state_lock);
	st->client = nextClient;
	st->ctx_id = nextCtx;
	st->desktop_blob = nextDesktop;
	st->cursor_blob = nextCursor;
	memset(&st->capture_blob, 0, sizeof(st->capture_blob));
	st->kms_config = nextCfg;
	st->last_hotplug_seq = nextHotplug;
	st->desktop_host_ptr = nextDesktop.host_ptr;
	st->desktop_resource_id = nextDesktop.resource_id;
	st->desktop_shm_offset = nextDesktop.shm_offset;
	st->needs_fb_copy = (st->fb_backing_ptr != NULL
		&& st->fb_backing_ptr != nextDesktop.host_ptr);
	st->output_index = (nextCfg.primary_output < nextCfg.output_count)
		? nextCfg.primary_output : 0;
	st->overlay_count = 0;
	st->overlays_dirty = false;
	venus_owner_cache_init(&st->owner_cache);
	st->damage.full_frame = true;
	uint32_t outIdx = st->output_index;
	uint32_t dpms = st->dpms_mode;
	uint32_t refresh = st->refresh_mhz;
	float bright = st->brightness;
	pthread_mutex_unlock(&st->state_lock);

	if (disconnectOld) {
		if (oldCapture.resource_id != 0)
			(void)venus_client_blob_destroy(oldClient, oldCtx, &oldCapture);
		if (oldCursor.resource_id != 0)
			(void)venus_client_blob_destroy(oldClient, oldCtx, &oldCursor);
		if (oldDesktop.resource_id != 0)
			(void)venus_client_blob_destroy(oldClient, oldCtx, &oldDesktop);
		if (oldCtx != 0)
			(void)venus_client_ctx_destroy(oldClient, oldCtx);
		venus_client_disconnect(oldClient);
	}

	/* Re-apply mode + backlight brightness so eDP panels (e.g. Haswell MacBook) wake up live. */
	struct venus_cmd_kms_set_mode mcmd;
	memset(&mcmd, 0, sizeof(mcmd));
	mcmd.output_id = outIdx;
	mcmd.dpms_state = dpms;
	mcmd.width = w;
	mcmd.height = h;
	mcmd.refresh_mhz = refresh;
	mcmd.vrr_enable = 0xFFFFFFFFU;
	mcmd.brightness_milli = venus_brightness_to_milli(bright);
	if (mcmd.brightness_milli == 0)
		mcmd.brightness_milli = 1000U;
	(void)venus_client_kms_set_mode(nextClient, &mcmd);

	/* Re-apply active color calibration (gamma LUT / CTM) and hardware cursor. */
	if (st->has_gamma_lut) {
		st->saved_gamma_cmd.output_id = outIdx;
		(void)venus_client_kms_set_color(nextClient, &st->saved_gamma_cmd);
	}
	if (st->has_ctm) {
		st->saved_ctm_cmd.output_id = outIdx;
		(void)venus_client_kms_set_color(nextClient, &st->saved_ctm_cmd);
	}
	push_cursor_ipc_locked(st, true);

	syslog(LOG_INFO, "venus_display.accelerant: reconnected to gpu_microvm (%ux%u)\n",
		w, h);
	return true;
}


/* Acquires ipc_lock (and briefly state_lock); never holds state_lock across IPC. */
static void
present_once(struct venus_accelerant_state* st, uint32_t dx, uint32_t dy,
	uint32_t dw, uint32_t dh, bool overlayOnly, bool includeOverlays)
{
	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return;
	}

	struct venus_cmd_kms_present_frame cmd;
	memset(&cmd, 0, sizeof(cmd));
	uint32_t refresh_mhz = 60000;
	bool copy_fb = false;
	void* fb_src = NULL;
	void* fb_dst = NULL;

	pthread_mutex_lock(&st->state_lock);
	if (st->suspended || st->desktop_resource_id == 0
		|| st->width == 0 || st->height == 0) {
		pthread_mutex_unlock(&st->state_lock);
		pthread_mutex_unlock(&st->ipc_lock);
		return;
	}
	/* Snapshot display_page, geometry, and overlays together AFTER acquiring
	 * ipc_lock so concurrent page flips or venus_commit_layers() never skew
	 * against each other or get rolled back by a stale pre-ipc_lock copy. */
	uint32_t pageIdx = (st->display_page < st->page_count)
		? st->display_page : 0U;
	uint64_t pageBytes = (uint64_t)st->stride * (uint64_t)st->height;
	uint64_t pageOffset = (uint64_t)pageIdx * pageBytes;
	cmd.output_id = st->output_index;
	cmd.flags = VENUS_KMS_PRESENT_VSYNC;
	cmd.desktop_resource_id = st->desktop_resource_id;
	cmd.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
	cmd.desktop_shm_offset = venus_page_shm_offset(st->desktop_shm_offset,
		st->stride, st->height, pageIdx);
	cmd.desktop_width = st->width;
	cmd.desktop_height = st->height;
	cmd.desktop_stride = st->stride;
	cmd.dirty_x = dx;
	cmd.dirty_y = dy;
	cmd.dirty_w = dw;
	cmd.dirty_h = dh;
	cmd.frame_seq = ++st->frame_seq;
	refresh_mhz = st->refresh_mhz;

	bool effOverlayOnly = false;
	if (includeOverlays) {
		st->overlays_dirty = false;
		uint32_t ovCount = st->overlay_count;
		if (ovCount > VENUS_KMS_MAX_OVERLAYS)
			ovCount = VENUS_KMS_MAX_OVERLAYS;
		if (ovCount > 0) {
			cmd.overlay_count = ovCount;
			memcpy(cmd.overlays, st->overlays,
				ovCount * sizeof(struct venus_kms_overlay_rect));
			cmd.flags |= venus_present_overlay_flags(cmd.overlays,
				cmd.overlay_count, overlayOnly, &effOverlayOnly);
		} else if (overlayOnly) {
			/* Overlays cleared while waiting on ipc_lock: perform a full
			 * desktop upload instead of presenting an empty (0,0,0,0) rect. */
			cmd.dirty_x = 0;
			cmd.dirty_y = 0;
			cmd.dirty_w = st->width;
			cmd.dirty_h = st->height;
		}
	}

	if (!effOverlayOnly) {
		if (cmd.dirty_x >= st->width || cmd.dirty_y >= st->height
			|| cmd.dirty_w == 0 || cmd.dirty_h == 0) {
			cmd.dirty_x = 0;
			cmd.dirty_y = 0;
			cmd.dirty_w = st->width;
			cmd.dirty_h = st->height;
		} else {
			if (cmd.dirty_w > st->width - cmd.dirty_x)
				cmd.dirty_w = st->width - cmd.dirty_x;
			if (cmd.dirty_h > st->height - cmd.dirty_y)
				cmd.dirty_h = st->height - cmd.dirty_y;
		}
	}

	copy_fb = st->needs_fb_copy && !effOverlayOnly;
	fb_src = (st->fb_backing_ptr != NULL)
		? ((uint8_t*)st->fb_backing_ptr + pageOffset) : NULL;
	fb_dst = (st->desktop_host_ptr != NULL)
		? ((uint8_t*)st->desktop_host_ptr + pageOffset) : NULL;
	pthread_mutex_unlock(&st->state_lock);

	if (copy_fb) {
		(void)venus_copy_fb_dirty_rect(fb_dst, fb_src,
			cmd.desktop_width, cmd.desktop_height, cmd.desktop_stride,
			cmd.dirty_x, cmd.dirty_y, cmd.dirty_w, cmd.dirty_h);
	}

	struct venus_rsp_kms_present_frame rsp;
	memset(&rsp, 0, sizeof(rsp));
	int rc = venus_client_kms_present_frame(st->client, &cmd, &rsp);

	bigtime_t nowUs = system_time();
	bool tryReconnect = false;
	pthread_mutex_lock(&st->state_lock);
	tryReconnect = venus_reconnect_on_present_result(&st->reconnect, rc, nowUs);
	pthread_mutex_unlock(&st->state_lock);

	if (tryReconnect) {
		bool ok = try_reconnect_ipc_locked(st);
		pthread_mutex_lock(&st->state_lock);
		venus_reconnect_on_attempt_result(&st->reconnect, ok, system_time());
		if (ok) {
			uint32_t reconnPage = (st->display_page < st->page_count)
				? st->display_page : 0U;
			cmd.output_id = st->output_index;
			cmd.desktop_resource_id = st->desktop_resource_id;
			cmd.desktop_shm_offset = venus_page_shm_offset(
				st->desktop_shm_offset, st->stride, st->height, reconnPage);
			cmd.dirty_x = 0;
			cmd.dirty_y = 0;
			cmd.dirty_w = st->width;
			cmd.dirty_h = st->height;
			cmd.flags = VENUS_KMS_PRESENT_VSYNC;
			cmd.overlay_count = 0;
			cmd.frame_seq = ++st->frame_seq;
		}
		pthread_mutex_unlock(&st->state_lock);
		if (ok) {
			memset(&rsp, 0, sizeof(rsp));
			rc = venus_client_kms_present_frame(st->client, &cmd, &rsp);
		}
	}

	sem_id retraceSem = -1;
	if (rc == 0) {
		pthread_mutex_lock(&st->state_lock);
		venus_present_record(&st->present, rsp.frame_seq ? rsp.frame_seq
			: cmd.frame_seq, rsp.vblank_time_ns, system_time(), refresh_mhz);
		retraceSem = st->retrace_sem;
		pthread_mutex_unlock(&st->state_lock);
	}
	pthread_mutex_unlock(&st->ipc_lock);

	if (retraceSem >= 0) {
		int32 count = 0;
		if (get_sem_count(retraceSem, &count) == B_OK) {
			int32 toRelease = venus_retrace_release_count(count);
			if (toRelease > 0)
				release_sem_etc(retraceSem, toRelease, 0);
		}
	}
}


static void
wake_present_thread(sem_id wakeSem)
{
	if (wakeSem < 0)
		return;
	int32 count = 0;
	if (get_sem_count(wakeSem, &count) == B_OK && count <= 0)
		release_sem(wakeSem);
}


static int32
present_thread_entry(void* arg)
{
	struct venus_accelerant_state* st = (struct venus_accelerant_state*)arg;
	sem_id presentSem = st->present_sem;

	while (atomic_get(&st->quit_flag) == 0) {
		bigtime_t timeout;
		pthread_mutex_lock(&st->state_lock);
		bool complete = st->damage.reporting_complete;
		timeout = venus_reconnect_poll_timeout_us(&st->reconnect, complete,
			st->refresh_mhz);
		pthread_mutex_unlock(&st->state_lock);

		status_t semErr = acquire_sem_etc(presentSem, 1, B_RELATIVE_TIMEOUT,
			timeout);
		if (atomic_get(&st->quit_flag) != 0 || semErr == B_BAD_SEM_ID)
			break;

		uint32_t dx = 0, dy = 0, dw = 0, dh = 0;
		bool overlayOnly = false;
		bool shouldPresent = false;
		pthread_mutex_lock(&st->state_lock);
		if (!st->suspended && venus_damage_consume_for_present(&st->damage,
				st->overlays_dirty, st->overlay_count > 0,
				&dx, &dy, &dw, &dh, &overlayOnly)) {
			st->overlays_dirty = false;
			shouldPresent = true;
		} else if (!st->suspended && st->reconnect.disconnected
				&& system_time() >= st->reconnect.next_retry_us) {
			/* Retry reconnect even on an idle desktop so the display recovers automatically. */
			dx = 0;
			dy = 0;
			dw = st->width;
			dh = st->height;
			shouldPresent = true;
		}
		pthread_mutex_unlock(&st->state_lock);

		if (shouldPresent) {
			present_once(st, dx, dy, dw, dh, overlayOnly, true);
		} else {
			/*
			 * On an idle desktop (zero 2D/overlay damage), probe the control
			 * socket so a gpu_microvm crash/restart is detected within 100 ms
			 * instead of leaving the screen black until a window redraws.
			 */
			bool deadPipe = false;
			uint32_t w = 0, h = 0;
			pthread_mutex_lock(&st->ipc_lock);
			if (st->client != NULL) {
				pthread_mutex_lock(&st->state_lock);
				bool suspended = st->suspended;
				bool disconnected = st->reconnect.disconnected;
				uint64_t lastSeq = st->last_hotplug_seq;
				w = st->width;
				h = st->height;
				pthread_mutex_unlock(&st->state_lock);
				if (!suspended && !disconnected) {
					int prc = venus_client_kms_wait_hotplug(st->client,
						lastSeq, 1, NULL);
					if (prc == VENUS_ERR_PIPE)
						deadPipe = true;
				}
			}
			pthread_mutex_unlock(&st->ipc_lock);
			if (deadPipe && w > 0 && h > 0)
				present_once(st, 0, 0, w, h, false, false);
		}
	}

	return B_OK;
}


static status_t
init_shared_area(struct venus_accelerant_state* st, int fd, bool readOnly)
{
	area_id sharedArea = -1;
	if (ioctl(fd, VENUS_DISPLAY_GET_PRIVATE_DATA, &sharedArea,
			sizeof(area_id)) != 0 || sharedArea < 0) {
		return B_ERROR;
	}

	uint32 protection = readOnly ? B_READ_AREA : (B_READ_AREA | B_WRITE_AREA);
	st->shared_area = clone_area("venus_display shared clone",
		(void**)&st->shared_info, B_ANY_ADDRESS, protection, sharedArea);
	if (st->shared_area < 0) {
		st->shared_info = NULL;
		return st->shared_area;
	}
	return B_OK;
}


static void
destroy_state(struct venus_accelerant_state* st)
{
	if (st == NULL)
		return;

	if (!st->is_clone) {
		atomic_set(&st->quit_flag, 1);

		pthread_mutex_lock(&st->state_lock);
		sem_id presentSem = st->present_sem;
		st->present_sem = -1;
		pthread_mutex_unlock(&st->state_lock);

		if (presentSem >= 0)
			delete_sem(presentSem);

		if (st->present_thread >= 0) {
			status_t res;
			wait_for_thread(st->present_thread, &res);
			st->present_thread = -1;
		}

		pthread_mutex_lock(&st->state_lock);
		sem_id retraceSem = st->retrace_sem;
		st->retrace_sem = -1;
		pthread_mutex_unlock(&st->state_lock);

		if (retraceSem >= 0)
			delete_sem(retraceSem);

		struct venus_client* client = NULL;
		struct venus_client* fbOwner = NULL;
		pthread_mutex_lock(&st->ipc_lock);
		pthread_mutex_lock(&st->state_lock);
		client = st->client;
		st->client = NULL;
		fbOwner = st->fb_owner_client;
		st->fb_owner_client = NULL;
		st->fb_backing_ptr = NULL;
		st->needs_fb_copy = false;
		pthread_mutex_unlock(&st->state_lock);

		if (client != NULL) {
			if (st->capture_blob.resource_id != 0) {
				(void)venus_client_blob_destroy(client, st->ctx_id,
					&st->capture_blob);
			}
			if (st->cursor_blob.resource_id != 0) {
				(void)venus_client_blob_destroy(client, st->ctx_id,
					&st->cursor_blob);
			}
			if (st->desktop_blob.resource_id != 0) {
				(void)venus_client_blob_destroy(client, st->ctx_id,
					&st->desktop_blob);
			}
			if (st->ctx_id != 0)
				(void)venus_client_ctx_destroy(client, st->ctx_id);
			venus_client_disconnect(client);
		}
		if (fbOwner != NULL && fbOwner != client)
			venus_client_disconnect(fbOwner);
		pthread_mutex_unlock(&st->ipc_lock);
	}

	if (st->shared_area >= 0)
		delete_area(st->shared_area);
	if (st->is_clone && st->device >= 0)
		close(st->device);
	pthread_mutex_destroy(&st->state_lock);
	pthread_mutex_destroy(&st->ipc_lock);
	free(st);
}


/* ========================================================================== */
/* General accelerant hooks                                                   */
/* ========================================================================== */

status_t
venus_init_accelerant(int fd)
{
	if (venus_disabled_by_safe_mode())
		return B_NOT_ALLOWED;

	pthread_mutex_lock(&sInitLock);
	if (sState != NULL) {
		pthread_mutex_unlock(&sInitLock);
		return B_BUSY;
	}

	struct venus_accelerant_state* st
		= (struct venus_accelerant_state*)calloc(1, sizeof(*st));
	if (st == NULL) {
		pthread_mutex_unlock(&sInitLock);
		return B_NO_MEMORY;
	}

	st->device = fd;
	st->is_clone = false;
	st->shared_area = -1;
	st->retrace_sem = -1;
	st->present_sem = -1;
	st->present_thread = -1;
	st->dpms_mode = B_DPMS_ON;
	st->brightness = 1.0f;
	st->refresh_mhz = 60000;
	pthread_mutex_init(&st->ipc_lock, NULL);
	pthread_mutex_init(&st->state_lock, NULL);
	venus_damage_init(&st->damage);
	venus_owner_cache_init(&st->owner_cache);
	venus_reconnect_init(&st->reconnect);

	status_t status = init_shared_area(st, fd, false);
	if (status != B_OK)
		goto fail;

	{
		const char* sock = (geteuid() != 0) ? getenv("RENKU_VENUS_SOCKET") : NULL;
		if (sock == NULL || sock[0] != '/')
			sock = VENUS_CTRL_DEFAULT_SOCKET;

		/* Wait for gpu_microvm cleanly across cold-boot races: re-check the
		 * root-owned boot marker on every tick, and grant a short grace window
		 * when a Venus guest package is installed (/boot/system/data/venus). */
		struct stat sb;
		bool guestPkg = (stat("/boot/system/data/venus", &sb) == 0
			&& S_ISDIR(sb.st_mode));
		int64_t waitStartUs = system_time();
		struct venus_boot_wait_state bootWait;
		venus_boot_wait_init_at(&bootWait, guestPkg, waitStartUs);
		int rc = -1;
		for (;;) {
			rc = venus_client_connect_ex(sock, "venus_display.accelerant",
				VENUS_CHAN_CLASS_KMS_REALTIME, &st->client);
			if (rc == 0)
				break;
			bool booting = (lstat("/var/run/venus/renku-venus.booting", &sb) == 0
				&& S_ISREG(sb.st_mode) && sb.st_uid == 0);
			if (!venus_boot_wait_should_retry_at(&bootWait, booting,
					system_time())) {
				break;
			}
			snooze(VENUS_BOOT_WAIT_POLL_US);
		}
		if (rc != 0 || st->client == NULL) {
			int64_t nowUs = system_time();
			int64_t elapsedMs = (nowUs >= waitStartUs)
				? ((nowUs - waitStartUs) / 1000LL) : 0LL;
			bool markerNow = (lstat("/var/run/venus/renku-venus.booting", &sb) == 0
				&& S_ISREG(sb.st_mode) && sb.st_uid == 0);
			bool sockNow = (lstat(sock, &sb) == 0 && S_ISSOCK(sb.st_mode));
			syslog(LOG_ERR,
				"venus_display.accelerant: failed to connect to gpu_microvm "
				"(rc=%d, elapsed=%lldms, ticks=%u, guest_pkg=%d, "
				"saw_boot_marker=%d, marker_now=%d, sock_now=%d)\n",
				rc, (long long)elapsedMs, bootWait.ticks, guestPkg ? 1 : 0,
				bootWait.saw_boot_marker ? 1 : 0, markerNow ? 1 : 0,
				sockNow ? 1 : 0);
			status = B_ERROR;
			goto fail;
		}
	}

	{
		int ctxRc = venus_client_ctx_create(st->client, VENUS_CAPSET_ID_VENUS,
			"venus_display.accelerant", &st->ctx_id);
		if (ctxRc != 0) {
			syslog(LOG_ERR,
				"venus_display.accelerant: venus_client_ctx_create failed (rc=%d)\n",
				ctxRc);
			status = B_ERROR;
			goto fail;
		}
		int cfgRc = venus_client_kms_get_config(st->client, &st->kms_config);
		if (cfgRc != 0) {
			syslog(LOG_ERR,
				"venus_display.accelerant: venus_client_kms_get_config failed (rc=%d)\n",
				cfgRc);
			status = B_ERROR;
			goto fail;
		}
	}

	sanitize_kms_config(&st->kms_config);
	if (st->kms_config.output_count == 0) {
		syslog(LOG_ERR,
			"venus_display.accelerant: guest reported 0 usable KMS outputs\n");
		status = B_ERROR;
		goto fail;
	}

	st->output_index = (st->kms_config.primary_output < st->kms_config.output_count)
		? st->kms_config.primary_output : 0;
	st->last_hotplug_seq = venus_client_kms_hotplug_seq(st->client);

	{
		const struct venus_kms_output_info* out = current_output_locked(st);
		if (out == NULL) {
			status = B_ERROR;
			goto fail;
		}
		uint32_t w = venus_mode_dims_valid(out->current_mode.width,
				out->current_mode.height)
			? out->current_mode.width : 1280U;
		uint32_t h = venus_mode_dims_valid(out->current_mode.width,
				out->current_mode.height)
			? out->current_mode.height : 800U;
		st->refresh_mhz = (out->current_mode.refresh_mhz >= 1000U
				&& out->current_mode.refresh_mhz <= 1000000U)
			? out->current_mode.refresh_mhz : 60000U;

		pthread_mutex_lock(&st->ipc_lock);
		bool ok = ensure_desktop_blob_ipc_locked(st, w, h, 1U);
		pthread_mutex_unlock(&st->ipc_lock);
		if (!ok) {
			status = B_NO_MEMORY;
			goto fail;
		}

		st->width = w;
		st->height = h;
		st->stride = w * 4U;
		st->page_count = 1U;
		st->display_page = 0U;
		kms_mode_to_display_mode(out->current_mode, st->current_mode);
		strlcpy(st->driver_name, st->kms_config.driver_name,
			sizeof(st->driver_name));
		strlcpy(st->output_name, out->name, sizeof(st->output_name));
		publish_shared_snapshot_locked(st);
	}

	(void)venus_client_blob_create(st->client, st->ctx_id, VENUS_BLOB_MEM_GUEST,
		VENUS_BLOB_FLAG_MAPPABLE, 0,
		(uint64_t)VENUS_KMS_MAX_CURSOR_DIM * VENUS_KMS_MAX_CURSOR_DIM * 4ULL,
		&st->cursor_blob);

	st->retrace_sem = create_sem(0, "venus_display retrace");
	if (st->retrace_sem < 0) {
		status = st->retrace_sem;
		goto fail;
	}
	st->present_sem = create_sem(0, "venus_display present");
	if (st->present_sem < 0) {
		status = st->present_sem;
		goto fail;
	}
	st->present_thread = spawn_thread(present_thread_entry,
		"venus_display present", B_DISPLAY_PRIORITY, st);
	if (st->present_thread < 0) {
		status = st->present_thread;
		goto fail;
	}

	sState = st;
	resume_thread(st->present_thread);
	pthread_mutex_unlock(&sInitLock);

	syslog(LOG_INFO, "venus_display.accelerant: initialized (%s, %ux%u)\n",
		st->driver_name, st->width, st->height);
	return B_OK;

fail:
	destroy_state(st);
	pthread_mutex_unlock(&sInitLock);
	return status;
}


ssize_t
venus_accelerant_clone_info_size(void)
{
	return B_PATH_NAME_LENGTH;
}


void
venus_get_accelerant_clone_info(void* data)
{
	struct venus_accelerant_state* st = sState;
	if (data == NULL || st == NULL)
		return;
	if (ioctl(st->device, VENUS_DISPLAY_GET_DEVICE_NAME, data,
			B_PATH_NAME_LENGTH) != 0) {
		strlcpy((char*)data, VENUS_DISPLAY_DEVICE_PATH, B_PATH_NAME_LENGTH);
	}
}


status_t
venus_clone_accelerant(void* data)
{
	if (!venus_clone_device_path_valid((const char*)data, B_PATH_NAME_LENGTH))
		return B_BAD_VALUE;

	pthread_mutex_lock(&sInitLock);
	if (sState != NULL) {
		pthread_mutex_unlock(&sInitLock);
		return B_BUSY;
	}

	int fd = open("/dev/" VENUS_DISPLAY_DEVICE_PATH, B_READ_ONLY | O_CLOEXEC);
	if (fd < 0) {
		int err = errno;
		pthread_mutex_unlock(&sInitLock);
		return (err < 0) ? (status_t)err : B_ERROR;
	}

	struct venus_accelerant_state* st
		= (struct venus_accelerant_state*)calloc(1, sizeof(*st));
	if (st == NULL) {
		close(fd);
		pthread_mutex_unlock(&sInitLock);
		return B_NO_MEMORY;
	}

	st->device = fd;
	st->is_clone = true;
	st->shared_area = -1;
	st->retrace_sem = -1;
	st->present_sem = -1;
	st->present_thread = -1;
	pthread_mutex_init(&st->ipc_lock, NULL);
	pthread_mutex_init(&st->state_lock, NULL);

	status_t status = init_shared_area(st, fd, true);
	if (status != B_OK) {
		destroy_state(st);
		pthread_mutex_unlock(&sInitLock);
		return status;
	}

	sState = st;
	pthread_mutex_unlock(&sInitLock);
	return B_OK;
}


void
venus_uninit_accelerant(void)
{
	pthread_mutex_lock(&sInitLock);
	struct venus_accelerant_state* st = sState;
	sState = NULL;
	pthread_mutex_unlock(&sInitLock);

	destroy_state(st);
}


status_t
venus_get_accelerant_device_info(accelerant_device_info* adi)
{
	struct venus_accelerant_state* st = sState;
	if (adi == NULL || st == NULL)
		return B_BAD_VALUE;

	adi->version = B_ACCELERANT_VERSION;
	strlcpy(adi->name, "RenkuOS Reverse Venus Display", sizeof(adi->name));

	pthread_mutex_lock(&st->state_lock);
	char drvBuf[32];
	if (st->is_clone) {
		if (st->shared_info != NULL) {
			memcpy(drvBuf, st->shared_info->driver_name, sizeof(drvBuf));
			drvBuf[sizeof(drvBuf) - 1] = '\0';
		} else {
			drvBuf[0] = '\0';
		}
	} else {
		strlcpy(drvBuf, st->driver_name, sizeof(drvBuf));
	}
	strlcpy(adi->chipset, drvBuf[0] ? drvBuf : "venus-kms", sizeof(adi->chipset));
	pthread_mutex_unlock(&st->state_lock);

	strlcpy(adi->serial_no, "None", sizeof(adi->serial_no));
	adi->memory = (uint32)VENUS_DESKTOP_MAX_BLOB_BYTES;
	adi->dac_speed = 400;
	return B_OK;
}


sem_id
venus_accelerant_retrace_semaphore(void)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL)
		return -1;
	pthread_mutex_lock(&st->state_lock);
	sem_id sem = st->retrace_sem;
	pthread_mutex_unlock(&st->state_lock);
	return sem;
}


/* ========================================================================== */
/* Mode configuration                                                         */
/* ========================================================================== */

uint32
venus_accelerant_mode_count(void)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL)
		return 0;
	pthread_mutex_lock(&st->state_lock);
	const struct venus_kms_output_info* out = current_output_locked(st);
	uint32 count = (out != NULL)
		? venus_output_mode_count(out->mode_count, out->current_mode.width,
			out->current_mode.height)
		: 0;
	pthread_mutex_unlock(&st->state_lock);
	return count;
}


status_t
venus_get_mode_list(display_mode* dm)
{
	struct venus_accelerant_state* st = sState;
	if (dm == NULL || st == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&st->state_lock);
	const struct venus_kms_output_info* out = current_output_locked(st);
	if (out == NULL) {
		pthread_mutex_unlock(&st->state_lock);
		return B_NO_INIT;
	}
	uint32 n = venus_output_mode_count(out->mode_count, out->current_mode.width,
		out->current_mode.height);
	if (out->mode_count > 0) {
		for (uint32 i = 0; i < n; i++)
			kms_mode_to_display_mode(out->modes[i], dm[i]);
	} else if (n == 1) {
		kms_mode_to_display_mode(out->current_mode, dm[0]);
	}
	pthread_mutex_unlock(&st->state_lock);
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
	uint32_t w = target->timing.h_display ? target->timing.h_display
		: target->virtual_width;
	uint32_t h = target->timing.v_display ? target->timing.v_display
		: target->virtual_height;
	if (!venus_mode_dims_valid(w, h))
		return B_BAD_VALUE;
	target->space = B_RGB32;
	return B_OK;
}


status_t
venus_get_preferred_mode(display_mode* mode)
{
	struct venus_accelerant_state* st = sState;
	if (mode == NULL || st == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&st->state_lock);
	const struct venus_kms_output_info* out = current_output_locked(st);
	if (out == NULL) {
		pthread_mutex_unlock(&st->state_lock);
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
	pthread_mutex_unlock(&st->state_lock);
	return B_OK;
}


status_t
venus_set_display_mode(display_mode* modeToSet)
{
	struct venus_accelerant_state* st = sState;
	if (modeToSet == NULL || st == NULL || st->is_clone)
		return B_BAD_VALUE;

	uint32_t w = modeToSet->timing.h_display ? modeToSet->timing.h_display
		: modeToSet->virtual_width;
	uint32_t h = modeToSet->timing.v_display ? modeToSet->timing.v_display
		: modeToSet->virtual_height;
	if (!venus_mode_dims_valid(w, h))
		return B_BAD_VALUE;

	uint32_t refresh_mhz = 60000;
	if (modeToSet->timing.h_total > 0 && modeToSet->timing.v_total > 0
		&& modeToSet->timing.pixel_clock > 0) {
		uint64_t mhz = ((uint64_t)modeToSet->timing.pixel_clock * 1000000ULL)
			/ ((uint64_t)modeToSet->timing.h_total
				* (uint64_t)modeToSet->timing.v_total);
		if (mhz >= 24000 && mhz <= 360000)
			refresh_mhz = (uint32_t)mhz;
	}

	uint32_t pageCount = venus_calc_desktop_page_count(h,
		modeToSet->virtual_height, w * 4U, VENUS_DESKTOP_MAX_BLOB_BYTES);
	if (pageCount == 0)
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	pthread_mutex_lock(&st->state_lock);
	void* prevFbBacking = st->fb_backing_ptr;
	bool prevNeedsFbCopy = st->needs_fb_copy;
	pthread_mutex_unlock(&st->state_lock);

	struct venus_blob deferredOldBlob;
	memset(&deferredOldBlob, 0, sizeof(deferredOldBlob));
	if (!ensure_desktop_blob_ipc_locked(st, w, h, pageCount, &deferredOldBlob)) {
		if (pageCount > 1U) {
			pageCount = 1U;
			if (!ensure_desktop_blob_ipc_locked(st, w, h, 1U, &deferredOldBlob)) {
				pthread_mutex_unlock(&st->ipc_lock);
				return B_NO_MEMORY;
			}
		} else {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_NO_MEMORY;
		}
	}

	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	pthread_mutex_lock(&st->state_lock);
	cmd.output_id = st->output_index;
	cmd.dpms_state = st->dpms_mode;
	pthread_mutex_unlock(&st->state_lock);
	cmd.width = w;
	cmd.height = h;
	cmd.refresh_mhz = refresh_mhz;
	cmd.vrr_enable = 0xFFFFFFFFU;
	cmd.brightness_milli = 0;

	int rc = venus_client_kms_set_mode(st->client, &cmd);
	if (rc != 0) {
		if (deferredOldBlob.resource_id != 0) {
			struct venus_blob failedBlob = st->desktop_blob;
			st->desktop_blob = deferredOldBlob;
			pthread_mutex_lock(&st->state_lock);
			st->desktop_host_ptr = deferredOldBlob.host_ptr;
			st->fb_backing_ptr = prevFbBacking;
			st->needs_fb_copy = prevNeedsFbCopy;
			st->desktop_resource_id = deferredOldBlob.resource_id;
			st->desktop_shm_offset = deferredOldBlob.shm_offset;
			pthread_mutex_unlock(&st->state_lock);
			if (failedBlob.resource_id != 0)
				(void)venus_client_blob_destroy(st->client, st->ctx_id, &failedBlob);
		}
		pthread_mutex_unlock(&st->ipc_lock);
		return B_ERROR;
	}
	if (deferredOldBlob.resource_id != 0)
		(void)venus_client_blob_destroy(st->client, st->ctx_id, &deferredOldBlob);

	modeToSet->space = B_RGB32;
	modeToSet->virtual_width = (uint16)w;
	modeToSet->virtual_height = (uint16)(h * pageCount);

	pthread_mutex_lock(&st->state_lock);
	st->width = w;
	st->height = h;
	st->stride = w * 4U;
	st->page_count = pageCount;
	st->display_page = 0U;
	st->refresh_mhz = refresh_mhz;
	st->current_mode = *modeToSet;
	st->current_mode.virtual_height = (uint16)h;
	st->damage.full_frame = true;
	publish_shared_snapshot_locked(st);
	sem_id wakeSem = st->present_sem;
	pthread_mutex_unlock(&st->state_lock);
	pthread_mutex_unlock(&st->ipc_lock);

	wake_present_thread(wakeSem);
	return B_OK;
}


status_t
venus_move_display_area(uint16 hDisplayStart, uint16 vDisplayStart)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	uint32_t nextPage = 0U;
	pthread_mutex_lock(&st->state_lock);
	bool ok = venus_resolve_display_page(hDisplayStart, vDisplayStart,
		st->height, st->page_count, &nextPage);
	if (ok)
		st->display_page = nextPage;
	pthread_mutex_unlock(&st->state_lock);
	return ok ? B_OK : B_BAD_VALUE;
}


status_t
venus_get_display_mode(display_mode* currentMode)
{
	struct venus_accelerant_state* st = sState;
	if (currentMode == NULL || st == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&st->state_lock);
	if (st->is_clone) {
		if (st->shared_info == NULL) {
			pthread_mutex_unlock(&st->state_lock);
			return B_NO_INIT;
		}
		*currentMode = st->shared_info->current_mode;
	} else {
		*currentMode = st->current_mode;
	}
	pthread_mutex_unlock(&st->state_lock);
	return B_OK;
}


status_t
venus_get_frame_buffer_config(frame_buffer_config* config)
{
	struct venus_accelerant_state* st = sState;
	if (config == NULL || st == NULL)
		return B_BAD_VALUE;
	/* BAR2 desktop SHM is intentionally non-cloneable across teams. */
	if (st->is_clone)
		return B_NOT_ALLOWED;

	pthread_mutex_lock(&st->state_lock);
	config->frame_buffer = (st->fb_backing_ptr != NULL)
		? st->fb_backing_ptr : st->desktop_host_ptr;
	config->frame_buffer_dma = NULL;
	config->bytes_per_row = st->stride;
	pthread_mutex_unlock(&st->state_lock);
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
	struct venus_accelerant_state* st = sState;
	if (info == NULL || st == NULL)
		return B_BAD_VALUE;
	memset(info, 0, sizeof(*info));
	info->version = 1;
	pthread_mutex_lock(&st->state_lock);
	const struct venus_kms_output_info* out = current_output_locked(st);
	if (out != NULL) {
		strlcpy(info->name, out->name, sizeof(info->name));
		info->width = (float)out->phys_width_mm / 10.0f;
		info->height = (float)out->phys_height_mm / 10.0f;
	}
	pthread_mutex_unlock(&st->state_lock);
	return B_OK;
}


bool
venus_update_connected_displays(bool* internalPanelOn)
{
	if (internalPanelOn != NULL)
		*internalPanelOn = true;
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return false;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return false;
	}

	uint64_t seq = venus_client_kms_hotplug_seq(st->client);
	pthread_mutex_lock(&st->state_lock);
	bool unchanged = (seq == st->last_hotplug_seq);
	pthread_mutex_unlock(&st->state_lock);
	if (unchanged) {
		pthread_mutex_unlock(&st->ipc_lock);
		return false;
	}

	struct venus_rsp_kms_get_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	int rc = venus_client_kms_get_config(st->client, &cfg);
	pthread_mutex_unlock(&st->ipc_lock);

	if (rc != 0)
		return false;

	sanitize_kms_config(&cfg);
	if (cfg.output_count == 0)
		return false;

	pthread_mutex_lock(&st->state_lock);
	st->last_hotplug_seq = seq;
	st->kms_config = cfg;
	st->output_index = (cfg.primary_output < cfg.output_count)
		? cfg.primary_output : 0;
	const struct venus_kms_output_info* out = current_output_locked(st);
	if (out != NULL) {
		strlcpy(st->driver_name, cfg.driver_name, sizeof(st->driver_name));
		strlcpy(st->output_name, out->name, sizeof(st->output_name));
		publish_shared_snapshot_locked(st);
	}
	pthread_mutex_unlock(&st->state_lock);
	return true;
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
	struct venus_accelerant_state* st = sState;
	if (st == NULL)
		return B_DPMS_ON;
	pthread_mutex_lock(&st->state_lock);
	uint32 mode = st->is_clone
		? ((st->shared_info != NULL) ? st->shared_info->dpms_mode : (uint32)B_DPMS_ON)
		: st->dpms_mode;
	pthread_mutex_unlock(&st->state_lock);
	return mode;
}


status_t
venus_set_dpms_mode(uint32 flags)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;
	if (!venus_dpms_mode_valid(flags))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	pthread_mutex_lock(&st->state_lock);
	cmd.output_id = st->output_index;
	pthread_mutex_unlock(&st->state_lock);
	cmd.dpms_state = flags;
	cmd.vrr_enable = 0xFFFFFFFFU;

	int rc = venus_client_kms_set_mode(st->client, &cmd);
	if (rc == 0) {
		pthread_mutex_lock(&st->state_lock);
		st->dpms_mode = flags;
		publish_shared_snapshot_locked(st);
		pthread_mutex_unlock(&st->state_lock);
	}
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_brightness(float brightness)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	float clamped = 1.0f;
	if (!venus_brightness_sanitize(brightness, &clamped))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	struct venus_cmd_kms_set_mode cmd;
	memset(&cmd, 0, sizeof(cmd));
	pthread_mutex_lock(&st->state_lock);
	cmd.output_id = st->output_index;
	pthread_mutex_unlock(&st->state_lock);
	cmd.vrr_enable = 0xFFFFFFFFU;
	cmd.brightness_milli = venus_brightness_to_milli(clamped);

	int rc = venus_client_kms_set_mode(st->client, &cmd);
	if (rc == 0) {
		pthread_mutex_lock(&st->state_lock);
		st->brightness = clamped;
		publish_shared_snapshot_locked(st);
		pthread_mutex_unlock(&st->state_lock);
	}
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_get_brightness(float* brightness)
{
	struct venus_accelerant_state* st = sState;
	if (brightness == NULL || st == NULL)
		return B_BAD_VALUE;
	pthread_mutex_lock(&st->state_lock);
	*brightness = st->is_clone
		? ((st->shared_info != NULL) ? st->shared_info->brightness : 1.0f)
		: st->brightness;
	pthread_mutex_unlock(&st->state_lock);
	return B_OK;
}


/* ========================================================================== */
/* Hardware cursor                                                            */
/* ========================================================================== */

/* Caller MUST hold ipc_lock and NOT hold state_lock. */
static void
push_cursor_ipc_locked(struct venus_accelerant_state* st, bool force)
{
	if (st->client == NULL || st->cursor_blob.resource_id == 0)
		return;
	struct venus_cmd_kms_set_cursor cmd;
	memset(&cmd, 0, sizeof(cmd));

	pthread_mutex_lock(&st->state_lock);
	if (!force && venus_reconnect_should_skip_ipc(&st->reconnect)) {
		pthread_mutex_unlock(&st->state_lock);
		return;
	}
	cmd.output_id = st->output_index;
	cmd.visible = st->cursor_visible ? 1U : 0U;
	cmd.x = st->cursor_x;
	cmd.y = st->cursor_y;
	cmd.hot_x = st->cursor_hot_x;
	cmd.hot_y = st->cursor_hot_y;
	cmd.width = st->cursor_w;
	cmd.height = st->cursor_h;
	pthread_mutex_unlock(&st->state_lock);

	cmd.cursor_resource_id = st->cursor_blob.resource_id;
	cmd.cursor_shm_offset = st->cursor_blob.shm_offset;
	int rc = venus_client_kms_set_cursor(st->client, &cmd);
	if (rc != 0 && !force) {
		sem_id wakeSem = -1;
		pthread_mutex_lock(&st->state_lock);
		(void)venus_reconnect_on_present_result(&st->reconnect, rc,
			system_time());
		wakeSem = st->present_sem;
		pthread_mutex_unlock(&st->state_lock);
		wake_present_thread(wakeSem);
	}
}


status_t
venus_set_cursor_shape(uint16 width, uint16 height, uint16 hotX, uint16 hotY,
	const uint8* andMask, const uint8* xorMask)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone || andMask == NULL || xorMask == NULL
		|| !venus_cursor_params_valid(width, height, hotX, hotY, 0, false)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&st->ipc_lock);
	if (st->cursor_blob.host_ptr == NULL
		|| st->cursor_blob.size < sizeof(st->cursor_pixels)) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	uint32* dst = (uint32*)st->cursor_blob.host_ptr;
	memset(dst, 0, (size_t)VENUS_KMS_MAX_CURSOR_DIM
		* VENUS_KMS_MAX_CURSOR_DIM * 4U);
	size_t bytesPerRow = ((size_t)width + 7U) / 8U;
	for (size_t y = 0; y < height; y++) {
		for (size_t x = 0; x < width; x++) {
			uint8 bit = (uint8)(0x80U >> (x & 7U));
			bool a = (andMask[y * bytesPerRow + (x >> 3)] & bit) != 0;
			bool xr = (xorMask[y * bytesPerRow + (x >> 3)] & bit) != 0;
			uint32 px = 0;
			if (a)
				px = xr ? 0xff000000U : 0xffffffffU;
			dst[y * (size_t)width + x] = px;
		}
	}

	memcpy(st->cursor_pixels, dst, sizeof(st->cursor_pixels));
	st->has_cursor_pixels = true;

	pthread_mutex_lock(&st->state_lock);
	st->cursor_w = width;
	st->cursor_h = height;
	st->cursor_hot_x = hotX;
	st->cursor_hot_y = hotY;
	pthread_mutex_unlock(&st->state_lock);

	push_cursor_ipc_locked(st, false);
	pthread_mutex_unlock(&st->ipc_lock);
	return B_OK;
}


status_t
venus_set_cursor_bitmap(uint16 width, uint16 height, uint16 hotX, uint16 hotY,
	color_space colorSpace, uint16 bytesPerRow, const uint8* bitmapData)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone || bitmapData == NULL
		|| colorSpace != B_RGBA32
		|| !venus_cursor_params_valid(width, height, hotX, hotY,
			bytesPerRow, true)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&st->ipc_lock);
	if (st->cursor_blob.host_ptr == NULL
		|| st->cursor_blob.size < sizeof(st->cursor_pixels)) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	uint8* dst = (uint8*)st->cursor_blob.host_ptr;
	memset(dst, 0, (size_t)VENUS_KMS_MAX_CURSOR_DIM
		* VENUS_KMS_MAX_CURSOR_DIM * 4U);
	size_t rowBytes = (size_t)width * 4U;
	for (size_t y = 0; y < height; y++) {
		memcpy(dst + y * rowBytes, bitmapData + y * (size_t)bytesPerRow,
			rowBytes);
	}
	memcpy(st->cursor_pixels, dst, sizeof(st->cursor_pixels));
	st->has_cursor_pixels = true;

	pthread_mutex_lock(&st->state_lock);
	st->cursor_w = width;
	st->cursor_h = height;
	st->cursor_hot_x = hotX;
	st->cursor_hot_y = hotY;
	pthread_mutex_unlock(&st->state_lock);

	push_cursor_ipc_locked(st, false);
	pthread_mutex_unlock(&st->ipc_lock);
	return B_OK;
}


void
venus_move_cursor(uint16 x, uint16 y)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return;
	pthread_mutex_lock(&st->ipc_lock);
	pthread_mutex_lock(&st->state_lock);
	st->cursor_x = x;
	st->cursor_y = y;
	pthread_mutex_unlock(&st->state_lock);
	push_cursor_ipc_locked(st, false);
	pthread_mutex_unlock(&st->ipc_lock);
}


void
venus_show_cursor(bool isVisible)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return;
	pthread_mutex_lock(&st->ipc_lock);
	pthread_mutex_lock(&st->state_lock);
	st->cursor_visible = isVisible;
	pthread_mutex_unlock(&st->state_lock);
	push_cursor_ipc_locked(st, false);
	pthread_mutex_unlock(&st->ipc_lock);
}


/* ========================================================================== */
/* RenkuOS accelerant extensions (#1743-#1747)                                */
/* ========================================================================== */

void
venus_flush_region(const fill_rect_params* rects, uint32 count)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone || rects == NULL || count == 0)
		return;

	struct venus_rect16 local[32];
	pthread_mutex_lock(&st->state_lock);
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
		venus_damage_add_rects(&st->damage, local, chunk,
			st->width, st->height);
		i += chunk;
	}
	sem_id wakeSem = st->present_sem;
	pthread_mutex_unlock(&st->state_lock);

	wake_present_thread(wakeSem);
}


void
venus_set_damage_reporting(bool complete)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return;
	pthread_mutex_lock(&st->state_lock);
	venus_damage_set_reporting(&st->damage, complete);
	sem_id wakeSem = st->present_sem;
	pthread_mutex_unlock(&st->state_lock);

	wake_present_thread(wakeSem);
}


status_t
venus_get_present_feedback(renku_acc_present_feedback* feedback)
{
	struct venus_accelerant_state* st = sState;
	if (feedback == NULL || st == NULL
		|| feedback->size < sizeof(renku_acc_present_feedback)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&st->state_lock);
	feedback->sequence = st->present.sequence;
	feedback->flip_time = st->present.flip_time_us;
	feedback->refresh_interval = st->present.refresh_interval_us
		? st->present.refresh_interval_us
		: venus_mode_refresh_interval_us(st->refresh_mhz);
	pthread_mutex_unlock(&st->state_lock);
	return B_OK;
}


status_t
venus_get_color_capabilities(renku_acc_color_capabilities* caps)
{
	struct venus_accelerant_state* st = sState;
	if (caps == NULL || st == NULL
		|| caps->size < sizeof(renku_acc_color_capabilities)) {
		return B_BAD_VALUE;
	}

	pthread_mutex_lock(&st->state_lock);
	const struct venus_kms_output_info* out = current_output_locked(st);
	uint32 flags = 0;
	if (out != NULL) {
		if ((out->flags & VENUS_KMS_OUT_GAMMA_LUT) != 0)
			flags |= RENKU_ACC_COLOR_GAMMA_LUT;
		if ((out->flags & VENUS_KMS_OUT_CTM) != 0)
			flags |= RENKU_ACC_COLOR_TRANSFORM;
		if ((out->flags & VENUS_KMS_OUT_HDR_CAPABLE) != 0)
			flags |= RENKU_ACC_COLOR_HDR_METADATA;
	}
	pthread_mutex_unlock(&st->state_lock);

	caps->flags = flags;
	caps->gamma_lut_entries = (flags & RENKU_ACC_COLOR_GAMMA_LUT)
		? VENUS_KMS_GAMMA_LUT_ENTRIES : 0;
	return B_OK;
}


status_t
venus_set_gamma_lut(const uint16* red, const uint16* green, const uint16* blue,
	uint32 entries)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	pthread_mutex_lock(&st->state_lock);
	uint32_t outputId = st->output_index;
	pthread_mutex_unlock(&st->state_lock);

	struct venus_cmd_kms_set_color cmd;
	if (!venus_build_gamma_cmd(outputId, red, green, blue, entries, &cmd))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	st->saved_gamma_cmd = cmd;
	st->has_gamma_lut = true;
	int rc = (st->client != NULL)
		? venus_client_kms_set_color(st->client, &cmd) : -1;
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_color_transform(const float* matrix)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	pthread_mutex_lock(&st->state_lock);
	uint32_t outputId = st->output_index;
	pthread_mutex_unlock(&st->state_lock);

	struct venus_cmd_kms_set_color cmd;
	if (!venus_build_ctm_cmd(outputId, matrix, &cmd))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	st->saved_ctm_cmd = cmd;
	st->has_ctm = true;
	int rc = (st->client != NULL)
		? venus_client_kms_set_color(st->client, &cmd) : -1;
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_set_hdr_metadata(const renku_acc_hdr_metadata* metadata)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;
	if (metadata != NULL && metadata->size < sizeof(renku_acc_hdr_metadata))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->state_lock);
	uint32_t outputId = st->output_index;
	pthread_mutex_unlock(&st->state_lock);

	struct venus_cmd_kms_set_color cmd;
	bool ok = venus_build_hdr_cmd(outputId, metadata != NULL,
		metadata ? metadata->transfer_function : 0,
		metadata ? metadata->max_luminance : 0,
		metadata ? metadata->max_frame_average_luminance : 0,
		&cmd);
	if (!ok)
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->ipc_lock);
	int rc = (st->client != NULL)
		? venus_client_kms_set_color(st->client, &cmd) : -1;
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_suspend(void)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}
	struct venus_rsp_power_state rsp;
	memset(&rsp, 0, sizeof(rsp));
	int rc = venus_client_power_state(st->client, VENUS_POWER_CMD_SUSPEND,
		&rsp);
	if (rc == 0) {
		pthread_mutex_lock(&st->state_lock);
		st->suspended = true;
		pthread_mutex_unlock(&st->state_lock);
	}
	pthread_mutex_unlock(&st->ipc_lock);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_resume(void)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}
	struct venus_rsp_power_state rsp;
	memset(&rsp, 0, sizeof(rsp));
	int rc = venus_client_power_state(st->client, VENUS_POWER_CMD_RESUME,
		&rsp);
	sem_id wakeSem = -1;
	if (rc == 0) {
		pthread_mutex_lock(&st->state_lock);
		st->suspended = false;
		st->damage.full_frame = true;
		wakeSem = st->present_sem;
		pthread_mutex_unlock(&st->state_lock);
	}
	pthread_mutex_unlock(&st->ipc_lock);

	wake_present_thread(wakeSem);
	return (rc == 0) ? B_OK : B_ERROR;
}


status_t
venus_get_layer_capabilities(renku_acc_layer_capabilities* caps)
{
	struct venus_accelerant_state* st = sState;
	if (caps == NULL || st == NULL
		|| caps->size < sizeof(renku_acc_layer_capabilities)) {
		return B_BAD_VALUE;
	}

	caps->max_layers = VENUS_KMS_MAX_OVERLAYS;
	/* Clip regions are not yet supported on the KMS wire; advertise honestly. */
	caps->flags = RENKU_ACC_LAYER_CAP_ALPHA | RENKU_ACC_LAYER_CAP_SCALING
		| RENKU_ACC_LAYER_CAP_UNDERLAY | RENKU_ACC_LAYER_CAP_DEFER_PRESENT
		| RENKU_ACC_LAYER_CAP_CAPTURE;
	return B_OK;
}


status_t
venus_validate_layer_buffer(renku_acc_buffer_handle buffer, team_id team)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;
	if (buffer == 0 || buffer > 0xFFFFFFFFULL || team < 0)
		return B_BAD_VALUE;

	/* Channel directory lookup is lock-free read-only SHM; holding state_lock
	 * prevents teardown UAF without ever blocking app_server on VSync IPC.
	 * VN-H1: refuse to overwrite a live owner's cache entry from another team. */
	pthread_mutex_lock(&st->state_lock);
	uint32_t ch = (st->client != NULL)
		? venus_client_find_channel_for_pid(st->client, (uint32_t)team)
		: 0;
	uint32_t activeMask = (st->client != NULL)
		? venus_client_active_channel_mask(st->client)
		: 0U;
	bool accepted = (ch != 0)
		&& venus_owner_cache_put_guarded(&st->owner_cache, (uint32_t)buffer,
			ch, activeMask);
	pthread_mutex_unlock(&st->state_lock);
	return accepted ? B_OK : B_PERMISSION_DENIED;
}


status_t
venus_commit_layers(const renku_acc_layer* layers, uint32 count,
	uint64* _sequence)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;
	if (count > VENUS_KMS_MAX_OVERLAYS)
		return B_BAD_VALUE;

	struct venus_layer_input inputs[VENUS_KMS_MAX_OVERLAYS];
	memset(inputs, 0, sizeof(inputs));
	bool deferPresent = false;
	for (uint32 i = 0; i < count; i++) {
		if (layers == NULL || layers[i].size < sizeof(renku_acc_layer))
			return B_BAD_VALUE;
		if (layers[i].visible_count > 0) {
			return (layers[i].visible == NULL)
				? B_BAD_VALUE : B_UNSUPPORTED;
		}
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
		if (venus_layer_extract_defer_present(layers[i].flags,
				&inputs[i].flags)) {
			deferPresent = true;
		}
		inputs[i].owner_ch = 0;
	}

	pthread_mutex_lock(&st->state_lock);
	for (uint32 i = 0; i < count; i++) {
		uint32_t tok = (uint32_t)inputs[i].buffer;
		inputs[i].owner_ch = venus_owner_cache_get(&st->owner_cache, tok);
		if (inputs[i].owner_ch != 0U)
			venus_owner_cache_touch(&st->owner_cache, tok);
	}
	pthread_mutex_unlock(&st->state_lock);

	struct venus_kms_overlay_rect mapped[VENUS_KMS_MAX_OVERLAYS];
	uint32_t mappedCount = 0;
	if (!venus_map_layers_to_overlays(inputs, count, mapped, &mappedCount))
		return B_BAD_VALUE;

	pthread_mutex_lock(&st->state_lock);
	st->overlay_count = mappedCount;
	if (mappedCount > 0) {
		memcpy(st->overlays, mapped,
			mappedCount * sizeof(struct venus_kms_overlay_rect));
	}
	st->overlays_dirty = !deferPresent;
	uint64 seq = st->present.sequence;
	sem_id wakeSem = st->present_sem;
	pthread_mutex_unlock(&st->state_lock);

	if (!deferPresent)
		wake_present_thread(wakeSem);

	if (_sequence != NULL)
		*_sequence = seq;
	return B_OK;
}


status_t
venus_capture_frame(const renku_acc_capture_request* request)
{
	struct venus_accelerant_state* st = sState;
	if (st == NULL || st->is_clone)
		return B_NO_INIT;
	if (request == NULL || request->size < RENKU_ACC_CAPTURE_REQUEST_V1_SIZE
		|| request->buffer == NULL) {
		return B_BAD_VALUE;
	}
	if (request->space != B_RGB32 && request->space != B_RGBA32)
		return B_UNSUPPORTED;
	if (!venus_capture_params_valid(request->buffer, request->bytes_per_row,
			request->width, request->height)) {
		return B_BAD_VALUE;
	}

	/* v3 fast-path: capture a specific 3D hardware layer (e.g. Chrome DMA-BUF
	 * or GPUI scanout) GPU-scaled directly to request->width x request->height
	 * without touching the display compositor or VSync scanout. */
	if (request->size >= sizeof(renku_acc_capture_request)
		&& request->layer_buffer != 0ULL) {
		pthread_mutex_lock(&st->ipc_lock);
		if (st->client == NULL) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_NO_INIT;
		}
		bool suspendedLayer = false;
		bool disconnectedLayer = false;
		uint32_t tok = 0U, ownerCh = 0U, wireFlags = 0U;
		bool validLayer = false;
		pthread_mutex_lock(&st->state_lock);
		suspendedLayer = st->suspended;
		disconnectedLayer = st->reconnect.disconnected;
		if (!suspendedLayer && !disconnectedLayer) {
			validLayer = venus_capture_resolve_layer(request->size,
				sizeof(renku_acc_capture_request), request->layer_buffer,
				request->layer_flags, request->width, request->height,
				&st->owner_cache, &tok, &ownerCh, &wireFlags);
			if (validLayer)
				venus_owner_cache_touch(&st->owner_cache, tok);
		}
		pthread_mutex_unlock(&st->state_lock);

		if (suspendedLayer) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_BUSY;
		}
		if (disconnectedLayer) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_ERROR;
		}
		if (!validLayer) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_BAD_VALUE;
		}

		uint32_t lRowBytes = request->width * 4U;
		uint64_t lNeeded = (uint64_t)lRowBytes * (uint64_t)request->height;
		if (!ensure_capture_blob_ipc_locked(st, lNeeded)) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_NO_MEMORY;
		}

		struct venus_cmd_kms_capture_frame lcmd;
		struct venus_rsp_kms_capture_frame lrsp;
		memset(&lcmd, 0, sizeof(lcmd));
		memset(&lrsp, 0, sizeof(lrsp));
		lcmd.output_id = ownerCh;
		lcmd.width = request->width;
		lcmd.height = request->height;
		lcmd.stride = lRowBytes;
		lcmd.dst_shm_offset = st->capture_blob.shm_offset;
		lcmd.flags = wireFlags;
		lcmd.reserved = tok;

		int lrc = venus_client_kms_capture_frame(st->client, &lcmd, &lrsp);
		uint64_t rspBytes = (uint64_t)lrsp.stride * (uint64_t)request->height;
		if (lrc == 0 && lrsp.width == request->width
			&& lrsp.height == request->height
			&& lrsp.stride >= lRowBytes
			&& (lrsp.stride & 3U) == 0U
			&& lrsp.stride <= (4096U * 4U)
			&& rspBytes >= lNeeded
			&& rspBytes <= st->capture_blob.size
			&& (uint64_t)lrsp.bytes_written >= rspBytes) {
			bool copied = venus_copy_capture_subrect(request->buffer,
				request->bytes_per_row, st->capture_blob.host_ptr, lrsp.stride,
				request->width, request->height, 0U, 0U,
				request->width, request->height);
			pthread_mutex_unlock(&st->ipc_lock);
			return copied ? B_OK : B_BAD_VALUE;
		}
		pthread_mutex_unlock(&st->ipc_lock);
		return B_ERROR;
	}

	struct venus_rect16 srcRect = { 0, 0, 0, 0 };
	if (request->size >= RENKU_ACC_CAPTURE_REQUEST_V2_SIZE) {
		srcRect.left = request->source.left;
		srcRect.top = request->source.top;
		srcRect.right = request->source.right;
		srcRect.bottom = request->source.bottom;
	}

	pthread_mutex_lock(&st->ipc_lock);
	if (st->client == NULL) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_INIT;
	}

	uint32_t outputId = 0;
	uint32_t curW = 0;
	uint32_t curH = 0;
	uint32_t curStride = 0;
	bool suspended = false;
	uint32_t capX = 0;
	uint32_t capY = 0;
	uint32_t capW = 0;
	uint32_t capH = 0;
	bool srcValid = false;

	bool doSyncPresent = false;
	struct venus_cmd_kms_present_frame pcmd;
	memset(&pcmd, 0, sizeof(pcmd));
	bool copyFb = false;
	void* fbSrc = NULL;
	void* fbDst = NULL;

	pthread_mutex_lock(&st->state_lock);
	outputId = st->output_index;
	curW = st->width;
	curH = st->height;
	curStride = st->stride;
	suspended = st->suspended;
	if (!suspended) {
		srcValid = venus_capture_resolve_source(request->size,
			RENKU_ACC_CAPTURE_REQUEST_V1_SIZE,
			RENKU_ACC_CAPTURE_REQUEST_V2_SIZE, request->width,
			request->height, srcRect, curW, curH,
			&capX, &capY, &capW, &capH);
		if (srcValid && st->desktop_resource_id != 0
			&& !st->reconnect.disconnected) {
			/* Flush any completed desktop writes (e.g. hidden floating
			 * overlays) into the composited scanout before readback. */
			struct venus_rect16 capDamage = {
				(uint16_t)capX,
				(uint16_t)capY,
				(uint16_t)(capX + capW - 1U),
				(uint16_t)(capY + capH - 1U),
			};
			venus_damage_add_rects(&st->damage, &capDamage, 1, curW, curH);
			uint32_t syncX = 0, syncY = 0, syncW = 0, syncH = 0;
			(void)venus_damage_consume(&st->damage,
				&syncX, &syncY, &syncW, &syncH);
			st->overlays_dirty = false;

			uint32_t pageIdx = (st->display_page < st->page_count)
				? st->display_page : 0U;
			uint64_t pageBytes = (uint64_t)curStride * (uint64_t)curH;
			uint64_t pageOffset = (uint64_t)pageIdx * pageBytes;

			pcmd.output_id = outputId;
			pcmd.flags = 0;
			pcmd.desktop_resource_id = st->desktop_resource_id;
			pcmd.desktop_format = VENUS_PIXEL_FORMAT_BGRA8888;
			pcmd.desktop_shm_offset = venus_page_shm_offset(
				st->desktop_shm_offset, curStride, curH, pageIdx);
			pcmd.desktop_width = curW;
			pcmd.desktop_height = curH;
			pcmd.desktop_stride = curStride;
			pcmd.dirty_x = syncX;
			pcmd.dirty_y = syncY;
			pcmd.dirty_w = syncW;
			pcmd.dirty_h = syncH;
			pcmd.frame_seq = ++st->frame_seq;
			uint32_t ovCount = st->overlay_count;
			if (ovCount > VENUS_KMS_MAX_OVERLAYS)
				ovCount = VENUS_KMS_MAX_OVERLAYS;
			if (ovCount > 0) {
				pcmd.overlay_count = ovCount;
				memcpy(pcmd.overlays, st->overlays,
					ovCount * sizeof(struct venus_kms_overlay_rect));
				pcmd.flags |= venus_present_overlay_flags(pcmd.overlays,
					pcmd.overlay_count, false, NULL);
			}
			copyFb = st->needs_fb_copy;
			fbSrc = (st->fb_backing_ptr != NULL)
				? ((uint8_t*)st->fb_backing_ptr + pageOffset) : NULL;
			fbDst = (st->desktop_host_ptr != NULL)
				? ((uint8_t*)st->desktop_host_ptr + pageOffset) : NULL;
			doSyncPresent = true;
		}
	}
	pthread_mutex_unlock(&st->state_lock);

	if (suspended) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_BUSY;
	}
	if (!srcValid) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_BAD_VALUE;
	}

	if (doSyncPresent) {
		if (copyFb) {
			(void)venus_copy_fb_dirty_rect(fbDst, fbSrc,
				pcmd.desktop_width, pcmd.desktop_height, pcmd.desktop_stride,
				pcmd.dirty_x, pcmd.dirty_y, pcmd.dirty_w, pcmd.dirty_h);
		}
		struct venus_rsp_kms_present_frame prsp;
		memset(&prsp, 0, sizeof(prsp));
		if (venus_client_kms_present_frame(st->client, &pcmd, &prsp) != 0) {
			pthread_mutex_unlock(&st->ipc_lock);
			return B_ERROR;
		}
	}

	uint32_t rowBytes = curW * 4U;
	uint64_t needed = (uint64_t)rowBytes * (uint64_t)curH;
	if (!ensure_capture_blob_ipc_locked(st, needed)) {
		pthread_mutex_unlock(&st->ipc_lock);
		return B_NO_MEMORY;
	}

	struct venus_cmd_kms_capture_frame cmd;
	struct venus_rsp_kms_capture_frame rsp;
	memset(&cmd, 0, sizeof(cmd));
	memset(&rsp, 0, sizeof(rsp));
	cmd.output_id = outputId;
	cmd.width = curW;
	cmd.height = curH;
	cmd.stride = rowBytes;
	cmd.dst_shm_offset = st->capture_blob.shm_offset;

	int rc = venus_client_kms_capture_frame(st->client, &cmd, &rsp);
	uint32_t capStride = (rsp.stride != 0) ? rsp.stride : rowBytes;
	uint64_t capTotal = (uint64_t)capStride * (uint64_t)curH;
	if (rc == 0 && rsp.width == curW && rsp.height == curH
		&& capStride >= rowBytes && (capStride & 3U) == 0
		&& capTotal <= st->capture_blob.size
		&& rsp.bytes_written >= capTotal) {
		bool copied = venus_copy_capture_subrect(request->buffer,
			request->bytes_per_row, st->capture_blob.host_ptr, capStride,
			curW, curH, capX, capY, capW, capH);
		pthread_mutex_unlock(&st->ipc_lock);
		return copied ? B_OK : B_BAD_VALUE;
	}

	pthread_mutex_unlock(&st->ipc_lock);
	return B_ERROR;
}
