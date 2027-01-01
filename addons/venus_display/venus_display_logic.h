/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Pure portable logic for venus_display.accelerant (damage coalescing,
 * present feedback timing, colour LUT/CTM/HDR wire packing, composition
 * layer mapping, and brightness/mode helpers).
 */
#ifndef VENUS_DISPLAY_LOGIC_H
#define VENUS_DISPLAY_LOGIC_H


#ifndef __cplusplus
#	include <stdbool.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <graphics/venus/venus_kms_wire.h>


#ifdef __cplusplus
extern "C" {
#endif

#define VENUS_DISPLAY_MAX_WIDTH			7680U
#define VENUS_DISPLAY_MAX_HEIGHT		4320U
#define VENUS_DISPLAY_MAX_OWNER_CH		15U
#define VENUS_DISPLAY_CAPTURE_MAX_BYTES	(128ULL << 20)
#define VENUS_DISPLAY_CLONE_DEVICE_PATH	"graphics/venus_display"

#define VENUS_KMS_OVERLAY_VALID_FLAGS \
	(VENUS_KMS_OVERLAY_ALPHA_BLEND \
	| VENUS_KMS_OVERLAY_SRC_VRAM_VK \
	| VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN \
	| VENUS_KMS_OVERLAY_FMT_RGBA8888 \
	| VENUS_KMS_OVERLAY_UNDERLAY)

struct venus_rect16 {
	uint16_t	left;
	uint16_t	top;
	uint16_t	right;
	uint16_t	bottom;
};

struct venus_damage_state {
	bool		has_damage;
	bool		full_frame;
	bool		reporting_complete;
	uint32_t	min_x;
	uint32_t	min_y;
	uint32_t	max_x;	/* exclusive */
	uint32_t	max_y;	/* exclusive */
};

struct venus_present_tracker {
	uint64_t	sequence;
	int64_t		flip_time_us;
	int64_t		refresh_interval_us;
};

struct venus_layer_input {
	uint64_t			buffer;
	struct venus_rect16	source;
	struct venus_rect16	destination;
	uint32_t			z_order;
	uint8_t				alpha;
	uint32_t			flags;
	uint32_t			owner_ch;
};


static inline bool
venus_float_is_finite(float v)
{
	return v == v && (v - v) == 0.0f;
}

static inline bool
venus_mode_dims_valid(uint32_t width, uint32_t height)
{
	return width > 0U && height > 0U
		&& width <= VENUS_DISPLAY_MAX_WIDTH
		&& height <= VENUS_DISPLAY_MAX_HEIGHT;
}

static inline uint32_t
venus_output_mode_count(uint32_t raw_mode_count, uint32_t current_width,
	uint32_t current_height)
{
	if (raw_mode_count > VENUS_KMS_MAX_MODES)
		return VENUS_KMS_MAX_MODES;
	if (raw_mode_count > 0U)
		return raw_mode_count;
	return venus_mode_dims_valid(current_width, current_height) ? 1U : 0U;
}

static inline bool
venus_clone_device_path_valid(const char* name, size_t max_len)
{
	const char* expected = VENUS_DISPLAY_CLONE_DEVICE_PATH;
	size_t expected_len = strlen(expected);
	if (name == NULL || max_len <= expected_len)
		return false;
	for (size_t i = 0; i <= expected_len; i++) {
		if (name[i] != expected[i])
			return false;
	}
	return true;
}

static inline bool
venus_dpms_mode_valid(uint32_t dpms_mode)
{
	return dpms_mode == VENUS_KMS_DPMS_ON
		|| dpms_mode == VENUS_KMS_DPMS_STAND_BY
		|| dpms_mode == VENUS_KMS_DPMS_SUSPEND
		|| dpms_mode == VENUS_KMS_DPMS_OFF;
}

static inline bool
venus_brightness_sanitize(float brightness, float* out_clamped)
{
	if (!venus_float_is_finite(brightness))
		return false;
	float clamped = brightness;
	if (clamped < 0.0f)
		clamped = 0.0f;
	else if (clamped > 1.0f)
		clamped = 1.0f;
	if (out_clamped != NULL)
		*out_clamped = clamped;
	return true;
}

static inline bool
venus_cursor_params_valid(uint16_t width, uint16_t height, uint16_t hot_x,
	uint16_t hot_y, uint16_t bytes_per_row, bool is_rgba32)
{
	if (width == 0U || height == 0U
		|| width > VENUS_KMS_MAX_CURSOR_DIM
		|| height > VENUS_KMS_MAX_CURSOR_DIM) {
		return false;
	}
	if (hot_x >= width || hot_y >= height)
		return false;
	if (is_rgba32 && (uint32_t)bytes_per_row < (uint32_t)width * 4U)
		return false;
	return true;
}

static inline uint32_t
venus_brightness_to_milli(float brightness)
{
	if (!venus_float_is_finite(brightness) || brightness >= 1.0f)
		return 1001U;
	if (brightness <= 0.0f)
		return 1U;
	uint32_t scaled = (uint32_t)(brightness * 1000.0f + 0.5f);
	if (scaled > 1000U)
		scaled = 1000U;
	return scaled + 1U;
}

static inline int64_t
venus_mode_refresh_interval_us(uint32_t refresh_mhz)
{
	if (refresh_mhz < 1000U || refresh_mhz > 1000000U)
		return 16667LL;
	return (int64_t)(1000000000ULL / (uint64_t)refresh_mhz);
}

static inline void
venus_damage_init(struct venus_damage_state* st)
{
	if (st == NULL)
		return;
	memset(st, 0, sizeof(*st));
	st->reporting_complete = false;
	st->full_frame = true;
}

static inline void
venus_damage_add_rects(struct venus_damage_state* st,
	const struct venus_rect16* rects, uint32_t count,
	uint32_t width, uint32_t height)
{
	if (st == NULL || rects == NULL || count == 0 || width == 0 || height == 0)
		return;

	for (uint32_t i = 0; i < count; i++) {
		if (rects[i].left > rects[i].right || rects[i].top > rects[i].bottom)
			continue;
		uint32_t x0 = rects[i].left;
		uint32_t y0 = rects[i].top;
		uint32_t x1 = (uint32_t)rects[i].right + 1U;
		uint32_t y1 = (uint32_t)rects[i].bottom + 1U;
		if (x0 >= width || y0 >= height)
			continue;
		if (x1 > width)
			x1 = width;
		if (y1 > height)
			y1 = height;
		if (!st->has_damage) {
			st->has_damage = true;
			st->min_x = x0;
			st->min_y = y0;
			st->max_x = x1;
			st->max_y = y1;
		} else {
			if (x0 < st->min_x)
				st->min_x = x0;
			if (y0 < st->min_y)
				st->min_y = y0;
			if (x1 > st->max_x)
				st->max_x = x1;
			if (y1 > st->max_y)
				st->max_y = y1;
		}
	}
}

static inline void
venus_damage_set_reporting(struct venus_damage_state* st, bool complete)
{
	if (st == NULL)
		return;
	bool became_complete = complete && !st->reporting_complete;
	st->reporting_complete = complete;
	if (!complete || became_complete)
		st->full_frame = true;
}

static inline bool
venus_damage_consume(struct venus_damage_state* st, uint32_t* dirty_x,
	uint32_t* dirty_y, uint32_t* dirty_w, uint32_t* dirty_h)
{
	if (st == NULL || dirty_x == NULL || dirty_y == NULL
		|| dirty_w == NULL || dirty_h == NULL) {
		return false;
	}

	if (!st->reporting_complete || st->full_frame) {
		*dirty_x = 0;
		*dirty_y = 0;
		*dirty_w = 0;
		*dirty_h = 0;
		st->has_damage = false;
		st->full_frame = !st->reporting_complete;
		return true;
	}

	if (!st->has_damage)
		return false;

	*dirty_x = st->min_x;
	*dirty_y = st->min_y;
	*dirty_w = st->max_x - st->min_x;
	*dirty_h = st->max_y - st->min_y;
	st->has_damage = false;
	return true;
}

static inline bool
venus_damage_consume_for_present(struct venus_damage_state* st,
	bool overlays_dirty, bool has_overlays, uint32_t* dirty_x,
	uint32_t* dirty_y, uint32_t* dirty_w, uint32_t* dirty_h,
	bool* out_overlay_only)
{
	(void)has_overlays;
	if (out_overlay_only != NULL)
		*out_overlay_only = false;
	if (venus_damage_consume(st, dirty_x, dirty_y, dirty_w, dirty_h))
		return true;
	if (overlays_dirty && dirty_x != NULL && dirty_y != NULL
		&& dirty_w != NULL && dirty_h != NULL) {
		/* Zero desktop upload; guestd marks only active overlay rects dirty. */
		*dirty_x = 0;
		*dirty_y = 0;
		*dirty_w = 0;
		*dirty_h = 0;
		if (out_overlay_only != NULL)
			*out_overlay_only = true;
		return true;
	}
	return false;
}

#define VENUS_OWNER_CACHE_SIZE 64U
#define VENUS_LAYER_FLAG_RGBA8888 (1U << 3)

struct venus_owner_cache_entry {
	uint32_t	buffer;
	uint32_t	owner_ch;
	uint64_t	last_used;
};

struct venus_owner_cache {
	struct venus_owner_cache_entry	entries[VENUS_OWNER_CACHE_SIZE];
	uint32_t						next_slot;
	uint64_t						lru_clock;
};

static inline void
venus_owner_cache_init(struct venus_owner_cache* cache)
{
	if (cache == NULL)
		return;
	memset(cache, 0, sizeof(*cache));
}

/*
 * Guarded LRU insert/update (VN-H1):
 * - Refuses to overwrite an existing buffer->owner_ch mapping while the
 *   existing owner_ch is still active in `active_mask`, preventing cross-process
 *   owner_cache poisoning DoS.
 * - Prefers empty slots, then dead-channel slots, then least-recently-used.
 */
static inline bool
venus_owner_cache_put_guarded(struct venus_owner_cache* cache, uint32_t buffer,
	uint32_t owner_ch, uint32_t active_mask)
{
	if (cache == NULL || buffer == 0 || owner_ch == 0
		|| owner_ch > VENUS_DISPLAY_MAX_OWNER_CH) {
		return false;
	}
	for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
		if (cache->entries[i].buffer == buffer) {
			uint32_t prev_ch = cache->entries[i].owner_ch;
			if (prev_ch != owner_ch && prev_ch < 32U
				&& (active_mask & (1U << prev_ch)) != 0U) {
				return false;
			}
			cache->entries[i].owner_ch = owner_ch;
			cache->entries[i].last_used = ++cache->lru_clock;
			return true;
		}
	}

	uint32_t victim = VENUS_OWNER_CACHE_SIZE;
	for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
		if (cache->entries[i].buffer == 0U) {
			victim = i;
			break;
		}
	}
	if (victim == VENUS_OWNER_CACHE_SIZE && active_mask != 0U) {
		/* Prefer evicting an entry belonging to a disconnected channel. */
		uint64_t best_dead_ts = UINT64_MAX;
		for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
			uint32_t ech = cache->entries[i].owner_ch;
			if (ech == 0U || ech >= 32U
				|| (active_mask & (1U << ech)) == 0U) {
				if (cache->entries[i].last_used < best_dead_ts) {
					best_dead_ts = cache->entries[i].last_used;
					victim = i;
				}
			}
		}
	}
	if (victim == VENUS_OWNER_CACHE_SIZE) {
		uint64_t min_ts = UINT64_MAX;
		for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
			if (cache->entries[i].last_used < min_ts) {
				min_ts = cache->entries[i].last_used;
				victim = i;
			}
		}
	}
	if (victim >= VENUS_OWNER_CACHE_SIZE)
		victim = cache->next_slot % VENUS_OWNER_CACHE_SIZE;

	cache->entries[victim].buffer = buffer;
	cache->entries[victim].owner_ch = owner_ch;
	cache->entries[victim].last_used = ++cache->lru_clock;
	cache->next_slot = (victim + 1U) % VENUS_OWNER_CACHE_SIZE;
	return true;
}

static inline void
venus_owner_cache_put(struct venus_owner_cache* cache, uint32_t buffer,
	uint32_t owner_ch)
{
	(void)venus_owner_cache_put_guarded(cache, buffer, owner_ch, 0U);
}

static inline void
venus_owner_cache_touch(struct venus_owner_cache* cache, uint32_t buffer)
{
	if (cache == NULL || buffer == 0)
		return;
	for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
		if (cache->entries[i].buffer == buffer) {
			cache->entries[i].last_used = ++cache->lru_clock;
			return;
		}
	}
}

static inline uint32_t
venus_owner_cache_get(const struct venus_owner_cache* cache, uint32_t buffer)
{
	if (cache == NULL || buffer == 0)
		return 0U;
	for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++) {
		if (cache->entries[i].buffer == buffer)
			return cache->entries[i].owner_ch;
	}
	return 0U;
}

static inline void
venus_present_record(struct venus_present_tracker* tr, uint64_t frame_seq,
	uint64_t vblank_time_ns, int64_t fallback_now_us, uint32_t refresh_mhz)
{
	if (tr == NULL)
		return;
	tr->sequence = frame_seq;
	tr->flip_time_us = (vblank_time_ns > 0)
		? (int64_t)(vblank_time_ns / 1000ULL)
		: fallback_now_us;
	tr->refresh_interval_us = venus_mode_refresh_interval_us(refresh_mhz);
}

/*
 * Compute how many semaphore tokens to release on a vblank so every thread
 * currently blocked on B_ACCELERANT_RETRACE_SEMAPHORE (e.g. app_server
 * compositor + BScreen::WaitForRetrace() clients) wakes on the same vblank.
 */
static inline int32_t
venus_retrace_release_count(int32_t sem_count)
{
	if (sem_count > 0)
		return 0;
	if (sem_count == 0)
		return 1;
	if (sem_count <= -1024)
		return 1024;
	return -sem_count;
}

static inline bool
venus_build_gamma_cmd(uint32_t output_id, const uint16_t* red,
	const uint16_t* green, const uint16_t* blue, uint32_t entries,
	struct venus_cmd_kms_set_color* out_cmd)
{
	if (out_cmd == NULL || output_id >= VENUS_KMS_MAX_OUTPUTS)
		return false;

	memset(out_cmd, 0, sizeof(*out_cmd));
	out_cmd->output_id = output_id;
	out_cmd->flags = VENUS_KMS_COLOR_SET_GAMMA;
	out_cmd->lut_count = VENUS_KMS_GAMMA_LUT_ENTRIES;

	if (entries == 0) {
		for (uint32_t i = 0; i < VENUS_KMS_GAMMA_LUT_ENTRIES; i++) {
			uint16_t v = (uint16_t)(i * 257U);
			out_cmd->lut[i].red = v;
			out_cmd->lut[i].green = v;
			out_cmd->lut[i].blue = v;
		}
		return true;
	}

	if (entries != VENUS_KMS_GAMMA_LUT_ENTRIES
		|| red == NULL || green == NULL || blue == NULL) {
		return false;
	}

	for (uint32_t i = 0; i < VENUS_KMS_GAMMA_LUT_ENTRIES; i++) {
		out_cmd->lut[i].red = red[i];
		out_cmd->lut[i].green = green[i];
		out_cmd->lut[i].blue = blue[i];
	}
	return true;
}

static inline uint64_t
venus_float_to_drm_ctm(float val)
{
	uint64_t sign = 0;
	double mag = (double)val;
	if (mag < 0.0) {
		sign = (1ULL << 63);
		mag = -mag;
	}
	if (mag > 2147483647.0)
		mag = 2147483647.0;
	uint64_t fixed = (uint64_t)(mag * 4294967296.0 + 0.5);
	fixed &= ~(1ULL << 63);
	return sign | fixed;
}

static inline bool
venus_build_ctm_cmd(uint32_t output_id, const float* matrix9,
	struct venus_cmd_kms_set_color* out_cmd)
{
	if (out_cmd == NULL || output_id >= VENUS_KMS_MAX_OUTPUTS)
		return false;

	memset(out_cmd, 0, sizeof(*out_cmd));
	out_cmd->output_id = output_id;
	out_cmd->flags = VENUS_KMS_COLOR_SET_CTM;

	if (matrix9 == NULL) {
		out_cmd->ctm[0] = (1ULL << 32);
		out_cmd->ctm[4] = (1ULL << 32);
		out_cmd->ctm[8] = (1ULL << 32);
		return true;
	}

	for (uint32_t i = 0; i < 9; i++) {
		if (!venus_float_is_finite(matrix9[i]))
			return false;
		out_cmd->ctm[i] = venus_float_to_drm_ctm(matrix9[i]);
	}
	return true;
}

static inline bool
venus_build_hdr_cmd(uint32_t output_id, bool has_metadata,
	uint32_t transfer_function, uint16_t max_luminance,
	uint16_t max_fall, struct venus_cmd_kms_set_color* out_cmd)
{
	if (out_cmd == NULL || output_id >= VENUS_KMS_MAX_OUTPUTS)
		return false;

	memset(out_cmd, 0, sizeof(*out_cmd));
	out_cmd->output_id = output_id;
	out_cmd->flags = VENUS_KMS_COLOR_SET_HDR;

	if (!has_metadata || transfer_function == 0U) {
		out_cmd->hdr.enabled = 0;
		out_cmd->hdr.eotf = VENUS_HDR_EOTF_TRADITIONAL_SDR;
		return true;
	}

	if (transfer_function == 1U) {
		out_cmd->hdr.eotf = VENUS_HDR_EOTF_SMPTE_ST2084;
	} else if (transfer_function == 2U) {
		out_cmd->hdr.eotf = VENUS_HDR_EOTF_BT2100_HLG;
	} else {
		return false;
	}

	out_cmd->hdr.enabled = 1;
	out_cmd->hdr.max_display_mastering_luminance = max_luminance;
	out_cmd->hdr.max_cll = max_luminance;
	out_cmd->hdr.max_fall = max_fall;
	out_cmd->hdr.white_point_x = 15635;
	out_cmd->hdr.white_point_y = 16450;
	return true;
}

#define VENUS_LAYER_FLAG_DEFER_PRESENT			0x20U

static inline bool
venus_layer_extract_defer_present(uint32_t raw_flags, uint32_t* out_wire_flags)
{
	bool defer = (raw_flags & VENUS_LAYER_FLAG_DEFER_PRESENT) != 0U;
	if (out_wire_flags != NULL)
		*out_wire_flags = raw_flags & ~VENUS_LAYER_FLAG_DEFER_PRESENT;
	return defer;
}

static inline bool
venus_map_layers_to_overlays(const struct venus_layer_input* layers,
	uint32_t count, struct venus_kms_overlay_rect* out_overlays,
	uint32_t* out_count)
{
	if (out_overlays == NULL || out_count == NULL)
		return false;
	if (count > VENUS_KMS_MAX_OVERLAYS)
		return false;
	if (count == 0) {
		*out_count = 0;
		return true;
	}
	if (layers == NULL)
		return false;

	for (uint32_t i = 0; i < count; i++) {
		if (layers[i].buffer == 0 || layers[i].buffer > 0xFFFFFFFFULL)
			return false;
		if ((layers[i].flags & ~VENUS_KMS_OVERLAY_VALID_FLAGS) != 0U)
			return false;
		if (layers[i].owner_ch > VENUS_DISPLAY_MAX_OWNER_CH)
			return false;
		if (layers[i].source.left > layers[i].source.right
			|| layers[i].source.top > layers[i].source.bottom
			|| layers[i].destination.left > layers[i].destination.right
			|| layers[i].destination.top > layers[i].destination.bottom) {
			return false;
		}
		struct venus_kms_overlay_rect r;
		memset(&r, 0, sizeof(r));
		r.vk_image_id = (uint32_t)layers[i].buffer;
		r.flags = layers[i].flags;
		if (layers[i].alpha < 255U)
			r.flags |= VENUS_KMS_OVERLAY_ALPHA_BLEND;
		r.dst_x = (int32_t)layers[i].destination.left;
		r.dst_y = (int32_t)layers[i].destination.top;
		r.dst_w = (uint32_t)(layers[i].destination.right
			- layers[i].destination.left) + 1U;
		r.dst_h = (uint32_t)(layers[i].destination.bottom
			- layers[i].destination.top) + 1U;
		r.src_w = (uint32_t)(layers[i].source.right
			- layers[i].source.left) + 1U;
		r.src_h = (uint32_t)(layers[i].source.bottom
			- layers[i].source.top) + 1U;
		r.z_order = layers[i].z_order;
		r.owner_ch = layers[i].owner_ch;
		out_overlays[i] = r;
	}

	/* Insertion sort by z_order ascending (max VENUS_KMS_MAX_OVERLAYS). */
	for (uint32_t i = 1; i < count; i++) {
		struct venus_kms_overlay_rect key = out_overlays[i];
		uint32_t j = i;
		while (j > 0 && out_overlays[j - 1].z_order > key.z_order) {
			out_overlays[j] = out_overlays[j - 1];
			j--;
		}
		out_overlays[j] = key;
	}

	*out_count = count;
	return true;
}

static inline bool
venus_layers_have_underlay(const struct venus_kms_overlay_rect* overlays,
	uint32_t count)
{
	if (overlays == NULL)
		return false;
	for (uint32_t i = 0; i < count && i < VENUS_KMS_MAX_OVERLAYS; i++) {
		if ((overlays[i].flags & VENUS_KMS_OVERLAY_UNDERLAY) != 0U)
			return true;
	}
	return false;
}

static inline bool
venus_capture_params_valid(const void* buffer, uint32_t bytes_per_row,
	uint32_t width, uint32_t height)
{
	if (buffer == NULL || !venus_mode_dims_valid(width, height))
		return false;
	uint64_t min_row = (uint64_t)width * 4ULL;
	if ((uint64_t)bytes_per_row < min_row)
		return false;
	uint64_t total = (uint64_t)bytes_per_row * (uint64_t)height;
	return total > 0ULL && total <= VENUS_DISPLAY_CAPTURE_MAX_BYTES;
}

static inline bool
venus_capture_resolve_source(uint32_t req_size, size_t v1_size, size_t v2_size,
	uint32_t req_width, uint32_t req_height, struct venus_rect16 source,
	uint32_t screen_w, uint32_t screen_h,
	uint32_t* out_x, uint32_t* out_y, uint32_t* out_w, uint32_t* out_h)
{
	if (out_x == NULL || out_y == NULL || out_w == NULL || out_h == NULL)
		return false;
	if (!venus_mode_dims_valid(screen_w, screen_h))
		return false;
	if ((size_t)req_size < v1_size)
		return false;

	if ((size_t)req_size >= v2_size) {
		if (source.left > source.right || source.top > source.bottom)
			return false;
		if ((uint32_t)source.right >= screen_w
			|| (uint32_t)source.bottom >= screen_h) {
			return false;
		}
		uint32_t sw = (uint32_t)(source.right - source.left) + 1U;
		uint32_t sh = (uint32_t)(source.bottom - source.top) + 1U;
		if (req_width != sw || req_height != sh)
			return false;
		*out_x = (uint32_t)source.left;
		*out_y = (uint32_t)source.top;
		*out_w = sw;
		*out_h = sh;
		return true;
	}

	/* Legacy v1 caller (no source field): full-screen readback only. */
	if (req_width != screen_w || req_height != screen_h)
		return false;
	*out_x = 0U;
	*out_y = 0U;
	*out_w = screen_w;
	*out_h = screen_h;
	return true;
}

static inline bool
venus_capture_resolve_layer(uint32_t req_size, size_t v3_size,
	uint64_t layer_buffer, uint32_t layer_flags,
	uint32_t req_width, uint32_t req_height,
	const struct venus_owner_cache* cache,
	uint32_t* out_token, uint32_t* out_owner_ch, uint32_t* out_wire_flags)
{
	if (cache == NULL || out_token == NULL || out_owner_ch == NULL
		|| out_wire_flags == NULL) {
		return false;
	}
	if ((size_t)req_size < v3_size)
		return false;
	if (layer_buffer == 0ULL || layer_buffer > 0xFFFFFFFFULL)
		return false;
	if (req_width == 0U || req_height == 0U
		|| req_width > 4096U || req_height > 4096U) {
		return false;
	}
	uint32_t tok = (uint32_t)layer_buffer;
	uint32_t ch = venus_owner_cache_get(cache, tok);
	if (ch == 0U)
		return false;

	uint32_t wf = VENUS_KMS_CAPTURE_SCANOUT_TOKEN;
	if ((layer_flags & VENUS_LAYER_FLAG_RGBA8888) != 0U)
		wf |= VENUS_KMS_CAPTURE_FORMAT_RGBA8888;
	*out_token = tok;
	*out_owner_ch = ch;
	*out_wire_flags = wf;
	return true;
}

static inline bool
venus_copy_capture_subrect(void* dst, uint32_t dst_stride,
	const void* src, uint32_t src_stride, uint32_t src_w, uint32_t src_h,
	uint32_t x, uint32_t y, uint32_t w, uint32_t h)
{
	if (dst == NULL || src == NULL || dst == src)
		return false;
	if (!venus_mode_dims_valid(src_w, src_h) || !venus_mode_dims_valid(w, h))
		return false;
	if (x >= src_w || y >= src_h || w > src_w - x || h > src_h - y)
		return false;
	uint64_t src_min_stride = (uint64_t)src_w * 4ULL;
	uint64_t dst_min_stride = (uint64_t)w * 4ULL;
	if ((uint64_t)src_stride < src_min_stride
		|| (uint64_t)dst_stride < dst_min_stride) {
		return false;
	}
	uint64_t dst_total = (uint64_t)dst_stride * (uint64_t)h;
	if (dst_total == 0ULL || dst_total > VENUS_DISPLAY_CAPTURE_MAX_BYTES)
		return false;

	uint8_t* dst_bytes = (uint8_t*)dst;
	const uint8_t* src_bytes = (const uint8_t*)src;
	if (x == 0U && w == src_w && dst_stride == src_stride) {
		memcpy(dst_bytes, src_bytes + (size_t)y * (size_t)src_stride,
			(size_t)h * (size_t)src_stride);
		return true;
	}

	size_t row_bytes = (size_t)w * 4U;
	size_t x_off = (size_t)x * 4U;
	for (uint32_t row = 0; row < h; row++) {
		memcpy(dst_bytes + (size_t)row * (size_t)dst_stride,
			src_bytes + (size_t)(y + row) * (size_t)src_stride + x_off,
			row_bytes);
	}
	return true;
}

/* ========================================================================== */
/* Live gpu_microvm reconnect backoff & dirty-rect shadow copy                */
/* ========================================================================== */

#define VENUS_RECONNECT_INITIAL_BACKOFF_US	100000U		/* 100 ms */
#define VENUS_RECONNECT_MAX_BACKOFF_US		500000U		/* 500 ms */
#define VENUS_RECONNECT_POLL_TIMEOUT_US		50000LL		/* 50 ms */

struct venus_reconnect_state {
	uint32_t	consecutive_failures;
	uint32_t	backoff_us;
	int64_t		next_retry_us;
	bool		disconnected;
};

static inline bool
venus_reconnect_should_skip_ipc(const struct venus_reconnect_state* r)
{
	return r != NULL && r->disconnected;
}

static inline int64_t
venus_reconnect_poll_timeout_us(const struct venus_reconnect_state* r,
	bool reporting_complete, uint32_t refresh_mhz)
{
	if (r != NULL && r->disconnected)
		return VENUS_RECONNECT_POLL_TIMEOUT_US;
	return reporting_complete
		? 1000000LL
		: venus_mode_refresh_interval_us(refresh_mhz);
}

static inline void
venus_reconnect_init(struct venus_reconnect_state* r)
{
	if (r == NULL)
		return;
	r->consecutive_failures = 0U;
	r->backoff_us = VENUS_RECONNECT_INITIAL_BACKOFF_US;
	r->next_retry_us = 0;
	r->disconnected = false;
}

static inline bool
venus_reconnect_on_present_result(struct venus_reconnect_state* r,
	int rc, int64_t now_us)
{
	if (r == NULL)
		return false;
	if (rc == 0) {
		r->consecutive_failures = 0U;
		r->backoff_us = VENUS_RECONNECT_INITIAL_BACKOFF_US;
		r->next_retry_us = 0;
		r->disconnected = false;
		return false;
	}
	r->consecutive_failures++;
	r->disconnected = true;
	return now_us >= r->next_retry_us;
}

static inline void
venus_reconnect_on_attempt_result(struct venus_reconnect_state* r,
	bool ok, int64_t now_us)
{
	if (r == NULL)
		return;
	if (ok) {
		venus_reconnect_init(r);
		return;
	}
	uint32_t delay = (r->backoff_us >= VENUS_RECONNECT_INITIAL_BACKOFF_US)
		? r->backoff_us : VENUS_RECONNECT_INITIAL_BACKOFF_US;
	r->next_retry_us = now_us + (int64_t)delay;
	uint32_t doubled = delay * 2U;
	r->backoff_us = (doubled > VENUS_RECONNECT_MAX_BACKOFF_US || doubled < delay)
		? VENUS_RECONNECT_MAX_BACKOFF_US : doubled;
}

static inline bool
venus_copy_fb_dirty_rect(void* dst, const void* src,
	uint32_t width, uint32_t height, uint32_t stride,
	uint32_t dx, uint32_t dy, uint32_t dw, uint32_t dh)
{
	if (dst == NULL || src == NULL || dst == src
		|| !venus_mode_dims_valid(width, height)) {
		return false;
	}
	uint64_t min_stride = (uint64_t)width * 4ULL;
	if ((uint64_t)stride < min_stride)
		return false;

	if (dw == 0U || dh == 0U) {
		dx = 0U;
		dy = 0U;
		dw = width;
		dh = height;
	} else {
		if (dx >= width || dy >= height)
			return false;
		if (dw > width - dx)
			dw = width - dx;
		if (dh > height - dy)
			dh = height - dy;
	}

	uint8_t* dst_bytes = (uint8_t*)dst;
	const uint8_t* src_bytes = (const uint8_t*)src;
	if (dx == 0U && dw == width) {
		size_t off = (size_t)dy * (size_t)stride;
		size_t total = (size_t)dh * (size_t)stride;
		memcpy(dst_bytes + off, src_bytes + off, total);
		return true;
	}
	size_t row_bytes = (size_t)dw * 4U;
	size_t x_off = (size_t)dx * 4U;
	for (uint32_t y = dy; y < dy + dh; y++) {
		size_t row_off = (size_t)y * (size_t)stride + x_off;
		memcpy(dst_bytes + row_off, src_bytes + row_off, row_bytes);
	}
	return true;
}

/* Boot-wait state machine for venus_display.accelerant init_accelerant().
 * Fixes two cold-boot races against venus-microvm-launch:
 *   1. app_server can probe venus_display.accelerant slightly before
 *      venus-microvm-launch finishes --check-boot and creates
 *      /var/run/venus/renku-venus.booting. When a Venus guest package is
 *      installed (/boot/system/data/venus exists), grant a 2.5s grace window
 *      while re-checking the boot marker on every 100ms tick.
 *   2. Once the boot marker is observed, wait up to 20s (enough for NVIDIA
 *      GSP firmware + initramfs + NVK on cold boot), but fail fast if the
 *      boot marker disappears while connect still fails (e.g. no GPU found). */
#define VENUS_BOOT_WAIT_POLL_US			100000LL
#define VENUS_BOOT_WAIT_NO_PKG_TICKS	2U
#define VENUS_BOOT_WAIT_GRACE_TICKS		25U
#define VENUS_BOOT_WAIT_MAX_TICKS		200U
#define VENUS_BOOT_WAIT_NO_PKG_US		((int64_t)VENUS_BOOT_WAIT_NO_PKG_TICKS * VENUS_BOOT_WAIT_POLL_US)
#define VENUS_BOOT_WAIT_GRACE_US		((int64_t)VENUS_BOOT_WAIT_GRACE_TICKS * VENUS_BOOT_WAIT_POLL_US)
#define VENUS_BOOT_WAIT_MAX_US			((int64_t)VENUS_BOOT_WAIT_MAX_TICKS * VENUS_BOOT_WAIT_POLL_US)

struct venus_boot_wait_state {
	bool		guest_pkg_present;
	bool		saw_boot_marker;
	uint32_t	ticks;
	uint32_t	post_marker_fail_ticks;
	int64_t		start_us;
};

static inline void
venus_boot_wait_init_at(struct venus_boot_wait_state* st,
	bool guest_pkg_present, int64_t start_us)
{
	if (st == NULL)
		return;
	st->guest_pkg_present = guest_pkg_present;
	st->saw_boot_marker = false;
	st->ticks = 0;
	st->post_marker_fail_ticks = 0;
	st->start_us = start_us;
}

static inline void
venus_boot_wait_init(struct venus_boot_wait_state* st, bool guest_pkg_present)
{
	venus_boot_wait_init_at(st, guest_pkg_present, 0LL);
}

static inline bool
venus_boot_wait_should_retry_at(struct venus_boot_wait_state* st,
	bool boot_marker_present, int64_t now_us)
{
	if (st == NULL)
		return false;
	int64_t elapsed_us = (now_us >= st->start_us)
		? (now_us - st->start_us) : 0LL;
	st->ticks++;
	if (boot_marker_present) {
		st->saw_boot_marker = true;
		st->post_marker_fail_ticks = 0;
		return st->ticks < VENUS_BOOT_WAIT_MAX_TICKS
			&& elapsed_us < VENUS_BOOT_WAIT_MAX_US;
	}
	if (st->saw_boot_marker) {
		/* Boot marker disappeared: allow 2 final retries in case the socket
		 * just bound, then fail fast instead of stalling for 20s. */
		st->post_marker_fail_ticks++;
		return st->post_marker_fail_ticks < 2U
			&& st->ticks < VENUS_BOOT_WAIT_MAX_TICKS
			&& elapsed_us < VENUS_BOOT_WAIT_MAX_US;
	}
	if (st->guest_pkg_present) {
		return st->ticks < VENUS_BOOT_WAIT_GRACE_TICKS
			&& elapsed_us < VENUS_BOOT_WAIT_GRACE_US;
	}
	return st->ticks < VENUS_BOOT_WAIT_NO_PKG_TICKS
		&& elapsed_us < VENUS_BOOT_WAIT_NO_PKG_US;
}

static inline bool
venus_boot_wait_should_retry(struct venus_boot_wait_state* st,
	bool boot_marker_present)
{
	if (st == NULL)
		return false;
	int64_t synth_us = st->start_us
		+ (int64_t)st->ticks * VENUS_BOOT_WAIT_POLL_US;
	return venus_boot_wait_should_retry_at(st, boot_marker_present, synth_us);
}

/* Maximum BAR2 desktop SHM allocation (supports 2-page flipping up to 4K). */
#define VENUS_DESKTOP_MAX_BLOB_BYTES	(128ULL << 20)

/*
 * Computes whether a desktop mode request should allocate 1 or 2 front-buffer
 * pages (for tear-free app_server double-page flipping via B_MOVE_DISPLAY).
 * Returns 0 on invalid dimensions or overflow.
 */
static inline uint32_t
venus_calc_desktop_page_count(uint32_t display_h, uint32_t requested_virtual_h,
	uint32_t stride, uint64_t max_blob_bytes)
{
	if (display_h == 0 || stride == 0 || max_blob_bytes == 0)
		return 0U;
	uint64_t one_page = (uint64_t)stride * (uint64_t)display_h;
	if (one_page == 0 || one_page > max_blob_bytes)
		return 0U;
	if (requested_virtual_h >= (uint64_t)display_h * 2ULL
		&& (uint64_t)display_h * 2ULL <= 0xFFFFULL
		&& one_page <= max_blob_bytes / 2ULL) {
		return 2U;
	}
	return 1U;
}

/*
 * Validates B_MOVE_DISPLAY coordinates against the configured page count and
 * resolves the active display page index (0 or 1).
 */
static inline bool
venus_resolve_display_page(uint16_t h_start, uint16_t v_start,
	uint32_t display_h, uint32_t page_count, uint32_t* out_page)
{
	if (out_page == NULL || display_h == 0 || page_count == 0 || h_start != 0)
		return false;
	if (v_start == 0) {
		*out_page = 0U;
		return true;
	}
	if (page_count >= 2U && (uint32_t)v_start == display_h) {
		*out_page = 1U;
		return true;
	}
	return false;
}

static inline uint64_t
venus_page_shm_offset(uint64_t base_offset, uint32_t stride, uint32_t display_h,
	uint32_t page_index)
{
	return base_offset
		+ (uint64_t)page_index * (uint64_t)stride * (uint64_t)display_h;
}

/*
 * Computes VENUS_KMS_PRESENT_{DESKTOP_UNDERLAY,OVERLAY_ONLY} wire flags for a
 * live overlay snapshot taken inside present_once() after acquiring ipc_lock.
 * Never emits OVERLAY_ONLY when overlay_count dropped to 0 while waiting.
 */
static inline uint32_t
venus_present_overlay_flags(const struct venus_kms_overlay_rect* overlays,
	uint32_t overlay_count, bool requested_overlay_only,
	bool* out_effective_overlay_only)
{
	uint32_t flags = 0U;
	bool eff_overlay_only = false;
	if (overlays != NULL && overlay_count > 0U) {
		if (venus_layers_have_underlay(overlays, overlay_count))
			flags |= VENUS_KMS_PRESENT_DESKTOP_UNDERLAY;
		if (requested_overlay_only) {
			flags |= VENUS_KMS_PRESENT_OVERLAY_ONLY;
			eff_overlay_only = true;
		}
	}
	if (out_effective_overlay_only != NULL)
		*out_effective_overlay_only = eff_overlay_only;
	return flags;
}

#ifdef __cplusplus
}
#endif

#endif	/* VENUS_DISPLAY_LOGIC_H */
