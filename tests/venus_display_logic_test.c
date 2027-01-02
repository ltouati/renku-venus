/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Host TDD unit test for venus_display_logic.h.
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "venus_display_logic.h"
#include <graphics/venus/venus_underlay_util.h>


static int s_checks = 0;
static int s_failures = 0;

#define CHECK(cond) do { \
	s_checks++; \
	if (!(cond)) { \
		fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
		s_failures++; \
	} \
} while (0)


static void
test_brightness_and_refresh(void)
{
	CHECK(venus_brightness_to_milli(-0.5f) == 1U);
	CHECK(venus_brightness_to_milli(0.0f) == 1U);
	CHECK(venus_brightness_to_milli(0.5f) == 501U);
	CHECK(venus_brightness_to_milli(1.0f) == 1001U);
	CHECK(venus_brightness_to_milli(2.0f) == 1001U);
	CHECK(venus_brightness_to_milli(NAN) == 1001U);

	CHECK(venus_mode_refresh_interval_us(0) == 16667LL);
	CHECK(venus_mode_refresh_interval_us(60000) == 16666LL);
	CHECK(venus_mode_refresh_interval_us(120000) == 8333LL);
	CHECK(venus_mode_refresh_interval_us(50000) == 20000LL);
}


static void
test_damage_coalescing_and_reporting(void)
{
	struct venus_damage_state st;
	uint32_t dx = 99, dy = 99, dw = 99, dh = 99;

	venus_damage_init(&st);
	/* Incomplete reporting by default -> always present full frame */
	CHECK(venus_damage_consume(&st, &dx, &dy, &dw, &dh));
	CHECK(dx == 0 && dy == 0 && dw == 0 && dh == 0);

	/* Transition false -> true schedules one final full-frame present */
	venus_damage_set_reporting(&st, true);
	CHECK(venus_damage_consume(&st, &dx, &dy, &dw, &dh));
	CHECK(dx == 0 && dy == 0 && dw == 0 && dh == 0);

	/* Idle while complete -> skip */
	CHECK(!venus_damage_consume(&st, &dx, &dy, &dw, &dh));

	/* Coalesce two inclusive rects [10..29]x[20..49] and [100..119]x[10..39] */
	struct venus_rect16 rects[2] = {
		{ 10, 20, 29, 49 },
		{ 100, 10, 119, 39 },
	};
	venus_damage_add_rects(&st, rects, 2, 1920, 1080);
	CHECK(venus_damage_consume(&st, &dx, &dy, &dw, &dh));
	CHECK(dx == 10 && dy == 10 && dw == 110 && dh == 40);

	/* Consumed -> idle again */
	CHECK(!venus_damage_consume(&st, &dx, &dy, &dw, &dh));

	/* Clamping to screen bounds and rejecting inverted rects */
	struct venus_rect16 bad_and_edge[2] = {
		{ 50, 50, 10, 10 },        /* inverted -> ignored */
		{ 1900, 1070, 2500, 2000 },/* clamped to [1900..1919]x[1070..1079] */
	};
	venus_damage_add_rects(&st, bad_and_edge, 2, 1920, 1080);
	CHECK(venus_damage_consume(&st, &dx, &dy, &dw, &dh));
	CHECK(dx == 1900 && dy == 1070 && dw == 20 && dh == 10);

	/* Returning to incomplete reporting resumes full-frame presents */
	venus_damage_set_reporting(&st, false);
	CHECK(venus_damage_consume(&st, &dx, &dy, &dw, &dh));
	CHECK(dx == 0 && dy == 0 && dw == 0 && dh == 0);
}


static void
test_present_tracker(void)
{
	struct venus_present_tracker tr;
	memset(&tr, 0, sizeof(tr));

	venus_present_record(&tr, 42, 123456000ULL, 999999LL, 60000);
	CHECK(tr.sequence == 42);
	CHECK(tr.flip_time_us == 123456LL);
	CHECK(tr.refresh_interval_us == 16666LL);

	/* When guest reports vblank_time_ns == 0, fall back to host clock */
	venus_present_record(&tr, 43, 0, 200000LL, 120000);
	CHECK(tr.sequence == 43);
	CHECK(tr.flip_time_us == 200000LL);
	CHECK(tr.refresh_interval_us == 8333LL);
}


static void
test_color_wire_packing(void)
{
	struct venus_cmd_kms_set_color cmd;

	/* Gamma identity reset (entries == 0) */
	CHECK(venus_build_gamma_cmd(1, NULL, NULL, NULL, 0, &cmd));
	CHECK(cmd.output_id == 1);
	CHECK(cmd.flags == VENUS_KMS_COLOR_SET_GAMMA);
	CHECK(cmd.lut_count == VENUS_KMS_GAMMA_LUT_ENTRIES);
	CHECK(cmd.lut[0].red == 0 && cmd.lut[0].green == 0 && cmd.lut[0].blue == 0);
	CHECK(cmd.lut[255].red == 65535 && cmd.lut[255].green == 65535
		&& cmd.lut[255].blue == 65535);

	/* Custom 256-entry LUT */
	uint16_t r[256], g[256], b[256];
	for (uint32_t i = 0; i < 256; i++) {
		r[i] = (uint16_t)(i * 257U);
		g[i] = (uint16_t)(i * 200U);
		b[i] = (uint16_t)(i * 100U);
	}
	CHECK(venus_build_gamma_cmd(0, r, g, b, 256, &cmd));
	CHECK(cmd.lut[100].red == 25700 && cmd.lut[100].green == 20000
		&& cmd.lut[100].blue == 10000);
	CHECK(!venus_build_gamma_cmd(0, r, g, b, 128, &cmd));
	CHECK(!venus_build_gamma_cmd(0, NULL, g, b, 256, &cmd));

	/* CTM identity (NULL) and custom matrix with negative value (S31.32 sign bit) */
	CHECK(venus_build_ctm_cmd(0, NULL, &cmd));
	CHECK(cmd.flags == VENUS_KMS_COLOR_SET_CTM);
	CHECK(cmd.ctm[0] == (1ULL << 32) && cmd.ctm[4] == (1ULL << 32)
		&& cmd.ctm[8] == (1ULL << 32) && cmd.ctm[1] == 0ULL);

	float mat[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 0.5f, 0.0f, 0.0f, 0.0f, -0.5f };
	CHECK(venus_build_ctm_cmd(0, mat, &cmd));
	CHECK(cmd.ctm[4] == (1ULL << 31));
	CHECK(cmd.ctm[8] == ((1ULL << 63) | (1ULL << 31)));

	mat[2] = NAN;
	CHECK(!venus_build_ctm_cmd(0, mat, &cmd));

	/* HDR metadata: NULL/SDR, PQ, HLG, invalid */
	CHECK(venus_build_hdr_cmd(0, false, 0, 0, 0, &cmd));
	CHECK(cmd.flags == VENUS_KMS_COLOR_SET_HDR && cmd.hdr.enabled == 0
		&& cmd.hdr.eotf == VENUS_HDR_EOTF_TRADITIONAL_SDR);

	CHECK(venus_build_hdr_cmd(0, true, 1, 1000, 400, &cmd));
	CHECK(cmd.hdr.enabled == 1 && cmd.hdr.eotf == VENUS_HDR_EOTF_SMPTE_ST2084
		&& cmd.hdr.max_cll == 1000 && cmd.hdr.max_fall == 400);

	CHECK(venus_build_hdr_cmd(0, true, 2, 1000, 300, &cmd));
	CHECK(cmd.hdr.enabled == 1 && cmd.hdr.eotf == VENUS_HDR_EOTF_BT2100_HLG);

	CHECK(!venus_build_hdr_cmd(0, true, 99, 1000, 300, &cmd));
}


static void
test_layer_mapping_and_zorder(void)
{
	struct venus_kms_overlay_rect ov[VENUS_KMS_MAX_OVERLAYS];
	uint32_t out_count = 99;

	/* Count 0 clears overlays */
	CHECK(venus_map_layers_to_overlays(NULL, 0, ov, &out_count));
	CHECK(out_count == 0);

	/* Two layers out of z-order -> sorted ascending by z_order */
	struct venus_layer_input in[2];
	memset(in, 0, sizeof(in));
	in[0].buffer = 77;
	in[0].source = (struct venus_rect16){ 0, 0, 639, 479 };
	in[0].destination = (struct venus_rect16){ 10, 20, 649, 499 };
	in[0].z_order = 5;
	in[0].alpha = 200;
	in[0].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
	in[0].owner_ch = 2;

	in[1].buffer = 88;
	in[1].source = (struct venus_rect16){ 0, 0, 1279, 719 };
	in[1].destination = (struct venus_rect16){ 0, 0, 1279, 719 };
	in[1].z_order = 1;
	in[1].alpha = 255;
	in[1].flags = VENUS_KMS_OVERLAY_SRC_VRAM_VK;
	in[1].owner_ch = 3;

	CHECK(venus_map_layers_to_overlays(in, 2, ov, &out_count));
	CHECK(out_count == 2);
	CHECK(ov[0].vk_image_id == 88 && ov[0].z_order == 1 && ov[0].owner_ch == 3);
	CHECK(ov[0].dst_w == 1280 && ov[0].dst_h == 720
		&& (ov[0].flags & VENUS_KMS_OVERLAY_ALPHA_BLEND) == 0);
	CHECK(ov[1].vk_image_id == 77 && ov[1].z_order == 5 && ov[1].owner_ch == 2);
	CHECK(ov[1].dst_x == 10 && ov[1].dst_y == 20
		&& ov[1].dst_w == 640 && ov[1].dst_h == 480
		&& (ov[1].flags & VENUS_KMS_OVERLAY_ALPHA_BLEND) != 0);

	/* Reject overflow count, zero/high-32-bit buffer handle, unknown flags, bad owner_ch */
	CHECK(!venus_map_layers_to_overlays(in, VENUS_KMS_MAX_OVERLAYS + 1, ov, &out_count));
	in[0].buffer = 0;
	CHECK(!venus_map_layers_to_overlays(in, 1, ov, &out_count));
	in[0].buffer = 77;
	in[0].flags = 0x80000000U;
	CHECK(!venus_map_layers_to_overlays(in, 1, ov, &out_count));
	in[0].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
	in[0].owner_ch = 16U;
	CHECK(!venus_map_layers_to_overlays(in, 1, ov, &out_count));
	/* Underlay flag & 32-layer capacity */
	CHECK(VENUS_KMS_MAX_OVERLAYS == 32U);
	struct venus_layer_input many[32];
	struct venus_kms_overlay_rect many_ov[32];
	uint32_t many_count = 0;
	for (uint32_t i = 0; i < 32; i++) {
		memset(&many[i], 0, sizeof(many[i]));
		many[i].buffer = 100U + i;
		many[i].source = (struct venus_rect16){ 0, 0, 63, 63 };
		many[i].destination = (struct venus_rect16){ 0, 0, 63, 63 };
		many[i].z_order = 31U - i;
		many[i].alpha = 255;
		many[i].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN
			| VENUS_KMS_OVERLAY_UNDERLAY;
		many[i].owner_ch = 1;
	}
	CHECK(venus_map_layers_to_overlays(many, 32, many_ov, &many_count));
	CHECK(many_count == 32U);
	CHECK(many_ov[0].z_order == 0U && many_ov[31].z_order == 31U);
	CHECK((many_ov[0].flags & VENUS_KMS_OVERLAY_UNDERLAY) != 0U);
	CHECK(venus_layers_have_underlay(many_ov, many_count));
	CHECK(!venus_layers_have_underlay(ov, 2));

	/* On-demand screen capture parameter validation */
	uint32_t dummy_buf[4];
	CHECK(venus_capture_params_valid(dummy_buf, 1920 * 4, 1920, 1080));
	CHECK(!venus_capture_params_valid(NULL, 1920 * 4, 1920, 1080));
	CHECK(!venus_capture_params_valid(dummy_buf, 1920 * 4 - 4, 1920, 1080));
	CHECK(!venus_capture_params_valid(dummy_buf, 1920 * 4, 0, 1080));
	CHECK(!venus_capture_params_valid(dummy_buf, 7681 * 4, 7681, 1080));
	CHECK(!venus_capture_params_valid(dummy_buf, 0xFFFFFFFFU, 1920, 1080));

	/* Deferred layer present strips host-only flag before KMS wire mapping */
	uint32_t wire_flags = 0;
	CHECK(venus_layer_extract_defer_present(
		VENUS_KMS_OVERLAY_UNDERLAY | VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN
			| VENUS_LAYER_FLAG_DEFER_PRESENT,
		&wire_flags));
	CHECK(wire_flags == (VENUS_KMS_OVERLAY_UNDERLAY
		| VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN));
	CHECK(!venus_layer_extract_defer_present(
		VENUS_KMS_OVERLAY_UNDERLAY | VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN,
		&wire_flags));
	CHECK(wire_flags == (VENUS_KMS_OVERLAY_UNDERLAY
		| VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN));
}


static void
test_security_and_bounds_validators(void)
{
	/* Mode dimensions & clamped mode count (untrusted guest hardening) */
	CHECK(venus_mode_dims_valid(1920, 1080));
	CHECK(venus_mode_dims_valid(7680, 4320));
	CHECK(!venus_mode_dims_valid(0, 1080));
	CHECK(!venus_mode_dims_valid(1920, 0));
	CHECK(!venus_mode_dims_valid(7681, 4320));
	CHECK(!venus_mode_dims_valid(65500, 1080));

	CHECK(venus_output_mode_count(0, 1920, 1080) == 1U);
	CHECK(venus_output_mode_count(0, 0, 0) == 0U);
	CHECK(venus_output_mode_count(0, 65500, 1080) == 0U);
	CHECK(venus_output_mode_count(5, 1920, 1080) == 5U);
	CHECK(venus_output_mode_count(100000, 1920, 1080) == VENUS_KMS_MAX_MODES);

	/* Clone device path allowlist (prevents /dev/.. path traversal) */
	CHECK(venus_clone_device_path_valid("graphics/venus_display", 1024));
	CHECK(!venus_clone_device_path_valid(NULL, 1024));
	CHECK(!venus_clone_device_path_valid("", 1024));
	CHECK(!venus_clone_device_path_valid("../etc/passwd", 1024));
	CHECK(!venus_clone_device_path_valid("graphics/venus_display/../nvmm", 1024));
	CHECK(!venus_clone_device_path_valid("misc/nvmm", 1024));
	CHECK(!venus_clone_device_path_valid("graphics/venus_display", 8));

	/* DPMS mode allowlist */
	CHECK(venus_dpms_mode_valid(VENUS_KMS_DPMS_ON));
	CHECK(venus_dpms_mode_valid(VENUS_KMS_DPMS_STAND_BY));
	CHECK(venus_dpms_mode_valid(VENUS_KMS_DPMS_SUSPEND));
	CHECK(venus_dpms_mode_valid(VENUS_KMS_DPMS_OFF));
	CHECK(!venus_dpms_mode_valid(0U));
	CHECK(!venus_dpms_mode_valid(VENUS_KMS_DPMS_ON | VENUS_KMS_DPMS_OFF));
	CHECK(!venus_dpms_mode_valid(0xdeadbeefU));

	/* Brightness sanitization rejects NaN/Inf and clamps finite values */
	float clamped = -1.0f;
	CHECK(!venus_brightness_sanitize(NAN, &clamped));
	CHECK(!venus_brightness_sanitize(INFINITY, &clamped));
	CHECK(!venus_brightness_sanitize(-INFINITY, &clamped));
	CHECK(venus_brightness_sanitize(-0.5f, &clamped) && clamped == 0.0f);
	CHECK(venus_brightness_sanitize(0.42f, &clamped)
		&& fabsf(clamped - 0.42f) < 1e-6f);
	CHECK(venus_brightness_sanitize(2.5f, &clamped) && clamped == 1.0f);

	/* Cursor parameter validation (dims, hotspot, stride) */
	CHECK(venus_cursor_params_valid(32, 32, 0, 0, 128, true));
	CHECK(venus_cursor_params_valid(64, 64, 63, 63, 256, true));
	CHECK(venus_cursor_params_valid(16, 16, 15, 15, 0, false));
	CHECK(!venus_cursor_params_valid(0, 32, 0, 0, 128, true));
	CHECK(!venus_cursor_params_valid(65, 32, 0, 0, 260, true));
	CHECK(!venus_cursor_params_valid(32, 32, 32, 0, 128, true));
	CHECK(!venus_cursor_params_valid(32, 32, 0, 32, 128, true));
	CHECK(!venus_cursor_params_valid(32, 32, 0, 0, 124, true));
}


static void
test_async_overlay_present_and_owner_cache(void)
{
	/* Overlay-only commit consumes minimal 1x1 rect instead of full-frame */
	struct venus_damage_state dmg;
	venus_damage_init(&dmg);
	venus_damage_set_reporting(&dmg, true);

	uint32_t dx = 99, dy = 99, dw = 99, dh = 99;
	bool overlay_only = true;
	/* First consume clears initial full_frame */
	CHECK(venus_damage_consume_for_present(&dmg, false, false,
		&dx, &dy, &dw, &dh, &overlay_only));
	CHECK(dw == 0 && dh == 0 && !overlay_only);

	/* Idle with no 2D damage and no active overlays -> skip present */
	CHECK(!venus_damage_consume_for_present(&dmg, false, false,
		&dx, &dy, &dw, &dh, &overlay_only));

	/* Overlay updated with zero 2D damage -> overlay_only=true, no (0,0,1,1) pollution */
	CHECK(venus_damage_consume_for_present(&dmg, true, true,
		&dx, &dy, &dw, &dh, &overlay_only));
	CHECK(overlay_only && dx == 0 && dy == 0 && dw == 0 && dh == 0);

	/* Paused/idle overlay with overlays_dirty=false and zero 2D damage -> zero-wake skip */
	CHECK(!venus_damage_consume_for_present(&dmg, false, true,
		&dx, &dy, &dw, &dh, &overlay_only));
	CHECK(!overlay_only);

	/* When 2D damage IS present alongside overlays -> exact 2D dirty rect, overlay_only=false */
	struct venus_rect16 r = { 10, 20, 49, 79 };
	venus_damage_add_rects(&dmg, &r, 1, 2880, 1800);
	CHECK(venus_damage_consume_for_present(&dmg, true, true,
		&dx, &dy, &dw, &dh, &overlay_only));
	CHECK(!overlay_only && dx == 10 && dy == 20 && dw == 40 && dh == 60);

	/* Validated buffer -> owner_ch cache (SEC-50 isolation) */
	struct venus_owner_cache cache;
	venus_owner_cache_init(&cache);
	CHECK(venus_owner_cache_get(&cache, 0x1001U) == 0U);
	venus_owner_cache_put(&cache, 0x1001U, 3U);
	venus_owner_cache_put(&cache, 0x2002U, 7U);
	CHECK(venus_owner_cache_get(&cache, 0x1001U) == 3U);
	CHECK(venus_owner_cache_get(&cache, 0x2002U) == 7U);
	/* Updating existing buffer replaces its channel cleanly */
	venus_owner_cache_put(&cache, 0x1001U, 5U);
	CHECK(venus_owner_cache_get(&cache, 0x1001U) == 5U);
	/* Zero buffer or invalid channel ignored */
	venus_owner_cache_put(&cache, 0U, 2U);
	CHECK(venus_owner_cache_get(&cache, 0U) == 0U);
	venus_owner_cache_put(&cache, 0x3003U, VENUS_DISPLAY_MAX_OWNER_CH + 1U);
	CHECK(venus_owner_cache_get(&cache, 0x3003U) == 0U);
	/* Ring wrap beyond capacity evicts oldest without crashing */
	for (uint32_t i = 1; i <= VENUS_OWNER_CACHE_SIZE + 8U; i++)
		venus_owner_cache_put(&cache, 0x9000U + i, (i % 15U) + 1U);
	CHECK(venus_owner_cache_get(&cache, 0x9000U + VENUS_OWNER_CACHE_SIZE + 8U)
		== ((VENUS_OWNER_CACHE_SIZE + 8U) % 15U) + 1U);
	CHECK(venus_owner_cache_get(&cache, 0x9001U) == 0U);

	/* VN-H1: live-owner poisoning resistance & LRU retention */
	venus_owner_cache_init(&cache);
	uint32_t live_mask = (1U << 3) | (1U << 7);
	CHECK(venus_owner_cache_put_guarded(&cache, 0xCAFE0001U, 3U, live_mask));
	/* Attacker on live ch 7 cannot overwrite ch 3's live token */
	CHECK(!venus_owner_cache_put_guarded(&cache, 0xCAFE0001U, 7U, live_mask));
	CHECK(venus_owner_cache_get(&cache, 0xCAFE0001U) == 3U);
	/* Once ch 3 dies (cleared from active_mask), ch 7 can reclaim the token */
	CHECK(venus_owner_cache_put_guarded(&cache, 0xCAFE0001U, 7U, (1U << 7)));
	CHECK(venus_owner_cache_get(&cache, 0xCAFE0001U) == 7U);

	/* LRU: touching oldest active entry protects it when cache is full */
	venus_owner_cache_init(&cache);
	uint32_t all_live = 0xFFFFFFFEU;
	for (uint32_t i = 0; i < VENUS_OWNER_CACHE_SIZE; i++)
		CHECK(venus_owner_cache_put_guarded(&cache, 0xB000U + i, (i % 15U) + 1U, all_live));
	venus_owner_cache_touch(&cache, 0xB000U);
	CHECK(venus_owner_cache_put_guarded(&cache, 0xBFFFU, 2U, all_live));
	CHECK(venus_owner_cache_get(&cache, 0xB000U) == 1U);
	CHECK(venus_owner_cache_get(&cache, 0xB001U) == 0U);
}


static void
test_underlay_ssbo_cache_and_alpha_scan(void)
{
	/* Axis-aligned rect intersection (including 0-size and edge-touching) */
	CHECK(venus_rects_intersect(10, 10, 20, 20, 15, 15, 10, 10));
	CHECK(!venus_rects_intersect(0, 0, 1, 1, 16, 16, 64, 64));
	CHECK(!venus_rects_intersect(0, 0, 16, 16, 16, 0, 16, 16));
	CHECK(!venus_rects_intersect(10, 10, 0, 10, 10, 10, 10, 10));
	CHECK(venus_rects_intersect(0, 0, 17, 17, 16, 16, 64, 64));

	/* Cache hit/miss decision (including overlay_only fast hit even at (0,0)) */
	CHECK(venus_underlay_cache_hit(true, 0, 0, 100, 100, 640, 480,
		100, 100, 640, 480, false, false, 0, 0, 1, 1));
	CHECK(venus_underlay_cache_hit(true, 0, 0, 0, 0, 2880, 1800,
		0, 0, 2880, 1800, false, true, 0, 0, 0, 0));
	CHECK(!venus_underlay_cache_hit(false, 0, 0, 100, 100, 640, 480,
		100, 100, 640, 480, false, false, 0, 0, 1, 1));
	CHECK(!venus_underlay_cache_hit(true, 0, 1, 100, 100, 640, 480,
		100, 100, 640, 480, false, false, 0, 0, 1, 1));
	CHECK(!venus_underlay_cache_hit(true, 0, 0, 100, 100, 640, 480,
		104, 100, 640, 480, false, false, 0, 0, 1, 1));
	CHECK(!venus_underlay_cache_hit(true, 0, 0, 100, 100, 640, 480,
		100, 100, 640, 480, true, false, 0, 0, 1, 1));
	CHECK(!venus_underlay_cache_hit(true, 0, 0, 100, 100, 640, 480,
		100, 100, 640, 480, false, false, 90, 90, 20, 20));

	/* Single-pass copy + nonzero-alpha detection */
	uint32_t desktop[8 * 8];
	uint32_t ssbo[4 * 4];
	memset(desktop, 0, sizeof(desktop));
	/* Put opaque red outside [2..6)x[2..6), leave [2..6)x[2..6) punched 0 */
	for (uint32_t y = 0; y < 8; y++) {
		for (uint32_t x = 0; x < 8; x++) {
			if (x < 2 || x >= 6 || y < 2 || y >= 6)
				desktop[y * 8 + x] = 0xFFFF0000U;
		}
	}
	bool has_alpha = venus_underlay_copy_scan_alpha((const uint8_t*)desktop,
		8U * 4U, 2, 2, 4, 4, (uint8_t*)ssbo);
	CHECK(!has_alpha);
	CHECK(ssbo[0] == 0U && ssbo[15] == 0U);

	/* Drop a single faint shadow pixel (alpha=1) inside underlay rect */
	desktop[4 * 8 + 3] = 0x01000000U;
	has_alpha = venus_underlay_copy_scan_alpha((const uint8_t*)desktop,
		8U * 4U, 2, 2, 4, 4, (uint8_t*)ssbo);
	CHECK(has_alpha);
	CHECK(ssbo[2 * 4 + 1] == 0x01000000U);

	/* Fused SSE2 copy+alpha-OR across odd/unaligned widths and tail lanes */
	static const uint32_t widths[] = { 1, 2, 3, 4, 5, 7, 8, 13, 16, 17 };
	uint32_t wide_src[2 * 24];
	uint32_t wide_dst[2 * 24 + 2];
	const uint32_t kGuard = 0xDEADBEEFU;
	for (size_t wi = 0; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
		uint32_t w = widths[wi];
		for (uint32_t ux = 0; ux < 4; ux++) {
			for (uint32_t i = 0; i < 48; i++)
				wide_src[i] = 0x00123400U | i; /* alpha=0, non-zero RGB */
			for (uint32_t i = 0; i < 50; i++)
				wide_dst[i] = kGuard;

			/* All alpha=0 -> false, exact pixel copy, sentinels untouched */
			bool a = venus_underlay_copy_scan_alpha((const uint8_t*)wide_src,
				24U * 4U, ux, 0, w, 2, (uint8_t*)(wide_dst + 1));
			CHECK(!a);
			CHECK(wide_dst[0] == kGuard);
			CHECK(wide_dst[1 + w * 2U] == kGuard);
			CHECK(wide_dst[1] == wide_src[ux]);
			CHECK(wide_dst[1 + w * 2U - 1U] == wide_src[24U + ux + w - 1U]);

			/* Single non-zero alpha in the very last (tail) pixel -> true */
			wide_src[24U + ux + w - 1U] |= 0x01000000U;
			a = venus_underlay_copy_scan_alpha((const uint8_t*)wide_src,
				24U * 4U, ux, 0, w, 2, (uint8_t*)(wide_dst + 1));
			CHECK(a);
			CHECK(wide_dst[1 + w * 2U - 1U] == wide_src[24U + ux + w - 1U]);
		}
	}

	/* Explicit DRM IN_FENCE_FD readiness predicate */
	CHECK(venus_kms_can_use_explicit_in_fence(true, true, true, 42U));
	CHECK(!venus_kms_can_use_explicit_in_fence(false, true, true, 42U));
	CHECK(!venus_kms_can_use_explicit_in_fence(true, false, true, 42U));
	CHECK(!venus_kms_can_use_explicit_in_fence(true, true, false, 42U));
	CHECK(!venus_kms_can_use_explicit_in_fence(true, true, true, 0U));

	/* Async GPU KMS submit predicate: requires explicit IN_FENCE_FD to avoid
	 * flipping a triple-buffer DMA-BUF slot before Vulkan CmdCopyImage finishes. */
	CHECK(venus_kms_can_async_submit(true, true, false, false));
	CHECK(!venus_kms_can_async_submit(true, false, false, false));
	CHECK(!venus_kms_can_async_submit(false, true, false, false));
	CHECK(!venus_kms_can_async_submit(true, true, true, false));
	CHECK(!venus_kms_can_async_submit(true, true, false, true));
	CHECK(!venus_kms_can_async_submit(true, true, true, true));

	/* Opt #2: 1:1 direct copy predicate */
	CHECK(venus_overlay_can_direct_copy(640, 480, 100, 100, 640, 480,
		2880, 1800, VENUS_KMS_OVERLAY_UNDERLAY | VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN));
	CHECK(!venus_overlay_can_direct_copy(640, 480, 100, 100, 800, 600,
		2880, 1800, VENUS_KMS_OVERLAY_UNDERLAY)); /* scaled */
	CHECK(!venus_overlay_can_direct_copy(640, 480, -10, 100, 640, 480,
		2880, 1800, VENUS_KMS_OVERLAY_UNDERLAY)); /* negative clip */
	CHECK(!venus_overlay_can_direct_copy(640, 480, 2500, 100, 640, 480,
		2880, 1800, VENUS_KMS_OVERLAY_UNDERLAY)); /* right edge clip */
	CHECK(!venus_overlay_can_direct_copy(640, 480, 100, 100, 640, 480,
		2880, 1800, VENUS_KMS_OVERLAY_FMT_RGBA8888)); /* swizzle needed */
	CHECK(!venus_overlay_can_direct_copy(640, 480, 100, 100, 640, 480,
		2880, 1800, VENUS_KMS_OVERLAY_ALPHA_BLEND)); /* alpha blend */

	/* Opt #3: per-underlay slices (disjoint stay separate; overlapping merge) */
	struct venus_underlay_rect in_disjoint[2] = {
		{ 50, 50, 400, 400 },
		{ 2000, 1000, 400, 400 }
	};
	struct venus_underlay_rect out_slices[4];
	uint32_t scnt = venus_underlay_build_slices(in_disjoint, 2, out_slices, 4);
	CHECK(scnt == 2U);
	CHECK(out_slices[0].x == 50 && out_slices[0].w == 400);
	CHECK(out_slices[1].x == 2000 && out_slices[1].w == 400);

	struct venus_underlay_rect in_overlap[2] = {
		{ 50, 50, 400, 400 },
		{ 300, 300, 400, 400 }
	};
	scnt = venus_underlay_build_slices(in_overlap, 2, out_slices, 4);
	CHECK(scnt == 1U);
	CHECK(out_slices[0].x == 50 && out_slices[0].y == 50
		&& out_slices[0].w == 650 && out_slices[0].h == 650);

	/* Opt #4: fullscreen direct-to-flip-slot bypass predicate */
	CHECK(venus_can_fullscreen_direct_bypass(true, true, false, false,
		1, 0, false, 0, 0, 2880, 1800, 2880, 1800));
	CHECK(!venus_can_fullscreen_direct_bypass(false, true, false, false,
		1, 0, false, 0, 0, 2880, 1800, 2880, 1800)); /* no dmabuf */
	CHECK(!venus_can_fullscreen_direct_bypass(true, true, false, false,
		1, 0, true, 0, 0, 2880, 1800, 2880, 1800)); /* obstructed */
	CHECK(!venus_can_fullscreen_direct_bypass(true, true, false, false,
		1, 0, false, 10, 0, 2870, 1800, 2880, 1800)); /* not fullscreen */
	CHECK(!venus_can_fullscreen_direct_bypass(true, true, true, false,
		1, 0, false, 0, 0, 2880, 1800, 2880, 1800)); /* 10-bit format */
	CHECK(!venus_can_fullscreen_direct_bypass(true, true, false, true,
		1, 0, false, 0, 0, 2880, 1800, 2880, 1800)); /* want_crc */
	CHECK(!venus_can_fullscreen_direct_bypass(true, true, false, false,
		1, 1, false, 0, 0, 2880, 1800, 2880, 1800)); /* top overlay */

	/* Clamping helper for overlay destination rects (incl. signed/unsigned extremes) */
	struct venus_underlay_rect clipped;
	CHECK(venus_clip_overlay_rect(-50, 100, 200, 300, 2880, 1800, &clipped));
	CHECK(clipped.x == 0 && clipped.y == 100 && clipped.w == 150 && clipped.h == 300);
	CHECK(venus_clip_overlay_rect(2800, 1700, 200, 200, 2880, 1800, &clipped));
	CHECK(clipped.x == 2800 && clipped.y == 1700 && clipped.w == 80 && clipped.h == 100);
	CHECK(venus_clip_overlay_rect(INT32_MIN, INT32_MIN, UINT32_MAX, UINT32_MAX,
		2880, 1800, &clipped));
	CHECK(clipped.x == 0 && clipped.y == 0 && clipped.w == 2880 && clipped.h == 1800);
	CHECK(!venus_clip_overlay_rect(INT32_MIN, 0, 2147483648U, 100,
		2880, 1800, &clipped));
	CHECK(venus_clip_overlay_rect(INT32_MAX, 0, UINT32_MAX, 100,
		UINT32_MAX, 1800, &clipped));
	CHECK(clipped.x == (uint32_t)INT32_MAX && clipped.w == 2147483648U);
	CHECK(!venus_clip_overlay_rect(2880, 0, 100, 100, 2880, 1800, &clipped));
	CHECK(!venus_clip_overlay_rect(-100, 0, 100, 100, 2880, 1800, &clipped));
	CHECK(!venus_clip_overlay_rect(10, 10, 0, 100, 2880, 1800, &clipped));
	CHECK(!venus_clip_overlay_rect(10, 10, 100, 0, 2880, 1800, &clipped));
	CHECK(!venus_clip_overlay_rect(10, 10, 100, 100, 0, 1800, &clipped));
	CHECK(!venus_clip_overlay_rect(10, 10, 100, 100, 2880, 0, &clipped));
	CHECK(!venus_clip_overlay_rect(10, 10, 100, 100, 2880, 1800, NULL));
}


static void
test_live_reconnect_and_fb_dirty_copy(void)
{
	struct venus_reconnect_state r;
	venus_reconnect_init(&r);
	CHECK(!r.disconnected);
	CHECK(r.backoff_us == VENUS_RECONNECT_INITIAL_BACKOFF_US);

	/* Successful present keeps state connected */
	CHECK(!venus_reconnect_on_present_result(&r, 0, 1000000));
	CHECK(!r.disconnected);

	/* First failure immediately allows a reconnect attempt */
	CHECK(venus_reconnect_on_present_result(&r, -1, 1000000));
	CHECK(r.disconnected && r.consecutive_failures == 1U);
	CHECK(venus_reconnect_should_skip_ipc(&r));
	CHECK(venus_reconnect_poll_timeout_us(&r, true, 60000U) == 50000LL);

	/* Failed reconnect sets 100ms initial backoff and blocks early retries */
	venus_reconnect_on_attempt_result(&r, false, 1000000);
	CHECK(r.next_retry_us == 1100000);
	CHECK(r.backoff_us == 200000U);
	CHECK(!venus_reconnect_on_present_result(&r, -1, 1050000));
	CHECK(venus_reconnect_on_present_result(&r, -1, 1100000));

	/* Repeated failures double backoff and cap at 500ms */
	venus_reconnect_on_attempt_result(&r, false, 1100000);
	CHECK(r.backoff_us == 400000U);
	venus_reconnect_on_attempt_result(&r, false, 1300000);
	CHECK(r.backoff_us == VENUS_RECONNECT_MAX_BACKOFF_US);
	CHECK(VENUS_RECONNECT_MAX_BACKOFF_US == 500000U);
	venus_reconnect_on_attempt_result(&r, false, 1800000);
	CHECK(r.backoff_us == VENUS_RECONNECT_MAX_BACKOFF_US);

	/* Successful reconnect resets backoff and disconnected flag */
	venus_reconnect_on_attempt_result(&r, true, 2300000);
	CHECK(!r.disconnected && r.consecutive_failures == 0U);
	CHECK(!venus_reconnect_should_skip_ipc(&r));
	CHECK(venus_reconnect_poll_timeout_us(&r, true, 60000U) == 1000000LL);
	CHECK(r.backoff_us == VENUS_RECONNECT_INITIAL_BACKOFF_US);

	/* Dirty-rect copy: partial sub-rect copies only targeted pixels */
	uint32_t src[16];
	uint32_t dst[16];
	for (uint32_t i = 0; i < 16; i++) {
		src[i] = 0x11000000U + i;
		dst[i] = 0xDEADBEEFU;
	}
	CHECK(venus_copy_fb_dirty_rect(dst, src, 4, 4, 16, 1, 1, 2, 2));
	CHECK(dst[0] == 0xDEADBEEFU);
	CHECK(dst[5] == src[5] && dst[6] == src[6]);
	CHECK(dst[9] == src[9] && dst[10] == src[10]);
	CHECK(dst[15] == 0xDEADBEEFU);

	/* Full-frame copy when dw/dh == 0 */
	CHECK(venus_copy_fb_dirty_rect(dst, src, 4, 4, 16, 0, 0, 0, 0));
	CHECK(memcmp(dst, src, sizeof(src)) == 0);

	/* Bounds rejections */
	CHECK(!venus_copy_fb_dirty_rect(NULL, src, 4, 4, 16, 0, 0, 4, 4));
	CHECK(!venus_copy_fb_dirty_rect(dst, dst, 4, 4, 16, 0, 0, 4, 4));
	CHECK(!venus_copy_fb_dirty_rect(dst, src, 4, 4, 12, 0, 0, 4, 4));
	CHECK(!venus_copy_fb_dirty_rect(dst, src, 4, 4, 16, 4, 0, 1, 1));
}


static void
test_retrace_release_count(void)
{
	/* Multiple blocked waiters (e.g. app_server compositor + GLTeapot WaitForRetrace)
	 * must all wake on the same vblank so Limit FPS runs at 100% refresh, not 50%. */
	CHECK(venus_retrace_release_count(-1) == 1);
	CHECK(venus_retrace_release_count(-2) == 2);
	CHECK(venus_retrace_release_count(-5) == 5);
	/* No waiters yet: arm a single pending vblank token. */
	CHECK(venus_retrace_release_count(0) == 1);
	/* Already has a pending token: do not accumulate. */
	CHECK(venus_retrace_release_count(1) == 0);
	CHECK(venus_retrace_release_count(4) == 0);
	/* Overflow-safe cap on pathological negative counts (including INT32_MIN). */
	CHECK(venus_retrace_release_count(INT32_MIN) == 1024);
	CHECK(venus_retrace_release_count(-2000) == 1024);
}


static void
test_boot_wait_state_machine(void)
{
	struct venus_boot_wait_state bw;

	/* 1. No Venus guest package & no boot marker: fast-fail after 2 attempts. */
	venus_boot_wait_init(&bw, false);
	CHECK(venus_boot_wait_should_retry(&bw, false));
	CHECK(!venus_boot_wait_should_retry(&bw, false));

	/* 2. Guest package installed, boot marker appears late at tick 10 (1.0s):
	 *    must keep waiting up to VENUS_BOOT_WAIT_MAX_TICKS (20s). */
	venus_boot_wait_init(&bw, true);
	for (uint32_t i = 0; i < 9; i++)
		CHECK(venus_boot_wait_should_retry(&bw, false));
	CHECK(!bw.saw_boot_marker);
	CHECK(venus_boot_wait_should_retry(&bw, true));
	CHECK(bw.saw_boot_marker);
	/* Survives past the old 8s (80-tick) timeout for slow NVIDIA GSP boot. */
	for (uint32_t i = 10; i < 120; i++)
		CHECK(venus_boot_wait_should_retry(&bw, true));

	/* 3. Boot marker disappears (gpu_microvm exited / no GPU): fail fast
	 *    after 2 final ticks instead of waiting the full 20s. */
	CHECK(venus_boot_wait_should_retry(&bw, false));
	CHECK(!venus_boot_wait_should_retry(&bw, false));

	/* 4. Guest package installed, boot marker never appears: bounded 2.5s grace. */
	venus_boot_wait_init(&bw, true);
	uint32_t retries = 0;
	while (venus_boot_wait_should_retry(&bw, false))
		retries++;
	CHECK(retries == VENUS_BOOT_WAIT_GRACE_TICKS - 1U);

	/* 5. Wall-clock bound: when each connect() stalls for 5s (e.g. HELLO
	 *    timeout against a hung Channel 0) while boot marker persists, stop
	 *    at VENUS_BOOT_WAIT_MAX_US (20s / 4 attempts) instead of 200 ticks
	 *    (17 minutes!). */
	int64_t t = 1000000LL;
	venus_boot_wait_init_at(&bw, true, t);
	CHECK(venus_boot_wait_should_retry_at(&bw, true, t + 5000000LL));
	CHECK(venus_boot_wait_should_retry_at(&bw, true, t + 10000000LL));
	CHECK(venus_boot_wait_should_retry_at(&bw, true, t + 15000000LL));
	CHECK(!venus_boot_wait_should_retry_at(&bw, true, t + VENUS_BOOT_WAIT_MAX_US));
	CHECK(bw.ticks == 4U);

	/* 6. Wall-clock grace bound without boot marker (2.5s): 1.5s connect
	 *    stalls stop at 3.0s instead of 25 * 1.5s. */
	venus_boot_wait_init_at(&bw, true, t);
	CHECK(venus_boot_wait_should_retry_at(&bw, false, t + 1500000LL));
	CHECK(!venus_boot_wait_should_retry_at(&bw, false, t + 3000000LL));

	/* 7. Wall-clock no-pkg bound (200ms): a single 500ms connect stall
	 *    terminates immediately. */
	venus_boot_wait_init_at(&bw, false, t);
	CHECK(!venus_boot_wait_should_retry_at(&bw, false, t + 500000LL));

	/* 8. Wall-clock bound still applies after boot marker disappears if
	 *    overall 20s budget is already exhausted. */
	venus_boot_wait_init_at(&bw, true, t);
	CHECK(venus_boot_wait_should_retry_at(&bw, true, t + 19000000LL));
	CHECK(!venus_boot_wait_should_retry_at(&bw, false, t + VENUS_BOOT_WAIT_MAX_US));

	/* 9. Monotonic clock going backwards does not underflow or prematurely fail. */
	venus_boot_wait_init_at(&bw, true, 5000000LL);
	CHECK(venus_boot_wait_should_retry_at(&bw, true, 4000000LL));
}


static void
test_two_page_flipping_helpers(void)
{
	/* Standard 1-page request -> 1 page */
	CHECK(venus_calc_desktop_page_count(1800, 1800, 2880 * 4,
		VENUS_DESKTOP_MAX_BLOB_BYTES) == 1U);
	/* app_server SetPageFlipping requests v_display * 2 + 1 -> 2 pages */
	CHECK(venus_calc_desktop_page_count(1800, 3601, 2880 * 4,
		VENUS_DESKTOP_MAX_BLOB_BYTES) == 2U);
	/* 4K 2-page (66.4 MiB) fits within 128 MiB desktop blob cap */
	CHECK(venus_calc_desktop_page_count(2160, 4321, 3840 * 4,
		VENUS_DESKTOP_MAX_BLOB_BYTES) == 2U);
	/* Huge 8K 2-page exceeds 128 MiB cap -> falls back cleanly to 1 page */
	CHECK(venus_calc_desktop_page_count(4320, 8641, 7680 * 4,
		VENUS_DESKTOP_MAX_BLOB_BYTES) == 1U);
	/* Invalid zero dims -> 0 */
	CHECK(venus_calc_desktop_page_count(0, 100, 100,
		VENUS_DESKTOP_MAX_BLOB_BYTES) == 0U);

	/* Resolve B_MOVE_DISPLAY coordinates into page 0 or page 1 */
	uint32_t page = 99U;
	CHECK(venus_resolve_display_page(0, 0, 1800, 2, &page) && page == 0U);
	CHECK(venus_resolve_display_page(0, 1800, 1800, 2, &page) && page == 1U);
	/* Non-zero h_start or misaligned v_start rejected */
	CHECK(!venus_resolve_display_page(1, 0, 1800, 2, &page));
	CHECK(!venus_resolve_display_page(0, 900, 1800, 2, &page));
	CHECK(!venus_resolve_display_page(0, 1800, 1800, 1, &page));
	CHECK(!venus_resolve_display_page(0, 3600, 1800, 2, &page));

	/* Page SHM offset calculation */
	CHECK(venus_page_shm_offset(4096ULL, 2880U * 4U, 1800U, 0U) == 4096ULL);
	CHECK(venus_page_shm_offset(4096ULL, 2880U * 4U, 1800U, 1U)
		== 4096ULL + 2880ULL * 4ULL * 1800ULL);
}


static void
test_capture_subrect_resolution_and_copy(void)
{
	uint32_t x = 99U, y = 99U, w = 99U, h = 99U;
	const struct venus_rect16 full2880 = { 0, 0, 2879, 1799 };
	const struct venus_rect16 magnify32 = { 100, 200, 131, 231 };
	const struct venus_rect16 zeroRect = { 0, 0, 0, 0 };

	/* v2 (40-byte) full-screen and Magnify-style 32x32 sub-rectangle */
	CHECK(venus_capture_resolve_source(40, 32, 40, 2880, 1800, full2880,
		2880, 1800, &x, &y, &w, &h));
	CHECK(x == 0U && y == 0U && w == 2880U && h == 1800U);

	CHECK(venus_capture_resolve_source(40, 32, 40, 32, 32, magnify32,
		2880, 1800, &x, &y, &w, &h));
	CHECK(x == 100U && y == 200U && w == 32U && h == 32U);

	/* v1 (32-byte) backward compatibility: full-screen allowed, partial rejected */
	CHECK(venus_capture_resolve_source(32, 32, 40, 2880, 1800, zeroRect,
		2880, 1800, &x, &y, &w, &h));
	CHECK(x == 0U && y == 0U && w == 2880U && h == 1800U);
	CHECK(!venus_capture_resolve_source(32, 32, 40, 32, 32, magnify32,
		2880, 1800, &x, &y, &w, &h));

	/* Invalid v2 requests: mismatched dims, OOB source, inverted, undersized */
	CHECK(!venus_capture_resolve_source(28, 32, 40, 2880, 1800, full2880,
		2880, 1800, &x, &y, &w, &h));
	CHECK(!venus_capture_resolve_source(40, 32, 40, 64, 32, magnify32,
		2880, 1800, &x, &y, &w, &h));
	const struct venus_rect16 oob = { 2860, 0, 2880, 31 };
	CHECK(!venus_capture_resolve_source(40, 32, 40, 21, 32, oob,
		2880, 1800, &x, &y, &w, &h));
	const struct venus_rect16 inverted = { 200, 100, 100, 200 };
	CHECK(!venus_capture_resolve_source(40, 32, 40, 101, 101, inverted,
		2880, 1800, &x, &y, &w, &h));

	/* Sub-rectangle pixel copy with distinct source/dest strides and sentinels */
	uint32_t src[8 * 8];
	for (uint32_t sy = 0; sy < 8; sy++) {
		for (uint32_t sx = 0; sx < 8; sx++)
			src[sy * 8U + sx] = 0xFF000000U | (sy << 8) | sx;
	}
	uint32_t dst[4 * 6]; /* 4 rows, stride = 6 uint32s (24 bytes) for 3-px wide copy */
	for (size_t i = 0; i < sizeof(dst) / sizeof(dst[0]); i++)
		dst[i] = 0xDEADBEEFU;

	CHECK(venus_copy_capture_subrect(dst, 6U * 4U, src, 8U * 4U, 8U, 8U,
		3U, 2U, 3U, 4U));
	for (uint32_t dy = 0; dy < 4; dy++) {
		for (uint32_t dx = 0; dx < 3; dx++) {
			uint32_t expected = 0xFF000000U | ((dy + 2U) << 8) | (dx + 3U);
			CHECK(dst[dy * 6U + dx] == expected);
		}
		for (uint32_t pad = 3; pad < 6; pad++)
			CHECK(dst[dy * 6U + pad] == 0xDEADBEEFU);
	}

	/* Full-frame fast path */
	uint32_t fullDst[8 * 8];
	memset(fullDst, 0, sizeof(fullDst));
	CHECK(venus_copy_capture_subrect(fullDst, 8U * 4U, src, 8U * 4U, 8U, 8U,
		0U, 0U, 8U, 8U));
	CHECK(memcmp(fullDst, src, sizeof(src)) == 0);

	/* Bounds & stride rejections */
	CHECK(!venus_copy_capture_subrect(NULL, 16, src, 32, 8, 8, 0, 0, 4, 4));
	CHECK(!venus_copy_capture_subrect(dst, 8, src, 32, 8, 8, 0, 0, 4, 4));
	CHECK(!venus_copy_capture_subrect(dst, 16, src, 32, 8, 8, 6, 0, 4, 4));
	CHECK(!venus_copy_capture_subrect(dst, 16, src, 32, 8, 8, 0, 6, 4, 4));
	CHECK(!venus_copy_capture_subrect(src, 32, src, 32, 8, 8, 0, 0, 8, 8));
}

static void
test_capture_layer_resolution(void)
{
	struct venus_owner_cache cache;
	venus_owner_cache_init(&cache);
	venus_owner_cache_put(&cache, 0x12345678U, 3U);

	uint32_t token = 0U, owner_ch = 0U, wire_flags = 0U;
	/* Valid v3 BGRA8888 layer capture */
	CHECK(venus_capture_resolve_layer(56, 56, 0x12345678ULL, 0U,
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(token == 0x12345678U);
	CHECK(owner_ch == 3U);
	CHECK(wire_flags == VENUS_KMS_CAPTURE_SCANOUT_TOKEN);

	/* Valid v3 RGBA8888 (e.g. Chrome DMA-BUF AB24/XB24) sets format bit */
	CHECK(venus_capture_resolve_layer(56, 56, 0x12345678ULL, (1U << 3),
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(wire_flags == (VENUS_KMS_CAPTURE_SCANOUT_TOKEN
		| VENUS_KMS_CAPTURE_FORMAT_RGBA8888));

	/* Reject v1/v2 size, zero/64-bit-overflow handle, unknown owner, bad dims */
	CHECK(!venus_capture_resolve_layer(40, 56, 0x12345678ULL, 0U,
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(!venus_capture_resolve_layer(56, 56, 0ULL, 0U,
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(!venus_capture_resolve_layer(56, 56, 0x100000001ULL, 0U,
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(!venus_capture_resolve_layer(56, 56, 0xDEADBEEFULL, 0U,
		640U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(!venus_capture_resolve_layer(56, 56, 0x12345678ULL, 0U,
		0U, 420U, &cache, &token, &owner_ch, &wire_flags));
	CHECK(!venus_capture_resolve_layer(56, 56, 0x12345678ULL, 0U,
		4097U, 420U, &cache, &token, &owner_ch, &wire_flags));
}


static void
test_present_overlay_flag_resolution(void)
{
	struct venus_kms_overlay_rect ov;
	memset(&ov, 0, sizeof(ov));
	ov.flags = VENUS_KMS_OVERLAY_UNDERLAY;

	/* Live underlay + overlayOnly -> both DESKTOP_UNDERLAY and OVERLAY_ONLY set */
	bool effOverlayOnly = false;
	uint32_t flags = venus_present_overlay_flags(&ov, 1U, true, &effOverlayOnly);
	CHECK(effOverlayOnly);
	CHECK((flags & VENUS_KMS_PRESENT_DESKTOP_UNDERLAY) != 0U);
	CHECK((flags & VENUS_KMS_PRESENT_OVERLAY_ONLY) != 0U);

	/* Live overlays cleared to 0 while waiting for ipc_lock -> MUST NOT emit
	 * OVERLAY_ONLY with 0 overlays and MUST clear effOverlayOnly */
	flags = venus_present_overlay_flags(&ov, 0U, true, &effOverlayOnly);
	CHECK(!effOverlayOnly);
	CHECK(flags == 0U);

	/* Top-only overlay (no UNDERLAY flag) + overlayOnly -> OVERLAY_ONLY only */
	ov.flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
	flags = venus_present_overlay_flags(&ov, 1U, true, &effOverlayOnly);
	CHECK(effOverlayOnly);
	CHECK((flags & VENUS_KMS_PRESENT_DESKTOP_UNDERLAY) == 0U);
	CHECK((flags & VENUS_KMS_PRESENT_OVERLAY_ONLY) != 0U);

	/* NULL overlays with non-zero count, NULL out pointer, and non-overlay-only */
	effOverlayOnly = true;
	CHECK(venus_present_overlay_flags(NULL, 1U, true, &effOverlayOnly) == 0U);
	CHECK(!effOverlayOnly);
	ov.flags = VENUS_KMS_OVERLAY_UNDERLAY;
	CHECK(venus_present_overlay_flags(&ov, 1U, false, NULL)
		== VENUS_KMS_PRESENT_DESKTOP_UNDERLAY);
	ov.flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
	CHECK(venus_present_overlay_flags(&ov, 1U, false, NULL) == 0U);
}


int
main(void)
{
	test_brightness_and_refresh();
	test_damage_coalescing_and_reporting();
	test_present_tracker();
	test_color_wire_packing();
	test_layer_mapping_and_zorder();
	test_security_and_bounds_validators();
	test_async_overlay_present_and_owner_cache();
	test_underlay_ssbo_cache_and_alpha_scan();
	test_live_reconnect_and_fb_dirty_copy();
	test_retrace_release_count();
	test_boot_wait_state_machine();
	test_two_page_flipping_helpers();
	test_capture_subrect_resolution_and_copy();
	test_capture_layer_resolution();
	test_present_overlay_flag_resolution();

	printf("%d of %d checks failed\n", s_failures, s_checks);
	return s_failures == 0 ? 0 : 1;
}
