/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Lightweight software test implementation of the narrow venus_vaapi_abi.h
 * shared-library interface used by Mode C / Mode B2 CI security tests
 * (SEC-09 VA-API worker process isolation & seccomp, SEC-29 resolution-switch
 * and teardown synchronization) so CI runners verify the full VA-API worker
 * IPC path deterministically without requiring libva-dev / libavcodec-dev.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <graphics/venus/venus_protocol.h>
#include "venus_vaapi_abi.h"

struct venus_test_vaapi_ctx {
	uint32_t initialized;
};

struct venus_test_vaapi_sess {
	uint32_t width;
	uint32_t height;
	uint32_t frame_no;
};

void *
venus_vaapi_init(const char *drm_render_node, bool allow_sw_fallback,
	struct venus_vaapi_caps *out_caps)
{
	(void)drm_render_node;
	if (!allow_sw_fallback || out_caps == NULL)
		return NULL;

	memset(out_caps, 0, sizeof(*out_caps));
	out_caps->abi_version = VENUS_VAAPI_ABI_VERSION;
	out_caps->hw_backend = 0;
	out_caps->codec_mask = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264);
	out_caps->max_width = 4096U;
	out_caps->max_height = 4096U;
	out_caps->pixfmt_mask = (1U << VENUS_VIDEO_PIXFMT_NV12)
		| (1U << VENUS_VIDEO_PIXFMT_BGRA32);
	snprintf(out_caps->driver_name, sizeof(out_caps->driver_name),
		"ci-vaapi-test-shim");

	struct venus_test_vaapi_ctx *ctx = calloc(1, sizeof(*ctx));
	if (ctx != NULL)
		ctx->initialized = 1U;
	return ctx;
}

void
venus_vaapi_shutdown(void *ctx)
{
	free(ctx);
}

void *
venus_vaapi_session_create(void *ctx, uint32_t codec, uint32_t width,
	uint32_t height, const uint8_t *extradata, uint32_t extradata_size,
	uint32_t *out_hw_active)
{
	(void)extradata;
	(void)extradata_size;
	if (ctx == NULL || codec != VENUS_VIDEO_CODEC_H264)
		return NULL;
	if (width < 16U || height < 16U || width > 4096U || height > 4096U)
		return NULL;
	if (out_hw_active != NULL)
		*out_hw_active = 0U;

	struct venus_test_vaapi_sess *sess = calloc(1, sizeof(*sess));
	if (sess != NULL) {
		sess->width = width;
		sess->height = height;
	}
	return sess;
}

int
venus_vaapi_session_decode(void *ctx, void *sess_ptr, const uint8_t *pkt_data,
	uint32_t pkt_size, int64_t pts, uint32_t flags, uint32_t out_pixfmt,
	uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_frame_info *out_info)
{
	(void)ctx;
	struct venus_test_vaapi_sess *sess = (struct venus_test_vaapi_sess *)sess_ptr;
	if (sess == NULL || out_info == NULL)
		return VENUS_ERR_INVALID;

	memset(out_info, 0, sizeof(*out_info));
	out_info->export_dmabuf_fd = -1;

	if ((flags & VENUS_VIDEO_DECODE_FLAG_RESET) != 0) {
		out_info->decode_status = VENUS_VIDEO_STATUS_NEED_MORE_DATA;
		return 0;
	}
	if (pkt_data == NULL || pkt_size == 0) {
		out_info->decode_status = VENUS_VIDEO_STATUS_EOF;
		return 0;
	}

	/* Deterministic resolution mapping matching SEC-09 / SEC-29 test vectors:
	 * small packets (< 200 bytes) decode to 128x128; larger packets to 64x64. */
	uint32_t w = (pkt_size < 200U) ? 128U : 64U;
	uint32_t h = w;
	uint32_t stride = w * 4U;
	uint32_t bytes = stride * h;
	if (out_buf == NULL || out_buf_size < bytes)
		return VENUS_ERR_INVALID;

	memset(out_buf, (int)(0x30U + (sess->frame_no++ & 0x3FU)), bytes);
	out_info->decode_status = VENUS_VIDEO_STATUS_FRAME_READY;
	out_info->width = w;
	out_info->height = h;
	out_info->stride = stride;
	out_info->out_pixfmt = (out_pixfmt != 0) ? out_pixfmt : VENUS_VIDEO_PIXFMT_BGRA32;
	out_info->frame_bytes = bytes;
	out_info->pts = pts;
	return 0;
}

void
venus_vaapi_session_destroy(void *ctx, void *sess_ptr)
{
	(void)ctx;
	free(sess_ptr);
}
