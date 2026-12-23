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
#include <time.h>
#include <unistd.h>

#include <graphics/venus/venus_protocol.h>
#include "venus_vaapi_abi.h"

#define TEST_VAAPI_CRASH_PTS	(-0x51A50001LL)
#define TEST_VAAPI_STDERR_PTS	(-0x51A50002LL)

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
	if (pts == TEST_VAAPI_CRASH_PTS)
		_exit(99);
	if (pts == TEST_VAAPI_STDERR_PTS) {
		fprintf(stderr, "venus_test_vaapi_shim: stderr write probe\n");
		fflush(stderr);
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

/* -------------------------------------------------------------------------- */
/* Optional Encode ABI Test Shim                                              */
/* -------------------------------------------------------------------------- */

struct venus_test_vaapi_enc_sess {
	uint32_t codec;
	uint32_t src_w;
	uint32_t src_h;
	uint32_t enc_w;
	uint32_t enc_h;
	uint32_t bitrate_kbps;
	uint32_t fps_num;
	uint32_t fps_den;
	uint32_t gop_size;
	uint32_t flags;
	uint32_t frame_no;
	bool force_next_idr;
	uint32_t dmabuf_gen[2];
};

static uint64_t
test_shim_monotonic_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int
venus_vaapi_enc_query_caps(void *ctx, struct venus_vaapi_enc_caps *out_caps)
{
	if (ctx == NULL || out_caps == NULL)
		return VENUS_ERR_INVALID;
	memset(out_caps, 0, sizeof(*out_caps));
	out_caps->hw_backend = 0U;
	out_caps->codec_mask = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264)
		| VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_HEVC)
		| VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_VP9)
		| VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_AV1);
	out_caps->max_width = 4096U;
	out_caps->max_height = 4096U;
	out_caps->in_pixfmt_mask = (1U << VENUS_VIDEO_PIXFMT_NV12)
		| (1U << VENUS_VIDEO_PIXFMT_BGRA32);
	out_caps->flags = VENUS_VIDEO_ENC_CAP_VPP | VENUS_VIDEO_ENC_CAP_KMS_CAPTURE;
	snprintf(out_caps->driver_name, sizeof(out_caps->driver_name),
		"ci-vaapi-test-shim");
	return VENUS_OK;
}

void *
venus_vaapi_enc_session_create(void *ctx,
	const struct venus_vaapi_enc_config *cfg, uint32_t *out_hw_active)
{
	if (ctx == NULL || cfg == NULL)
		return NULL;
	if (cfg->codec < VENUS_VIDEO_CODEC_H264 || cfg->codec > VENUS_VIDEO_CODEC_AV1)
		return NULL;
	uint32_t enc_w = cfg->enc_width ? cfg->enc_width : cfg->src_width;
	uint32_t enc_h = cfg->enc_height ? cfg->enc_height : cfg->src_height;
	if (cfg->src_width < 16U || cfg->src_height < 16U ||
	    cfg->src_width > 4096U || cfg->src_height > 4096U ||
	    enc_w < 16U || enc_h < 16U || enc_w > 4096U || enc_h > 4096U ||
	    (enc_w & 1U) != 0 || (enc_h & 1U) != 0)
		return NULL;

	struct venus_test_vaapi_enc_sess *s = calloc(1, sizeof(*s));
	if (s == NULL)
		return NULL;
	s->codec = cfg->codec;
	s->src_w = cfg->src_width;
	s->src_h = cfg->src_height;
	s->enc_w = enc_w;
	s->enc_h = enc_h;
	s->bitrate_kbps = cfg->bitrate_kbps ? cfg->bitrate_kbps : 4000U;
	s->fps_num = cfg->fps_num ? cfg->fps_num : 60U;
	s->fps_den = cfg->fps_den ? cfg->fps_den : 1U;
	s->gop_size = cfg->gop_size ? cfg->gop_size : 60U;
	s->flags = cfg->flags;
	s->force_next_idr = true;
	if (out_hw_active != NULL)
		*out_hw_active = 0U;
	return s;
}

int
venus_vaapi_enc_session_reconfig(void *ctx, void *sess_ptr,
	const struct venus_vaapi_enc_config *cfg)
{
	(void)ctx;
	struct venus_test_vaapi_enc_sess *s = (struct venus_test_vaapi_enc_sess *)sess_ptr;
	if (s == NULL || cfg == NULL)
		return VENUS_ERR_INVALID;
	if (cfg->bitrate_kbps != 0)
		s->bitrate_kbps = cfg->bitrate_kbps;
	if (cfg->fps_num != 0 && cfg->fps_den != 0) {
		s->fps_num = cfg->fps_num;
		s->fps_den = cfg->fps_den;
	}
	if (cfg->gop_size != 0)
		s->gop_size = cfg->gop_size;
	s->flags = cfg->flags;
	s->force_next_idr = true;
	return VENUS_OK;
}

static int
test_shim_emit_packet(struct venus_test_vaapi_enc_sess *s,
	uint32_t src_w, uint32_t src_h, uint32_t sample_hash,
	int64_t pts, uint32_t flags, uint64_t t0,
	uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	if (pts == TEST_VAAPI_CRASH_PTS)
		_exit(99);
	if (pts == TEST_VAAPI_STDERR_PTS) {
		fprintf(stderr, "venus_test_vaapi_shim: stderr write probe\n");
		fflush(stderr);
	}

	bool is_idr = s->force_next_idr || (s->frame_no == 0) ||
		((flags & VENUS_VIDEO_ENC_FLAG_FORCE_IDR) != 0) ||
		(s->gop_size > 0 && (s->frame_no % s->gop_size) == 0);
	s->force_next_idr = false;

	uint8_t pkt[32];
	memset(pkt, 0, sizeof(pkt));
	/* Synthetic Annex-B NAL start code + IDR/P type + deterministic metadata */
	pkt[0] = 0x00;
	pkt[1] = 0x00;
	pkt[2] = 0x00;
	pkt[3] = 0x01;
	pkt[4] = is_idr ? 0x65U : 0x41U;
	pkt[5] = (uint8_t)(s->codec & 0xFFU);
	memcpy(pkt + 8, &s->frame_no, 4);
	memcpy(pkt + 12, &s->bitrate_kbps, 4);
	memcpy(pkt + 16, &src_w, 4);
	memcpy(pkt + 20, &src_h, 4);
	memcpy(pkt + 24, &sample_hash, 4);
	s->frame_no++;

	if (out_buf_size < sizeof(pkt))
		return VENUS_ERR_NOBUFS;
	memcpy(out_buf, pkt, sizeof(pkt));

	uint64_t t1 = test_shim_monotonic_ns();
	memset(out_res, 0, sizeof(*out_res));
	out_res->encode_status = VENUS_VIDEO_ENC_STATUS_PACKET_READY;
	out_res->packet_bytes = (uint32_t)sizeof(pkt);
	out_res->pkt_flags = is_idr ? VENUS_VIDEO_ENC_PKT_FLAG_KEYFRAME : 0U;
	out_res->pts = pts;
	out_res->encode_time_ns = (t1 >= t0) ? (t1 - t0) : 0ULL;
	out_res->src_width = src_w;
	out_res->src_height = src_h;
	return VENUS_OK;
}

int
venus_vaapi_enc_session_encode_shm(void *ctx, void *sess_ptr,
	const uint8_t *in_buf, size_t in_buf_size, uint32_t in_width,
	uint32_t in_height, uint32_t in_stride, uint32_t in_pixfmt,
	int64_t pts, uint32_t flags, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	(void)ctx;
	struct venus_test_vaapi_enc_sess *s = (struct venus_test_vaapi_enc_sess *)sess_ptr;
	if (s == NULL || in_buf == NULL || in_buf_size == 0 ||
	    out_buf == NULL || out_buf_size == 0 || out_res == NULL)
		return VENUS_ERR_INVALID;

	uint64_t t0 = test_shim_monotonic_ns();
	uint32_t w = in_width ? in_width : s->src_w;
	uint32_t h = in_height ? in_height : s->src_h;
	if (in_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32) {
		if (in_stride < w * 4U || (uint64_t)in_stride * (uint64_t)h > in_buf_size)
			return VENUS_ERR_INVALID;
	} else if (in_pixfmt == VENUS_VIDEO_PIXFMT_NV12) {
		uint32_t uv_h = (h + 1U) / 2U;
		if (in_stride < w || (uint64_t)in_stride * (uint64_t)(h + uv_h) > in_buf_size)
			return VENUS_ERR_INVALID;
	} else {
		return VENUS_ERR_INVALID;
	}

	uint32_t hash = 2166136261U;
	size_t sample_len = (in_buf_size < 64U) ? in_buf_size : 64U;
	for (size_t i = 0; i < sample_len; i++) {
		hash ^= in_buf[i];
		hash *= 16777619U;
	}
	s->src_w = w;
	s->src_h = h;
	return test_shim_emit_packet(s, w, h, hash, pts, flags, t0,
		out_buf, out_buf_size, out_res);
}

int
venus_vaapi_enc_session_encode_dmabuf(void *ctx, void *sess_ptr,
	const struct venus_vaapi_enc_dmabuf_desc *dmabuf,
	int64_t pts, uint32_t flags, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	(void)ctx;
	struct venus_test_vaapi_enc_sess *s = (struct venus_test_vaapi_enc_sess *)sess_ptr;
	if (s == NULL || dmabuf == NULL || out_buf == NULL || out_buf_size == 0 ||
	    out_res == NULL || dmabuf->slot >= 2U ||
	    dmabuf->width < 16U || dmabuf->height < 16U)
		return VENUS_ERR_INVALID;

	uint64_t t0 = test_shim_monotonic_ns();
	if (dmabuf->dmabuf_fd < 0 && s->dmabuf_gen[dmabuf->slot] != dmabuf->generation)
		return VENUS_ERR_INVALID;
	s->dmabuf_gen[dmabuf->slot] = dmabuf->generation;
	s->src_w = dmabuf->width;
	s->src_h = dmabuf->height;
	uint32_t hash = dmabuf->generation ^ (dmabuf->width << 16) ^ dmabuf->height;
	return test_shim_emit_packet(s, dmabuf->width, dmabuf->height, hash,
		pts, flags, t0, out_buf, out_buf_size, out_res);
}

void
venus_vaapi_enc_session_destroy(void *ctx, void *sess_ptr)
{
	(void)ctx;
	free(sess_ptr);
}
