/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Guest-side VA-API hardware video decode helper (libvenus_vaapi.so).
 * Runs exclusively inside the external Linux microVM guest image and links
 * minimal LGPL FFmpeg (libavcodec/libavutil/libswscale) + libva/libva-drm.
 *
 * Supports hardware VA-API VPP (VAEntrypointVideoProc) for GPU NV12->BGRA32
 * conversion, SSE4.1 MOVNTDQA WC readback for CPU SHM output, and zero-copy
 * DRM_PRIME_2 DMA-BUF export of ping-pong BGRA32 surfaces for Mode-B overlays.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
#include <smmintrin.h>
#endif

#include <va/va.h>
#include <va/va_drm.h>
#include <va/va_drmcommon.h>
#include <va/va_vpp.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/hwcontext.h>
#include <libavutil/hwcontext_vaapi.h>
#include <libavutil/imgutils.h>
#include <libavutil/log.h>
#include <libavutil/opt.h>
#include <libavutil/pixfmt.h>
#include <libswscale/swscale.h>

#include <graphics/venus/venus_protocol.h>
#include "venus_vaapi_abi.h"
#include "venus_vaapi_policy.h"

#define VAAPI_VPP_SLOTS		2U
#define VAAPI_ENC_IMPORT_SLOTS	VENUS_VAAPI_ENC_IMPORT_SLOTS

_Static_assert(VENUS_VAAPI_MEM_TYPE_DRM_PRIME == VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME,
	"VENUS_VAAPI_MEM_TYPE_DRM_PRIME must match libva");
_Static_assert(VENUS_VAAPI_MEM_TYPE_DRM_PRIME_2 == VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
	"VENUS_VAAPI_MEM_TYPE_DRM_PRIME_2 must match libva");

struct vaapi_ctx {
	int drm_fd;
	VADisplay va_dpy;
	AVBufferRef *hw_device_ctx;
	struct venus_vaapi_caps caps;
	struct venus_vaapi_enc_caps enc_caps;
	uint32_t enc_lp_mask;
	uint32_t vpp_mem_types;
	bool allow_sw_fallback;
	bool has_vpp;
	bool has_bgra_img_fmt;
	VAImageFormat bgra_img_fmt;
	bool has_nv12_img_fmt;
	VAImageFormat nv12_img_fmt;
	bool has_sse41;
};

struct vaapi_session {
	struct vaapi_ctx *owner;
	AVCodecContext *avctx;
	AVPacket *pkt;
	AVFrame *hw_frame;
	AVFrame *sw_frame;
	struct SwsContext *sws;
	int sws_src_w;
	int sws_src_h;
	enum AVPixelFormat sws_src_fmt;
	enum AVPixelFormat sws_dst_fmt;
	bool use_vaapi;
	bool eof_sent;

	/* Hardware VA-API VPP (NV12 -> BGRA32) + ping-pong DMA-BUF export state */
	VAConfigID vpp_cfg;
	VAContextID vpp_ctx;
	VASurfaceID vpp_surfs[VAAPI_VPP_SLOTS];
	bool vpp_exported[VAAPI_VPP_SLOTS];
	uint32_t vpp_w;
	uint32_t vpp_h;
	uint32_t vpp_next_slot;
	uint32_t vpp_generation;
	bool vpp_ready;
	bool vpp_failed;
	bool vpp_dmabuf_failed;
	VAImage vpp_dl_img;
	bool vpp_dl_img_valid;
};

static enum AVCodecID
venus_codec_to_av(uint32_t codec)
{
	switch (codec) {
		case VENUS_VIDEO_CODEC_H264:  return AV_CODEC_ID_H264;
		case VENUS_VIDEO_CODEC_HEVC:  return AV_CODEC_ID_HEVC;
		case VENUS_VIDEO_CODEC_VP9:   return AV_CODEC_ID_VP9;
		case VENUS_VIDEO_CODEC_AV1:   return AV_CODEC_ID_AV1;
		case VENUS_VIDEO_CODEC_MPEG2: return AV_CODEC_ID_MPEG2VIDEO;
		case VENUS_VIDEO_CODEC_VC1:   return AV_CODEC_ID_VC1;
		default:                      return AV_CODEC_ID_NONE;
	}
}

static enum AVPixelFormat
vaapi_get_format(AVCodecContext *ctx, const enum AVPixelFormat *pix_fmts)
{
	(void)ctx;
	for (const enum AVPixelFormat *p = pix_fmts; *p != AV_PIX_FMT_NONE; p++) {
		if (*p == AV_PIX_FMT_VAAPI)
			return AV_PIX_FMT_VAAPI;
	}
	return AV_PIX_FMT_NONE;
}

#if defined(__x86_64__)
__attribute__((target("sse4.1")))
static void
copy_from_wc_row_sse41(uint8_t *dst, const uint8_t *src, size_t len)
{
	size_t off = 0;
	uintptr_t mis = (uintptr_t)src & 15U;
	if (mis != 0) {
		size_t lead = 16U - mis;
		if (lead > len)
			lead = len;
		memcpy(dst, src, lead);
		off = lead;
	}
	/* 64-byte unrolled MOVNTDQA streaming loads from uncached/WC GTT */
	while (off + 64U <= len) {
		__m128i v0 = _mm_stream_load_si128((__m128i *)(src + off));
		__m128i v1 = _mm_stream_load_si128((__m128i *)(src + off + 16U));
		__m128i v2 = _mm_stream_load_si128((__m128i *)(src + off + 32U));
		__m128i v3 = _mm_stream_load_si128((__m128i *)(src + off + 48U));
		_mm_storeu_si128((__m128i *)(dst + off), v0);
		_mm_storeu_si128((__m128i *)(dst + off + 16U), v1);
		_mm_storeu_si128((__m128i *)(dst + off + 32U), v2);
		_mm_storeu_si128((__m128i *)(dst + off + 48U), v3);
		off += 64U;
	}
	while (off + 16U <= len) {
		__m128i v = _mm_stream_load_si128((__m128i *)(src + off));
		_mm_storeu_si128((__m128i *)(dst + off), v);
		off += 16U;
	}
	if (off < len)
		memcpy(dst + off, src + off, len - off);
}
#endif

static void
copy_from_wc_rows(const struct vaapi_ctx *c, uint8_t *dst, size_t dst_stride,
	const uint8_t *src, size_t src_stride, size_t row_bytes, uint32_t height)
{
#if defined(__x86_64__)
	if (c != NULL && c->has_sse41) {
		_mm_mfence();
		for (uint32_t y = 0; y < height; y++) {
			copy_from_wc_row_sse41(dst + (size_t)y * dst_stride,
				src + (size_t)y * src_stride, row_bytes);
		}
		_mm_mfence();
		return;
	}
#else
	(void)c;
#endif
	for (uint32_t y = 0; y < height; y++) {
		memcpy(dst + (size_t)y * dst_stride,
			src + (size_t)y * src_stride, row_bytes);
	}
}

static uint32_t
probe_vaapi_profiles(VADisplay dpy, bool *out_has_vpp,
	uint32_t *out_enc_mask, uint32_t *out_enc_lp_mask)
{
	uint32_t mask = 0;
	uint32_t enc_mask = 0;
	uint32_t enc_lp_mask = 0;
	*out_has_vpp = false;
	if (out_enc_mask != NULL)
		*out_enc_mask = 0;
	if (out_enc_lp_mask != NULL)
		*out_enc_lp_mask = 0;
	int max_profiles = vaMaxNumProfiles(dpy);
	if (max_profiles <= 0 || max_profiles > 256)
		return 0;

	VAProfile *profiles = calloc((size_t)max_profiles, sizeof(*profiles));
	if (profiles == NULL)
		return 0;

	int num_profiles = 0;
	if (vaQueryConfigProfiles(dpy, profiles, &num_profiles) == VA_STATUS_SUCCESS) {
		for (int i = 0; i < num_profiles && i < max_profiles; i++) {
			VAEntrypoint eps[16];
			int num_eps = 0;
			if (vaQueryConfigEntrypoints(dpy, profiles[i], eps, &num_eps) != VA_STATUS_SUCCESS)
				continue;
			if (profiles[i] == VAProfileNone) {
				for (int j = 0; j < num_eps && j < 16; j++) {
					if (eps[j] == VAEntrypointVideoProc) {
						*out_has_vpp = true;
						break;
					}
				}
				continue;
			}
			bool has_vld = false;
			bool has_enc = false;
			bool has_enc_lp = false;
			for (int j = 0; j < num_eps && j < 16; j++) {
				if (eps[j] == VAEntrypointVLD)
					has_vld = true;
				else if (eps[j] == VAEntrypointEncSlice)
					has_enc = true;
				else if (eps[j] == VAEntrypointEncSliceLP) {
					has_enc = true;
					has_enc_lp = true;
				}
			}
			uint32_t cbit = 0;
			bool enc_candidate = false;
			switch (profiles[i]) {
				case VAProfileH264Main:
				case VAProfileH264High:
				case VAProfileH264ConstrainedBaseline:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264);
					enc_candidate = true;
					break;
				case VAProfileHEVCMain:
				case VAProfileHEVCMain10:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_HEVC);
					enc_candidate = true;
					break;
				case VAProfileVP9Profile0:
				case VAProfileVP9Profile2:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_VP9);
					enc_candidate = (profiles[i] == VAProfileVP9Profile0);
					break;
#if VA_CHECK_VERSION(1, 8, 0)
				case VAProfileAV1Profile0:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_AV1);
					enc_candidate = true;
					break;
#endif
				case VAProfileMPEG2Simple:
				case VAProfileMPEG2Main:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_MPEG2);
					break;
				case VAProfileVC1Simple:
				case VAProfileVC1Main:
				case VAProfileVC1Advanced:
					cbit = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_VC1);
					break;
				default:
					break;
			}
			if (cbit != 0) {
				if (has_vld)
					mask |= cbit;
				if (enc_candidate && has_enc) {
					enc_mask |= cbit;
					if (has_enc_lp)
						enc_lp_mask |= cbit;
				}
			}
		}
	}
	free(profiles);
	if (out_enc_mask != NULL)
		*out_enc_mask = enc_mask;
	if (out_enc_lp_mask != NULL)
		*out_enc_lp_mask = enc_lp_mask;
	return mask;
}

static void
probe_vaapi_image_formats(VADisplay dpy,
	bool *out_has_bgra, VAImageFormat *out_bgra,
	bool *out_has_nv12, VAImageFormat *out_nv12)
{
	*out_has_bgra = false;
	*out_has_nv12 = false;
	int max_fmts = vaMaxNumImageFormats(dpy);
	if (max_fmts <= 0 || max_fmts > 128)
		return;
	VAImageFormat *fmts = calloc((size_t)max_fmts, sizeof(*fmts));
	if (fmts == NULL)
		return;
	int num_fmts = 0;
	if (vaQueryImageFormats(dpy, fmts, &num_fmts) == VA_STATUS_SUCCESS) {
		for (int i = 0; i < num_fmts && i < max_fmts; i++) {
			if (!*out_has_bgra && fmts[i].fourcc == VA_FOURCC_BGRA) {
				*out_bgra = fmts[i];
				*out_has_bgra = true;
			} else if (!*out_has_nv12 && fmts[i].fourcc == VA_FOURCC_NV12) {
				*out_nv12 = fmts[i];
				*out_has_nv12 = true;
			}
		}
	}
	free(fmts);
}

static uint32_t
probe_vaapi_vpp_mem_types(VADisplay dpy)
{
	VAConfigID cfg = VA_INVALID_ID;
	if (vaCreateConfig(dpy, VAProfileNone, VAEntrypointVideoProc,
	    NULL, 0, &cfg) != VA_STATUS_SUCCESS || cfg == VA_INVALID_ID)
		return 0U;

	unsigned int num_attribs = 0;
	uint32_t mem_types = 0U;
	if (vaQuerySurfaceAttributes(dpy, cfg, NULL, &num_attribs) == VA_STATUS_SUCCESS &&
	    num_attribs > 0U && num_attribs <= 256U) {
		unsigned int alloc_attribs = num_attribs;
		VASurfaceAttrib *attribs = calloc(alloc_attribs, sizeof(*attribs));
		if (attribs != NULL) {
			if (vaQuerySurfaceAttributes(dpy, cfg, attribs, &num_attribs) == VA_STATUS_SUCCESS) {
				for (unsigned int i = 0; i < num_attribs && i < alloc_attribs; i++) {
					if (attribs[i].type == VASurfaceAttribMemoryType &&
					    attribs[i].value.type == VAGenericValueTypeInteger) {
						mem_types |= (uint32_t)attribs[i].value.value.i;
					}
				}
			}
			free(attribs);
		}
	}
	vaDestroyConfig(dpy, cfg);
	return mem_types;
}

__attribute__((visibility("default")))
void *
venus_vaapi_init(const char *drm_render_node, bool allow_sw_fallback,
	struct venus_vaapi_caps *out_caps)
{
	av_log_set_level(AV_LOG_ERROR);

	struct vaapi_ctx *c = calloc(1, sizeof(*c));
	if (c == NULL)
		return NULL;
	c->drm_fd = -1;
	c->allow_sw_fallback = allow_sw_fallback;
#if defined(__x86_64__)
	c->has_sse41 = (__builtin_cpu_supports("sse4.1") != 0);
#endif
	c->caps.abi_version = VENUS_VAAPI_ABI_VERSION;
	c->caps.max_width = 4096U;
	c->caps.max_height = 4096U;
	c->caps.pixfmt_mask = (1U << VENUS_VIDEO_PIXFMT_NV12) |
		(1U << VENUS_VIDEO_PIXFMT_BGRA32);

	const char *node = (drm_render_node != NULL && drm_render_node[0] != '\0')
		? drm_render_node : "/dev/dri/renderD128";
	if (getenv("LIBVA_DRIVERS_PATH") == NULL)
		setenv("LIBVA_DRIVERS_PATH", "/usr/lib/x86_64-linux-gnu/dri", 0);

	int fd = open(node, O_RDWR | O_CLOEXEC);
	if (fd >= 0) {
		VADisplay dpy = vaGetDisplayDRM(fd);
		int major = 0, minor = 0;
		if (dpy != NULL && vaInitialize(dpy, &major, &minor) == VA_STATUS_SUCCESS) {
			bool has_vpp = false;
			uint32_t enc_mask = 0;
			uint32_t enc_lp_mask = 0;
			uint32_t mask = probe_vaapi_profiles(dpy, &has_vpp,
				&enc_mask, &enc_lp_mask);
			AVBufferRef *hw_ctx = NULL;
			if (mask != 0 || enc_mask != 0) {
				/* Share the exact same VADisplay between FFmpeg decode/encode and VA-API VPP. */
				hw_ctx = av_hwdevice_ctx_alloc(AV_HWDEVICE_TYPE_VAAPI);
				if (hw_ctx != NULL) {
					AVHWDeviceContext *dev_ctx = (AVHWDeviceContext *)hw_ctx->data;
					AVVAAPIDeviceContext *va_hwctx = (AVVAAPIDeviceContext *)dev_ctx->hwctx;
					va_hwctx->display = dpy;
					if (av_hwdevice_ctx_init(hw_ctx) < 0)
						av_buffer_unref(&hw_ctx);
				}
			}
			if ((mask != 0 || enc_mask != 0) && hw_ctx != NULL) {
				c->drm_fd = fd;
				c->va_dpy = dpy;
				c->hw_device_ctx = hw_ctx;
				c->has_vpp = has_vpp;
				c->vpp_mem_types = has_vpp ? probe_vaapi_vpp_mem_types(dpy) : 0U;
				probe_vaapi_image_formats(dpy,
					&c->has_bgra_img_fmt, &c->bgra_img_fmt,
					&c->has_nv12_img_fmt, &c->nv12_img_fmt);
				c->caps.hw_backend = 1U;
				c->caps.codec_mask = mask;
				const char *vendor = vaQueryVendorString(dpy);
				snprintf(c->caps.driver_name, sizeof(c->caps.driver_name),
					"%s", vendor != NULL ? vendor : "vaapi");

				c->enc_lp_mask = enc_lp_mask;
				c->enc_caps.hw_backend = 1U;
				c->enc_caps.codec_mask = enc_mask;
				c->enc_caps.max_width = 4096U;
				c->enc_caps.max_height = 4096U;
				c->enc_caps.in_pixfmt_mask = (1U << VENUS_VIDEO_PIXFMT_NV12) |
					(1U << VENUS_VIDEO_PIXFMT_BGRA32);
				c->enc_caps.flags = (c->has_vpp
					? (VENUS_VIDEO_ENC_CAP_VPP | VENUS_VIDEO_ENC_CAP_KMS_CAPTURE)
					: 0U);
				snprintf(c->enc_caps.driver_name, sizeof(c->enc_caps.driver_name),
					"%s", c->caps.driver_name);

				fprintf(stderr, "venus_vaapi: VA-API %d.%d ready '%s' (dec=0x%x enc=0x%x lp=0x%x vpp=%d vpp_mem=0x%x bgra_img=%d nv12_img=%d sse41=%d)\n",
					major, minor, c->caps.driver_name, c->caps.codec_mask,
					c->enc_caps.codec_mask, c->enc_lp_mask,
					c->has_vpp ? 1 : 0, c->vpp_mem_types,
					c->has_bgra_img_fmt ? 1 : 0,
					c->has_nv12_img_fmt ? 1 : 0, c->has_sse41 ? 1 : 0);
			} else {
				vaTerminate(dpy);
				close(fd);
			}
		} else {
			close(fd);
		}
	}

	if (c->caps.hw_backend == 0) {
		if (!allow_sw_fallback) {
			free(c);
			return NULL;
		}
		/* Loopback TDD mode: advertise codecs compiled into libavcodec */
		uint32_t sw_mask = 0;
		for (uint32_t cid = VENUS_VIDEO_CODEC_H264; cid <= VENUS_VIDEO_CODEC_VC1; cid++) {
			if (avcodec_find_decoder(venus_codec_to_av(cid)) != NULL)
				sw_mask |= VENUS_VIDEO_CODEC_BIT(cid);
		}
		if (sw_mask == 0) {
			free(c);
			return NULL;
		}
		c->caps.codec_mask = sw_mask;
		snprintf(c->caps.driver_name, sizeof(c->caps.driver_name),
			"sw-test-loopback");

		uint32_t sw_enc_mask = 0;
		for (uint32_t cid = VENUS_VIDEO_CODEC_H264; cid <= VENUS_VIDEO_CODEC_AV1; cid++) {
			if (avcodec_find_encoder(venus_codec_to_av(cid)) != NULL)
				sw_enc_mask |= VENUS_VIDEO_CODEC_BIT(cid);
		}
		c->enc_caps.hw_backend = 0U;
		c->enc_caps.codec_mask = sw_enc_mask;
		c->enc_caps.max_width = 4096U;
		c->enc_caps.max_height = 4096U;
		c->enc_caps.in_pixfmt_mask = (1U << VENUS_VIDEO_PIXFMT_NV12) |
			(1U << VENUS_VIDEO_PIXFMT_BGRA32);
		c->enc_caps.flags = 0U;
		snprintf(c->enc_caps.driver_name, sizeof(c->enc_caps.driver_name),
			"sw-test-loopback");
	}

	if (out_caps != NULL)
		*out_caps = c->caps;
	return c;
}

__attribute__((visibility("default")))
void
venus_vaapi_shutdown(void *ctx)
{
	struct vaapi_ctx *c = (struct vaapi_ctx *)ctx;
	if (c == NULL)
		return;
	if (c->hw_device_ctx != NULL)
		av_buffer_unref(&c->hw_device_ctx);
	if (c->va_dpy != NULL)
		vaTerminate(c->va_dpy);
	if (c->drm_fd >= 0)
		close(c->drm_fd);
	free(c);
}

static void
vpp_session_destroy(struct vaapi_session *s)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL)
		return;
	VADisplay dpy = s->owner->va_dpy;
	if (s->vpp_dl_img_valid) {
		vaDestroyImage(dpy, s->vpp_dl_img.image_id);
		memset(&s->vpp_dl_img, 0, sizeof(s->vpp_dl_img));
		s->vpp_dl_img_valid = false;
	}
	if (s->vpp_ctx != VA_INVALID_ID) {
		vaDestroyContext(dpy, s->vpp_ctx);
		s->vpp_ctx = VA_INVALID_ID;
	}
	for (uint32_t i = 0; i < VAAPI_VPP_SLOTS; i++) {
		if (s->vpp_surfs[i] != VA_INVALID_SURFACE) {
			vaDestroySurfaces(dpy, &s->vpp_surfs[i], 1);
			s->vpp_surfs[i] = VA_INVALID_SURFACE;
		}
		s->vpp_exported[i] = false;
	}
	if (s->vpp_cfg != VA_INVALID_ID) {
		vaDestroyConfig(dpy, s->vpp_cfg);
		s->vpp_cfg = VA_INVALID_ID;
	}
	s->vpp_w = 0;
	s->vpp_h = 0;
	s->vpp_ready = false;
}

static bool
vpp_session_ensure(struct vaapi_session *s, uint32_t w, uint32_t h)
{
	if (s->vpp_failed || s->owner == NULL || !s->owner->has_vpp ||
	    s->owner->va_dpy == NULL)
		return false;
	if (s->vpp_ready && s->vpp_w == w && s->vpp_h == h)
		return true;

	vpp_session_destroy(s);
	VADisplay dpy = s->owner->va_dpy;

	if (vaCreateConfig(dpy, VAProfileNone, VAEntrypointVideoProc,
	    NULL, 0, &s->vpp_cfg) != VA_STATUS_SUCCESS) {
		s->vpp_cfg = VA_INVALID_ID;
		s->vpp_failed = true;
		return false;
	}

	VASurfaceAttrib attr;
	memset(&attr, 0, sizeof(attr));
	attr.type = VASurfaceAttribPixelFormat;
	attr.flags = VA_SURFACE_ATTRIB_SETTABLE;
	attr.value.type = VAGenericValueTypeInteger;
	attr.value.value.i = VA_FOURCC_BGRA;

	if (vaCreateSurfaces(dpy, VA_RT_FORMAT_RGB32, w, h,
	    s->vpp_surfs, VAAPI_VPP_SLOTS, &attr, 1) != VA_STATUS_SUCCESS) {
		for (uint32_t i = 0; i < VAAPI_VPP_SLOTS; i++)
			s->vpp_surfs[i] = VA_INVALID_SURFACE;
		vpp_session_destroy(s);
		s->vpp_failed = true;
		return false;
	}

	if (vaCreateContext(dpy, s->vpp_cfg, (int)w, (int)h, VA_PROGRESSIVE,
	    s->vpp_surfs, VAAPI_VPP_SLOTS, &s->vpp_ctx) != VA_STATUS_SUCCESS) {
		s->vpp_ctx = VA_INVALID_ID;
		vpp_session_destroy(s);
		s->vpp_failed = true;
		return false;
	}

	if (++s->vpp_generation == 0)
		s->vpp_generation = 1U;
	s->vpp_w = w;
	s->vpp_h = h;
	s->vpp_next_slot = 0;
	s->vpp_ready = true;
	s->vpp_dmabuf_failed = false;
	return true;
}

static bool
vpp_convert_nv12_to_bgra(struct vaapi_session *s, const AVFrame *hw_frame,
	uint32_t *out_slot)
{
	uint32_t w = (uint32_t)hw_frame->width;
	uint32_t h = (uint32_t)hw_frame->height;
	if (!vpp_session_ensure(s, w, h))
		return false;

	VADisplay dpy = s->owner->va_dpy;
	VASurfaceID src_surf = (VASurfaceID)(uintptr_t)hw_frame->data[3];
	if (src_surf == VA_INVALID_SURFACE)
		return false;

	uint32_t slot = s->vpp_next_slot % VAAPI_VPP_SLOTS;
	VASurfaceID dst_surf = s->vpp_surfs[slot];

	VARectangle rect;
	rect.x = 0;
	rect.y = 0;
	rect.width = (uint16_t)w;
	rect.height = (uint16_t)h;

	VAProcPipelineParameterBuffer param;
	memset(&param, 0, sizeof(param));
	param.surface = src_surf;
	param.surface_region = &rect;
	param.output_region = &rect;
	param.output_background_color = 0x00000000U;
	param.surface_color_standard = (w >= 1280U || h >= 720U)
		? VAProcColorStandardBT709 : VAProcColorStandardBT601;
	param.output_color_standard = VAProcColorStandardNone;
	param.filter_flags = VA_FILTER_SCALING_FAST;

	VABufferID param_buf = VA_INVALID_ID;
	if (vaCreateBuffer(dpy, s->vpp_ctx, VAProcPipelineParameterBufferType,
	    sizeof(param), 1, &param, &param_buf) != VA_STATUS_SUCCESS)
		return false;

	VAStatus st = vaBeginPicture(dpy, s->vpp_ctx, dst_surf);
	if (st == VA_STATUS_SUCCESS) {
		st = vaRenderPicture(dpy, s->vpp_ctx, &param_buf, 1);
		VAStatus end_st = vaEndPicture(dpy, s->vpp_ctx);
		if (st == VA_STATUS_SUCCESS)
			st = end_st;
	}
	vaDestroyBuffer(dpy, param_buf);

	if (st != VA_STATUS_SUCCESS)
		return false;

	if (vaSyncSurface(dpy, dst_surf) != VA_STATUS_SUCCESS)
		return false;

	s->vpp_next_slot = (slot + 1U) % VAAPI_VPP_SLOTS;
	*out_slot = slot;
	return true;
}

static bool
vpp_export_dmabuf(struct vaapi_session *s, uint32_t slot,
	struct venus_vaapi_frame_info *out_info)
{
	if (s->vpp_dmabuf_failed || slot >= VAAPI_VPP_SLOTS)
		return false;

	if (s->vpp_exported[slot]) {
		out_info->frame_flags |= VENUS_VAAPI_FRAME_FLAG_DMABUF;
		out_info->export_dmabuf_fd = -1;
		out_info->export_slot = slot;
		out_info->export_generation = s->vpp_generation;
		return true;
	}

	VADisplay dpy = s->owner->va_dpy;
	VASurfaceID surf = s->vpp_surfs[slot];
	VADRMPRIMESurfaceDescriptor desc;
	memset(&desc, 0, sizeof(desc));
	for (uint32_t i = 0; i < 4; i++)
		desc.objects[i].fd = -1;

	VAStatus st = vaExportSurfaceHandle(dpy, surf,
		VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
		VA_EXPORT_SURFACE_READ_ONLY | VA_EXPORT_SURFACE_SEPARATE_LAYERS,
		&desc);
	if (st != VA_STATUS_SUCCESS) {
		memset(&desc, 0, sizeof(desc));
		for (uint32_t i = 0; i < 4; i++)
			desc.objects[i].fd = -1;
		st = vaExportSurfaceHandle(dpy, surf,
			VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
			VA_EXPORT_SURFACE_READ_ONLY | VA_EXPORT_SURFACE_COMPOSED_LAYERS,
			&desc);
	}
	if (st != VA_STATUS_SUCCESS) {
		s->vpp_dmabuf_failed = true;
		return false;
	}

	if (desc.num_objects != 1U || desc.num_layers != 1U ||
	    desc.layers[0].num_planes != 1U ||
	    desc.layers[0].object_index[0] != 0U ||
	    desc.objects[0].fd < 0 ||
	    (desc.layers[0].drm_format != 0x34325241U /* ARGB8888 */ &&
	     desc.layers[0].drm_format != 0x34325258U /* XRGB8888 */) ||
	    desc.layers[0].pitch[0] < s->vpp_w * 4U) {
		for (uint32_t i = 0; i < desc.num_objects && i < 4U; i++) {
			if (desc.objects[i].fd >= 0)
				close(desc.objects[i].fd);
		}
		s->vpp_dmabuf_failed = true;
		return false;
	}

	s->vpp_exported[slot] = true;
	out_info->frame_flags |= VENUS_VAAPI_FRAME_FLAG_DMABUF;
	out_info->export_dmabuf_fd = desc.objects[0].fd;
	out_info->export_slot = slot;
	out_info->export_generation = s->vpp_generation;
	out_info->export_pitch = desc.layers[0].pitch[0];
	out_info->export_offset = desc.layers[0].offset[0];
	out_info->export_drm_fourcc = desc.layers[0].drm_format;
	out_info->export_size = desc.objects[0].size;
	out_info->export_modifier = desc.objects[0].drm_format_modifier;
	return true;
}

static bool
vpp_download_bgra_to_shm(struct vaapi_session *s, uint32_t slot,
	uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_frame_info *out_info)
{
	uint32_t w = s->vpp_w;
	uint32_t h = s->vpp_h;
	uint32_t dst_stride = w * 4U;
	uint64_t total = (uint64_t)dst_stride * (uint64_t)h;
	if (out_buf == NULL || total > out_buf_size || total > UINT32_MAX)
		return false;

	VADisplay dpy = s->owner->va_dpy;
	VASurfaceID surf = s->vpp_surfs[slot];

	/* Fast path A: vaDeriveImage + SSE4.1 MOVNTDQA WC readback */
	VAImage derived;
	memset(&derived, 0, sizeof(derived));
	if (vaDeriveImage(dpy, surf, &derived) == VA_STATUS_SUCCESS) {
		if (derived.format.fourcc == VA_FOURCC_BGRA &&
		    derived.num_planes >= 1 && derived.pitches[0] >= dst_stride) {
			void *mapped = NULL;
			if (vaMapBuffer(dpy, derived.buf, &mapped) == VA_STATUS_SUCCESS &&
			    mapped != NULL) {
				const uint8_t *src = (const uint8_t *)mapped + derived.offsets[0];
				copy_from_wc_rows(s->owner, out_buf, dst_stride,
					src, derived.pitches[0], dst_stride, h);
				vaUnmapBuffer(dpy, derived.buf);
				vaDestroyImage(dpy, derived.image_id);
				out_info->width = w;
				out_info->height = h;
				out_info->stride = dst_stride;
				out_info->uv_offset = 0;
				out_info->uv_stride = 0;
				out_info->out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
				out_info->frame_bytes = (uint32_t)total;
				return true;
			}
		}
		vaDestroyImage(dpy, derived.image_id);
	}

	/* Fast path B: cached vaCreateImage + vaGetImage + MOVNTDQA */
	if (!s->vpp_dl_img_valid && s->owner->has_bgra_img_fmt) {
		VAImageFormat fmt = s->owner->bgra_img_fmt;
		if (vaCreateImage(dpy, &fmt, (int)w, (int)h, &s->vpp_dl_img) == VA_STATUS_SUCCESS)
			s->vpp_dl_img_valid = true;
	}
	if (s->vpp_dl_img_valid && s->vpp_dl_img.pitches[0] >= dst_stride) {
		if (vaGetImage(dpy, surf, 0, 0, w, h, s->vpp_dl_img.image_id) == VA_STATUS_SUCCESS) {
			void *mapped = NULL;
			if (vaMapBuffer(dpy, s->vpp_dl_img.buf, &mapped) == VA_STATUS_SUCCESS &&
			    mapped != NULL) {
				const uint8_t *src = (const uint8_t *)mapped + s->vpp_dl_img.offsets[0];
				copy_from_wc_rows(s->owner, out_buf, dst_stride,
					src, s->vpp_dl_img.pitches[0], dst_stride, h);
				vaUnmapBuffer(dpy, s->vpp_dl_img.buf);
				out_info->width = w;
				out_info->height = h;
				out_info->stride = dst_stride;
				out_info->uv_offset = 0;
				out_info->uv_stride = 0;
				out_info->out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
				out_info->frame_bytes = (uint32_t)total;
				return true;
			}
		}
	}

	return false;
}

__attribute__((visibility("default")))
void *
venus_vaapi_session_create(void *ctx, uint32_t codec, uint32_t width,
	uint32_t height, const uint8_t *extradata, uint32_t extradata_size,
	uint32_t *out_hw_active)
{
	struct vaapi_ctx *c = (struct vaapi_ctx *)ctx;
	if (c == NULL)
		return NULL;
	enum AVCodecID av_id = venus_codec_to_av(codec);
	if (av_id == AV_CODEC_ID_NONE || codec >= 32U)
		return NULL;
	if ((c->caps.codec_mask & VENUS_VIDEO_CODEC_BIT(codec)) == 0)
		return NULL;
	if (width < 16U || height < 16U ||
	    width > c->caps.max_width || height > c->caps.max_height)
		return NULL;

	const AVCodec *dec = avcodec_find_decoder(av_id);
	if (dec == NULL)
		return NULL;

	struct vaapi_session *s = calloc(1, sizeof(*s));
	if (s == NULL)
		return NULL;
	s->owner = c;
	s->vpp_cfg = VA_INVALID_ID;
	s->vpp_ctx = VA_INVALID_ID;
	for (uint32_t i = 0; i < VAAPI_VPP_SLOTS; i++)
		s->vpp_surfs[i] = VA_INVALID_SURFACE;

	s->avctx = avcodec_alloc_context3(dec);
	s->pkt = av_packet_alloc();
	s->hw_frame = av_frame_alloc();
	s->sw_frame = av_frame_alloc();
	if (s->avctx == NULL || s->pkt == NULL || s->hw_frame == NULL || s->sw_frame == NULL)
		goto fail;

	s->avctx->width = (int)width;
	s->avctx->height = (int)height;
	s->avctx->thread_count = (c->hw_device_ctx != NULL) ? 1 : 2;
	s->avctx->pkt_timebase = (AVRational){ 1, 1000000 };

	if (extradata != NULL && extradata_size > 0) {
		s->avctx->extradata = av_mallocz((size_t)extradata_size + AV_INPUT_BUFFER_PADDING_SIZE);
		if (s->avctx->extradata == NULL)
			goto fail;
		memcpy(s->avctx->extradata, extradata, extradata_size);
		s->avctx->extradata_size = (int)extradata_size;
	}

	if (c->hw_device_ctx != NULL) {
		s->avctx->hw_device_ctx = av_buffer_ref(c->hw_device_ctx);
		if (s->avctx->hw_device_ctx == NULL)
			goto fail;
		s->avctx->get_format = vaapi_get_format;
		s->use_vaapi = true;
	}

	int open_rc = avcodec_open2(s->avctx, dec, NULL);
	if (open_rc < 0) {
		fprintf(stderr, "venus_vaapi: avcodec_open2(codec=%u %ux%u) failed rc=%d\n",
			codec, width, height, open_rc);
		fflush(stderr);
		goto fail;
	}

	if (out_hw_active != NULL)
		*out_hw_active = s->use_vaapi ? 1U : 0U;
	return s;

fail:
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);
	if (s->pkt != NULL)
		av_packet_free(&s->pkt);
	if (s->hw_frame != NULL)
		av_frame_free(&s->hw_frame);
	if (s->sw_frame != NULL)
		av_frame_free(&s->sw_frame);
	free(s);
	return NULL;
}

static int
copy_frame_to_output(struct vaapi_session *s, const AVFrame *src,
	uint32_t out_pixfmt, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_frame_info *out_info)
{
	uint32_t max_w = (s->owner != NULL && s->owner->caps.max_width > 0)
		? s->owner->caps.max_width : VENUS_VIDEO_MAX_DIMENSION;
	uint32_t max_h = (s->owner != NULL && s->owner->caps.max_height > 0)
		? s->owner->caps.max_height : VENUS_VIDEO_MAX_DIMENSION;
	if (out_buf == NULL || src->width <= 0 || src->height <= 0 ||
	    (uint32_t)src->width > max_w ||
	    (uint32_t)src->height > max_h)
		return VENUS_ERR_INVALID;

	uint32_t w = (uint32_t)src->width;
	uint32_t h = (uint32_t)src->height;

	if (out_pixfmt == VENUS_VIDEO_PIXFMT_NV12) {
		uint32_t y_stride = (w + 63U) & ~63U;
		uint32_t uv_h = (h + 1U) / 2U;
		uint64_t y_bytes = (uint64_t)y_stride * (uint64_t)h;
		uint64_t uv_bytes = (uint64_t)y_stride * (uint64_t)uv_h;
		uint64_t total = y_bytes + uv_bytes;
		if (total > out_buf_size || total > UINT32_MAX)
			return VENUS_ERR_NOBUFS;

		uint8_t *dst_y = out_buf;
		uint8_t *dst_uv = out_buf + y_bytes;
		uint32_t uv_w = (w + 1U) & ~1U;
		if (src->format == AV_PIX_FMT_NV12 && src->data[0] != NULL && src->data[1] != NULL &&
		    src->linesize[0] >= (int)w && src->linesize[1] >= (int)uv_w) {
			for (uint32_t y = 0; y < h; y++)
				memcpy(dst_y + (size_t)y * y_stride,
					src->data[0] + (size_t)y * (size_t)src->linesize[0], w);
			for (uint32_t y = 0; y < uv_h; y++)
				memcpy(dst_uv + (size_t)y * y_stride,
					src->data[1] + (size_t)y * (size_t)src->linesize[1], uv_w);
		} else {
			if (s->sws == NULL || s->sws_src_w != (int)w || s->sws_src_h != (int)h ||
			    s->sws_src_fmt != (enum AVPixelFormat)src->format ||
			    s->sws_dst_fmt != AV_PIX_FMT_NV12) {
				if (s->sws != NULL)
					sws_freeContext(s->sws);
				s->sws = sws_getContext((int)w, (int)h, (enum AVPixelFormat)src->format,
					(int)w, (int)h, AV_PIX_FMT_NV12, SWS_BILINEAR, NULL, NULL, NULL);
				s->sws_src_w = (int)w;
				s->sws_src_h = (int)h;
				s->sws_src_fmt = (enum AVPixelFormat)src->format;
				s->sws_dst_fmt = AV_PIX_FMT_NV12;
			}
			if (s->sws == NULL)
				return VENUS_ERR_NOMEM;
			uint8_t *dst_planes[4] = { dst_y, dst_uv, NULL, NULL };
			int dst_lines[4] = { (int)y_stride, (int)y_stride, 0, 0 };
			sws_scale(s->sws, (const uint8_t *const *)src->data, src->linesize,
				0, (int)h, dst_planes, dst_lines);
		}
		out_info->width = w;
		out_info->height = h;
		out_info->stride = y_stride;
		out_info->uv_offset = (uint32_t)y_bytes;
		out_info->uv_stride = y_stride;
		out_info->out_pixfmt = VENUS_VIDEO_PIXFMT_NV12;
		out_info->frame_bytes = (uint32_t)total;
		return 0;
	}

	if (out_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32) {
		uint32_t stride = w * 4U;
		uint64_t total = (uint64_t)stride * (uint64_t)h;
		if (total > out_buf_size || total > UINT32_MAX)
			return VENUS_ERR_NOBUFS;

		if (s->sws == NULL || s->sws_src_w != (int)w || s->sws_src_h != (int)h ||
		    s->sws_src_fmt != (enum AVPixelFormat)src->format ||
		    s->sws_dst_fmt != AV_PIX_FMT_BGRA) {
			if (s->sws != NULL)
				sws_freeContext(s->sws);
			s->sws = sws_getContext((int)w, (int)h, (enum AVPixelFormat)src->format,
				(int)w, (int)h, AV_PIX_FMT_BGRA, SWS_BILINEAR, NULL, NULL, NULL);
			s->sws_src_w = (int)w;
			s->sws_src_h = (int)h;
			s->sws_src_fmt = (enum AVPixelFormat)src->format;
			s->sws_dst_fmt = AV_PIX_FMT_BGRA;
		}
		if (s->sws == NULL)
			return VENUS_ERR_NOMEM;
		uint8_t *dst_planes[4] = { out_buf, NULL, NULL, NULL };
		int dst_lines[4] = { (int)stride, 0, 0, 0 };
		sws_scale(s->sws, (const uint8_t *const *)src->data, src->linesize,
			0, (int)h, dst_planes, dst_lines);

		out_info->width = w;
		out_info->height = h;
		out_info->stride = stride;
		out_info->uv_offset = 0;
		out_info->uv_stride = 0;
		out_info->out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
		out_info->frame_bytes = (uint32_t)total;
		return 0;
	}

	return VENUS_ERR_INVALID;
}

__attribute__((visibility("default")))
int
venus_vaapi_session_decode(void *ctx, void *sess, const uint8_t *pkt_data,
	uint32_t pkt_size, int64_t pts, uint32_t flags, uint32_t out_pixfmt,
	uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_frame_info *out_info)
{
	(void)ctx;
	struct vaapi_session *s = (struct vaapi_session *)sess;
	if (s == NULL || out_info == NULL || pkt_size > VENUS_VIDEO_MAX_PACKET_SIZE)
		return VENUS_ERR_INVALID;

	memset(out_info, 0, sizeof(*out_info));
	out_info->export_dmabuf_fd = -1;

	if ((flags & VENUS_VIDEO_DECODE_FLAG_RESET) != 0) {
		avcodec_flush_buffers(s->avctx);
		s->eof_sent = false;
		out_info->decode_status = VENUS_VIDEO_STATUS_NEED_MORE_DATA;
		return 0;
	}

	bool want_scanout = (flags & VENUS_VIDEO_DECODE_FLAG_EXPORT_SCANOUT) != 0;
	if (out_buf == NULL && !want_scanout)
		return VENUS_ERR_INVALID;

	av_frame_unref(s->hw_frame);
	av_frame_unref(s->sw_frame);
	bool have_frame = false;

	int send_rc = 0;
	if ((flags & VENUS_VIDEO_DECODE_FLAG_FLUSH) != 0) {
		if (!s->eof_sent) {
			send_rc = avcodec_send_packet(s->avctx, NULL);
			s->eof_sent = true;
		}
	} else if (pkt_data != NULL && pkt_size > 0) {
		/* Allocate padded packet buffer (FFmpeg requires AV_INPUT_BUFFER_PADDING_SIZE). */
		av_packet_unref(s->pkt);
		if (av_new_packet(s->pkt, (int)pkt_size) < 0)
			return VENUS_ERR_NOMEM;
		memcpy(s->pkt->data, pkt_data, pkt_size);
		s->pkt->pts = pts;
		s->pkt->dts = pts;
		send_rc = avcodec_send_packet(s->avctx, s->pkt);
		if (send_rc == AVERROR(EAGAIN)) {
			/* Drain one queued frame first so the new packet is never dropped */
			if (avcodec_receive_frame(s->avctx, s->hw_frame) == 0) {
				have_frame = true;
				send_rc = avcodec_send_packet(s->avctx, s->pkt);
			}
		}
		av_packet_unref(s->pkt);
	}

	if (!have_frame && send_rc < 0 && send_rc != AVERROR(EAGAIN) && send_rc != AVERROR_EOF) {
		/* Malformed packet: report protocol error safely without crashing */
		fprintf(stderr, "venus_vaapi: avcodec_send_packet(pkt=%u) failed rc=%d\n",
			pkt_size, send_rc);
		fflush(stderr);
		out_info->decode_status = VENUS_VIDEO_STATUS_NEED_MORE_DATA;
		return VENUS_ERR_PROTO;
	}

	int rcv_rc = have_frame ? 0 : avcodec_receive_frame(s->avctx, s->hw_frame);
	if (rcv_rc == AVERROR(EAGAIN)) {
		out_info->decode_status = VENUS_VIDEO_STATUS_NEED_MORE_DATA;
		return 0;
	}
	if (rcv_rc == AVERROR_EOF) {
		out_info->decode_status = VENUS_VIDEO_STATUS_EOF;
		return 0;
	}
	if (rcv_rc < 0) {
		fprintf(stderr, "venus_vaapi: avcodec_receive_frame failed rc=%d\n", rcv_rc);
		fflush(stderr);
		return VENUS_ERR_PROTO;
	}

	uint32_t max_w = (s->owner != NULL && s->owner->caps.max_width > 0)
		? s->owner->caps.max_width : VENUS_VIDEO_MAX_DIMENSION;
	uint32_t max_h = (s->owner != NULL && s->owner->caps.max_height > 0)
		? s->owner->caps.max_height : VENUS_VIDEO_MAX_DIMENSION;
	if (s->hw_frame->width <= 0 || s->hw_frame->height <= 0 ||
	    (uint32_t)s->hw_frame->width > max_w ||
	    (uint32_t)s->hw_frame->height > max_h)
		return VENUS_ERR_INVALID;

	/* Fast hardware VA-API VPP path: GPU NV12 -> BGRA32 (zero CPU sws_scale!) */
	if (s->hw_frame->format == AV_PIX_FMT_VAAPI &&
	    out_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32 &&
	    s->owner != NULL && s->owner->has_vpp) {
		uint32_t vpp_slot = 0;
		if (vpp_convert_nv12_to_bgra(s, s->hw_frame, &vpp_slot)) {
			out_info->frame_flags |= VENUS_VAAPI_FRAME_FLAG_VPP;
			bool dmabuf_ok = false;
			if (want_scanout)
				dmabuf_ok = vpp_export_dmabuf(s, vpp_slot, out_info);

			if (out_buf == NULL) {
				if (!dmabuf_ok)
					return VENUS_ERR_NOTSUP;
				out_info->width = (uint32_t)s->hw_frame->width;
				out_info->height = (uint32_t)s->hw_frame->height;
				out_info->stride = out_info->width * 4U;
				out_info->out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
				out_info->frame_bytes = 0;
				out_info->decode_status = VENUS_VIDEO_STATUS_FRAME_READY;
				out_info->pts = (s->hw_frame->best_effort_timestamp != AV_NOPTS_VALUE)
					? s->hw_frame->best_effort_timestamp : pts;
				out_info->interlaced = (s->hw_frame->flags & AV_FRAME_FLAG_INTERLACED) ? 1U : 0U;
				return 0;
			}

			if (vpp_download_bgra_to_shm(s, vpp_slot, out_buf, out_buf_size, out_info)) {
				out_info->decode_status = VENUS_VIDEO_STATUS_FRAME_READY;
				out_info->pts = (s->hw_frame->best_effort_timestamp != AV_NOPTS_VALUE)
					? s->hw_frame->best_effort_timestamp : pts;
				out_info->interlaced = (s->hw_frame->flags & AV_FRAME_FLAG_INTERLACED) ? 1U : 0U;
				return 0;
			}
			/* If SHM download failed (e.g. out_buf_size too small), close any newly exported fd */
			if (out_info->export_dmabuf_fd >= 0) {
				close(out_info->export_dmabuf_fd);
				out_info->export_dmabuf_fd = -1;
				s->vpp_exported[vpp_slot] = false;
			}
			out_info->frame_flags = 0;
		}
	}

	if (out_buf == NULL)
		return VENUS_ERR_NOTSUP;

	const AVFrame *src = s->hw_frame;
	if (s->hw_frame->format == AV_PIX_FMT_VAAPI) {
		int xfer_rc = av_hwframe_transfer_data(s->sw_frame, s->hw_frame, 0);
		if (xfer_rc < 0) {
			fprintf(stderr, "venus_vaapi: av_hwframe_transfer_data(%dx%d) failed rc=%d\n",
				s->hw_frame->width, s->hw_frame->height, xfer_rc);
			fflush(stderr);
			return VENUS_ERR_IO;
		}
		s->sw_frame->pts = s->hw_frame->pts;
		s->sw_frame->best_effort_timestamp = s->hw_frame->best_effort_timestamp;
		s->sw_frame->flags = s->hw_frame->flags;
		src = s->sw_frame;
	}

	int copy_rc = copy_frame_to_output(s, src, out_pixfmt, out_buf,
		out_buf_size, out_info);
	if (copy_rc != 0)
		return copy_rc;

	out_info->decode_status = VENUS_VIDEO_STATUS_FRAME_READY;
	out_info->pts = (src->best_effort_timestamp != AV_NOPTS_VALUE)
		? src->best_effort_timestamp : pts;
	out_info->interlaced = (src->flags & AV_FRAME_FLAG_INTERLACED) ? 1U : 0U;
	return 0;
}

__attribute__((visibility("default")))
void
venus_vaapi_session_destroy(void *ctx, void *sess)
{
	(void)ctx;
	struct vaapi_session *s = (struct vaapi_session *)sess;
	if (s == NULL)
		return;
	vpp_session_destroy(s);
	if (s->sws != NULL)
		sws_freeContext(s->sws);
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);
	if (s->pkt != NULL)
		av_packet_free(&s->pkt);
	if (s->hw_frame != NULL)
		av_frame_free(&s->hw_frame);
	if (s->sw_frame != NULL)
		av_frame_free(&s->sw_frame);
	free(s);
}

/* -------------------------------------------------------------------------- */
/* Hardware VA-API Video Encoder & Zero-Copy KMS DMA-BUF Capture              */
/* -------------------------------------------------------------------------- */

struct vaapi_enc_session {
	struct vaapi_ctx *owner;
	AVCodecContext *avctx;
	AVBufferRef *hw_frames_ctx;
	AVPacket *pkt;
	AVFrame *hw_frame;
	AVFrame *sw_frame;
	struct SwsContext *sws;
	int sws_src_w;
	int sws_src_h;
	enum AVPixelFormat sws_src_fmt;
	enum AVPixelFormat sws_dst_fmt;

	uint32_t codec;
	uint32_t src_w;
	uint32_t src_h;
	uint32_t enc_w;
	uint32_t enc_h;
	uint32_t in_pixfmt;
	uint32_t bitrate_kbps;
	uint32_t fps_num;
	uint32_t fps_den;
	uint32_t gop_size;
	uint32_t flags;
	bool use_vaapi;
	bool force_next_idr;

	/* Hardware VA-API VPP (BGRA32/NV12 -> encoder NV12 + GPU scaling) */
	VAConfigID vpp_cfg;
	VAContextID vpp_ctx;
	bool vpp_ready;
	bool vpp_failed;

	/* Cached ping-pong KMS DMA-BUF imported VASurfaceIDs */
	struct venus_vaapi_dmabuf_import_slot imports[VAAPI_ENC_IMPORT_SLOTS];

	/* Cached SHM upload staging surface + image */
	VASurfaceID shm_surf;
	uint32_t shm_surf_w;
	uint32_t shm_surf_h;
	uint32_t shm_surf_pixfmt;
	VAImage shm_img;
	bool shm_img_valid;
};

static uint64_t
vaapi_monotonic_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *
venus_codec_to_vaapi_enc_name(uint32_t codec)
{
	switch (codec) {
		case VENUS_VIDEO_CODEC_H264: return "h264_vaapi";
		case VENUS_VIDEO_CODEC_HEVC: return "hevc_vaapi";
		case VENUS_VIDEO_CODEC_VP9:  return "vp9_vaapi";
		case VENUS_VIDEO_CODEC_AV1:  return "av1_vaapi";
		default:                     return NULL;
	}
}

static void
enc_vpp_destroy(struct vaapi_enc_session *s)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL)
		return;
	VADisplay dpy = s->owner->va_dpy;
	if (s->vpp_ctx != VA_INVALID_ID) {
		vaDestroyContext(dpy, s->vpp_ctx);
		s->vpp_ctx = VA_INVALID_ID;
	}
	if (s->vpp_cfg != VA_INVALID_ID) {
		vaDestroyConfig(dpy, s->vpp_cfg);
		s->vpp_cfg = VA_INVALID_ID;
	}
	s->vpp_ready = false;
}

static bool
enc_vpp_ensure(struct vaapi_enc_session *s)
{
	if (s == NULL || s->vpp_failed || s->owner == NULL ||
	    !s->owner->has_vpp || s->owner->va_dpy == NULL)
		return false;
	if (s->vpp_ready)
		return true;

	VADisplay dpy = s->owner->va_dpy;
	if (vaCreateConfig(dpy, VAProfileNone, VAEntrypointVideoProc,
	    NULL, 0, &s->vpp_cfg) != VA_STATUS_SUCCESS) {
		s->vpp_cfg = VA_INVALID_ID;
		s->vpp_failed = true;
		return false;
	}
	if (vaCreateContext(dpy, s->vpp_cfg, (int)s->enc_w, (int)s->enc_h,
	    VA_PROGRESSIVE, NULL, 0, &s->vpp_ctx) != VA_STATUS_SUCCESS) {
		s->vpp_ctx = VA_INVALID_ID;
		enc_vpp_destroy(s);
		s->vpp_failed = true;
		return false;
	}
	s->vpp_ready = true;
	return true;
}

static bool
enc_vpp_convert(struct vaapi_enc_session *s, VASurfaceID src_surf,
	uint32_t src_w, uint32_t src_h, bool src_is_nv12,
	VASurfaceID dst_nv12_surf)
{
	if (!enc_vpp_ensure(s) || src_surf == VA_INVALID_SURFACE ||
	    dst_nv12_surf == VA_INVALID_SURFACE)
		return false;

	VADisplay dpy = s->owner->va_dpy;
	VARectangle src_rect;
	src_rect.x = 0;
	src_rect.y = 0;
	src_rect.width = (uint16_t)src_w;
	src_rect.height = (uint16_t)src_h;

	VARectangle dst_rect;
	dst_rect.x = 0;
	dst_rect.y = 0;
	dst_rect.width = (uint16_t)s->enc_w;
	dst_rect.height = (uint16_t)s->enc_h;

	VAProcPipelineParameterBuffer param;
	memset(&param, 0, sizeof(param));
	param.surface = src_surf;
	param.surface_region = &src_rect;
	param.output_region = &dst_rect;
	param.output_background_color = 0xFF000000U;
	param.surface_color_standard = src_is_nv12
		? ((src_w >= 1280U || src_h >= 720U)
			? VAProcColorStandardBT709 : VAProcColorStandardBT601)
		: VAProcColorStandardNone;
	param.output_color_standard = (s->enc_w >= 1280U || s->enc_h >= 720U)
		? VAProcColorStandardBT709 : VAProcColorStandardBT601;
	struct venus_vaapi_enc_rc_params rc;
	venus_vaapi_compute_enc_rc_params(s->owner->caps.driver_name,
		s->bitrate_kbps, s->flags, src_w, src_h, s->enc_w, s->enc_h, &rc);
	param.filter_flags = rc.use_fast_vpp_scale
		? VA_FILTER_SCALING_FAST : VA_FILTER_SCALING_HQ;

	VABufferID param_buf = VA_INVALID_ID;
	if (vaCreateBuffer(dpy, s->vpp_ctx, VAProcPipelineParameterBufferType,
	    sizeof(param), 1, &param, &param_buf) != VA_STATUS_SUCCESS)
		return false;

	VAStatus st = vaBeginPicture(dpy, s->vpp_ctx, dst_nv12_surf);
	if (st == VA_STATUS_SUCCESS) {
		st = vaRenderPicture(dpy, s->vpp_ctx, &param_buf, 1);
		VAStatus end_st = vaEndPicture(dpy, s->vpp_ctx);
		if (st == VA_STATUS_SUCCESS)
			st = end_st;
	}
	vaDestroyBuffer(dpy, param_buf);
	if (st != VA_STATUS_SUCCESS)
		return false;
	return vaSyncSurface(dpy, dst_nv12_surf) == VA_STATUS_SUCCESS;
}

static void
enc_destroy_surface_cb(void *user, uint32_t surface_id)
{
	VADisplay dpy = (VADisplay)user;
	VASurfaceID surf = (VASurfaceID)surface_id;
	if (dpy != NULL && surf != VA_INVALID_SURFACE) {
		(void)vaSyncSurface(dpy, surf);
		vaDestroySurfaces(dpy, &surf, 1);
	}
}

static void
enc_imports_destroy_all(struct vaapi_enc_session *s)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL)
		return;
	venus_vaapi_dmabuf_cache_clear(s->imports, VA_INVALID_SURFACE,
		enc_destroy_surface_cb, s->owner->va_dpy);
}

static void
enc_shm_staging_destroy(struct vaapi_enc_session *s)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL)
		return;
	VADisplay dpy = s->owner->va_dpy;
	if (s->shm_img_valid) {
		vaDestroyImage(dpy, s->shm_img.image_id);
		memset(&s->shm_img, 0, sizeof(s->shm_img));
		s->shm_img_valid = false;
	}
	if (s->shm_surf != VA_INVALID_SURFACE) {
		vaDestroySurfaces(dpy, &s->shm_surf, 1);
		s->shm_surf = VA_INVALID_SURFACE;
	}
	s->shm_surf_w = 0;
	s->shm_surf_h = 0;
	s->shm_surf_pixfmt = 0;
}

static bool
enc_shm_upload_to_surface(struct vaapi_enc_session *s,
	const uint8_t *in_buf, size_t in_buf_size,
	uint32_t in_w, uint32_t in_h, uint32_t in_stride, uint32_t in_pixfmt,
	VASurfaceID *out_surf)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL ||
	    in_buf == NULL || out_surf == NULL)
		return false;

	bool want_bgra = (in_pixfmt == VENUS_VIDEO_PIXFMT_BGRA32);
	bool want_nv12 = (in_pixfmt == VENUS_VIDEO_PIXFMT_NV12);
	if ((want_bgra && !s->owner->has_bgra_img_fmt) ||
	    (want_nv12 && !s->owner->has_nv12_img_fmt) ||
	    (!want_bgra && !want_nv12))
		return false;

	VADisplay dpy = s->owner->va_dpy;
	if (s->shm_surf == VA_INVALID_SURFACE || !s->shm_img_valid ||
	    s->shm_surf_w != in_w || s->shm_surf_h != in_h ||
	    s->shm_surf_pixfmt != in_pixfmt) {
		enc_shm_staging_destroy(s);

		VASurfaceAttrib attr;
		memset(&attr, 0, sizeof(attr));
		attr.type = VASurfaceAttribPixelFormat;
		attr.flags = VA_SURFACE_ATTRIB_SETTABLE;
		attr.value.type = VAGenericValueTypeInteger;
		attr.value.value.i = want_bgra ? VA_FOURCC_BGRA : VA_FOURCC_NV12;
		uint32_t rt_fmt = want_bgra ? VA_RT_FORMAT_RGB32 : VA_RT_FORMAT_YUV420;

		if (vaCreateSurfaces(dpy, rt_fmt, in_w, in_h,
		    &s->shm_surf, 1, &attr, 1) != VA_STATUS_SUCCESS) {
			s->shm_surf = VA_INVALID_SURFACE;
			return false;
		}
		VAImageFormat fmt = want_bgra ? s->owner->bgra_img_fmt
			: s->owner->nv12_img_fmt;
		if (vaCreateImage(dpy, &fmt, (int)in_w, (int)in_h,
		    &s->shm_img) != VA_STATUS_SUCCESS) {
			enc_shm_staging_destroy(s);
			return false;
		}
		s->shm_img_valid = true;
		s->shm_surf_w = in_w;
		s->shm_surf_h = in_h;
		s->shm_surf_pixfmt = in_pixfmt;
	}

	void *mapped = NULL;
	if (vaMapBuffer(dpy, s->shm_img.buf, &mapped) != VA_STATUS_SUCCESS ||
	    mapped == NULL)
		return false;

	if (want_bgra) {
		uint32_t row_bytes = in_w * 4U;
		if (in_stride < row_bytes ||
		    (uint64_t)in_stride * (uint64_t)in_h > in_buf_size ||
		    s->shm_img.pitches[0] < row_bytes) {
			vaUnmapBuffer(dpy, s->shm_img.buf);
			return false;
		}
		uint8_t *dst = (uint8_t *)mapped + s->shm_img.offsets[0];
		for (uint32_t y = 0; y < in_h; y++) {
			memcpy(dst + (size_t)y * s->shm_img.pitches[0],
				in_buf + (size_t)y * in_stride, row_bytes);
		}
	} else {
		uint32_t uv_h = (in_h + 1U) / 2U;
		uint32_t uv_w = (in_w + 1U) & ~1U;
		uint64_t y_bytes = (uint64_t)in_stride * (uint64_t)in_h;
		uint64_t uv_bytes = (uint64_t)in_stride * (uint64_t)uv_h;
		if (in_stride < uv_w || (in_stride & 1U) != 0 ||
		    y_bytes + uv_bytes > in_buf_size ||
		    s->shm_img.num_planes < 2 ||
		    s->shm_img.pitches[0] < in_w || s->shm_img.pitches[1] < uv_w) {
			vaUnmapBuffer(dpy, s->shm_img.buf);
			return false;
		}
		uint8_t *dst_y = (uint8_t *)mapped + s->shm_img.offsets[0];
		uint8_t *dst_uv = (uint8_t *)mapped + s->shm_img.offsets[1];
		const uint8_t *src_uv = in_buf + y_bytes;
		for (uint32_t y = 0; y < in_h; y++) {
			memcpy(dst_y + (size_t)y * s->shm_img.pitches[0],
				in_buf + (size_t)y * in_stride, in_w);
		}
		for (uint32_t y = 0; y < uv_h; y++) {
			memcpy(dst_uv + (size_t)y * s->shm_img.pitches[1],
				src_uv + (size_t)y * in_stride, uv_w);
		}
	}
	vaUnmapBuffer(dpy, s->shm_img.buf);

	if (vaPutImage(dpy, s->shm_surf, s->shm_img.image_id,
	    0, 0, in_w, in_h, 0, 0, in_w, in_h) != VA_STATUS_SUCCESS)
		return false;

	*out_surf = s->shm_surf;
	return true;
}

static VASurfaceID
enc_create_surface_drm_prime2(VADisplay dpy, uint32_t rt_format,
	uint32_t va_fourcc, uint32_t buf_size,
	const struct venus_vaapi_enc_dmabuf_desc *dmabuf)
{
	VADRMPRIMESurfaceDescriptor prime;
	memset(&prime, 0, sizeof(prime));
	prime.fourcc = va_fourcc;
	prime.width = dmabuf->width;
	prime.height = dmabuf->height;
	prime.num_objects = 1U;
	prime.objects[0].fd = dmabuf->dmabuf_fd;
	prime.objects[0].size = buf_size;
	prime.objects[0].drm_format_modifier = dmabuf->drm_modifier;
	prime.num_layers = 1U;
	prime.layers[0].drm_format = dmabuf->drm_fourcc;
	prime.layers[0].num_planes = 1U;
	prime.layers[0].object_index[0] = 0U;
	prime.layers[0].offset[0] = dmabuf->offset;
	prime.layers[0].pitch[0] = dmabuf->pitch;

	VASurfaceAttrib attribs[2];
	memset(attribs, 0, sizeof(attribs));
	attribs[0].type = VASurfaceAttribMemoryType;
	attribs[0].flags = VA_SURFACE_ATTRIB_SETTABLE;
	attribs[0].value.type = VAGenericValueTypeInteger;
	attribs[0].value.value.i = VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2;

	attribs[1].type = VASurfaceAttribExternalBufferDescriptor;
	attribs[1].flags = VA_SURFACE_ATTRIB_SETTABLE;
	attribs[1].value.type = VAGenericValueTypePointer;
	attribs[1].value.value.p = &prime;

	VASurfaceID surf = VA_INVALID_SURFACE;
	if (vaCreateSurfaces(dpy, rt_format, dmabuf->width, dmabuf->height,
	    &surf, 1, attribs, 2) != VA_STATUS_SUCCESS)
		return VA_INVALID_SURFACE;
	return surf;
}

static VASurfaceID
enc_create_surface_drm_prime1(VADisplay dpy, uint32_t rt_format,
	uint32_t va_fourcc, uint32_t buf_size,
	const struct venus_vaapi_enc_dmabuf_desc *dmabuf)
{
	if (dmabuf->offset != 0U || dmabuf->drm_modifier != 0ULL)
		return VA_INVALID_SURFACE;

	uintptr_t prime_fd_handle = (uintptr_t)(intptr_t)dmabuf->dmabuf_fd;
	VASurfaceAttribExternalBuffers extbuf;
	memset(&extbuf, 0, sizeof(extbuf));
	extbuf.pixel_format = va_fourcc;
	extbuf.width = dmabuf->width;
	extbuf.height = dmabuf->height;
	extbuf.data_size = buf_size;
	extbuf.num_planes = 1U;
	extbuf.pitches[0] = dmabuf->pitch;
	extbuf.offsets[0] = dmabuf->offset;
	extbuf.buffers = &prime_fd_handle;
	extbuf.num_buffers = 1U;
	extbuf.flags = 0U;

	VASurfaceAttrib attribs[2];
	memset(attribs, 0, sizeof(attribs));
	attribs[0].type = VASurfaceAttribMemoryType;
	attribs[0].flags = VA_SURFACE_ATTRIB_SETTABLE;
	attribs[0].value.type = VAGenericValueTypeInteger;
	attribs[0].value.value.i = VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME;

	attribs[1].type = VASurfaceAttribExternalBufferDescriptor;
	attribs[1].flags = VA_SURFACE_ATTRIB_SETTABLE;
	attribs[1].value.type = VAGenericValueTypePointer;
	attribs[1].value.value.p = &extbuf;

	VASurfaceID surf = VA_INVALID_SURFACE;
	if (vaCreateSurfaces(dpy, rt_format, dmabuf->width, dmabuf->height,
	    &surf, 1, attribs, 2) != VA_STATUS_SUCCESS)
		return VA_INVALID_SURFACE;
	return surf;
}

static bool
enc_import_dmabuf(struct vaapi_enc_session *s,
	const struct venus_vaapi_enc_dmabuf_desc *dmabuf,
	VASurfaceID *out_surf)
{
	if (s == NULL || s->owner == NULL || s->owner->va_dpy == NULL ||
	    dmabuf == NULL || out_surf == NULL ||
	    dmabuf->slot >= VAAPI_ENC_IMPORT_SLOTS)
		return false;

	uint32_t max_w = s->owner->enc_caps.max_width ? s->owner->enc_caps.max_width : 4096U;
	uint32_t max_h = s->owner->enc_caps.max_height ? s->owner->enc_caps.max_height : 4096U;
	if (dmabuf->width < 16U || dmabuf->height < 16U ||
	    dmabuf->width > max_w || dmabuf->height > max_h ||
	    dmabuf->pitch < dmabuf->width * 4U)
		return false;

	uint64_t plane_bytes = (uint64_t)dmabuf->pitch * (uint64_t)dmabuf->height;
	if (plane_bytes > 256ULL * 1024ULL * 1024ULL ||
	    (uint64_t)dmabuf->offset > UINT32_MAX - plane_bytes)
		return false;
	if (dmabuf->size != 0 &&
	    (dmabuf->offset > dmabuf->size ||
	     plane_bytes > (uint64_t)(dmabuf->size - dmabuf->offset)))
		return false;

	/* Invalidate all stale import slots across modesets (dimension, format,
	 * modifier, or generation batch changes) so old scanout BOs are released. */
	VADisplay dpy = s->owner->va_dpy;
	venus_vaapi_dmabuf_cache_invalidate_stale(s->imports, VA_INVALID_SURFACE,
		dmabuf->slot, dmabuf->width, dmabuf->height,
		dmabuf->drm_fourcc, dmabuf->drm_modifier,
		dmabuf->generation, dmabuf->dmabuf_fd >= 0,
		enc_destroy_surface_cb, dpy);

	struct venus_vaapi_dmabuf_import_slot *imp = &s->imports[dmabuf->slot];
	if (dmabuf->dmabuf_fd < 0) {
		if (imp->valid && imp->surface_id != VA_INVALID_SURFACE &&
		    imp->generation == dmabuf->generation &&
		    imp->width == dmabuf->width &&
		    imp->height == dmabuf->height) {
			*out_surf = (VASurfaceID)imp->surface_id;
			return true;
		}
		return false;
	}

	if (imp->valid && imp->surface_id != VA_INVALID_SURFACE) {
		enc_destroy_surface_cb(dpy, imp->surface_id);
		imp->surface_id = VA_INVALID_SURFACE;
		imp->valid = false;
	}

	uint32_t va_fourcc = VA_FOURCC_BGRX;
	uint32_t rt_format = VA_RT_FORMAT_RGB32;
	if (dmabuf->drm_fourcc == 0x34325241U /* DRM_FORMAT_ARGB8888 */) {
		va_fourcc = VA_FOURCC_BGRA;
	} else if (dmabuf->drm_fourcc == 0x34325258U /* DRM_FORMAT_XRGB8888 */) {
		va_fourcc = VA_FOURCC_BGRX;
#ifdef VA_FOURCC_X2R10G10B10
	} else if (dmabuf->drm_fourcc == 0x30335258U /* DRM_FORMAT_XRGB2101010 */) {
		va_fourcc = VA_FOURCC_X2R10G10B10;
#ifdef VA_RT_FORMAT_RGB32_10
		rt_format = VA_RT_FORMAT_RGB32_10;
#endif
#endif
	} else {
		return false;
	}

	uint32_t buf_size = (dmabuf->size != 0)
		? dmabuf->size
		: (uint32_t)((uint64_t)dmabuf->offset + plane_bytes);

	enum venus_vaapi_dmabuf_import_mode mode = venus_vaapi_select_dmabuf_import_mode(
		s->owner->caps.driver_name, s->owner->vpp_mem_types,
		dmabuf->offset, dmabuf->drm_modifier);

	VASurfaceID surf = VA_INVALID_SURFACE;
	const char *used_mode = "none";
	if (mode == VENUS_VAAPI_IMPORT_DRM_PRIME_1) {
		surf = enc_create_surface_drm_prime1(dpy, rt_format, va_fourcc,
			buf_size, dmabuf);
		used_mode = "DRM_PRIME";
	} else if (mode == VENUS_VAAPI_IMPORT_DRM_PRIME_2) {
		surf = enc_create_surface_drm_prime2(dpy, rt_format, va_fourcc,
			buf_size, dmabuf);
		used_mode = "DRM_PRIME_2";
		if (surf == VA_INVALID_SURFACE &&
		    !venus_vaapi_is_i965_driver(s->owner->caps.driver_name) &&
		    dmabuf->offset == 0U && dmabuf->drm_modifier == 0ULL) {
			surf = enc_create_surface_drm_prime1(dpy, rt_format, va_fourcc,
				buf_size, dmabuf);
			used_mode = "DRM_PRIME";
		}
	}

	if (surf == VA_INVALID_SURFACE) {
		fprintf(stderr, "venus_vaapi: KMS DMA-BUF import failed slot=%u %ux%u fourcc=0x%x pitch=%u off=%u mod=0x%llx mode=%d\n",
			dmabuf->slot, dmabuf->width, dmabuf->height,
			dmabuf->drm_fourcc, dmabuf->pitch, dmabuf->offset,
			(unsigned long long)dmabuf->drm_modifier, (int)mode);
		return false;
	}

	fprintf(stderr, "venus_vaapi: imported KMS DMA-BUF slot=%u %ux%u fourcc=0x%x pitch=%u via %s\n",
		dmabuf->slot, dmabuf->width, dmabuf->height,
		dmabuf->drm_fourcc, dmabuf->pitch, used_mode);

	imp->surface_id = (uint32_t)surf;
	imp->generation = dmabuf->generation;
	imp->width = dmabuf->width;
	imp->height = dmabuf->height;
	imp->drm_fourcc = dmabuf->drm_fourcc;
	imp->drm_modifier = dmabuf->drm_modifier;
	imp->valid = true;
	*out_surf = surf;
	return true;
}

static bool
enc_open_avctx_params(struct vaapi_enc_session *s, uint32_t bitrate_kbps,
	uint32_t fps_num, uint32_t fps_den, uint32_t gop_size, uint32_t flags,
	AVCodecContext **out_avctx, bool *out_use_vaapi)
{
	struct vaapi_ctx *c = s->owner;
	if (bitrate_kbps == 0)
		bitrate_kbps = 4000U;
	if (bitrate_kbps > 500000U)
		return false;
	if (fps_num == 0 && fps_den == 0) {
		fps_num = 60U;
		fps_den = 1U;
	} else if (fps_num == 0 || fps_den == 0 ||
	    fps_num > 240000U || fps_den > 10000U) {
		return false;
	}
	if (gop_size > 10000U)
		return false;
	uint64_t default_gop = ((uint64_t)fps_num * 2ULL) / (uint64_t)fps_den;
	if (default_gop == 0)
		default_gop = 60ULL;
	if (default_gop > 10000ULL)
		default_gop = 10000ULL;
	uint32_t gop = (gop_size > 0) ? gop_size : (uint32_t)default_gop;

	struct venus_vaapi_enc_rc_params rc;
	venus_vaapi_compute_enc_rc_params(c->caps.driver_name, bitrate_kbps, flags,
		s->src_w, s->src_h, s->enc_w, s->enc_h, &rc);

	if (c->hw_device_ctx != NULL &&
	    (c->enc_caps.codec_mask & VENUS_VIDEO_CODEC_BIT(s->codec)) != 0) {
		const char *enc_name = venus_codec_to_vaapi_enc_name(s->codec);
		const AVCodec *enc = (enc_name != NULL)
			? avcodec_find_encoder_by_name(enc_name) : NULL;
		if (enc == NULL)
			return false;

		if (s->hw_frames_ctx == NULL) {
			s->hw_frames_ctx = av_hwframe_ctx_alloc(c->hw_device_ctx);
			if (s->hw_frames_ctx == NULL)
				return false;
			AVHWFramesContext *fctx = (AVHWFramesContext *)s->hw_frames_ctx->data;
			fctx->format = AV_PIX_FMT_VAAPI;
			fctx->sw_format = AV_PIX_FMT_NV12;
			fctx->width = (int)s->enc_w;
			fctx->height = (int)s->enc_h;
			fctx->initial_pool_size = (int)rc.hw_frames_pool_size;
			if (av_hwframe_ctx_init(s->hw_frames_ctx) < 0) {
				av_buffer_unref(&s->hw_frames_ctx);
				return false;
			}
		}

		bool prefer_lp = (c->enc_lp_mask & VENUS_VIDEO_CODEC_BIT(s->codec)) != 0;
		for (int attempt = 0; attempt < (prefer_lp ? 2 : 1); attempt++) {
			bool try_lp = (prefer_lp && attempt == 0);
			AVCodecContext *avctx = avcodec_alloc_context3(enc);
			if (avctx == NULL)
				return false;

			avctx->width = (int)s->enc_w;
			avctx->height = (int)s->enc_h;
			avctx->time_base = (AVRational){ 1, 1000000 };
			avctx->framerate = (AVRational){ (int)fps_num, (int)fps_den };
			avctx->sample_aspect_ratio = (AVRational){ 1, 1 };
			avctx->pix_fmt = AV_PIX_FMT_VAAPI;
			avctx->max_b_frames = 0;
			avctx->gop_size = (int)gop;
			avctx->bit_rate = rc.bit_rate;
			avctx->rc_max_rate = rc.rc_max_rate;
			avctx->rc_buffer_size = rc.rc_buffer_size;
			avctx->rc_initial_buffer_occupancy = rc.rc_initial_buffer_occupancy;
			if (rc.qmin > 0)
				avctx->qmin = rc.qmin;
			if (rc.qmax > 0)
				avctx->qmax = rc.qmax;
			/* Keep AV_CODEC_FLAG_GLOBAL_HEADER unset so SPS/PPS emit in-band on every IDR */
			avctx->flags &= ~AV_CODEC_FLAG_GLOBAL_HEADER;
			avctx->hw_frames_ctx = av_buffer_ref(s->hw_frames_ctx);
			if (avctx->hw_frames_ctx == NULL) {
				avcodec_free_context(&avctx);
				return false;
			}

			(void)av_opt_set(avctx->priv_data, "async_depth", "1", 0);
			(void)av_opt_set(avctx->priv_data, "rc_mode",
				rc.use_vbr ? "VBR" : "CBR", 0);
			(void)av_opt_set(avctx->priv_data, "aud", "0", 0);
			if (try_lp)
				(void)av_opt_set(avctx->priv_data, "low_power", "1", 0);

			if (avcodec_open2(avctx, enc, NULL) == 0) {
				*out_avctx = avctx;
				*out_use_vaapi = true;
				return true;
			}
			avcodec_free_context(&avctx);
		}
		return false;
	}

	/* Software encoder fallback: strictly gated to --loopback test mode */
	if (!c->allow_sw_fallback)
		return false;

	const AVCodec *sw_enc = avcodec_find_encoder(venus_codec_to_av(s->codec));
	if (sw_enc == NULL)
		return false;

	AVCodecContext *avctx = avcodec_alloc_context3(sw_enc);
	if (avctx == NULL)
		return false;
	avctx->width = (int)s->enc_w;
	avctx->height = (int)s->enc_h;
	avctx->time_base = (AVRational){ 1, 1000000 };
	avctx->framerate = (AVRational){ (int)fps_num, (int)fps_den };
	avctx->pix_fmt = AV_PIX_FMT_YUV420P;
	avctx->max_b_frames = 0;
	avctx->gop_size = (int)gop;
	avctx->bit_rate = rc.bit_rate;
	avctx->rc_max_rate = rc.rc_max_rate;
	avctx->rc_buffer_size = rc.rc_buffer_size;
	avctx->flags &= ~AV_CODEC_FLAG_GLOBAL_HEADER;
	(void)av_opt_set(avctx->priv_data, "preset", "ultrafast", 0);
	(void)av_opt_set(avctx->priv_data, "tune", "zerolatency", 0);

	if (avcodec_open2(avctx, sw_enc, NULL) < 0) {
		avcodec_free_context(&avctx);
		return false;
	}
	*out_avctx = avctx;
	*out_use_vaapi = false;
	return true;
}

static bool
enc_open_avctx(struct vaapi_enc_session *s)
{
	AVCodecContext *new_avctx = NULL;
	bool new_use_vaapi = false;
	if (!enc_open_avctx_params(s, s->bitrate_kbps, s->fps_num, s->fps_den,
	    s->gop_size, s->flags, &new_avctx, &new_use_vaapi))
		return false;
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);
	s->avctx = new_avctx;
	s->use_vaapi = new_use_vaapi;
	return true;
}

static int
enc_submit_and_receive(struct vaapi_enc_session *s, AVFrame *frame,
	int64_t pts, uint32_t flags, uint32_t src_w, uint32_t src_h,
	uint64_t t0_ns, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	frame->pts = pts;
	if ((flags & VENUS_VIDEO_ENC_FLAG_FORCE_IDR) != 0 || s->force_next_idr) {
		frame->pict_type = AV_PICTURE_TYPE_I;
		s->force_next_idr = false;
	} else {
		frame->pict_type = AV_PICTURE_TYPE_NONE;
	}

	av_packet_unref(s->pkt);
	int send_rc = avcodec_send_frame(s->avctx, frame);
	int rcv_rc;
	if (send_rc == AVERROR(EAGAIN)) {
		rcv_rc = avcodec_receive_packet(s->avctx, s->pkt);
		if (rcv_rc == 0)
			(void)avcodec_send_frame(s->avctx, frame);
	} else if (send_rc < 0) {
		return VENUS_ERR_IO;
	} else {
		rcv_rc = avcodec_receive_packet(s->avctx, s->pkt);
	}
	uint64_t t1_ns = vaapi_monotonic_ns();
	out_res->encode_time_ns = (t1_ns >= t0_ns) ? (t1_ns - t0_ns) : 0ULL;
	out_res->src_width = src_w;
	out_res->src_height = src_h;

	if (rcv_rc == AVERROR(EAGAIN)) {
		out_res->encode_status = VENUS_VIDEO_ENC_STATUS_NEED_MORE_DATA;
		out_res->packet_bytes = 0;
		out_res->pts = pts;
		return VENUS_OK;
	}
	if (rcv_rc < 0)
		return VENUS_ERR_IO;

	if (s->pkt->size < 0 || (uint32_t)s->pkt->size > VENUS_VIDEO_MAX_PACKET_SIZE ||
	    (size_t)s->pkt->size > out_buf_size) {
		av_packet_unref(s->pkt);
		return VENUS_ERR_NOBUFS;
	}
	if (s->pkt->size > 0)
		memcpy(out_buf, s->pkt->data, (size_t)s->pkt->size);

	out_res->encode_status = VENUS_VIDEO_ENC_STATUS_PACKET_READY;
	out_res->packet_bytes = (uint32_t)s->pkt->size;
	out_res->pkt_flags = ((s->pkt->flags & AV_PKT_FLAG_KEY) != 0)
		? VENUS_VIDEO_ENC_PKT_FLAG_KEYFRAME : 0U;
	out_res->pts = (s->pkt->pts != AV_NOPTS_VALUE) ? s->pkt->pts : pts;
	av_packet_unref(s->pkt);
	return VENUS_OK;
}

__attribute__((visibility("default")))
int
venus_vaapi_enc_query_caps(void *ctx, struct venus_vaapi_enc_caps *out_caps)
{
	struct vaapi_ctx *c = (struct vaapi_ctx *)ctx;
	if (c == NULL || out_caps == NULL)
		return VENUS_ERR_INVALID;
	*out_caps = c->enc_caps;
	return VENUS_OK;
}

__attribute__((visibility("default")))
void *
venus_vaapi_enc_session_create(void *ctx,
	const struct venus_vaapi_enc_config *cfg, uint32_t *out_hw_active)
{
	struct vaapi_ctx *c = (struct vaapi_ctx *)ctx;
	if (c == NULL || cfg == NULL || cfg->codec >= 32U)
		return NULL;
	if ((c->enc_caps.codec_mask & VENUS_VIDEO_CODEC_BIT(cfg->codec)) == 0)
		return NULL;

	uint32_t max_w = c->enc_caps.max_width ? c->enc_caps.max_width : 4096U;
	uint32_t max_h = c->enc_caps.max_height ? c->enc_caps.max_height : 4096U;
	uint32_t src_w = cfg->src_width;
	uint32_t src_h = cfg->src_height;
	uint32_t enc_w = cfg->enc_width ? cfg->enc_width : src_w;
	uint32_t enc_h = cfg->enc_height ? cfg->enc_height : src_h;

	if (src_w < 16U || src_h < 16U || src_w > max_w || src_h > max_h ||
	    enc_w < 16U || enc_h < 16U || enc_w > max_w || enc_h > max_h ||
	    (enc_w & 1U) != 0 || (enc_h & 1U) != 0 ||
	    cfg->bitrate_kbps > 500000U ||
	    ((cfg->fps_num == 0) != (cfg->fps_den == 0)) ||
	    cfg->fps_num > 240000U || cfg->fps_den > 10000U ||
	    cfg->gop_size > 10000U)
		return NULL;

	struct vaapi_enc_session *s = calloc(1, sizeof(*s));
	if (s == NULL)
		return NULL;
	s->owner = c;
	s->codec = cfg->codec;
	s->src_w = src_w;
	s->src_h = src_h;
	s->enc_w = enc_w;
	s->enc_h = enc_h;
	s->in_pixfmt = cfg->in_pixfmt ? cfg->in_pixfmt : VENUS_VIDEO_PIXFMT_BGRA32;
	s->bitrate_kbps = cfg->bitrate_kbps ? cfg->bitrate_kbps : 4000U;
	s->fps_num = cfg->fps_num ? cfg->fps_num : 60U;
	s->fps_den = cfg->fps_den ? cfg->fps_den : 1U;
	s->gop_size = cfg->gop_size ? cfg->gop_size : 60U;
	s->flags = cfg->flags;
	s->vpp_cfg = VA_INVALID_ID;
	s->vpp_ctx = VA_INVALID_ID;
	s->shm_surf = VA_INVALID_SURFACE;
	for (uint32_t i = 0; i < VAAPI_ENC_IMPORT_SLOTS; i++)
		s->imports[i].surface_id = VA_INVALID_SURFACE;

	s->pkt = av_packet_alloc();
	s->hw_frame = av_frame_alloc();
	s->sw_frame = av_frame_alloc();
	if (s->pkt == NULL || s->hw_frame == NULL || s->sw_frame == NULL)
		goto fail;

	if (!enc_open_avctx(s))
		goto fail;

	if (out_hw_active != NULL)
		*out_hw_active = s->use_vaapi ? 1U : 0U;
	return s;

fail:
	enc_imports_destroy_all(s);
	enc_shm_staging_destroy(s);
	enc_vpp_destroy(s);
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);
	if (s->hw_frames_ctx != NULL)
		av_buffer_unref(&s->hw_frames_ctx);
	if (s->pkt != NULL)
		av_packet_free(&s->pkt);
	if (s->hw_frame != NULL)
		av_frame_free(&s->hw_frame);
	if (s->sw_frame != NULL)
		av_frame_free(&s->sw_frame);
	free(s);
	return NULL;
}

__attribute__((visibility("default")))
int
venus_vaapi_enc_session_reconfig(void *ctx, void *sess,
	const struct venus_vaapi_enc_config *cfg)
{
	(void)ctx;
	struct vaapi_enc_session *s = (struct vaapi_enc_session *)sess;
	if (s == NULL || cfg == NULL)
		return VENUS_ERR_INVALID;

	uint32_t new_bitrate = (cfg->bitrate_kbps != 0) ? cfg->bitrate_kbps : s->bitrate_kbps;
	uint32_t new_fps_num = s->fps_num;
	uint32_t new_fps_den = s->fps_den;
	if ((cfg->fps_num == 0) != (cfg->fps_den == 0))
		return VENUS_ERR_INVALID;
	if (cfg->fps_num != 0 && cfg->fps_den != 0) {
		new_fps_num = cfg->fps_num;
		new_fps_den = cfg->fps_den;
	}
	uint32_t new_gop = (cfg->gop_size != 0) ? cfg->gop_size : s->gop_size;
	uint32_t new_flags = (s->flags & VENUS_VIDEO_ENC_FLAG_SOURCE_KMS) |
		(cfg->flags & ~VENUS_VIDEO_ENC_FLAG_SOURCE_KMS);
	if (new_bitrate > 500000U || new_fps_num > 240000U ||
	    new_fps_den > 10000U || new_gop > 10000U)
		return VENUS_ERR_INVALID;

	/* Free existing encoder context before opening the replacement so
	 * recon_frames and driver MFC/VME GEM buffers are not doubled in RAM. */
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);

	AVCodecContext *new_avctx = NULL;
	bool new_use_vaapi = false;
	if (!enc_open_avctx_params(s, new_bitrate, new_fps_num, new_fps_den,
	    new_gop, new_flags, &new_avctx, &new_use_vaapi)) {
		/* Best-effort rollback to previous parameters so session remains usable */
		(void)enc_open_avctx(s);
		return VENUS_ERR_IO;
	}

	s->avctx = new_avctx;
	s->use_vaapi = new_use_vaapi;
	s->bitrate_kbps = new_bitrate;
	s->fps_num = new_fps_num;
	s->fps_den = new_fps_den;
	s->gop_size = new_gop;
	s->flags = new_flags;
	s->force_next_idr = true;
	return VENUS_OK;
}

__attribute__((visibility("default")))
int
venus_vaapi_enc_session_encode_dmabuf(void *ctx, void *sess,
	const struct venus_vaapi_enc_dmabuf_desc *dmabuf,
	int64_t pts, uint32_t flags, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	(void)ctx;
	struct vaapi_enc_session *s = (struct vaapi_enc_session *)sess;
	if (s == NULL || dmabuf == NULL || out_buf == NULL || out_buf_size == 0 ||
	    out_res == NULL)
		return VENUS_ERR_INVALID;
	if (!s->use_vaapi || s->hw_frames_ctx == NULL || s->avctx == NULL)
		return VENUS_ERR_NOTSUP;

	memset(out_res, 0, sizeof(*out_res));
	uint64_t t0 = vaapi_monotonic_ns();

	VASurfaceID src_surf = VA_INVALID_SURFACE;
	if (!enc_import_dmabuf(s, dmabuf, &src_surf))
		return VENUS_ERR_IO;

	av_frame_unref(s->hw_frame);
	if (av_hwframe_get_buffer(s->hw_frames_ctx, s->hw_frame, 0) < 0)
		return VENUS_ERR_NOMEM;

	VASurfaceID dst_surf = (VASurfaceID)(uintptr_t)s->hw_frame->data[3];
	if (!enc_vpp_convert(s, src_surf, dmabuf->width, dmabuf->height,
	    false, dst_surf)) {
		av_frame_unref(s->hw_frame);
		return VENUS_ERR_IO;
	}

	s->src_w = dmabuf->width;
	s->src_h = dmabuf->height;
	int rc = enc_submit_and_receive(s, s->hw_frame, pts, flags,
		dmabuf->width, dmabuf->height, t0, out_buf, out_buf_size, out_res);
	av_frame_unref(s->hw_frame);
	return rc;
}

__attribute__((visibility("default")))
int
venus_vaapi_enc_session_encode_shm(void *ctx, void *sess,
	const uint8_t *in_buf, size_t in_buf_size, uint32_t in_width,
	uint32_t in_height, uint32_t in_stride, uint32_t in_pixfmt,
	int64_t pts, uint32_t flags, uint8_t *out_buf, size_t out_buf_size,
	struct venus_vaapi_enc_result *out_res)
{
	(void)ctx;
	struct vaapi_enc_session *s = (struct vaapi_enc_session *)sess;
	if (s == NULL || s->avctx == NULL || in_buf == NULL || in_buf_size == 0 ||
	    out_buf == NULL || out_buf_size == 0 || out_res == NULL)
		return VENUS_ERR_INVALID;

	uint32_t w = in_width ? in_width : s->src_w;
	uint32_t h = in_height ? in_height : s->src_h;
	uint32_t pf = in_pixfmt ? in_pixfmt : s->in_pixfmt;
	uint32_t max_w = s->owner->enc_caps.max_width ? s->owner->enc_caps.max_width : 4096U;
	uint32_t max_h = s->owner->enc_caps.max_height ? s->owner->enc_caps.max_height : 4096U;
	if (w < 16U || h < 16U || w > max_w || h > max_h)
		return VENUS_ERR_INVALID;

	if (pf == VENUS_VIDEO_PIXFMT_BGRA32) {
		if (in_stride < w * 4U || (uint64_t)in_stride * (uint64_t)h > in_buf_size)
			return VENUS_ERR_INVALID;
	} else if (pf == VENUS_VIDEO_PIXFMT_NV12) {
		uint32_t uv_w = (w + 1U) & ~1U;
		uint32_t uv_h = (h + 1U) / 2U;
		if (in_stride < uv_w || (in_stride & 1U) != 0 ||
		    (uint64_t)in_stride * (uint64_t)(h + uv_h) > in_buf_size)
			return VENUS_ERR_INVALID;
	} else {
		return VENUS_ERR_INVALID;
	}

	memset(out_res, 0, sizeof(*out_res));
	uint64_t t0 = vaapi_monotonic_ns();

	/* Hardware VA-API path */
	if (s->use_vaapi && s->hw_frames_ctx != NULL) {
		av_frame_unref(s->hw_frame);
		if (av_hwframe_get_buffer(s->hw_frames_ctx, s->hw_frame, 0) < 0)
			return VENUS_ERR_NOMEM;

		/* Fast path: upload SHM into cached staging VA surface + GPU VPP */
		bool vpp_done = false;
		if (s->owner->has_vpp && !s->vpp_failed &&
		    (pf == VENUS_VIDEO_PIXFMT_BGRA32 || w != s->enc_w || h != s->enc_h)) {
			VASurfaceID src_surf = VA_INVALID_SURFACE;
			if (enc_shm_upload_to_surface(s, in_buf, in_buf_size,
			    w, h, in_stride, pf, &src_surf)) {
				VASurfaceID dst_surf = (VASurfaceID)(uintptr_t)s->hw_frame->data[3];
				if (enc_vpp_convert(s, src_surf, w, h,
				    (pf == VENUS_VIDEO_PIXFMT_NV12), dst_surf))
					vpp_done = true;
			}
		}

		if (!vpp_done) {
			/* Fallback: CPU libswscale (or direct NV12) -> sw_frame -> hwframe upload */
			av_frame_unref(s->sw_frame);
			s->sw_frame->format = AV_PIX_FMT_NV12;
			s->sw_frame->width = (int)s->enc_w;
			s->sw_frame->height = (int)s->enc_h;
			if (av_frame_get_buffer(s->sw_frame, 32) < 0) {
				av_frame_unref(s->hw_frame);
				return VENUS_ERR_NOMEM;
			}
			if (pf == VENUS_VIDEO_PIXFMT_NV12 && w == s->enc_w && h == s->enc_h) {
				uint32_t uv_h = (h + 1U) / 2U;
				uint32_t uv_w = (w + 1U) & ~1U;
				const uint8_t *src_uv = in_buf + (size_t)in_stride * (size_t)h;
				for (uint32_t y = 0; y < h; y++) {
					memcpy(s->sw_frame->data[0] + (size_t)y * (size_t)s->sw_frame->linesize[0],
						in_buf + (size_t)y * in_stride, w);
				}
				for (uint32_t y = 0; y < uv_h; y++) {
					memcpy(s->sw_frame->data[1] + (size_t)y * (size_t)s->sw_frame->linesize[1],
						src_uv + (size_t)y * in_stride, uv_w);
				}
			} else {
				enum AVPixelFormat src_fmt = (pf == VENUS_VIDEO_PIXFMT_BGRA32)
					? AV_PIX_FMT_BGRA : AV_PIX_FMT_NV12;
				if (s->sws == NULL || s->sws_src_w != (int)w ||
				    s->sws_src_h != (int)h || s->sws_src_fmt != src_fmt ||
				    s->sws_dst_fmt != AV_PIX_FMT_NV12) {
					if (s->sws != NULL)
						sws_freeContext(s->sws);
					s->sws = sws_getContext((int)w, (int)h, src_fmt,
						(int)s->enc_w, (int)s->enc_h, AV_PIX_FMT_NV12,
						SWS_BILINEAR, NULL, NULL, NULL);
					s->sws_src_w = (int)w;
					s->sws_src_h = (int)h;
					s->sws_src_fmt = src_fmt;
					s->sws_dst_fmt = AV_PIX_FMT_NV12;
				}
				if (s->sws == NULL) {
					av_frame_unref(s->sw_frame);
					av_frame_unref(s->hw_frame);
					return VENUS_ERR_NOMEM;
				}
				const uint8_t *src_planes[4] = {
					in_buf,
					(pf == VENUS_VIDEO_PIXFMT_NV12)
						? (in_buf + (size_t)in_stride * (size_t)h) : NULL,
					NULL, NULL
				};
				int src_lines[4] = {
					(int)in_stride,
					(pf == VENUS_VIDEO_PIXFMT_NV12) ? (int)in_stride : 0,
					0, 0
				};
				sws_scale(s->sws, src_planes, src_lines, 0, (int)h,
					s->sw_frame->data, s->sw_frame->linesize);
			}
			if (av_hwframe_transfer_data(s->hw_frame, s->sw_frame, 0) < 0) {
				av_frame_unref(s->sw_frame);
				av_frame_unref(s->hw_frame);
				return VENUS_ERR_IO;
			}
			av_frame_unref(s->sw_frame);
		}

		int rc = enc_submit_and_receive(s, s->hw_frame, pts, flags,
			w, h, t0, out_buf, out_buf_size, out_res);
		av_frame_unref(s->hw_frame);
		return rc;
	}

	/* Software test fallback (--loopback only) */
	av_frame_unref(s->sw_frame);
	s->sw_frame->format = s->avctx->pix_fmt;
	s->sw_frame->width = (int)s->enc_w;
	s->sw_frame->height = (int)s->enc_h;
	if (av_frame_get_buffer(s->sw_frame, 32) < 0)
		return VENUS_ERR_NOMEM;

	enum AVPixelFormat src_fmt = (pf == VENUS_VIDEO_PIXFMT_BGRA32)
		? AV_PIX_FMT_BGRA : AV_PIX_FMT_NV12;
	if (s->sws == NULL || s->sws_src_w != (int)w || s->sws_src_h != (int)h ||
	    s->sws_src_fmt != src_fmt || s->sws_dst_fmt != s->avctx->pix_fmt) {
		if (s->sws != NULL)
			sws_freeContext(s->sws);
		s->sws = sws_getContext((int)w, (int)h, src_fmt,
			(int)s->enc_w, (int)s->enc_h, s->avctx->pix_fmt,
			SWS_BILINEAR, NULL, NULL, NULL);
		s->sws_src_w = (int)w;
		s->sws_src_h = (int)h;
		s->sws_src_fmt = src_fmt;
		s->sws_dst_fmt = s->avctx->pix_fmt;
	}
	if (s->sws == NULL) {
		av_frame_unref(s->sw_frame);
		return VENUS_ERR_NOMEM;
	}
	const uint8_t *src_planes[4] = {
		in_buf,
		(pf == VENUS_VIDEO_PIXFMT_NV12)
			? (in_buf + (size_t)in_stride * (size_t)h) : NULL,
		NULL, NULL
	};
	int src_lines[4] = {
		(int)in_stride,
		(pf == VENUS_VIDEO_PIXFMT_NV12) ? (int)in_stride : 0,
		0, 0
	};
	sws_scale(s->sws, src_planes, src_lines, 0, (int)h,
		s->sw_frame->data, s->sw_frame->linesize);

	int rc = enc_submit_and_receive(s, s->sw_frame, pts, flags,
		w, h, t0, out_buf, out_buf_size, out_res);
	av_frame_unref(s->sw_frame);
	return rc;
}

__attribute__((visibility("default")))
void
venus_vaapi_enc_session_destroy(void *ctx, void *sess)
{
	(void)ctx;
	struct vaapi_enc_session *s = (struct vaapi_enc_session *)sess;
	if (s == NULL)
		return;
	enc_imports_destroy_all(s);
	enc_shm_staging_destroy(s);
	enc_vpp_destroy(s);
	if (s->sws != NULL)
		sws_freeContext(s->sws);
	if (s->avctx != NULL)
		avcodec_free_context(&s->avctx);
	if (s->hw_frames_ctx != NULL)
		av_buffer_unref(&s->hw_frames_ctx);
	if (s->pkt != NULL)
		av_packet_free(&s->pkt);
	if (s->hw_frame != NULL)
		av_frame_free(&s->hw_frame);
	if (s->sw_frame != NULL)
		av_frame_free(&s->sw_frame);
	free(s);
}
