/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Pure, testable BAR2/BAR4 slice export and virglrenderer blob import
 * dispatch for venus_guestd (FD_TYPE_DMABUF for shareable/cross-device
 * VIRTGPU_BLOB_MEM_GUEST blob_id=0 vs FD_TYPE_SHM for Venus shmem rings).
 */

#ifndef _RENKU_VENUS_GUESTD_BLOB_IMPORT_H_
#define _RENKU_VENUS_GUESTD_BLOB_IMPORT_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

#include <graphics/venus/venus_protocol.h>

#ifndef VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF
#define VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF	0x0001U
#define VIRGL_RENDERER_BLOB_FD_TYPE_OPAQUE	0x0002U
#define VIRGL_RENDERER_BLOB_FD_TYPE_SHM		0x0003U
#define VIRGL_RENDERER_BLOB_MEM_GUEST_VRAM	0x0004U
#endif

#ifndef RENKU_VENUS_IOC_MAGIC
#define RENKU_VENUS_IOC_MAGIC	'V'
#endif

#ifndef RENKU_VENUS_EXPORT_DMABUF
#define RENKU_VENUS_EXPORT_DMABUF	(1U << 0)
#endif

struct renku_venus_export_slice {
	uint64_t offset;
	uint64_t size;
	uint32_t flags;
	int32_t fd;
};

#ifndef RENKU_VENUS_IOC_EXPORT_SLICE
#define RENKU_VENUS_IOC_EXPORT_SLICE \
	_IOWR(RENKU_VENUS_IOC_MAGIC, 1, struct renku_venus_export_slice)
#endif

#ifndef RENKU_VENUS_IOC_GET_STATUS
#define RENKU_VENUS_IOC_GET_STATUS \
	_IOR(RENKU_VENUS_IOC_MAGIC, 2, uint32_t)
#endif

struct virgl_renderer_resource_import_blob_args {
	uint32_t res_handle;
	uint32_t blob_mem;
	uint32_t fd_type;
	int fd;
	uint64_t size;
};

struct guestd_bar_slice_import_ops {
	int (*export_slice)(void *opaque, struct renku_venus_export_slice *req);
	int (*import_blob)(void *opaque,
		const struct virgl_renderer_resource_import_blob_args *args);
	int (*close_fd)(void *opaque, int fd);
	void *opaque;
};

/*
 * Cross-device VIRTGPU_BLOB_MEM_GUEST (blob_id == 0) blobs, or context-less
 * (ctx_id == 0) shareable blobs (e.g. minigbm / OzoneImageBacking pixel buffers),
 * must be imported into virglrenderer as VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF so
 * virgl_render_server's vkGetMemoryResourcePropertiesMESA and
 * vkAllocateMemory(VkImportMemoryResourceInfoMESA) accept them.
 *
 * Bound-context (ctx_id != 0) MAPPABLE or legacy MAPPABLE|SHAREABLE blob_id == 0
 * blobs without CROSS_DEVICE (Venus command stream rings and reply shmem,
 * including older Mesa libvulkan_renku_venus.so builds) must remain
 * VIRGL_RENDERER_BLOB_FD_TYPE_SHM so vkCreateRingMESA succeeds.
 */
static inline bool
guestd_blob_wants_dmabuf_import(bool has_ctx, uint32_t blob_mem,
	uint64_t blob_id, uint32_t virgl_blob_flags)
{
	if (blob_mem != VENUS_BLOB_MEM_GUEST || blob_id != 0)
		return false;
	if ((virgl_blob_flags & VENUS_BLOB_FLAG_CROSS_DEVICE) != 0)
		return true;
	return !has_ctx && (virgl_blob_flags & VENUS_BLOB_FLAG_SHAREABLE) != 0;
}

/*
 * Context-less (ctx_id == 0) shareable/cross-device VIRTGPU_BLOB_MEM_GUEST
 * (blob_id == 0) blobs (allocated by Linux virtio-gpu / minigbm before
 * CTX_ATTACH_RESOURCE) must still be imported into virglrenderer as a
 * context-independent DMA-BUF virgl_resource so later VENUS_CMD_BLOB_ATTACH
 * can attach them to any Venus context.
 */
static inline bool
guestd_blob_want_virgl(bool virgl_active, bool has_ctx, bool ctx_use_virgl,
	uint32_t blob_mem, uint64_t blob_id, uint32_t virgl_blob_flags)
{
	if (!virgl_active)
		return false;
	if (has_ctx)
		return ctx_use_virgl;
	return guestd_blob_wants_dmabuf_import(false, blob_mem, blob_id,
		virgl_blob_flags);
}

static inline bool
guestd_import_bar_slice_blob(const struct guestd_bar_slice_import_ops *ops,
	bool has_ctx, uint32_t vres, uint64_t dev_off, uint64_t size,
	uint32_t blob_mem, uint64_t blob_id, uint32_t virgl_blob_flags,
	int *out_rc)
{
	if (ops == NULL || ops->export_slice == NULL ||
	    ops->import_blob == NULL || ops->close_fd == NULL) {
		if (out_rc != NULL)
			*out_rc = -EINVAL;
		return false;
	}

	bool want_dmabuf = guestd_blob_wants_dmabuf_import(has_ctx, blob_mem,
		blob_id, virgl_blob_flags);
	uint32_t fd_type = want_dmabuf
		? VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF
		: VIRGL_RENDERER_BLOB_FD_TYPE_SHM;

	struct renku_venus_export_slice sreq;
	memset(&sreq, 0, sizeof(sreq));
	sreq.offset = dev_off;
	sreq.size = size;
	sreq.flags = want_dmabuf ? RENKU_VENUS_EXPORT_DMABUF : 0U;
	sreq.fd = -1;

	errno = 0;
	if (ops->export_slice(ops->opaque, &sreq) != 0 || sreq.fd < 0) {
		if (want_dmabuf && errno == EINVAL) {
			/* Older renku_venus.ko without RENKU_VENUS_EXPORT_DMABUF: fallback to SHM. */
			memset(&sreq, 0, sizeof(sreq));
			sreq.offset = dev_off;
			sreq.size = size;
			sreq.flags = 0U;
			sreq.fd = -1;
			fd_type = VIRGL_RENDERER_BLOB_FD_TYPE_SHM;
			if (ops->export_slice(ops->opaque, &sreq) != 0 || sreq.fd < 0) {
				if (out_rc != NULL)
					*out_rc = -EIO;
				return false;
			}
		} else {
			if (out_rc != NULL)
				*out_rc = (errno != 0) ? -errno : -EIO;
			return false;
		}
	}

	struct virgl_renderer_resource_import_blob_args iargs;
	memset(&iargs, 0, sizeof(iargs));
	iargs.res_handle = vres;
	iargs.blob_mem = VIRGL_RENDERER_BLOB_MEM_GUEST_VRAM;
	iargs.fd_type = fd_type;
	iargs.fd = sreq.fd;
	iargs.size = size;

	int rc = ops->import_blob(ops->opaque, &iargs);
	if (out_rc != NULL)
		*out_rc = rc;
	if (rc == 0)
		return true;

	(void)ops->close_fd(ops->opaque, sreq.fd);
	return false;
}

#endif /* _RENKU_VENUS_GUESTD_BLOB_IMPORT_H_ */
