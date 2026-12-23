/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Host unit test for venus_guestd BAR2/BAR4 slice import selection
 * (FD_TYPE_DMABUF for shareable/cross-device VIRTGPU_BLOB_MEM_GUEST blob_id=0
 * vs FD_TYPE_SHM for non-shareable Venus command-stream/ring shmem).
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <graphics/venus/venus_protocol.h>
#include "../guest/venus_guestd_blob_import.h"

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
	} \
} while (0)

struct mock_env {
	int export_calls;
	uint32_t export_flags[4];
	uint64_t export_offsets[4];
	uint64_t export_sizes[4];
	int export_rc[4];
	int export_errno[4];
	int export_fd_out[4];

	int import_calls;
	struct virgl_renderer_resource_import_blob_args last_import;
	int import_rc;

	int close_calls;
	int closed_fds[4];
};

static int
mock_export_slice(void *opaque, struct renku_venus_export_slice *req)
{
	struct mock_env *m = (struct mock_env *)opaque;
	int idx = m->export_calls++;
	if (idx < 4) {
		m->export_flags[idx] = req->flags;
		m->export_offsets[idx] = req->offset;
		m->export_sizes[idx] = req->size;
		if (m->export_rc[idx] != 0) {
			errno = m->export_errno[idx];
			return m->export_rc[idx];
		}
		req->fd = m->export_fd_out[idx];
		return 0;
	}
	errno = EIO;
	return -1;
}

static int
mock_import_blob(void *opaque,
	const struct virgl_renderer_resource_import_blob_args *args)
{
	struct mock_env *m = (struct mock_env *)opaque;
	m->import_calls++;
	m->last_import = *args;
	return m->import_rc;
}

static int
mock_close(void *opaque, int fd)
{
	struct mock_env *m = (struct mock_env *)opaque;
	if (m->close_calls < 4)
		m->closed_fds[m->close_calls] = fd;
	m->close_calls++;
	return 0;
}

static void
test_wants_dmabuf_predicate(void)
{
	/* Venus rings / CS / reply shmem on a bound context: must stay FD_TYPE_SHM,
	 * including legacy Mesa builds that set MAPPABLE|SHAREABLE without CROSS_DEVICE. */
	CHECK(!guestd_blob_wants_dmabuf_import(true, VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE),
		"MAPPABLE-only MEM_GUEST blob_id=0 must stay SHM");
	CHECK(!guestd_blob_wants_dmabuf_import(true, VENUS_BLOB_MEM_GUEST, 0, 0),
		"flagless MEM_GUEST blob_id=0 must stay SHM");
	CHECK(!guestd_blob_wants_dmabuf_import(true, VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE),
		"ctx!=0 MAPPABLE|SHAREABLE ring (legacy Mesa) must stay SHM");

	/* Context-less shareable or any CROSS_DEVICE MEM_GUEST blob_id=0 -> FD_TYPE_DMABUF */
	CHECK(guestd_blob_wants_dmabuf_import(false, VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE),
		"ctx=0 MAPPABLE|SHAREABLE MEM_GUEST blob_id=0 must use DMABUF");
	CHECK(guestd_blob_wants_dmabuf_import(true, VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE |
		VENUS_BLOB_FLAG_CROSS_DEVICE),
		"MAPPABLE|SHAREABLE|CROSS_DEVICE MEM_GUEST blob_id=0 must use DMABUF");
	CHECK(guestd_blob_wants_dmabuf_import(true, VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_CROSS_DEVICE),
		"CROSS_DEVICE MEM_GUEST blob_id=0 must use DMABUF");

	/* Non-zero blob_id or HOST3D must NOT trigger MEM_GUEST slice dmabuf path */
	CHECK(!guestd_blob_wants_dmabuf_import(false, VENUS_BLOB_MEM_GUEST, 7,
		VENUS_BLOB_FLAG_SHAREABLE),
		"blob_id!=0 must not select MEM_GUEST slice dmabuf");
	CHECK(!guestd_blob_wants_dmabuf_import(false, VENUS_BLOB_MEM_HOST3D, 0,
		VENUS_BLOB_FLAG_SHAREABLE),
		"HOST3D must not select MEM_GUEST slice dmabuf");
	CHECK(!guestd_blob_wants_dmabuf_import(false, VENUS_BLOB_MEM_HOST3D_GUEST, 0,
		VENUS_BLOB_FLAG_SHAREABLE),
		"HOST3D_GUEST must not select MEM_GUEST slice dmabuf");
}

static void
test_mappable_only_uses_shm(void)
{
	struct mock_env m;
	memset(&m, 0, sizeof(m));
	m.export_fd_out[0] = 42;
	m.import_rc = 0;

	struct guestd_bar_slice_import_ops ops = {
		.export_slice = mock_export_slice,
		.import_blob = mock_import_blob,
		.close_fd = mock_close,
		.opaque = &m,
	};
	int rc = -1;
	bool ok = guestd_import_bar_slice_blob(&ops, true, 99, 0x20000ULL, 65536ULL,
		VENUS_BLOB_MEM_GUEST, 0, VENUS_BLOB_FLAG_MAPPABLE, &rc);

	CHECK(ok && rc == 0, "MAPPABLE-only import should succeed");
	CHECK(m.export_calls == 1, "expected 1 export_slice call");
	CHECK(m.export_flags[0] == 0, "expected flags=0 for SHM slice");
	CHECK(m.export_offsets[0] == 0x20000ULL && m.export_sizes[0] == 65536ULL,
		"export offset/size mismatch");
	CHECK(m.import_calls == 1, "expected 1 import_blob call");
	CHECK(m.last_import.res_handle == 99, "res_handle mismatch");
	CHECK(m.last_import.blob_mem == VIRGL_RENDERER_BLOB_MEM_GUEST_VRAM,
		"blob_mem must be GUEST_VRAM");
	CHECK(m.last_import.fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_SHM,
		"fd_type must be SHM for MAPPABLE-only ring");
	CHECK(m.last_import.fd == 42 && m.last_import.size == 65536ULL,
		"import fd/size mismatch");
	CHECK(m.close_calls == 0, "fd ownership transfers to virglrenderer on success");
}

static void
test_shareable_uses_dmabuf(void)
{
	struct mock_env m;
	memset(&m, 0, sizeof(m));
	m.export_fd_out[0] = 77;
	m.import_rc = 0;

	struct guestd_bar_slice_import_ops ops = {
		.export_slice = mock_export_slice,
		.import_blob = mock_import_blob,
		.close_fd = mock_close,
		.opaque = &m,
	};
	int rc = -1;
	bool ok = guestd_import_bar_slice_blob(&ops, true, 105, 0x40000ULL, 460800ULL,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE |
		VENUS_BLOB_FLAG_CROSS_DEVICE, &rc);

	CHECK(ok && rc == 0, "shareable MEM_GUEST dmabuf import should succeed");
	CHECK(m.export_calls == 1, "expected 1 export_slice call");
	CHECK(m.export_flags[0] == RENKU_VENUS_EXPORT_DMABUF,
		"expected RENKU_VENUS_EXPORT_DMABUF flag");
	CHECK(m.import_calls == 1, "expected 1 import_blob call");
	CHECK(m.last_import.res_handle == 105, "res_handle mismatch");
	CHECK(m.last_import.blob_mem == VIRGL_RENDERER_BLOB_MEM_GUEST_VRAM,
		"blob_mem must be GUEST_VRAM");
	CHECK(m.last_import.fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF,
		"fd_type must be DMABUF for shareable MEM_GUEST blob");
	CHECK(m.last_import.fd == 77 && m.last_import.size == 460800ULL,
		"import fd/size mismatch");
	CHECK(m.close_calls == 0, "fd ownership transfers to virglrenderer on success");
}

static void
test_legacy_kmod_einval_falls_back_to_shm(void)
{
	struct mock_env m;
	memset(&m, 0, sizeof(m));
	m.export_rc[0] = -1;
	m.export_errno[0] = EINVAL;
	m.export_rc[1] = 0;
	m.export_fd_out[1] = 55;
	m.import_rc = 0;

	struct guestd_bar_slice_import_ops ops = {
		.export_slice = mock_export_slice,
		.import_blob = mock_import_blob,
		.close_fd = mock_close,
		.opaque = &m,
	};
	int rc = -1;
	bool ok = guestd_import_bar_slice_blob(&ops, false, 200, 0x10000ULL, 4096ULL,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE, &rc);

	CHECK(ok && rc == 0, "legacy kmod EINVAL should fall back to SHM");
	CHECK(m.export_calls == 2, "expected DMABUF attempt then SHM fallback");
	CHECK(m.export_flags[0] == RENKU_VENUS_EXPORT_DMABUF,
		"first call must request DMABUF");
	CHECK(m.export_flags[1] == 0, "fallback call must request SHM (flags=0)");
	CHECK(m.import_calls == 1, "expected 1 import_blob call");
	CHECK(m.last_import.fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_SHM,
		"fallback import must use FD_TYPE_SHM");
	CHECK(m.last_import.fd == 55, "fallback fd mismatch");
	CHECK(m.close_calls == 0, "no close on successful fallback");
}

static void
test_non_einval_export_error_does_not_downgrade(void)
{
	struct mock_env m;
	memset(&m, 0, sizeof(m));
	m.export_rc[0] = -1;
	m.export_errno[0] = ENOMEM;

	struct guestd_bar_slice_import_ops ops = {
		.export_slice = mock_export_slice,
		.import_blob = mock_import_blob,
		.close_fd = mock_close,
		.opaque = &m,
	};
	int rc = 0;
	bool ok = guestd_import_bar_slice_blob(&ops, false, 201, 0x10000ULL, 4096ULL,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE, &rc);

	CHECK(!ok && rc < 0, "ENOMEM export error must fail cleanly");
	CHECK(m.export_calls == 1, "must not silently retry SHM on ENOMEM");
	CHECK(m.import_calls == 0, "must not call import_blob after export failure");
	CHECK(m.close_calls == 0, "no fd to close on export failure");
}

static void
test_import_failure_closes_exported_fd(void)
{
	struct mock_env m;
	memset(&m, 0, sizeof(m));
	m.export_fd_out[0] = 88;
	m.import_rc = -EINVAL;

	struct guestd_bar_slice_import_ops ops = {
		.export_slice = mock_export_slice,
		.import_blob = mock_import_blob,
		.close_fd = mock_close,
		.opaque = &m,
	};
	int rc = 0;
	bool ok = guestd_import_bar_slice_blob(&ops, false, 202, 0x10000ULL, 4096ULL,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE, &rc);

	CHECK(!ok && rc == -EINVAL, "import_blob failure must propagate rc");
	CHECK(m.close_calls == 1 && m.closed_fds[0] == 88,
		"exported dmabuf fd must be closed once on import failure");
}

static void
test_want_virgl_ctx0_shareable(void)
{
	/* Context-less (ctx_id==0) shareable MEM_GUEST blob_id=0 (Linux virtio-gpu minigbm) */
	CHECK(guestd_blob_want_virgl(true, false, false,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE),
		"ctx_id=0 shareable MEM_GUEST blob_id=0 must enable virgl import");
	CHECK(guestd_blob_want_virgl(true, false, false,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_CROSS_DEVICE),
		"ctx_id=0 cross-device MEM_GUEST blob_id=0 must enable virgl import");

	/* Context-less non-shareable MEM_GUEST (KMS FB / video / audio) stays non-virgl */
	CHECK(!guestd_blob_want_virgl(true, false, false,
		VENUS_BLOB_MEM_GUEST, 0, VENUS_BLOB_FLAG_MAPPABLE),
		"ctx_id=0 MAPPABLE-only MEM_GUEST must not force virgl");

	/* virgl inactive -> always false */
	CHECK(!guestd_blob_want_virgl(false, false, false,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE),
		"virgl inactive must return false");

	/* Existing virgl context behavior unchanged */
	CHECK(guestd_blob_want_virgl(true, true, true,
		VENUS_BLOB_MEM_GUEST, 0, VENUS_BLOB_FLAG_MAPPABLE),
		"virgl context with MAPPABLE-only blob must enable virgl");
	CHECK(!guestd_blob_want_virgl(true, true, false,
		VENUS_BLOB_MEM_GUEST, 0,
		VENUS_BLOB_FLAG_MAPPABLE | VENUS_BLOB_FLAG_SHAREABLE),
		"non-virgl context must not enable virgl");
}

int
main(void)
{
	test_wants_dmabuf_predicate();
	test_want_virgl_ctx0_shareable();
	test_mappable_only_uses_shm();
	test_shareable_uses_dmabuf();
	test_legacy_kmod_einval_falls_back_to_shm();
	test_non_einval_export_error_does_not_downgrade();
	test_import_failure_closes_exported_fd();

	printf("venus_guestd_blob_import_test: %d passed, %d failed\n",
		g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
