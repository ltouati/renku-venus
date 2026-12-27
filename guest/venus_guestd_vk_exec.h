/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Guest-side Reverse-Venus Vulkan Command Stream (RVKS) execution engine.
 * Included by venus_guestd.c to execute real SPIR-V graphics & compute
 * workloads from RenkuOS host apps (via libvulkan_renku_venus.so) directly on
 * the guest's physical GPU (anv/radv/nvk) or software Vulkan (lavapipe).
 */

#ifndef _VENUS_GUESTD_VK_EXEC_H_
#define _VENUS_GUESTD_VK_EXEC_H_

#include <graphics/venus/venus_vk_wire.h>

#define RVK_OBJ_TABLE_CAP		256U
#define RVK_MAX_MEM_ALLOC_BYTES		(256ULL << 20)
#define RVK_MAX_TOTAL_MEM_BYTES		(256ULL << 20)
#define RVK_MAX_SHM_MEMS		32U
#define RVK_MAX_TOTAL_SHM_MEM_BYTES	(32ULL << 20)
#define RVK_MAX_IMPLICIT_SYNC_BYTES	(8ULL << 20)
#define RVK_MAX_CMD_STREAM_BYTES	(1U << 20)
#define RVK_MAX_DISPATCH_DIM		65535U
#define RVK_MAX_DISPATCH_TOTAL		16777216ULL

struct rvk_mem_entry {
	bool in_use;
	bool deferred_free;
	uint32_t id;
	VkDeviceMemory handle;
	uint64_t size;
	uint32_t mem_type_index;
	uint32_t shm_resource_id;
	uint64_t shm_offset;
	bool host_visible;
	uint32_t bind_count;
};

struct rvk_buf_entry {
	bool in_use;
	bool mem_invalid;
	uint32_t id;
	VkBuffer handle;
	uint64_t size;
	uint32_t mem_id;
	uint64_t mem_offset;
	uint64_t mem_req_size;
	uint64_t mem_req_align;
	uint32_t mem_req_type_bits;
};

struct rvk_img_entry {
	bool in_use;
	bool shareable;
	bool mem_invalid;
	uint32_t id;
	VkImage handle;
	uint32_t width;
	uint32_t height;
	uint32_t format;
	uint32_t mem_id;
	uint64_t mem_offset;
	uint64_t mem_req_size;
	uint64_t mem_req_align;
	uint32_t mem_req_type_bits;
};

struct rvk_handle_entry {
	bool in_use;
	uint32_t id;
	uint32_t parent_id;
	uint32_t aux1;
	uint32_t aux2;
	uint64_t handle;
};

struct rvk_ptr_entry {
	bool in_use;
	uint32_t id;
	void *handle;
};

struct rvk_exec_state {
	struct rvk_mem_entry mems[RVK_OBJ_TABLE_CAP];
	struct rvk_buf_entry bufs[RVK_OBJ_TABLE_CAP];
	struct rvk_img_entry imgs[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry img_views[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry shaders[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry desc_layouts[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry desc_pools[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry desc_sets[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry pipe_layouts[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry render_passes[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry framebuffers[RVK_OBJ_TABLE_CAP];
	struct rvk_handle_entry pipelines[RVK_OBJ_TABLE_CAP];
	uint64_t total_mem_bytes;
	uint64_t total_shm_mem_bytes;
	uint32_t shm_mem_count;

	/* Reusable HOST_CACHED staging buffer for fast Mode-A readback */
	VkBuffer present_stg_buf;
	VkDeviceMemory present_stg_mem;
	void *present_stg_ptr;
	VkDeviceSize present_stg_cap;

	/* Zero-copy VK_EXT_external_memory_host imported SHM present buffers */
#define RVK_PRESENT_ZC_CAP 4U
	struct {
		uint64_t shm_offset;
		VkDeviceSize size;
		VkBuffer buf;
		VkDeviceMemory mem;
	} present_zc[RVK_PRESENT_ZC_CAP];
	uint32_t present_zc_next;
	bool ext_mem_host_failed;
};

static struct rvk_mem_entry *
rvk_find_mem(struct rvk_exec_state *s, uint32_t id)
{
	if (id == 0)
		return NULL;
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->mems[i].in_use && s->mems[i].id == id)
			return &s->mems[i];
	}
	return NULL;
}

static struct rvk_buf_entry *
rvk_find_buf(struct rvk_exec_state *s, uint32_t id)
{
	if (id == 0)
		return NULL;
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->bufs[i].in_use && s->bufs[i].id == id)
			return &s->bufs[i];
	}
	return NULL;
}

static struct rvk_img_entry *
rvk_find_img(struct rvk_exec_state *s, uint32_t id)
{
	if (id == 0)
		return NULL;
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->imgs[i].in_use && s->imgs[i].id == id)
			return &s->imgs[i];
	}
	return NULL;
}

static struct rvk_handle_entry *
rvk_find_handle(struct rvk_handle_entry *tbl, uint32_t id)
{
	if (id == 0)
		return NULL;
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (tbl[i].in_use && tbl[i].id == id)
			return &tbl[i];
	}
	return NULL;
}

static struct rvk_handle_entry *
rvk_alloc_handle(struct rvk_handle_entry *tbl, uint32_t id)
{
	if (id == 0 || rvk_find_handle(tbl, id) != NULL)
		return NULL;
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (!tbl[i].in_use)
			return &tbl[i];
	}
	return NULL;
}

static bool
rvk_is_4bpp_color_format(uint32_t fmt)
{
	switch (fmt) {
		case 37U: /* VK_FORMAT_R8G8B8A8_UNORM */
		case 43U: /* VK_FORMAT_R8G8B8A8_SRGB */
		case 44U: /* VK_FORMAT_B8G8R8A8_UNORM */
		case 50U: /* VK_FORMAT_B8G8R8A8_SRGB */
		case 51U: /* VK_FORMAT_A8B8G8R8_UNORM_PACK32 */
		case 57U: /* VK_FORMAT_A8B8G8R8_SRGB_PACK32 */
		case 58U: /* VK_FORMAT_A2R10G10B10_UNORM_PACK32 */
		case 64U: /* VK_FORMAT_A2B10G10R10_UNORM_PACK32 */
			return true;
		default:
			return false;
	}
}

static bool
rvk_is_valid_image_format(uint32_t fmt)
{
	if (rvk_is_4bpp_color_format(fmt))
		return true;
	switch (fmt) {
		case 9U:   /* VK_FORMAT_R8_UNORM */
		case 16U:  /* VK_FORMAT_R8G8_UNORM */
		case 97U:  /* VK_FORMAT_R16G16B16A16_SFLOAT */
		case 100U: /* VK_FORMAT_R32_SFLOAT */
		case 103U: /* VK_FORMAT_R32G32_SFLOAT */
		case 106U: /* VK_FORMAT_R32G32B32_SFLOAT */
		case 109U: /* VK_FORMAT_R32G32B32A32_SFLOAT */
		case 124U: /* VK_FORMAT_D16_UNORM */
		case 125U: /* VK_FORMAT_X8_D24_UNORM_PACK32 */
		case 126U: /* VK_FORMAT_D32_SFLOAT */
		case 127U: /* VK_FORMAT_S8_UINT */
		case 129U: /* VK_FORMAT_D24_UNORM_S8_UINT */
		case 130U: /* VK_FORMAT_D32_SFLOAT_S8_UINT */
			return true;
		default:
			return false;
	}
}

static bool
rvk_is_valid_image_layout(uint32_t layout)
{
	return layout <= 8U || layout == 1000001002U; /* PRESENT_SRC_KHR */
}

static bool
rvk_shm_blob_range_valid(struct guestd_state *g, uint32_t res_id,
	uint64_t shm_off, uint64_t len)
{
	struct guest_blob_entry *b = find_blob(g, res_id);
	if (b == NULL || b->shm_offset == 0)
		return false;
	if (shm_off < b->shm_offset || shm_off > b->shm_offset + b->size ||
	    len > (b->shm_offset + b->size) - shm_off)
		return false;
	return guestd_shm_range_valid(g, shm_off, len);
}

static void
rvk_release_mem_bind(struct guestd_state *g, struct rvk_exec_state *s,
	uint32_t mem_id)
{
	if (mem_id == 0)
		return;
	struct rvk_mem_entry *m = rvk_find_mem(s, mem_id);
	if (m == NULL)
		return;
	if (m->bind_count > 0)
		m->bind_count--;
	if (m->deferred_free && m->bind_count == 0) {
		if (s->total_mem_bytes >= m->size)
			s->total_mem_bytes -= m->size;
		if (m->shm_resource_id != 0) {
			if (s->shm_mem_count > 0)
				s->shm_mem_count--;
			if (s->total_shm_mem_bytes >= m->size)
				s->total_shm_mem_bytes -= m->size;
		}
		g->vk.FreeMemory(g->vk_device, m->handle, NULL);
		memset(m, 0, sizeof(*m));
	}
}

static void
guestd_vk_exec_destroy_state(struct guestd_state *g,
	struct rvk_exec_state **s_ptr)
{
	struct rvk_exec_state *s = (s_ptr != NULL) ? *s_ptr : NULL;
	struct vk_funcs *vk = &g->vk;
	if (s == NULL)
		return;
	if (!g->vk_ready) {
		free(s);
		*s_ptr = NULL;
		return;
	}

	/* SEC-06: drain KMS worker BEFORE locking vk_lock and destroying objects. */
	guestd_kms_worker_wait_idle(g);
	pthread_mutex_lock(&g->vk_lock);

	if (vk->DeviceWaitIdle != NULL)
		vk->DeviceWaitIdle(g->vk_device);

	/* SEC-08: strict dependency-ordered teardown (never FreeMemory before
	 * buffers/images or destroy views before framebuffers). */
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->pipelines[i].in_use)
			vk->DestroyPipeline(g->vk_device, s->pipelines[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->framebuffers[i].in_use)
			vk->DestroyFramebuffer(g->vk_device, s->framebuffers[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->render_passes[i].in_use)
			vk->DestroyRenderPass(g->vk_device, s->render_passes[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->pipe_layouts[i].in_use)
			vk->DestroyPipelineLayout(g->vk_device, s->pipe_layouts[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->desc_pools[i].in_use && vk->DestroyDescriptorPool != NULL)
			vk->DestroyDescriptorPool(g->vk_device, s->desc_pools[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->desc_layouts[i].in_use && vk->DestroyDescriptorSetLayout != NULL)
			vk->DestroyDescriptorSetLayout(g->vk_device, s->desc_layouts[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->shaders[i].in_use)
			vk->DestroyShaderModule(g->vk_device, s->shaders[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->img_views[i].in_use)
			vk->DestroyImageView(g->vk_device, s->img_views[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->imgs[i].in_use)
			vk->DestroyImage(g->vk_device, s->imgs[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->bufs[i].in_use)
			vk->DestroyBuffer(g->vk_device, s->bufs[i].handle, NULL);
	}
	for (uint32_t i = 0; i < RVK_PRESENT_ZC_CAP; i++) {
		if (s->present_zc[i].buf != 0)
			vk->DestroyBuffer(g->vk_device, s->present_zc[i].buf, NULL);
		if (s->present_zc[i].mem != 0)
			vk->FreeMemory(g->vk_device, s->present_zc[i].mem, NULL);
	}
	if (s->present_stg_ptr != NULL && s->present_stg_mem != 0)
		vk->UnmapMemory(g->vk_device, s->present_stg_mem);
	if (s->present_stg_buf != 0)
		vk->DestroyBuffer(g->vk_device, s->present_stg_buf, NULL);
	if (s->present_stg_mem != 0)
		vk->FreeMemory(g->vk_device, s->present_stg_mem, NULL);
	for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
		if (s->mems[i].in_use)
			vk->FreeMemory(g->vk_device, s->mems[i].handle, NULL);
	}

	pthread_mutex_unlock(&g->vk_lock);
	memset(s, 0, sizeof(*s));
	free(s);
	*s_ptr = NULL;
}

static void
guestd_vk_exec_destroy(struct guestd_state *g)
{
	guestd_vk_exec_destroy_state(g, &g->rvk);
}

static void
rvk_send_rsp(struct guestd_state *g, const struct venus_msg_header *req,
	int32_t vk_result, uint32_t obj_id, const void *extra, uint32_t extra_len)
{
	uint8_t buf[sizeof(struct rvk_rsp_hdr) + 4096];
	struct venus_msg_header rsp_hdr;
	struct rvk_rsp_hdr rvk_hdr;

	if (extra_len > sizeof(buf) - sizeof(rvk_hdr))
		extra_len = 0;

	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	rsp_hdr.opcode = VENUS_RSP_VK_EXEC;
	rsp_hdr.request_id = req->request_id;
	rsp_hdr.ctx_id = req->ctx_id;
	rsp_hdr.status = VENUS_OK;

	rvk_hdr.magic = RVK_WIRE_MAGIC;
	rvk_hdr.vk_result = vk_result;
	rvk_hdr.obj_id = obj_id;
	rvk_hdr.payload_size = extra_len;

	memcpy(buf, &rvk_hdr, sizeof(rvk_hdr));
	if (extra != NULL && extra_len > 0)
		memcpy(buf + sizeof(rvk_hdr), extra, extra_len);

	guestd_push_g2h(g, &rsp_hdr, buf, (uint32_t)(sizeof(rvk_hdr) + extra_len));
}

static VkResult
rvk_sync_mem_shm(struct guestd_state *g, struct rvk_mem_entry *m,
	uint64_t offset, uint64_t size, bool host_to_gpu)
{
	if (!m->host_visible || m->shm_resource_id == 0)
		return VK_SUCCESS;
	if (offset > m->size)
		return -3; /* VK_ERROR_INITIALIZATION_FAILED */
	if (size == VK_WHOLE_SIZE || size > m->size - offset)
		size = m->size - offset;
	if (size == 0)
		return VK_SUCCESS;
	if (m->shm_offset + offset < m->shm_offset ||
	    !guestd_shm_range_valid(g, m->shm_offset + offset, size))
		return -3;

	void *mapped = NULL;
	VkResult vr = g->vk.MapMemory(g->vk_device, m->handle, offset, size, 0, &mapped);
	if (vr != VK_SUCCESS)
		return vr;

	uint8_t *shm_ptr = g->shm_base + m->shm_offset + offset;
	if (host_to_gpu)
		memcpy(mapped, shm_ptr, (size_t)size);
	else
		memcpy(shm_ptr, mapped, (size_t)size);

	g->vk.UnmapMemory(g->vk_device, m->handle);
	return VK_SUCCESS;
}

static VkResult
rvk_replay_cmd_stream(struct guestd_state *g, VkCommandBuffer cmd_buf,
	const uint8_t *stream, uint32_t stream_len)
{
	struct rvk_exec_state *s = g->rvk;
	struct vk_funcs *vk = &g->vk;
	uint32_t off = 0;

	while (off + sizeof(struct rvk_cmd_hdr) <= stream_len) {
		struct rvk_cmd_hdr ch;
		memcpy(&ch, stream + off, sizeof(ch));
		if (ch.size < sizeof(ch) || ch.size > stream_len - off)
			return -13; /* VK_ERROR_UNKNOWN */

		const uint8_t *p = stream + off;
		switch (ch.op) {
			case RVK_CMD_BEGIN_RENDER_PASS: {
				if (ch.size < sizeof(struct rvk_cmd_begin_rp) ||
				    vk->CmdBeginRenderPass == NULL)
					return -13;
				struct rvk_cmd_begin_rp c;
				memcpy(&c, p, sizeof(c));
				struct rvk_handle_entry *rp = rvk_find_handle(s->render_passes, c.render_pass_id);
				struct rvk_handle_entry *fb = rvk_find_handle(s->framebuffers, c.framebuffer_id);
				if (rp == NULL || fb == NULL ||
				    c.area_x < 0 || c.area_y < 0 ||
				    c.area_w > 8192U || c.area_h > 8192U)
					return -13;
				union VkClearValue clears[RVK_MAX_ATTACHMENTS + 1];
				memset(clears, 0, sizeof(clears));
				memcpy(clears[0].color.float32, c.clear_color, sizeof(c.clear_color));
				clears[1].depthStencil.depth = c.clear_depth;
				clears[1].depthStencil.stencil = c.clear_stencil;

				uint32_t max_clears = rp->aux2;
				if (max_clears > RVK_MAX_ATTACHMENTS + 1U)
					max_clears = RVK_MAX_ATTACHMENTS + 1U;
				uint32_t clear_cnt = c.clear_count;
				if (clear_cnt > max_clears)
					clear_cnt = max_clears;

				struct VkRenderPassBeginInfo rpbi;
				memset(&rpbi, 0, sizeof(rpbi));
				rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
				rpbi.renderPass = rp->handle;
				rpbi.framebuffer = fb->handle;
				rpbi.renderArea.offset.x = c.area_x;
				rpbi.renderArea.offset.y = c.area_y;
				rpbi.renderArea.extent.width = c.area_w;
				rpbi.renderArea.extent.height = c.area_h;
				rpbi.clearValueCount = clear_cnt;
				rpbi.pClearValues = clear_cnt ? clears : NULL;
				vk->CmdBeginRenderPass(cmd_buf, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
				break;
			}
			case RVK_CMD_END_RENDER_PASS:
				if (vk->CmdEndRenderPass == NULL)
					return -13;
				vk->CmdEndRenderPass(cmd_buf);
				break;
			case RVK_CMD_BIND_PIPELINE: {
				if (ch.size < sizeof(struct rvk_cmd_bind_pipe) ||
				    vk->CmdBindPipeline == NULL)
					return -13;
				struct rvk_cmd_bind_pipe c;
				memcpy(&c, p, sizeof(c));
				if (c.bind_point > 1U)
					return -13;
				struct rvk_handle_entry *pl = rvk_find_handle(s->pipelines, c.pipeline_id);
				if (pl == NULL)
					return -13;
				vk->CmdBindPipeline(cmd_buf, (int)c.bind_point, pl->handle);
				break;
			}
			case RVK_CMD_SET_VIEWPORT: {
				if (ch.size < sizeof(struct rvk_cmd_viewport) || vk->CmdSetViewport == NULL)
					return -13;
				struct rvk_cmd_viewport c;
				memcpy(&c, p, sizeof(c));
				struct VkViewport vp = { c.x, c.y, c.w, c.h, c.min_depth, c.max_depth };
				vk->CmdSetViewport(cmd_buf, 0, 1, &vp);
				break;
			}
			case RVK_CMD_SET_SCISSOR: {
				if (ch.size < sizeof(struct rvk_cmd_scissor) || vk->CmdSetScissor == NULL)
					return -13;
				struct rvk_cmd_scissor c;
				memcpy(&c, p, sizeof(c));
				if (c.x < 0 || c.y < 0 || c.w > 16384U || c.h > 16384U)
					return -13;
				struct VkRect2D sc = { { c.x, c.y }, { c.w, c.h } };
				vk->CmdSetScissor(cmd_buf, 0, 1, &sc);
				break;
			}
			case RVK_CMD_BIND_VERTEX_BUFFER: {
				if (ch.size < sizeof(struct rvk_cmd_bind_vb) ||
				    vk->CmdBindVertexBuffers == NULL)
					return -13;
				struct rvk_cmd_bind_vb c;
				memcpy(&c, p, sizeof(c));
				struct rvk_buf_entry *b = rvk_find_buf(s, c.buffer_id);
				if (b == NULL || b->mem_id == 0 || b->mem_invalid ||
				    c.binding >= RVK_MAX_VERTEX_BINDINGS ||
				    c.offset > b->size)
					return -13;
				VkDeviceSize boff = c.offset;
				vk->CmdBindVertexBuffers(cmd_buf, c.binding, 1, &b->handle, &boff);
				break;
			}
			case RVK_CMD_BIND_INDEX_BUFFER: {
				if (ch.size < sizeof(struct rvk_cmd_bind_ib) || vk->CmdBindIndexBuffer == NULL)
					return -13;
				struct rvk_cmd_bind_ib c;
				memcpy(&c, p, sizeof(c));
				struct rvk_buf_entry *b = rvk_find_buf(s, c.buffer_id);
				if (b == NULL || b->mem_id == 0 || b->mem_invalid ||
				    c.index_type > 1U || c.offset > b->size)
					return -13;
				vk->CmdBindIndexBuffer(cmd_buf, b->handle, c.offset, (int)c.index_type);
				break;
			}
			case RVK_CMD_BIND_DESC_SET: {
				if (ch.size < sizeof(struct rvk_cmd_bind_desc_set) ||
				    vk->CmdBindDescriptorSets == NULL)
					return -13;
				struct rvk_cmd_bind_desc_set c;
				memcpy(&c, p, sizeof(c));
				if (c.bind_point > 1U || c.first_set >= 4U)
					return -13;
				struct rvk_handle_entry *lo = rvk_find_handle(s->pipe_layouts, c.layout_id);
				struct rvk_handle_entry *ds = rvk_find_handle(s->desc_sets, c.desc_set_id);
				if (lo == NULL || ds == NULL)
					return -13;
				vk->CmdBindDescriptorSets(cmd_buf, (int)c.bind_point, lo->handle,
					c.first_set, 1, &ds->handle, 0, NULL);
				break;
			}
			case RVK_CMD_PUSH_CONSTANTS: {
				if (ch.size < sizeof(struct rvk_cmd_push_constants) ||
				    vk->CmdPushConstants == NULL)
					return -13;
				struct rvk_cmd_push_constants c;
				memcpy(&c, p, sizeof(c));
				if (c.data_size == 0 || (c.offset & 3U) != 0 || (c.data_size & 3U) != 0 ||
				    c.offset > RVK_MAX_PUSH_CONST_BYTES ||
				    c.data_size > RVK_MAX_PUSH_CONST_BYTES - c.offset ||
				    sizeof(c) + c.data_size > ch.size)
					return -13;
				struct rvk_handle_entry *lo = rvk_find_handle(s->pipe_layouts, c.layout_id);
				if (lo == NULL)
					return -13;
				vk->CmdPushConstants(cmd_buf, lo->handle, c.stage_flags,
					c.offset, c.data_size, p + sizeof(c));
				break;
			}
			case RVK_CMD_DRAW: {
				if (ch.size < sizeof(struct rvk_cmd_draw) || vk->CmdDraw == NULL)
					return -13;
				struct rvk_cmd_draw c;
				memcpy(&c, p, sizeof(c));
				vk->CmdDraw(cmd_buf, c.vertex_count, c.instance_count,
					c.first_vertex, c.first_instance);
				break;
			}
			case RVK_CMD_DRAW_INDEXED: {
				if (ch.size < sizeof(struct rvk_cmd_draw_indexed) ||
				    vk->CmdDrawIndexed == NULL)
					return -13;
				struct rvk_cmd_draw_indexed c;
				memcpy(&c, p, sizeof(c));
				vk->CmdDrawIndexed(cmd_buf, c.index_count, c.instance_count,
					c.first_index, c.vertex_offset, c.first_instance);
				break;
			}
			case RVK_CMD_DISPATCH: {
				if (ch.size < sizeof(struct rvk_cmd_dispatch) || vk->CmdDispatch == NULL)
					return -13;
				struct rvk_cmd_dispatch c;
				memcpy(&c, p, sizeof(c));
				if (c.group_x > RVK_MAX_DISPATCH_DIM ||
				    c.group_y > RVK_MAX_DISPATCH_DIM ||
				    c.group_z > RVK_MAX_DISPATCH_DIM)
					return -13;
				uint64_t total = (uint64_t)c.group_x * (uint64_t)c.group_y;
				if (total > RVK_MAX_DISPATCH_TOTAL ||
				    total * (uint64_t)c.group_z > RVK_MAX_DISPATCH_TOTAL)
					return -13;
				vk->CmdDispatch(cmd_buf, c.group_x, c.group_y, c.group_z);
				break;
			}
			case RVK_CMD_COPY_BUFFER: {
				if (ch.size < sizeof(struct rvk_cmd_copy_buffer) ||
				    vk->CmdCopyBuffer == NULL)
					return -13;
				struct rvk_cmd_copy_buffer c;
				memcpy(&c, p, sizeof(c));
				struct rvk_buf_entry *sb = rvk_find_buf(s, c.src_buffer_id);
				struct rvk_buf_entry *db = rvk_find_buf(s, c.dst_buffer_id);
				if (sb == NULL || db == NULL ||
				    sb->mem_id == 0 || sb->mem_invalid ||
				    db->mem_id == 0 || db->mem_invalid ||
				    c.size == 0 ||
				    c.src_offset > sb->size || c.size > sb->size - c.src_offset ||
				    c.dst_offset > db->size || c.size > db->size - c.dst_offset)
					return -13;
				struct VkBufferCopy reg = { c.src_offset, c.dst_offset, c.size };
				vk->CmdCopyBuffer(cmd_buf, sb->handle, db->handle, 1, &reg);
				break;
			}
			case RVK_CMD_COPY_IMAGE_TO_BUFFER: {
				if (ch.size < sizeof(struct rvk_cmd_copy_img_buf) ||
				    vk->CmdCopyImageToBuffer == NULL)
					return -13;
				struct rvk_cmd_copy_img_buf c;
				memcpy(&c, p, sizeof(c));
				struct rvk_img_entry *im = rvk_find_img(s, c.image_id);
				struct rvk_buf_entry *bu = rvk_find_buf(s, c.buffer_id);
				if (im == NULL || bu == NULL ||
				    im->mem_id == 0 || im->mem_invalid ||
				    bu->mem_id == 0 || bu->mem_invalid ||
				    !rvk_is_4bpp_color_format(im->format) ||
				    !rvk_is_valid_image_layout(c.image_layout) ||
				    c.width == 0 || c.height == 0 ||
				    c.width > im->width || c.height > im->height)
					return -13;
				uint64_t bytes = (uint64_t)c.width * (uint64_t)c.height * 4ULL;
				if (c.buffer_offset > bu->size || bytes > bu->size - c.buffer_offset)
					return -13;
				struct VkBufferImageCopy reg;
				memset(&reg, 0, sizeof(reg));
				reg.bufferOffset = c.buffer_offset;
				reg.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
				reg.imageSubresource.layerCount = 1;
				reg.imageExtent.width = c.width;
				reg.imageExtent.height = c.height;
				reg.imageExtent.depth = 1;
				vk->CmdCopyImageToBuffer(cmd_buf, im->handle, (int)c.image_layout,
					bu->handle, 1, &reg);
				break;
			}
			case RVK_CMD_COPY_BUFFER_TO_IMAGE: {
				if (ch.size < sizeof(struct rvk_cmd_copy_img_buf) ||
				    vk->CmdCopyBufferToImage == NULL)
					return -13;
				struct rvk_cmd_copy_img_buf c;
				memcpy(&c, p, sizeof(c));
				struct rvk_img_entry *im = rvk_find_img(s, c.image_id);
				struct rvk_buf_entry *bu = rvk_find_buf(s, c.buffer_id);
				if (im == NULL || bu == NULL ||
				    im->mem_id == 0 || im->mem_invalid ||
				    bu->mem_id == 0 || bu->mem_invalid ||
				    !rvk_is_4bpp_color_format(im->format) ||
				    !rvk_is_valid_image_layout(c.image_layout) ||
				    c.width == 0 || c.height == 0 ||
				    c.width > im->width || c.height > im->height)
					return -13;
				uint64_t bytes = (uint64_t)c.width * (uint64_t)c.height * 4ULL;
				if (c.buffer_offset > bu->size || bytes > bu->size - c.buffer_offset)
					return -13;
				struct VkBufferImageCopy reg;
				memset(&reg, 0, sizeof(reg));
				reg.bufferOffset = c.buffer_offset;
				reg.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
				reg.imageSubresource.layerCount = 1;
				reg.imageExtent.width = c.width;
				reg.imageExtent.height = c.height;
				reg.imageExtent.depth = 1;
				vk->CmdCopyBufferToImage(cmd_buf, bu->handle, im->handle,
					(int)c.image_layout, 1, &reg);
				break;
			}
			case RVK_CMD_IMAGE_BARRIER: {
				if (ch.size < sizeof(struct rvk_cmd_image_barrier) ||
				    vk->CmdPipelineBarrier == NULL)
					return -13;
				struct rvk_cmd_image_barrier c;
				memcpy(&c, p, sizeof(c));
				struct rvk_img_entry *im = rvk_find_img(s, c.image_id);
				if (im == NULL || im->mem_id == 0 || im->mem_invalid ||
				    !rvk_is_valid_image_layout(c.old_layout) ||
				    !rvk_is_valid_image_layout(c.new_layout))
					return -13;
				uint32_t aspect = c.aspect_mask ? c.aspect_mask : VK_IMAGE_ASPECT_COLOR_BIT;
				if ((aspect & ~0x7U) != 0)
					return -13;
				struct VkImageMemoryBarrier imb;
				memset(&imb, 0, sizeof(imb));
				imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
				imb.srcAccessMask = c.src_access;
				imb.dstAccessMask = c.dst_access;
				imb.oldLayout = (int)c.old_layout;
				imb.newLayout = (int)c.new_layout;
				imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
				imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
				imb.image = im->handle;
				imb.subresourceRange.aspectMask = aspect;
				imb.subresourceRange.levelCount = 1;
				imb.subresourceRange.layerCount = 1;
				vk->CmdPipelineBarrier(cmd_buf, c.src_stage, c.dst_stage, 0,
					0, NULL, 0, NULL, 1, &imb);
				break;
			}
			case RVK_CMD_MEMORY_BARRIER: {
				if (ch.size < sizeof(struct rvk_cmd_memory_barrier) ||
				    vk->CmdPipelineBarrier == NULL)
					return -13;
				struct rvk_cmd_memory_barrier c;
				memcpy(&c, p, sizeof(c));
				struct VkMemoryBarrier mb;
				memset(&mb, 0, sizeof(mb));
				mb.sType = 46; /* VK_STRUCTURE_TYPE_MEMORY_BARRIER */
				mb.srcAccessMask = c.src_access;
				mb.dstAccessMask = c.dst_access;
				vk->CmdPipelineBarrier(cmd_buf, c.src_stage, c.dst_stage, 0,
					1, &mb, 0, NULL, 0, NULL);
				break;
			}
			default:
				return -13;
		}
		off += ch.size;
	}
	return VK_SUCCESS;
}

static VkBuffer
rvk_get_zero_copy_present_buf(struct guestd_state *g, struct rvk_exec_state *s,
	uint64_t shm_offset, VkDeviceSize pixel_bytes)
{
	struct vk_funcs *vk = &g->vk;
	if (!g->vk_has_ext_mem_host || s->ext_mem_host_failed ||
	    vk->GetMemoryHostPointerPropertiesEXT == NULL)
		return 0;

	VkDeviceSize aligned = (pixel_bytes + 4095ULL) & ~4095ULL;
	if (aligned == 0 || !guestd_shm_range_valid(g, shm_offset, aligned))
		return 0;

	void *host_ptr = g->shm_base + shm_offset;
	if (((uintptr_t)host_ptr & 4095U) != 0)
		return 0;

	for (uint32_t i = 0; i < RVK_PRESENT_ZC_CAP; i++) {
		if (s->present_zc[i].buf != 0 &&
		    s->present_zc[i].shm_offset == shm_offset &&
		    s->present_zc[i].size >= aligned)
			return s->present_zc[i].buf;
	}

	struct VkMemoryHostPointerPropertiesEXT hp;
	memset(&hp, 0, sizeof(hp));
	hp.sType = VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT;
	if (vk->GetMemoryHostPointerPropertiesEXT(g->vk_device,
		VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
		host_ptr, &hp) != VK_SUCCESS || hp.memoryTypeBits == 0) {
		s->ext_mem_host_failed = true;
		return 0;
	}

	struct VkExternalMemoryBufferCreateInfo embci;
	memset(&embci, 0, sizeof(embci));
	embci.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO;
	embci.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;

	struct VkBufferCreateInfo bci;
	memset(&bci, 0, sizeof(bci));
	bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
	bci.pNext = &embci;
	bci.size = aligned;
	bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
	bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

	VkBuffer buf = 0;
	if (vk->CreateBuffer(g->vk_device, &bci, NULL, &buf) != VK_SUCCESS) {
		s->ext_mem_host_failed = true;
		return 0;
	}

	struct VkMemoryRequirements mr;
	vk->GetBufferMemoryRequirements(g->vk_device, buf, &mr);
	uint32_t allowed_bits = mr.memoryTypeBits & hp.memoryTypeBits;
	uint32_t mt = vk_find_memory_type(&g->vk_mem_props, allowed_bits,
		VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
	if (mt == UINT32_MAX)
		mt = vk_find_memory_type(&g->vk_mem_props, allowed_bits,
			VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
	if (mt == UINT32_MAX || mr.size > aligned) {
		vk->DestroyBuffer(g->vk_device, buf, NULL);
		s->ext_mem_host_failed = true;
		return 0;
	}

	struct VkImportMemoryHostPointerInfoEXT imp;
	memset(&imp, 0, sizeof(imp));
	imp.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT;
	imp.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
	imp.pHostPointer = host_ptr;

	struct VkMemoryAllocateInfo mai;
	memset(&mai, 0, sizeof(mai));
	mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	mai.pNext = &imp;
	mai.allocationSize = aligned;
	mai.memoryTypeIndex = mt;

	VkDeviceMemory mem = 0;
	if (vk->AllocateMemory(g->vk_device, &mai, NULL, &mem) != VK_SUCCESS) {
		vk->DestroyBuffer(g->vk_device, buf, NULL);
		s->ext_mem_host_failed = true;
		return 0;
	}
	if (vk->BindBufferMemory(g->vk_device, buf, mem, 0) != VK_SUCCESS) {
		vk->DestroyBuffer(g->vk_device, buf, NULL);
		vk->FreeMemory(g->vk_device, mem, NULL);
		s->ext_mem_host_failed = true;
		return 0;
	}

	uint32_t idx = s->present_zc_next % RVK_PRESENT_ZC_CAP;
	s->present_zc_next++;
	if (s->present_zc[idx].buf != 0) {
		(void)guestd_vk_drain_in_flight(g);
		vk->DestroyBuffer(g->vk_device, s->present_zc[idx].buf, NULL);
		vk->FreeMemory(g->vk_device, s->present_zc[idx].mem, NULL);
	}
	s->present_zc[idx].shm_offset = shm_offset;
	s->present_zc[idx].size = aligned;
	s->present_zc[idx].buf = buf;
	s->present_zc[idx].mem = mem;
	return buf;
}

static void
guestd_handle_vk_exec(struct guestd_state *g, const struct venus_msg_header *req,
	const uint8_t *payload)
{
	struct vk_funcs *vk = &g->vk;
	struct rvk_req_hdr hdr;

	if (!g->vk_ready || req->payload_size < sizeof(hdr)) {
		rvk_send_rsp(g, req, -3, 0, NULL, 0);
		return;
	}
	if (g->rvk == NULL) {
		g->rvk = (struct rvk_exec_state *)calloc(1, sizeof(*g->rvk));
		if (g->rvk == NULL) {
			rvk_send_rsp(g, req, -1, 0, NULL, 0);
			return;
		}
	}
	struct rvk_exec_state *s = g->rvk;
	memcpy(&hdr, payload, sizeof(hdr));
	if (hdr.magic != RVK_WIRE_MAGIC) {
		rvk_send_rsp(g, req, -13, 0, NULL, 0);
		return;
	}

	/* Read-only physical properties require no Vulkan queue/device lock. */
	if (hdr.op == RVK_OP_GET_PHYS_PROPS) {
		struct rvk_rsp_phys_props out;
		memset(&out, 0, sizeof(out));
		out.api_version = g->vk_props.apiVersion;
		out.driver_version = g->vk_props.driverVersion;
		out.vendor_id = g->vk_props.vendorID;
		out.device_id = g->vk_props.deviceID;
		out.device_type = g->vk_props.deviceType;
		out.queue_flags = g->vk_queue_flags;
		out.queue_count = 1;
		out.has_ext_mem_host = g->vk_has_ext_mem_host ? 1U : 0U;
		snprintf(out.device_name, sizeof(out.device_name), "%.*s",
			(int)(sizeof(out.device_name) - 1), g->vk_props.deviceName);
		memcpy(out.pipeline_cache_uuid, g->vk_props.pipelineCacheUUID, 16);
		out.mem_type_count = g->vk_mem_props.memoryTypeCount;
		if (out.mem_type_count > 32)
			out.mem_type_count = 32;
		for (uint32_t i = 0; i < out.mem_type_count; i++) {
			out.mem_types[i].property_flags = g->vk_mem_props.memoryTypes[i].propertyFlags;
			out.mem_types[i].heap_index = g->vk_mem_props.memoryTypes[i].heapIndex;
		}
		out.mem_heap_count = g->vk_mem_props.memoryHeapCount;
		if (out.mem_heap_count > 16)
			out.mem_heap_count = 16;
		for (uint32_t i = 0; i < out.mem_heap_count; i++) {
			out.mem_heaps[i].size = g->vk_mem_props.memoryHeaps[i].size;
			out.mem_heaps[i].flags = g->vk_mem_props.memoryHeaps[i].flags;
		}
		rvk_send_rsp(g, req, VK_SUCCESS, 0, &out, sizeof(out));
		return;
	}

	/* SEC-06: Before destroying a shareable VkImage that KMS worker may be
	 * sampling as a VRAM overlay, wait for KMS worker idle BEFORE locking vk_lock. */
	if (hdr.op == RVK_OP_DESTROY_IMAGE) {
		struct rvk_img_entry *im_pre = rvk_find_img(s, hdr.obj_id);
		if (im_pre != NULL && im_pre->shareable)
			guestd_kms_worker_wait_idle(g);
	}

	int32_t rsp_vr = -13;
	uint32_t rsp_obj_id = hdr.obj_id;
	uint8_t rsp_extra[256];
	uint32_t rsp_extra_len = 0;
	uint64_t signal_fence_id = 0;

	pthread_mutex_lock(&g->vk_lock);

	/* Ensure any pipelined async GPU submission completes before resource
	 * lifecycle or host-memory sync operations touch GPU objects. */
	if (hdr.op != RVK_OP_SUBMIT_CMDS && hdr.op != RVK_OP_PRESENT_IMAGE &&
	    guestd_vk_has_in_flight(g))
		(void)guestd_vk_drain_in_flight(g);

	switch (hdr.op) {
		case RVK_OP_ALLOC_MEM: {
			if (req->payload_size < sizeof(struct rvk_req_alloc_mem)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_alloc_mem c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.hdr.obj_id == 0 || c.size == 0 ||
			    c.size > RVK_MAX_MEM_ALLOC_BYTES ||
			    c.size > RVK_MAX_TOTAL_MEM_BYTES - s->total_mem_bytes ||
			    c.mem_type_index >= g->vk_mem_props.memoryTypeCount ||
			    rvk_find_mem(s, c.hdr.obj_id) != NULL) {
				rsp_vr = -13;
				break;
			}
			if (c.shm_resource_id != 0) {
				if (s->shm_mem_count >= RVK_MAX_SHM_MEMS ||
				    c.size > RVK_MAX_TOTAL_SHM_MEM_BYTES - s->total_shm_mem_bytes ||
				    !rvk_shm_blob_range_valid(g, c.shm_resource_id, c.shm_offset, c.size)) {
					rsp_vr = -1;
					break;
				}
			}
			struct rvk_mem_entry *slot = NULL;
			for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
				if (!s->mems[i].in_use) {
					slot = &s->mems[i];
					break;
				}
			}
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkMemoryAllocateInfo mai;
			memset(&mai, 0, sizeof(mai));
			mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
			mai.allocationSize = c.size;
			mai.memoryTypeIndex = c.mem_type_index;
			VkDeviceMemory mem = 0;
			VkResult vr = vk->AllocateMemory(g->vk_device, &mai, NULL, &mem);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->deferred_free = false;
				slot->id = c.hdr.obj_id;
				slot->handle = mem;
				slot->size = c.size;
				slot->mem_type_index = c.mem_type_index;
				slot->shm_resource_id = c.shm_resource_id;
				slot->shm_offset = c.shm_offset;
				slot->bind_count = 0;
				slot->host_visible =
					(g->vk_mem_props.memoryTypes[c.mem_type_index].propertyFlags
						& VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) != 0;
				s->total_mem_bytes += c.size;
				if (c.shm_resource_id != 0) {
					s->shm_mem_count++;
					s->total_shm_mem_bytes += c.size;
				}
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_FREE_MEM: {
			struct rvk_mem_entry *m = rvk_find_mem(s, hdr.obj_id);
			if (m != NULL) {
				if (m->bind_count > 0) {
					/* SEC-08: Reject FreeMemory while buffers/images are still
					 * bound, and mark all bound objects invalid so subsequent
					 * commands fail deterministically without Vulkan UAF. */
					m->deferred_free = true;
					for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
						if (s->bufs[i].in_use && s->bufs[i].mem_id == hdr.obj_id)
							s->bufs[i].mem_invalid = true;
						if (s->imgs[i].in_use && s->imgs[i].mem_id == hdr.obj_id)
							s->imgs[i].mem_invalid = true;
					}
					rsp_vr = -13;
					break;
				}
				if (s->total_mem_bytes >= m->size)
					s->total_mem_bytes -= m->size;
				if (m->shm_resource_id != 0) {
					if (s->shm_mem_count > 0)
						s->shm_mem_count--;
					if (s->total_shm_mem_bytes >= m->size)
						s->total_shm_mem_bytes -= m->size;
				}
				vk->FreeMemory(g->vk_device, m->handle, NULL);
				memset(m, 0, sizeof(*m));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_FLUSH_MEM:
		case RVK_OP_INVALIDATE_MEM: {
			if (req->payload_size < sizeof(struct rvk_req_mem_sync)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_mem_sync c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_mem_entry *m = rvk_find_mem(s, c.hdr.obj_id);
			if (m == NULL || m->deferred_free) {
				rsp_vr = -13;
				break;
			}
			rsp_vr = rvk_sync_mem_shm(g, m, c.offset, c.size,
				hdr.op == RVK_OP_FLUSH_MEM);
			break;
		}

		case RVK_OP_CREATE_BUFFER: {
			if (req->payload_size < sizeof(struct rvk_req_create_buffer)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_buffer c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.hdr.obj_id == 0 || c.size == 0 || c.size > RVK_MAX_MEM_ALLOC_BYTES ||
			    c.usage == 0 || c.sharing_mode > 1U ||
			    rvk_find_buf(s, c.hdr.obj_id) != NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_buf_entry *slot = NULL;
			for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
				if (!s->bufs[i].in_use) {
					slot = &s->bufs[i];
					break;
				}
			}
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkBufferCreateInfo bci;
			memset(&bci, 0, sizeof(bci));
			bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
			bci.size = c.size;
			bci.usage = c.usage;
			bci.sharingMode = (int)c.sharing_mode;
			VkBuffer buf = 0;
			VkResult vr = vk->CreateBuffer(g->vk_device, &bci, NULL, &buf);
			if (vr != VK_SUCCESS) {
				rsp_vr = vr;
				break;
			}
			struct VkMemoryRequirements mr;
			memset(&mr, 0, sizeof(mr));
			vk->GetBufferMemoryRequirements(g->vk_device, buf, &mr);
			slot->in_use = true;
			slot->mem_invalid = false;
			slot->id = c.hdr.obj_id;
			slot->handle = buf;
			slot->size = c.size;
			slot->mem_id = 0;
			slot->mem_offset = 0;
			slot->mem_req_size = mr.size;
			slot->mem_req_align = mr.alignment;
			slot->mem_req_type_bits = mr.memoryTypeBits;

			struct {
				uint64_t size;
				uint64_t alignment;
				uint32_t memory_type_bits;
				uint32_t reserved;
			} extra = { mr.size, mr.alignment, mr.memoryTypeBits, 0 };
			memcpy(rsp_extra, &extra, sizeof(extra));
			rsp_extra_len = (uint32_t)sizeof(extra);
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_DESTROY_BUFFER: {
			struct rvk_buf_entry *b = rvk_find_buf(s, hdr.obj_id);
			if (b != NULL) {
				uint32_t bound_mem_id = b->mem_id;
				vk->DestroyBuffer(g->vk_device, b->handle, NULL);
				memset(b, 0, sizeof(*b));
				rvk_release_mem_bind(g, s, bound_mem_id);
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_BIND_BUFFER_MEM: {
			if (req->payload_size < sizeof(struct rvk_req_bind_mem)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_bind_mem c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_buf_entry *b = rvk_find_buf(s, c.hdr.obj_id);
			struct rvk_mem_entry *m = rvk_find_mem(s, c.mem_id);
			if (b == NULL || m == NULL || m->deferred_free ||
			    b->mem_id != 0 || c.mem_offset > m->size ||
			    ((b->mem_req_size > b->size ? b->mem_req_size : b->size) >
			     m->size - c.mem_offset) ||
			    (b->mem_req_align > 1ULL &&
			     (c.mem_offset % b->mem_req_align) != 0ULL) ||
			    (b->mem_req_type_bits != 0U &&
			     m->mem_type_index < 32U &&
			     (b->mem_req_type_bits & (1U << m->mem_type_index)) == 0U)) {
				rsp_vr = -13;
				break;
			}
			VkResult vr = vk->BindBufferMemory(g->vk_device, b->handle, m->handle, c.mem_offset);
			if (vr == VK_SUCCESS) {
				b->mem_id = c.mem_id;
				b->mem_offset = c.mem_offset;
				b->mem_invalid = false;
				m->bind_count++;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_CREATE_IMAGE: {
			if (req->payload_size < sizeof(struct rvk_req_create_image)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_image c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.hdr.obj_id == 0 || c.width == 0 || c.height == 0 ||
			    c.width > 8192U || c.height > 8192U ||
			    c.depth > 2048U || c.mip_levels > 16U || c.array_layers > 256U ||
			    c.image_type > 2U || c.tiling > 1U ||
			    (c.samples != 0 && c.samples != VK_SAMPLE_COUNT_1_BIT) ||
			    c.initial_layout > 1U || c.usage == 0 ||
			    !rvk_is_valid_image_format(c.format) ||
			    rvk_find_img(s, c.hdr.obj_id) != NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_img_entry *slot = NULL;
			for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
				if (!s->imgs[i].in_use) {
					slot = &s->imgs[i];
					break;
				}
			}
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkImageCreateInfo ici;
			memset(&ici, 0, sizeof(ici));
			ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
			ici.imageType = (int)c.image_type;
			ici.format = (int)c.format;
			ici.extent.width = c.width;
			ici.extent.height = c.height;
			ici.extent.depth = c.depth ? c.depth : 1;
			ici.mipLevels = c.mip_levels ? c.mip_levels : 1;
			ici.arrayLayers = c.array_layers ? c.array_layers : 1;
			ici.samples = c.samples ? (int)c.samples : VK_SAMPLE_COUNT_1_BIT;
			ici.tiling = (int)c.tiling;
			ici.usage = c.usage;
			ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
			ici.initialLayout = (int)c.initial_layout;
			VkImage img = 0;
			VkResult vr = vk->CreateImage(g->vk_device, &ici, NULL, &img);
			if (vr != VK_SUCCESS) {
				rsp_vr = vr;
				break;
			}
			struct VkMemoryRequirements mr;
			memset(&mr, 0, sizeof(mr));
			vk->GetImageMemoryRequirements(g->vk_device, img, &mr);
			slot->in_use = true;
			slot->shareable = ((c.usage & VK_IMAGE_USAGE_TRANSFER_SRC_BIT) != 0)
				&& rvk_is_4bpp_color_format(c.format);
			slot->mem_invalid = false;
			slot->id = c.hdr.obj_id;
			slot->handle = img;
			slot->width = c.width;
			slot->height = c.height;
			slot->format = c.format;
			slot->mem_id = 0;
			slot->mem_offset = 0;
			slot->mem_req_size = mr.size;
			slot->mem_req_align = mr.alignment;
			slot->mem_req_type_bits = mr.memoryTypeBits;

			struct {
				uint64_t size;
				uint64_t alignment;
				uint32_t memory_type_bits;
				uint32_t reserved;
			} extra = { mr.size, mr.alignment, mr.memoryTypeBits, 0 };
			memcpy(rsp_extra, &extra, sizeof(extra));
			rsp_extra_len = (uint32_t)sizeof(extra);
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_DESTROY_IMAGE: {
			struct rvk_img_entry *im = rvk_find_img(s, hdr.obj_id);
			if (im != NULL) {
				uint32_t bound_mem_id = im->mem_id;
				vk->DestroyImage(g->vk_device, im->handle, NULL);
				memset(im, 0, sizeof(*im));
				rvk_release_mem_bind(g, s, bound_mem_id);
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_BIND_IMAGE_MEM: {
			if (req->payload_size < sizeof(struct rvk_req_bind_mem)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_bind_mem c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_img_entry *im = rvk_find_img(s, c.hdr.obj_id);
			struct rvk_mem_entry *m = rvk_find_mem(s, c.mem_id);
			if (im == NULL || m == NULL || m->deferred_free ||
			    im->mem_id != 0 || c.mem_offset > m->size ||
			    im->mem_req_size > m->size - c.mem_offset ||
			    (im->mem_req_align > 1ULL &&
			     (c.mem_offset % im->mem_req_align) != 0ULL) ||
			    (im->mem_req_type_bits != 0U &&
			     m->mem_type_index < 32U &&
			     (im->mem_req_type_bits & (1U << m->mem_type_index)) == 0U)) {
				rsp_vr = -13;
				break;
			}
			VkResult vr = vk->BindImageMemory(g->vk_device, im->handle, m->handle, c.mem_offset);
			if (vr == VK_SUCCESS) {
				im->mem_id = c.mem_id;
				im->mem_offset = c.mem_offset;
				im->mem_invalid = false;
				m->bind_count++;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_CREATE_IMAGE_VIEW: {
			if (req->payload_size < sizeof(struct rvk_req_create_image_view)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_image_view c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_img_entry *im = rvk_find_img(s, c.image_id);
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->img_views, c.hdr.obj_id);
			uint32_t aspect = c.aspect_mask ? c.aspect_mask : VK_IMAGE_ASPECT_COLOR_BIT;
			if (im == NULL || slot == NULL ||
			    c.view_type > 6U || !rvk_is_valid_image_format(c.format) ||
			    (aspect & ~0x7U) != 0) {
				rsp_vr = -13;
				break;
			}
			struct VkImageViewCreateInfo ivci;
			memset(&ivci, 0, sizeof(ivci));
			ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
			ivci.image = im->handle;
			ivci.viewType = (int)c.view_type;
			ivci.format = (int)c.format;
			ivci.subresourceRange.aspectMask = aspect;
			ivci.subresourceRange.baseMipLevel = c.base_mip;
			ivci.subresourceRange.levelCount = c.level_count ? c.level_count : 1;
			ivci.subresourceRange.baseArrayLayer = c.base_layer;
			ivci.subresourceRange.layerCount = c.layer_count ? c.layer_count : 1;
			VkImageView iv = 0;
			VkResult vr = vk->CreateImageView(g->vk_device, &ivci, NULL, &iv);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = iv;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_IMAGE_VIEW: {
			struct rvk_handle_entry *e = rvk_find_handle(s->img_views, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyImageView(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_SHADER: {
			if (req->payload_size < sizeof(struct rvk_req_create_shader)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_shader c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.code_size < 20U || (c.code_size & 3U) != 0 ||
			    c.code_size > (4U << 20)) {
				rsp_vr = -13;
				break;
			}
			const uint32_t *code_ptr = NULL;
			if (c.shm_resource_id != 0) {
				if (!rvk_shm_blob_range_valid(g, c.shm_resource_id, c.shm_offset, c.code_size)) {
					rsp_vr = -13;
					break;
				}
				code_ptr = (const uint32_t *)(g->shm_base + c.shm_offset);
			} else {
				if ((uint64_t)req->payload_size < sizeof(c) + (uint64_t)c.code_size) {
					rsp_vr = -13;
					break;
				}
				code_ptr = (const uint32_t *)(payload + sizeof(c));
			}
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->shaders, c.hdr.obj_id);
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			uint32_t *aligned_code = (uint32_t *)malloc(c.code_size);
			if (aligned_code == NULL) {
				rsp_vr = -1;
				break;
			}
			memcpy(aligned_code, code_ptr, c.code_size);
			if (aligned_code[0] != 0x07230203U) {
				free(aligned_code);
				rsp_vr = -13;
				break;
			}
			struct VkShaderModuleCreateInfo smci;
			memset(&smci, 0, sizeof(smci));
			smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
			smci.codeSize = c.code_size;
			smci.pCode = aligned_code;
			VkShaderModule sm = 0;
			VkResult vr = vk->CreateShaderModule(g->vk_device, &smci, NULL, &sm);
			free(aligned_code);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = sm;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_SHADER: {
			struct rvk_handle_entry *e = rvk_find_handle(s->shaders, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyShaderModule(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_DESC_SET_LAYOUT: {
			if (req->payload_size < sizeof(struct rvk_req_create_desc_set_layout) ||
			    vk->CreateDescriptorSetLayout == NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_desc_set_layout c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.binding_count > RVK_MAX_DESC_BINDINGS) {
				rsp_vr = -13;
				break;
			}
			bool bad_binding = false;
			struct VkDescriptorSetLayoutBinding bindings[RVK_MAX_DESC_BINDINGS];
			memset(bindings, 0, sizeof(bindings));
			for (uint32_t i = 0; i < c.binding_count; i++) {
				if (c.bindings[i].descriptor_type > 10U ||
				    c.bindings[i].descriptor_count > 256U) {
					bad_binding = true;
					break;
				}
				bindings[i].binding = c.bindings[i].binding;
				bindings[i].descriptorType = (int)c.bindings[i].descriptor_type;
				bindings[i].descriptorCount = c.bindings[i].descriptor_count;
				bindings[i].stageFlags = c.bindings[i].stage_flags;
			}
			if (bad_binding) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->desc_layouts, c.hdr.obj_id);
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkDescriptorSetLayoutCreateInfo dlci;
			memset(&dlci, 0, sizeof(dlci));
			dlci.sType = 32; /* VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO */
			dlci.bindingCount = c.binding_count;
			dlci.pBindings = c.binding_count ? bindings : NULL;
			uint64_t dsl = 0;
			VkResult vr = vk->CreateDescriptorSetLayout(g->vk_device, &dlci, NULL, &dsl);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = dsl;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_DESC_SET_LAYOUT: {
			struct rvk_handle_entry *e = rvk_find_handle(s->desc_layouts, hdr.obj_id);
			if (e != NULL && vk->DestroyDescriptorSetLayout != NULL) {
				vk->DestroyDescriptorSetLayout(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_DESC_POOL: {
			if (req->payload_size < sizeof(struct rvk_req_create_desc_pool) ||
			    vk->CreateDescriptorPool == NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_desc_pool c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.pool_size_count == 0 || c.pool_size_count > 8U ||
			    c.max_sets == 0 || c.max_sets > 256U) {
				rsp_vr = -13;
				break;
			}
			bool bad_pool = false;
			struct VkDescriptorPoolSize sizes[8];
			for (uint32_t i = 0; i < c.pool_size_count; i++) {
				if (c.pool_sizes[i].type > 10U ||
				    c.pool_sizes[i].count == 0 ||
				    c.pool_sizes[i].count > 1024U) {
					bad_pool = true;
					break;
				}
				sizes[i].type = (int)c.pool_sizes[i].type;
				sizes[i].descriptorCount = c.pool_sizes[i].count;
			}
			if (bad_pool) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->desc_pools, c.hdr.obj_id);
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkDescriptorPoolCreateInfo dpci;
			memset(&dpci, 0, sizeof(dpci));
			dpci.sType = 33; /* VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO */
			dpci.maxSets = c.max_sets;
			dpci.poolSizeCount = c.pool_size_count;
			dpci.pPoolSizes = sizes;
			uint64_t pool = 0;
			VkResult vr = vk->CreateDescriptorPool(g->vk_device, &dpci, NULL, &pool);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = pool;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_DESC_POOL: {
			struct rvk_handle_entry *e = rvk_find_handle(s->desc_pools, hdr.obj_id);
			if (e != NULL && vk->DestroyDescriptorPool != NULL) {
				for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
					if (s->desc_sets[i].in_use
						&& s->desc_sets[i].parent_id == hdr.obj_id)
						memset(&s->desc_sets[i], 0, sizeof(s->desc_sets[i]));
				}
				vk->DestroyDescriptorPool(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_ALLOC_DESC_SET: {
			if (req->payload_size < sizeof(struct rvk_req_alloc_desc_set) ||
			    vk->AllocateDescriptorSets == NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_alloc_desc_set c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_handle_entry *pool = rvk_find_handle(s->desc_pools, c.pool_id);
			struct rvk_handle_entry *lay = rvk_find_handle(s->desc_layouts, c.layout_id);
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->desc_sets, c.hdr.obj_id);
			if (pool == NULL || lay == NULL || slot == NULL) {
				rsp_vr = -13;
				break;
			}
			struct VkDescriptorSetAllocateInfo dsai;
			memset(&dsai, 0, sizeof(dsai));
			dsai.sType = 34; /* VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO */
			dsai.descriptorPool = pool->handle;
			dsai.descriptorSetCount = 1;
			dsai.pSetLayouts = &lay->handle;
			uint64_t ds = 0;
			VkResult vr = vk->AllocateDescriptorSets(g->vk_device, &dsai, &ds);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->parent_id = c.pool_id;
				slot->handle = ds;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_UPDATE_DESC_BUFFER: {
			if (req->payload_size < sizeof(struct rvk_req_update_desc_buffer) ||
			    vk->UpdateDescriptorSets == NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_update_desc_buffer c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_handle_entry *ds = rvk_find_handle(s->desc_sets, c.hdr.obj_id);
			struct rvk_buf_entry *bu = rvk_find_buf(s, c.buffer_id);
			if (ds == NULL || bu == NULL ||
			    bu->mem_id == 0 || bu->mem_invalid ||
			    c.descriptor_type < 6U || c.descriptor_type > 9U ||
			    c.offset >= bu->size ||
			    (c.range != VK_WHOLE_SIZE && (c.range == 0 || c.range > bu->size - c.offset))) {
				rsp_vr = -13;
				break;
			}
			struct VkDescriptorBufferInfo dbi = { bu->handle, c.offset, c.range };
			struct VkWriteDescriptorSet wds;
			memset(&wds, 0, sizeof(wds));
			wds.sType = 35; /* VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET */
			wds.dstSet = ds->handle;
			wds.dstBinding = c.binding;
			wds.descriptorCount = 1;
			wds.descriptorType = (int)c.descriptor_type;
			wds.pBufferInfo = &dbi;
			vk->UpdateDescriptorSets(g->vk_device, 1, &wds, 0, NULL);
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_PIPELINE_LAYOUT: {
			if (req->payload_size < sizeof(struct rvk_req_create_pipeline_layout)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_pipeline_layout c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.set_layout_count > 4U || c.push_range_count > 4U) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->pipe_layouts, c.hdr.obj_id);
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			bool bad_layout = false;
			uint64_t set_layouts[4] = { 0, 0, 0, 0 };
			for (uint32_t i = 0; i < c.set_layout_count; i++) {
				struct rvk_handle_entry *dl = rvk_find_handle(s->desc_layouts, c.set_layout_ids[i]);
				if (dl == NULL) {
					bad_layout = true;
					break;
				}
				set_layouts[i] = dl->handle;
			}
			struct VkPushConstantRange pcr[4];
			for (uint32_t i = 0; i < c.push_range_count && !bad_layout; i++) {
				if (c.push_ranges[i].size == 0 ||
				    (c.push_ranges[i].offset & 3U) != 0 ||
				    (c.push_ranges[i].size & 3U) != 0 ||
				    c.push_ranges[i].offset > RVK_MAX_PUSH_CONST_BYTES ||
				    c.push_ranges[i].size > RVK_MAX_PUSH_CONST_BYTES - c.push_ranges[i].offset) {
					bad_layout = true;
					break;
				}
				pcr[i].stageFlags = c.push_ranges[i].stage_flags;
				pcr[i].offset = c.push_ranges[i].offset;
				pcr[i].size = c.push_ranges[i].size;
			}
			if (bad_layout) {
				rsp_vr = -13;
				break;
			}
			struct VkPipelineLayoutCreateInfo plci;
			memset(&plci, 0, sizeof(plci));
			plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
			plci.setLayoutCount = c.set_layout_count;
			plci.pSetLayouts = c.set_layout_count ? set_layouts : NULL;
			plci.pushConstantRangeCount = c.push_range_count;
			plci.pPushConstantRanges = c.push_range_count ? pcr : NULL;
			VkPipelineLayout pl = 0;
			VkResult vr = vk->CreatePipelineLayout(g->vk_device, &plci, NULL, &pl);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = pl;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_PIPELINE_LAYOUT: {
			struct rvk_handle_entry *e = rvk_find_handle(s->pipe_layouts, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyPipelineLayout(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_RENDER_PASS: {
			if (req->payload_size < sizeof(struct rvk_req_create_render_pass)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_render_pass c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.color_count > RVK_MAX_ATTACHMENTS || c.has_depth > 1U) {
				rsp_vr = -13;
				break;
			}
			bool bad_att = false;
			for (uint32_t i = 0; i < c.color_count; i++) {
				if (!rvk_is_valid_image_format(c.color[i].format) ||
				    (c.color[i].samples != 0 && c.color[i].samples != VK_SAMPLE_COUNT_1_BIT) ||
				    c.color[i].load_op > 2U || c.color[i].store_op > 1U ||
				    !rvk_is_valid_image_layout(c.color[i].initial_layout) ||
				    !rvk_is_valid_image_layout(c.color[i].final_layout)) {
					bad_att = true;
					break;
				}
			}
			if (!bad_att && c.has_depth) {
				if (!rvk_is_valid_image_format(c.depth.format) ||
				    (c.depth.samples != 0 && c.depth.samples != VK_SAMPLE_COUNT_1_BIT) ||
				    c.depth.load_op > 2U || c.depth.store_op > 1U ||
				    !rvk_is_valid_image_layout(c.depth.initial_layout) ||
				    !rvk_is_valid_image_layout(c.depth.final_layout))
					bad_att = true;
			}
			if (bad_att) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->render_passes, c.hdr.obj_id);
			if (slot == NULL) {
				rsp_vr = -1;
				break;
			}
			struct VkAttachmentDescription atts[RVK_MAX_ATTACHMENTS + 1];
			struct VkAttachmentReference color_refs[RVK_MAX_ATTACHMENTS];
			struct VkAttachmentReference depth_ref;
			memset(atts, 0, sizeof(atts));
			memset(color_refs, 0, sizeof(color_refs));
			memset(&depth_ref, 0, sizeof(depth_ref));

			uint32_t total_atts = 0;
			for (uint32_t i = 0; i < c.color_count; i++) {
				atts[total_atts].format = (int)c.color[i].format;
				atts[total_atts].samples = c.color[i].samples ? (int)c.color[i].samples : VK_SAMPLE_COUNT_1_BIT;
				atts[total_atts].loadOp = (int)c.color[i].load_op;
				atts[total_atts].storeOp = (int)c.color[i].store_op;
				atts[total_atts].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
				atts[total_atts].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
				atts[total_atts].initialLayout = (int)c.color[i].initial_layout;
				atts[total_atts].finalLayout = (int)c.color[i].final_layout;
				color_refs[i].attachment = total_atts;
				color_refs[i].layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
				total_atts++;
			}
			if (c.has_depth) {
				atts[total_atts].format = (int)c.depth.format;
				atts[total_atts].samples = c.depth.samples ? (int)c.depth.samples : VK_SAMPLE_COUNT_1_BIT;
				atts[total_atts].loadOp = (int)c.depth.load_op;
				atts[total_atts].storeOp = (int)c.depth.store_op;
				atts[total_atts].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
				atts[total_atts].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
				atts[total_atts].initialLayout = (int)c.depth.initial_layout;
				atts[total_atts].finalLayout = (int)c.depth.final_layout;
				depth_ref.attachment = total_atts;
				depth_ref.layout = 3; /* VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL */
				total_atts++;
			}

			struct VkSubpassDescription subpass;
			memset(&subpass, 0, sizeof(subpass));
			subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
			subpass.colorAttachmentCount = c.color_count;
			subpass.pColorAttachments = c.color_count ? color_refs : NULL;
			subpass.pDepthStencilAttachment = c.has_depth ? &depth_ref : NULL;

			struct VkRenderPassCreateInfo rpci;
			memset(&rpci, 0, sizeof(rpci));
			rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
			rpci.attachmentCount = total_atts;
			rpci.pAttachments = total_atts ? atts : NULL;
			rpci.subpassCount = 1;
			rpci.pSubpasses = &subpass;
			VkRenderPass rp = 0;
			VkResult vr = vk->CreateRenderPass(g->vk_device, &rpci, NULL, &rp);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->aux1 = c.color_count;
				slot->aux2 = total_atts;
				slot->handle = rp;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_RENDER_PASS: {
			struct rvk_handle_entry *e = rvk_find_handle(s->render_passes, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyRenderPass(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_FRAMEBUFFER: {
			if (req->payload_size < sizeof(struct rvk_req_create_framebuffer)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_framebuffer c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.attachment_count == 0 || c.attachment_count > RVK_MAX_ATTACHMENTS + 1U ||
			    c.width == 0 || c.height == 0 ||
			    c.width > 8192U || c.height > 8192U || c.layers > 256U) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *rp = rvk_find_handle(s->render_passes, c.render_pass_id);
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->framebuffers, c.hdr.obj_id);
			if (rp == NULL || slot == NULL || c.attachment_count != rp->aux2) {
				rsp_vr = -13;
				break;
			}
			bool bad_view = false;
			VkImageView views[RVK_MAX_ATTACHMENTS + 1];
			for (uint32_t i = 0; i < c.attachment_count; i++) {
				struct rvk_handle_entry *iv = rvk_find_handle(s->img_views, c.attachment_view_ids[i]);
				if (iv == NULL) {
					bad_view = true;
					break;
				}
				views[i] = iv->handle;
			}
			if (bad_view) {
				rsp_vr = -13;
				break;
			}
			struct VkFramebufferCreateInfo fbci;
			memset(&fbci, 0, sizeof(fbci));
			fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
			fbci.renderPass = rp->handle;
			fbci.attachmentCount = c.attachment_count;
			fbci.pAttachments = views;
			fbci.width = c.width;
			fbci.height = c.height;
			fbci.layers = c.layers ? c.layers : 1;
			VkFramebuffer fb = 0;
			VkResult vr = vk->CreateFramebuffer(g->vk_device, &fbci, NULL, &fb);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = fb;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_FRAMEBUFFER: {
			struct rvk_handle_entry *e = rvk_find_handle(s->framebuffers, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyFramebuffer(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_CREATE_GRAPHICS_PIPE: {
			if (req->payload_size < sizeof(struct rvk_req_create_graphics_pipe)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_graphics_pipe c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			if (c.vertex_binding_count > RVK_MAX_VERTEX_BINDINGS ||
			    c.vertex_attr_count > RVK_MAX_VERTEX_ATTRS ||
			    c.topology > 5U || c.polygon_mode > 2U ||
			    c.cull_mode > 3U || c.front_face > 1U) {
				rsp_vr = -13;
				break;
			}
			struct rvk_handle_entry *vs = rvk_find_handle(s->shaders, c.vert_shader_id);
			struct rvk_handle_entry *fs = rvk_find_handle(s->shaders, c.frag_shader_id);
			struct rvk_handle_entry *pl = rvk_find_handle(s->pipe_layouts, c.layout_id);
			struct rvk_handle_entry *rp = rvk_find_handle(s->render_passes, c.render_pass_id);
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->pipelines, c.hdr.obj_id);
			/* SEC-08: wire format carries at most 1 color blend attachment state;
			 * reject multi-color render passes (rp->aux1 > 1) instead of causing
			 * OOB read of pAttachments inside Mesa/Lavapipe. */
			if (vs == NULL || fs == NULL || pl == NULL || rp == NULL || slot == NULL ||
			    rp->aux1 > 1U) {
				rsp_vr = -13;
				break;
			}
			bool bad_vi = false;
			struct VkVertexInputBindingDescription vbs[RVK_MAX_VERTEX_BINDINGS];
			struct VkVertexInputAttributeDescription vas[RVK_MAX_VERTEX_ATTRS];
			for (uint32_t i = 0; i < c.vertex_binding_count; i++) {
				if (c.vertex_bindings[i].binding >= RVK_MAX_VERTEX_BINDINGS ||
				    c.vertex_bindings[i].input_rate > 1U ||
				    c.vertex_bindings[i].stride > 4096U) {
					bad_vi = true;
					break;
				}
				vbs[i].binding = c.vertex_bindings[i].binding;
				vbs[i].stride = c.vertex_bindings[i].stride;
				vbs[i].inputRate = (int)c.vertex_bindings[i].input_rate;
			}
			for (uint32_t i = 0; i < c.vertex_attr_count && !bad_vi; i++) {
				if (c.vertex_attrs[i].binding >= RVK_MAX_VERTEX_BINDINGS ||
				    c.vertex_attrs[i].location >= 16U ||
				    c.vertex_attrs[i].offset > 4096U ||
				    c.vertex_attrs[i].format == 0 ||
				    c.vertex_attrs[i].format > 130U) {
					bad_vi = true;
					break;
				}
				vas[i].location = c.vertex_attrs[i].location;
				vas[i].binding = c.vertex_attrs[i].binding;
				vas[i].format = (int)c.vertex_attrs[i].format;
				vas[i].offset = c.vertex_attrs[i].offset;
			}
			if (bad_vi) {
				rsp_vr = -13;
				break;
			}

			struct VkPipelineShaderStageCreateInfo stages[2];
			memset(stages, 0, sizeof(stages));
			stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
			stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
			stages[0].module = vs->handle;
			stages[0].pName = "main";
			stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
			stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
			stages[1].module = fs->handle;
			stages[1].pName = "main";

			struct VkPipelineVertexInputStateCreateInfo vi;
			memset(&vi, 0, sizeof(vi));
			vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
			vi.vertexBindingDescriptionCount = c.vertex_binding_count;
			vi.pVertexBindingDescriptions = c.vertex_binding_count ? vbs : NULL;
			vi.vertexAttributeDescriptionCount = c.vertex_attr_count;
			vi.pVertexAttributeDescriptions = c.vertex_attr_count ? vas : NULL;

			struct VkPipelineInputAssemblyStateCreateInfo ia;
			memset(&ia, 0, sizeof(ia));
			ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
			ia.topology = (int)c.topology;

			struct VkViewport vp = { c.viewport_x, c.viewport_y, c.viewport_w,
				c.viewport_h, c.viewport_min_depth, c.viewport_max_depth };
			struct VkRect2D sc = { { c.scissor_x, c.scissor_y },
				{ c.scissor_w, c.scissor_h } };
			struct VkPipelineViewportStateCreateInfo vps;
			memset(&vps, 0, sizeof(vps));
			vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
			vps.viewportCount = 1;
			vps.pViewports = &vp;
			vps.scissorCount = 1;
			vps.pScissors = &sc;

			struct VkPipelineRasterizationStateCreateInfo rs;
			memset(&rs, 0, sizeof(rs));
			rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
			rs.polygonMode = (int)c.polygon_mode;
			rs.cullMode = c.cull_mode;
			rs.frontFace = (int)c.front_face;
			rs.lineWidth = 1.0f;

			struct VkPipelineMultisampleStateCreateInfo ms;
			memset(&ms, 0, sizeof(ms));
			ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
			ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

			struct VkPipelineColorBlendAttachmentState cba;
			memset(&cba, 0, sizeof(cba));
			cba.blendEnable = c.blend_enable ? 1U : 0U;
			cba.colorWriteMask = 0xFU;
			struct VkPipelineColorBlendStateCreateInfo cb;
			memset(&cb, 0, sizeof(cb));
			cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
			cb.attachmentCount = rp->aux1;
			cb.pAttachments = rp->aux1 ? &cba : NULL;

			int dyn_states[2];
			uint32_t dyn_count = 0;
			if (c.dynamic_viewport)
				dyn_states[dyn_count++] = 0; /* VK_DYNAMIC_STATE_VIEWPORT */
			if (c.dynamic_scissor)
				dyn_states[dyn_count++] = 1; /* VK_DYNAMIC_STATE_SCISSOR */
			struct VkPipelineDynamicStateCreateInfo ds;
			memset(&ds, 0, sizeof(ds));
			ds.sType = 27; /* VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO */
			ds.dynamicStateCount = dyn_count;
			ds.pDynamicStates = dyn_states;

			struct VkGraphicsPipelineCreateInfo gpci;
			memset(&gpci, 0, sizeof(gpci));
			gpci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
			gpci.stageCount = 2;
			gpci.pStages = stages;
			gpci.pVertexInputState = &vi;
			gpci.pInputAssemblyState = &ia;
			gpci.pViewportState = &vps;
			gpci.pRasterizationState = &rs;
			gpci.pMultisampleState = &ms;
			gpci.pColorBlendState = &cb;
			gpci.pDynamicState = dyn_count ? &ds : NULL;
			gpci.layout = pl->handle;
			gpci.renderPass = rp->handle;

			VkPipeline pipe = 0;
			VkResult vr = vk->CreateGraphicsPipelines(g->vk_device, 0, 1, &gpci, NULL, &pipe);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = pipe;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_CREATE_COMPUTE_PIPE: {
			if (req->payload_size < sizeof(struct rvk_req_create_compute_pipe) ||
			    vk->CreateComputePipelines == NULL) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_create_compute_pipe c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			c.entry_name[sizeof(c.entry_name) - 1] = '\0';
			struct rvk_handle_entry *cs = rvk_find_handle(s->shaders, c.comp_shader_id);
			struct rvk_handle_entry *pl = rvk_find_handle(s->pipe_layouts, c.layout_id);
			struct rvk_handle_entry *slot = rvk_alloc_handle(s->pipelines, c.hdr.obj_id);
			if (cs == NULL || pl == NULL || slot == NULL) {
				rsp_vr = -13;
				break;
			}
			struct VkComputePipelineCreateInfo cpci;
			memset(&cpci, 0, sizeof(cpci));
			cpci.sType = 29; /* VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO */
			cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
			cpci.stage.stage = 0x00000020U; /* VK_SHADER_STAGE_COMPUTE_BIT */
			cpci.stage.module = cs->handle;
			cpci.stage.pName = c.entry_name[0] ? c.entry_name : "main";
			cpci.layout = pl->handle;
			VkPipeline pipe = 0;
			VkResult vr = vk->CreateComputePipelines(g->vk_device, 0, 1, &cpci, NULL, &pipe);
			if (vr == VK_SUCCESS) {
				slot->in_use = true;
				slot->id = c.hdr.obj_id;
				slot->handle = pipe;
			}
			rsp_vr = vr;
			break;
		}

		case RVK_OP_DESTROY_PIPELINE: {
			struct rvk_handle_entry *e = rvk_find_handle(s->pipelines, hdr.obj_id);
			if (e != NULL) {
				vk->DestroyPipeline(g->vk_device, e->handle, NULL);
				memset(e, 0, sizeof(*e));
			}
			rsp_vr = VK_SUCCESS;
			break;
		}

		case RVK_OP_SUBMIT_CMDS: {
			rsp_obj_id = 0;
			if (req->payload_size < sizeof(struct rvk_req_submit_cmds)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_submit_cmds c;
			memcpy(&c, payload, sizeof(c));
			if (c.cmd_bytes == 0 || c.cmd_bytes > RVK_MAX_CMD_STREAM_BYTES) {
				rsp_vr = -13;
				break;
			}
			const uint8_t *stream = NULL;
			uint8_t *bounce = NULL;
			if (c.shm_resource_id != 0) {
				/* SEC-28: Verify SHM blob ownership/range and snapshot once into
				 * guest-private memory before parsing/replaying commands. */
				if (!rvk_shm_blob_range_valid(g, c.shm_resource_id, c.shm_offset, c.cmd_bytes)) {
					rsp_vr = -13;
					break;
				}
				bounce = (uint8_t *)malloc(c.cmd_bytes);
				if (bounce == NULL) {
					rsp_vr = -1;
					break;
				}
				memcpy(bounce, g->shm_base + c.shm_offset, c.cmd_bytes);
				stream = bounce;
			} else {
				if ((uint64_t)req->payload_size < sizeof(c) + (uint64_t)c.cmd_bytes) {
					rsp_vr = -13;
					break;
				}
				stream = payload + sizeof(c);
			}

			bool skip_sync = (c.hdr.flags & RVK_SUBMIT_FLAG_SKIP_MEM_SYNC) != 0;
			bool async_submit = ((c.hdr.flags & RVK_SUBMIT_FLAG_ASYNC) != 0)
				&& skip_sync && (c.fence_id == 0);

			/* Sync host-visible SHM-backed allocations -> GPU (bounded by SEC-31 cap) */
			if (!skip_sync) {
				uint64_t synced = 0;
				for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
					if (s->mems[i].in_use && !s->mems[i].deferred_free &&
					    s->mems[i].host_visible && s->mems[i].shm_resource_id != 0) {
						if (s->mems[i].size > RVK_MAX_IMPLICIT_SYNC_BYTES - synced)
							break;
						(void)rvk_sync_mem_shm(g, &s->mems[i], 0, s->mems[i].size, true);
						synced += s->mems[i].size;
					}
				}
			}

			uint64_t t0 = monotonic_ns();
			VkCommandBuffer cmd_buf = NULL;
			VkResult vr = guestd_vk_begin_reusable(g, &cmd_buf);
			if (vr == VK_SUCCESS)
				vr = rvk_replay_cmd_stream(g, cmd_buf, stream, c.cmd_bytes);
			free(bounce);
			if (vr == VK_SUCCESS)
				vr = vk->EndCommandBuffer(cmd_buf);
			if (vr == VK_SUCCESS) {
				if (async_submit)
					vr = guestd_vk_submit_reusable_async(g);
				else
					vr = guestd_vk_submit_reusable(g);
			}

			/* Sync host-visible SHM-backed allocations GPU -> Host SHM (bounded) */
			if (vr == VK_SUCCESS && !skip_sync) {
				uint64_t synced = 0;
				for (uint32_t i = 0; i < RVK_OBJ_TABLE_CAP; i++) {
					if (s->mems[i].in_use && !s->mems[i].deferred_free &&
					    s->mems[i].host_visible && s->mems[i].shm_resource_id != 0) {
						if (s->mems[i].size > RVK_MAX_IMPLICIT_SYNC_BYTES - synced)
							break;
						(void)rvk_sync_mem_shm(g, &s->mems[i], 0, s->mems[i].size, false);
						synced += s->mems[i].size;
					}
				}
			}

			uint64_t t1 = monotonic_ns();
			uint64_t gpu_ns = (t1 >= t0) ? (t1 - t0) : 0;
			signal_fence_id = c.fence_id;
			memcpy(rsp_extra, &gpu_ns, sizeof(gpu_ns));
			rsp_extra_len = (uint32_t)sizeof(gpu_ns);
			rsp_vr = vr;
			break;
		}

		case RVK_OP_PRESENT_IMAGE: {
			if (req->payload_size < sizeof(struct rvk_req_present_image)) {
				rsp_vr = -13;
				break;
			}
			struct rvk_req_present_image c;
			memcpy(&c, payload, sizeof(c));
			rsp_obj_id = c.hdr.obj_id;
			struct rvk_img_entry *im = rvk_find_img(s, c.hdr.obj_id);
			uint64_t row_bytes = (uint64_t)c.width * 4ULL;
			uint64_t needed = (uint64_t)c.stride * (uint64_t)c.height;
			uint64_t pixel_bytes_u64 = (uint64_t)c.width * (uint64_t)c.height * 4ULL;
			bool no_readback = (c.hdr.flags & RVK_PRESENT_FLAG_NO_READBACK) != 0;
			/* SEC-07: Strict 4-BPP color format allowlist + 64-bit stride/size checks. */
			if (im == NULL || im->mem_id == 0 || im->mem_invalid ||
			    !rvk_is_4bpp_color_format(im->format) ||
			    !rvk_is_valid_image_layout(c.src_layout) ||
			    c.width == 0 || c.height == 0 ||
			    c.width > im->width || c.height > im->height ||
			    (c.stride & 3U) != 0 ||
			    (uint64_t)c.stride < row_bytes || c.stride > 65536U ||
			    needed > RVK_MAX_MEM_ALLOC_BYTES ||
			    pixel_bytes_u64 > RVK_MAX_MEM_ALLOC_BYTES) {
				rsp_vr = -13;
				break;
			}
			if (!no_readback) {
				bool range_ok = (c.dst_shm_resource_id != 0)
					? rvk_shm_blob_range_valid(g, c.dst_shm_resource_id,
						c.dst_shm_offset, needed)
					: guestd_shm_range_valid(g, c.dst_shm_offset, needed);
				if (!range_ok) {
					rsp_vr = -13;
					break;
				}
			}

			uint64_t t0 = monotonic_ns();

			/* Mode-B / decoupled VRAM present: keep 3D swapchain image 100%
			 * in GPU VRAM with zero PCIe readback. */
			if (no_readback) {
				uint64_t t1 = monotonic_ns();
				struct {
					uint64_t present_time_ns;
					uint32_t pixel_crc32;
					uint32_t reserved;
				} extra = { (t1 >= t0) ? (t1 - t0) : 0, 0, 0 };
				memcpy(rsp_extra, &extra, sizeof(extra));
				rsp_extra_len = (uint32_t)sizeof(extra);
				rsp_vr = VK_SUCCESS;
				break;
			}

			VkDeviceSize pixel_bytes = (VkDeviceSize)pixel_bytes_u64;
			VkCommandBuffer cmd_buf = NULL;
			VkResult vr = VK_SUCCESS;
			VkBuffer dst_buf = 0;
			bool zero_copy = false;

			/* Zero-copy fast path: DMA directly from VRAM into RenkuOS SHM via
			 * VK_EXT_external_memory_host when row stride is tightly packed. */
			if ((uint64_t)c.stride == row_bytes) {
				dst_buf = rvk_get_zero_copy_present_buf(g, s,
					c.dst_shm_offset, pixel_bytes);
				if (dst_buf != 0)
					zero_copy = true;
			}

			/* Fallback: reuse a persistent HOST_CACHED staging buffer so GPU->CPU
			 * readback runs at cached RAM bandwidth instead of uncached WC. */
			if (!zero_copy) {
				if (s->present_stg_buf == 0 || s->present_stg_cap < pixel_bytes) {
					if (s->present_stg_ptr != NULL && s->present_stg_mem != 0) {
						vk->UnmapMemory(g->vk_device, s->present_stg_mem);
						s->present_stg_ptr = NULL;
					}
					if (s->present_stg_buf != 0) {
						vk->DestroyBuffer(g->vk_device, s->present_stg_buf, NULL);
						s->present_stg_buf = 0;
					}
					if (s->present_stg_mem != 0) {
						vk->FreeMemory(g->vk_device, s->present_stg_mem, NULL);
						s->present_stg_mem = 0;
					}
					s->present_stg_cap = 0;

					struct VkBufferCreateInfo bci;
					memset(&bci, 0, sizeof(bci));
					bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
					bci.size = pixel_bytes;
					bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
					bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
					vr = vk->CreateBuffer(g->vk_device, &bci, NULL, &s->present_stg_buf);
					if (vr == VK_SUCCESS) {
						struct VkMemoryRequirements mr;
						vk->GetBufferMemoryRequirements(g->vk_device, s->present_stg_buf, &mr);
						uint32_t mt = vk_find_host_staging_memory_type(&g->vk_mem_props,
							mr.memoryTypeBits);
						if (mt == UINT32_MAX) {
							vr = -1;
						} else {
							struct VkMemoryAllocateInfo mai;
							memset(&mai, 0, sizeof(mai));
							mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
							mai.allocationSize = mr.size;
							mai.memoryTypeIndex = mt;
							vr = vk->AllocateMemory(g->vk_device, &mai, NULL, &s->present_stg_mem);
							if (vr == VK_SUCCESS)
								vr = vk->BindBufferMemory(g->vk_device, s->present_stg_buf,
									s->present_stg_mem, 0);
							if (vr == VK_SUCCESS)
								vr = vk->MapMemory(g->vk_device, s->present_stg_mem, 0,
									pixel_bytes, 0, &s->present_stg_ptr);
							if (vr == VK_SUCCESS) {
								s->present_stg_cap = pixel_bytes;
							} else {
								if (s->present_stg_ptr != NULL && s->present_stg_mem != 0) {
									vk->UnmapMemory(g->vk_device, s->present_stg_mem);
									s->present_stg_ptr = NULL;
								}
								if (s->present_stg_buf != 0) {
									vk->DestroyBuffer(g->vk_device, s->present_stg_buf, NULL);
									s->present_stg_buf = 0;
								}
								if (s->present_stg_mem != 0) {
									vk->FreeMemory(g->vk_device, s->present_stg_mem, NULL);
									s->present_stg_mem = 0;
								}
							}
						}
					}
				}
				dst_buf = s->present_stg_buf;
			}

			bool had_in_flight = guestd_vk_has_in_flight(g);
			if (vr == VK_SUCCESS)
				vr = guestd_vk_begin_reusable(g, &cmd_buf);
			if (vr == VK_SUCCESS) {
				if (c.src_layout != VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL) {
					struct VkImageMemoryBarrier imb;
					memset(&imb, 0, sizeof(imb));
					imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
					imb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT | 0x100U; /* COLOR_ATTACHMENT_WRITE */
					imb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
					imb.oldLayout = (int)c.src_layout;
					imb.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
					imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
					imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
					imb.image = im->handle;
					imb.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
					imb.subresourceRange.levelCount = 1;
					imb.subresourceRange.layerCount = 1;
					vk->CmdPipelineBarrier(cmd_buf,
						0x400U | VK_PIPELINE_STAGE_TRANSFER_BIT,
						VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
						0, NULL, 0, NULL, 1, &imb);
				} else if (had_in_flight) {
					struct VkMemoryBarrier mb;
					memset(&mb, 0, sizeof(mb));
					mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
					mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT | 0x100U;
					mb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
					vk->CmdPipelineBarrier(cmd_buf,
						0x400U | VK_PIPELINE_STAGE_TRANSFER_BIT,
						VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
						1, &mb, 0, NULL, 0, NULL);
				}

				struct VkBufferImageCopy reg;
				memset(&reg, 0, sizeof(reg));
				reg.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
				reg.imageSubresource.layerCount = 1;
				reg.imageExtent.width = c.width;
				reg.imageExtent.height = c.height;
				reg.imageExtent.depth = 1;
				vk->CmdCopyImageToBuffer(cmd_buf, im->handle,
					VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, dst_buf, 1, &reg);
				vr = vk->EndCommandBuffer(cmd_buf);
			}
			if (vr == VK_SUCCESS)
				vr = guestd_vk_submit_reusable(g);

			uint32_t crc = 0;
			if (vr == VK_SUCCESS) {
				uint8_t *dst = g->shm_base + c.dst_shm_offset;
				if (zero_copy) {
					if (c.compute_crc)
						crc = venus_crc32(dst, (size_t)pixel_bytes);
				} else if (s->present_stg_ptr != NULL) {
					const uint8_t *src = (const uint8_t *)s->present_stg_ptr;
					if ((uint64_t)c.stride == row_bytes) {
						if (c.compute_crc)
							crc = venus_crc32(src, (size_t)pixel_bytes);
						memcpy(dst, src, (size_t)pixel_bytes);
					} else {
						for (uint32_t y = 0; y < c.height; y++)
							memcpy(dst + (size_t)y * c.stride,
								src + (size_t)y * (size_t)row_bytes,
								(size_t)row_bytes);
						if (c.compute_crc)
							crc = venus_crc32(dst, (size_t)needed);
					}
				}
			}

			uint64_t t1 = monotonic_ns();
			struct {
				uint64_t present_time_ns;
				uint32_t pixel_crc32;
				uint32_t reserved;
			} extra = { (t1 >= t0) ? (t1 - t0) : 0, crc, 0 };
			memcpy(rsp_extra, &extra, sizeof(extra));
			rsp_extra_len = (uint32_t)sizeof(extra);
			rsp_vr = vr;
			break;
		}

		default:
			rsp_vr = -13;
			break;
	}

	pthread_mutex_unlock(&g->vk_lock);

	if (signal_fence_id != 0)
		guestd_signal_fence(g, req->ctx_id, 0, signal_fence_id);
	rvk_send_rsp(g, req, rsp_vr, rsp_obj_id,
		rsp_extra_len ? rsp_extra : NULL, rsp_extra_len);
}

#endif /* _VENUS_GUESTD_VK_EXEC_H_ */
