/* SPDX-License-Identifier: MIT */
#ifndef _VN_RENDERER_INTERNAL_SHIM_H_
#define _VN_RENDERER_INTERNAL_SHIM_H_

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <graphics/venus/venus_vk_icd.h>

typedef uint32_t VkMemoryPropertyFlags;
typedef uint32_t VkExternalMemoryHandleTypeFlags;
typedef void VkAllocationCallbacks;
typedef uint64_t vn_object_id;

#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT 0x00000002U
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT 0x00000004U
#define VK_MEMORY_PROPERTY_HOST_CACHED_BIT 0x00000008U
#define VK_SYSTEM_ALLOCATION_SCOPE_INSTANCE 0
#define VN_DEFAULT_ALIGN 8
#define VN_DEBUG(x) 0
#define VN_PERF(x) 0
#define STATIC_ASSERT(cond) _Static_assert(cond, #cond)
#define MIN2(a, b) ((a) < (b) ? (a) : (b))
#define MAX2(a, b) ((a) > (b) ? (a) : (b))

typedef pthread_mutex_t mtx_t;
#define mtx_plain 0
static inline int mtx_init(mtx_t *m, int t) { (void)t; return pthread_mutex_init(m, NULL); }
static inline void mtx_destroy(mtx_t *m) { pthread_mutex_destroy(m); }
static inline int mtx_lock(mtx_t *m) { return pthread_mutex_lock(m); }
static inline int mtx_unlock(mtx_t *m) { return pthread_mutex_unlock(m); }

struct vn_instance { int dummy; };
struct vn_renderer;
struct vn_renderer_shmem {
	int refcount;
	uint32_t res_id;
	size_t mmap_size;
	void *mmap_ptr;
};
struct vn_renderer_bo {
	int refcount;
	uint32_t res_id;
	size_t mmap_size;
	void *mmap_ptr;
};
struct vn_renderer_sync {
	uint32_t sync_id;
};
#define VN_REFCOUNT_INIT(n) (n)

struct vn_renderer_shmem_cache {
	bool initialized;
	void (*destroy_func)(struct vn_renderer *, struct vn_renderer_shmem *);
};

struct vn_renderer_submit_batch {
	const void *cs_data;
	size_t cs_size;
	uint32_t ring_idx;
	struct vn_renderer_sync *const *syncs;
	const uint64_t *sync_values;
	uint32_t sync_count;
};

struct vn_renderer_wait {
	bool wait_any;
	uint64_t timeout;
	struct vn_renderer_sync *const *syncs;
	const uint64_t *sync_values;
	uint32_t sync_count;
};

struct vn_renderer_info {
	struct { uint32_t vendor_id; uint32_t device_id; } pci;
	bool has_dma_buf_import;
	bool has_external_sync;
	bool has_timeline_sync;
	bool has_implicit_fencing;
	bool has_guest_vram;
	uint32_t wire_format_version;
	uint32_t vk_xml_version;
	uint32_t vk_ext_command_serialization_spec_version;
	uint32_t vk_mesa_venus_protocol_spec_version;
	uint32_t vk_extension_mask[32];
	uint32_t max_timeline_count;
};

struct vn_renderer {
	struct vn_renderer_info info;
	struct {
		void (*destroy)(struct vn_renderer *, const VkAllocationCallbacks *);
		VkResult (*submit)(struct vn_renderer *, const struct vn_renderer_submit_batch *);
		VkResult (*wait)(struct vn_renderer *, const struct vn_renderer_wait *);
	} ops;
	struct {
		struct vn_renderer_shmem *(*create)(struct vn_renderer *, size_t);
		void (*destroy)(struct vn_renderer *, struct vn_renderer_shmem *);
	} shmem_ops;
	struct {
		VkResult (*create_from_device_memory)(struct vn_renderer *,
			struct vn_renderer_submit_batch *, VkDeviceSize,
			vn_object_id, VkMemoryPropertyFlags, VkExternalMemoryHandleTypeFlags,
			struct vn_renderer_bo **);
		void *create_from_dma_buf;
		bool (*destroy)(struct vn_renderer *, struct vn_renderer_bo *);
		int (*export_dma_buf)(struct vn_renderer *, struct vn_renderer_bo *);
		int (*export_sync_file)(struct vn_renderer *, struct vn_renderer_bo *, uint32_t);
		void *(*map)(struct vn_renderer *, struct vn_renderer_bo *, void *);
		void (*flush)(struct vn_renderer *, struct vn_renderer_bo *, VkDeviceSize, VkDeviceSize);
		void (*invalidate)(struct vn_renderer *, struct vn_renderer_bo *, VkDeviceSize, VkDeviceSize);
	} bo_ops;
	struct {
		VkResult (*create)(struct vn_renderer *, uint64_t, struct vn_renderer_sync **);
		void *create_from_syncobj;
		void (*destroy)(struct vn_renderer *, struct vn_renderer_sync *);
		void *export_syncobj;
		VkResult (*reset)(struct vn_renderer *, struct vn_renderer_sync *);
		VkResult (*read)(struct vn_renderer *, struct vn_renderer_sync *, uint64_t *);
		VkResult (*write)(struct vn_renderer *, struct vn_renderer_sync *, uint64_t);
	} sync_ops;
};

extern int g_shmem_cache_init_calls;
extern int g_shmem_cache_fini_calls;
extern int g_shmem_cache_fini_uninit_calls;

static inline void
vn_renderer_shmem_cache_init(struct vn_renderer_shmem_cache *cache,
	struct vn_renderer *renderer,
	void (*destroy_func)(struct vn_renderer *, struct vn_renderer_shmem *))
{
	(void)renderer;
	cache->initialized = true;
	cache->destroy_func = destroy_func;
	g_shmem_cache_init_calls++;
}

static inline void
vn_renderer_shmem_cache_fini(struct vn_renderer_shmem_cache *cache)
{
	g_shmem_cache_fini_calls++;
	if (!cache->initialized)
		g_shmem_cache_fini_uninit_calls++;
	cache->initialized = false;
}

static inline bool
vn_renderer_shmem_cache_add(struct vn_renderer_shmem_cache *cache,
	struct vn_renderer_shmem *shmem)
{
	(void)cache; (void)shmem;
	return false;
}

static inline struct vn_renderer_shmem *
vn_renderer_shmem_cache_get(struct vn_renderer_shmem_cache *cache, size_t size)
{
	(void)cache; (void)size;
	return NULL;
}

static inline int
vn_renderer_bo_export_sync_file_internal(struct vn_renderer *r,
	struct vn_renderer_bo *bo, uint32_t flags)
{
	(void)r; (void)bo; (void)flags;
	return -1;
}

static inline void *
vk_zalloc(const VkAllocationCallbacks *alloc, size_t size, size_t align, int scope)
{
	(void)alloc; (void)align; (void)scope;
	return calloc(1, size);
}

static inline void
vk_free(const VkAllocationCallbacks *alloc, void *ptr)
{
	(void)alloc;
	free(ptr);
}

#define vn_log(inst, fmt, ...) ((void)(inst))
#define util_get_process_name() "sec55-test"
#define align64(val, a) (((val) + (a) - 1ULL) & ~((a) - 1ULL))

VkResult vn_renderer_create_renku(struct vn_instance *instance,
	const VkAllocationCallbacks *alloc, struct vn_renderer **renderer);

#endif
