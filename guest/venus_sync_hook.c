/*
 * SPDX-License-Identifier: MIT
 *
 * libvenus_sync_hook.so — Lightweight LD_PRELOAD Vulkan interposer for
 * virgl_render_server inside the Renku Venus gpu_microvm.
 *
 * Synchronizes nested VirtIO-GPU HOST3D shadow blobs with venus_guestd over an
 * abstract AF_UNIX socket strictly BEFORE vkQueueSubmit / vkQueueSubmit2 and
 * strictly AFTER vkWaitForFences / vkGetFenceStatus(VK_SUCCESS) /
 * vkQueueWaitIdle / vkDeviceWaitIdle. This eliminates 1-frame UBO/staging
 * upload races and mid-copy glReadPixels tearing without stalling the Venus
 * command ring.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "venus_guestd_vk_mem.h"

typedef void (*PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (*PFN_vkGetInstanceProcAddr)(void *instance, const char *pName);
typedef PFN_vkVoidFunction (*PFN_vkGetDeviceProcAddr)(void *device, const char *pName);

typedef int32_t (*PFN_vkQueueSubmit)(void *queue, uint32_t submitCount,
	const void *pSubmits, uint64_t fence);
typedef int32_t (*PFN_vkQueueSubmit2)(void *queue, uint32_t submitCount,
	const void *pSubmits, uint64_t fence);
typedef int32_t (*PFN_vkWaitForFences)(void *device, uint32_t fenceCount,
	const uint64_t *pFences, uint32_t waitAll, uint64_t timeout);
typedef int32_t (*PFN_vkGetFenceStatus)(void *device, uint64_t fence);
typedef int32_t (*PFN_vkQueueWaitIdle)(void *queue);
typedef int32_t (*PFN_vkDeviceWaitIdle)(void *device);
typedef int32_t (*PFN_vkWaitSemaphores)(void *device, const void *pWaitInfo, uint64_t timeout);
typedef int32_t (*PFN_vkGetSemaphoreCounterValue)(void *device, uint64_t semaphore, uint64_t *pValue);
typedef int32_t (*PFN_vkInvalidateMappedMemoryRanges)(void *device, uint32_t memoryRangeCount,
	const void *pMemoryRanges);
typedef int32_t (*PFN_vkGetFenceFdKHR)(void *device, const void *pGetFdInfo, int *pFd);
typedef int32_t (*PFN_vkGetSemaphoreFdKHR)(void *device, const void *pGetFdInfo, int *pFd);
typedef void (*PFN_vkCmdCopyImageToBuffer)(void *cmdBuf, uint64_t srcImage, uint32_t srcLayout,
	uint64_t dstBuffer, uint32_t regionCount, const void *pRegions);
typedef void (*PFN_vkCmdCopyImageToBuffer2)(void *cmdBuf, const void *pCopyInfo);
typedef int32_t (*PFN_vkAllocateMemory)(void *device, const void *pAllocateInfo,
	const void *pAllocator, uint64_t *pMemory);
typedef void (*PFN_vkFreeMemory)(void *device, uint64_t memory, const void *pAllocator);
typedef int32_t (*PFN_vkMapMemory)(void *device, uint64_t memory, uint64_t offset,
	uint64_t size, uint32_t flags, void **ppData);
typedef int32_t (*PFN_vkMapMemory2)(void *device, const void *pMemoryMapInfo, void **ppData);
typedef int32_t (*PFN_vkBindBufferMemory)(void *device, uint64_t buffer, uint64_t memory,
	uint64_t memoryOffset);
typedef int32_t (*PFN_vkBindBufferMemory2)(void *device, uint32_t bindInfoCount,
	const void *pBindInfos);
typedef void (*PFN_vkDestroyBuffer)(void *device, uint64_t buffer, const void *pAllocator);
typedef void (*PFN_vkCmdBeginRenderPass)(void *cmdBuf, const void *pBeginInfo, uint32_t contents);
typedef void (*PFN_vkCmdBeginRenderPass2)(void *cmdBuf, const void *pBeginInfo, const void *pSubpassInfo);
typedef void (*PFN_vkCmdBeginRendering)(void *cmdBuf, const void *pRenderingInfo);
typedef void (*PFN_vkCmdCopyBuffer)(void *cmdBuf, uint64_t src, uint64_t dst, uint32_t count, const void *pRegions);
typedef void (*PFN_vkCmdCopyBuffer2)(void *cmdBuf, const void *pCopyInfo);
typedef void (*PFN_vkCmdCopyBufferToImage)(void *cmdBuf, uint64_t src, uint64_t dst, uint32_t layout, uint32_t count, const void *pRegions);
typedef void (*PFN_vkCmdCopyBufferToImage2)(void *cmdBuf, const void *pCopyInfo);
typedef void (*PFN_vkCmdFillBuffer)(void *cmdBuf, uint64_t dstBuffer, uint64_t dstOffset,
	uint64_t size, uint32_t data);
typedef void (*PFN_vkCmdUpdateBuffer)(void *cmdBuf, uint64_t dstBuffer, uint64_t dstOffset,
	uint64_t dataSize, const void *pData);
typedef void (*PFN_vkCmdCopyQueryPoolResults)(void *cmdBuf, uint64_t queryPool,
	uint32_t firstQuery, uint32_t queryCount, uint64_t dstBuffer, uint64_t dstOffset,
	uint64_t stride, uint32_t flags);
typedef void (*PFN_vkCmdDispatch)(void *cmdBuf, uint32_t x, uint32_t y, uint32_t z);
typedef void (*PFN_vkCmdDispatchIndirect)(void *cmdBuf, uint64_t buf, uint64_t off);
typedef void (*PFN_vkCmdDispatchBase)(void *cmdBuf, uint32_t baseX, uint32_t baseY,
	uint32_t baseZ, uint32_t groupX, uint32_t groupY, uint32_t groupZ);
typedef void (*PFN_vkCmdBeginTransformFeedbackEXT)(void *cmdBuf, uint32_t firstCounterBuffer,
	uint32_t counterBufferCount, const uint64_t *pCounterBuffers,
	const uint64_t *pCounterBufferOffsets);
typedef int32_t (*PFN_vkEnumerateDeviceExtensionProperties)(void *phys,
	const char *pLayerName, uint32_t *pPropertyCount, void *pProperties);
typedef void (*PFN_vkGetPhysicalDeviceFeatures2)(void *phys, void *pFeatures);
typedef void (*PFN_vkGetPhysicalDeviceProperties2)(void *phys, void *pProperties);
typedef void (*PFN_vkGetPhysicalDeviceMemoryProperties)(void *phys, void *pMemoryProperties);
typedef void (*PFN_vkGetPhysicalDeviceMemoryProperties2)(void *phys, void *pMemoryProperties);
typedef int32_t (*PFN_vkCreateDevice)(void *phys, const void *pCreateInfo,
	const void *pAllocator, void **pDevice);
typedef void (*PFN_vkDestroyDevice)(void *device, const void *pAllocator);
typedef int32_t (*PFN_vkCreateSampler)(void *device, const void *pCreateInfo,
	const void *pAllocator, uint64_t *pSampler);
typedef int (*PFN_poll)(struct pollfd *fds, nfds_t nfds, int timeout);
typedef int (*PFN_close)(int fd);

/* VK_EXT_custom_border_color ABI constants & minimal structs (x86_64) */
#define HOOK_VK_SUCCESS						0
#define HOOK_VK_INCOMPLETE					5
#define HOOK_VK_STYPE_SAMPLER_CUSTOM_BORDER_COLOR_EXT		1000287000U
#define HOOK_VK_STYPE_PHYS_DEV_CUSTOM_BORDER_COLOR_PROPS_EXT	1000287001U
#define HOOK_VK_STYPE_PHYS_DEV_CUSTOM_BORDER_COLOR_FEATS_EXT	1000287002U
#define HOOK_VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK		0U
#define HOOK_VK_BORDER_COLOR_INT_TRANSPARENT_BLACK		1U
#define HOOK_VK_BORDER_COLOR_FLOAT_OPAQUE_BLACK			2U
#define HOOK_VK_BORDER_COLOR_INT_OPAQUE_BLACK			3U
#define HOOK_VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE			4U
#define HOOK_VK_BORDER_COLOR_INT_OPAQUE_WHITE			5U
#define HOOK_VK_BORDER_COLOR_FLOAT_CUSTOM_EXT			1000287003U
#define HOOK_VK_BORDER_COLOR_INT_CUSTOM_EXT			1000287004U
#define HOOK_VK_EXT_CBC_NAME					"VK_EXT_custom_border_color"
#define HOOK_VK_EXT_CBC_SPEC_VERSION				12U

struct hook_vk_base_struct {
	uint32_t sType;
	uint32_t _pad0;
	void *pNext;
};

struct hook_vk_ext_props {
	char extensionName[256];
	uint32_t specVersion;
};

struct hook_vk_cbc_features {
	uint32_t sType;
	uint32_t _pad0;
	void *pNext;
	uint32_t customBorderColors;
	uint32_t customBorderColorWithoutFormat;
};

struct hook_vk_cbc_props {
	uint32_t sType;
	uint32_t _pad0;
	void *pNext;
	uint32_t maxCustomBorderColorSamplers;
	uint32_t _pad1;
};

struct hook_vk_device_create_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint32_t flags;
	uint32_t queueCreateInfoCount;
	const void *pQueueCreateInfos;
	uint32_t enabledLayerCount;
	uint32_t _pad1;
	const char *const *ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	uint32_t _pad2;
	const char *const *ppEnabledExtensionNames;
	const void *pEnabledFeatures;
};

struct hook_vk_sampler_cbc_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	union {
		float float32[4];
		int32_t int32[4];
		uint32_t uint32[4];
	} customBorderColor;
	uint32_t format;
	uint32_t _pad1;
};

struct hook_vk_sampler_create_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint32_t flags;
	uint32_t magFilter;
	uint32_t minFilter;
	uint32_t mipmapMode;
	uint32_t addressModeU;
	uint32_t addressModeV;
	uint32_t addressModeW;
	float mipLodBias;
	uint32_t anisotropyEnable;
	float maxAnisotropy;
	uint32_t compareEnable;
	uint32_t compareOp;
	float minLod;
	float maxLod;
	uint32_t borderColor;
	uint32_t unnormalizedCoordinates;
};

/* Minimal ABI-exact Vulkan 1.0/1.3 struct layouts for x86_64 */
struct hook_vk_mem_alloc_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t allocationSize;
	uint32_t memoryTypeIndex;
	uint32_t _pad1;
};

struct hook_vk_bind_buf_mem_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t buffer;
	uint64_t memory;
	uint64_t memoryOffset;
};

struct hook_vk_mem_map_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint32_t flags;
	uint32_t _pad1;
	uint64_t memory;
	uint64_t offset;
	uint64_t size;
};
_Static_assert(offsetof(struct hook_vk_mem_map_info, memory) == 24,
	"VkMemoryMapInfo.memory offset must be 24");

struct hook_vk_copy_buf_info2 {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t srcBuffer;
	uint64_t dstBuffer;
	uint32_t regionCount;
	uint32_t _pad1;
	const void *pRegions;
};
_Static_assert(offsetof(struct hook_vk_copy_buf_info2, dstBuffer) == 24,
	"VkCopyBufferInfo2.dstBuffer offset must be 24");

struct hook_vk_copy_img_to_buf_info2 {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t srcImage;
	uint32_t srcImageLayout;
	uint32_t _pad1;
	uint64_t dstBuffer;
	uint32_t regionCount;
	uint32_t _pad2;
	const void *pRegions;
};

struct hook_vk_submit_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint32_t waitSemaphoreCount;
	uint32_t _pad1;
	const uint64_t *pWaitSemaphores;
	const uint32_t *pWaitDstStageMask;
	uint32_t commandBufferCount;
	uint32_t _pad2;
	const void *const *pCommandBuffers;
	uint32_t signalSemaphoreCount;
	uint32_t _pad3;
	const uint64_t *pSignalSemaphores;
};

struct hook_vk_submit_info2 {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint32_t flags;
	uint32_t waitSemaphoreInfoCount;
	const void *pWaitSemaphoreInfos;
	uint32_t commandBufferInfoCount;
	uint32_t _pad1;
	const void *pCommandBufferInfos;
	uint32_t signalSemaphoreInfoCount;
	uint32_t _pad2;
	const void *pSignalSemaphoreInfos;
};

static PFN_vkGetInstanceProcAddr g_real_gipa = NULL;
static PFN_vkGetDeviceProcAddr g_real_gdpa = NULL;
static PFN_vkQueueSubmit g_real_queue_submit = NULL;
static PFN_vkQueueSubmit2 g_real_queue_submit2 = NULL;
static PFN_vkWaitForFences g_real_wait_fences = NULL;
static PFN_vkGetFenceStatus g_real_get_fence_status = NULL;
static PFN_vkQueueWaitIdle g_real_queue_wait_idle = NULL;
static PFN_vkDeviceWaitIdle g_real_device_wait_idle = NULL;
static PFN_vkWaitSemaphores g_real_wait_semaphores = NULL;
static PFN_vkGetSemaphoreCounterValue g_real_get_sem_value = NULL;
static PFN_vkInvalidateMappedMemoryRanges g_real_invalidate_mapped = NULL;
static PFN_vkGetFenceFdKHR g_real_get_fence_fd = NULL;
static PFN_vkGetSemaphoreFdKHR g_real_get_sem_fd = NULL;
static PFN_vkCmdCopyImageToBuffer g_real_cmd_copy_img_to_buf = NULL;
static PFN_vkCmdCopyImageToBuffer2 g_real_cmd_copy_img_to_buf2 = NULL;
static PFN_vkAllocateMemory g_real_alloc_mem = NULL;
static PFN_vkFreeMemory g_real_free_mem = NULL;
static PFN_vkMapMemory g_real_map_mem = NULL;
static PFN_vkMapMemory2 g_real_map_mem2 = NULL;
static PFN_vkBindBufferMemory g_real_bind_buf_mem = NULL;
static PFN_vkBindBufferMemory2 g_real_bind_buf_mem2 = NULL;
static PFN_vkDestroyBuffer g_real_destroy_buf = NULL;
static PFN_vkCmdBeginRenderPass g_real_cmd_begin_rp = NULL;
static PFN_vkCmdBeginRenderPass2 g_real_cmd_begin_rp2 = NULL;
static PFN_vkCmdBeginRendering g_real_cmd_begin_rendering = NULL;
static PFN_vkCmdCopyBuffer g_real_cmd_copy_buf = NULL;
static PFN_vkCmdCopyBuffer2 g_real_cmd_copy_buf2 = NULL;
static PFN_vkCmdCopyBufferToImage g_real_cmd_copy_buf_to_img = NULL;
static PFN_vkCmdCopyBufferToImage2 g_real_cmd_copy_buf_to_img2 = NULL;
static PFN_vkCmdFillBuffer g_real_cmd_fill_buf = NULL;
static PFN_vkCmdUpdateBuffer g_real_cmd_update_buf = NULL;
static PFN_vkCmdCopyQueryPoolResults g_real_cmd_copy_query = NULL;
static PFN_vkCmdDispatch g_real_cmd_dispatch = NULL;
static PFN_vkCmdDispatchIndirect g_real_cmd_dispatch_ind = NULL;
static PFN_vkCmdDispatchBase g_real_cmd_dispatch_base = NULL;
static PFN_vkCmdBeginTransformFeedbackEXT g_real_cmd_begin_xfb = NULL;
static PFN_vkEnumerateDeviceExtensionProperties g_real_enum_dev_exts = NULL;
static PFN_vkGetPhysicalDeviceFeatures2 g_real_get_phys_feats2 = NULL;
static PFN_vkGetPhysicalDeviceFeatures2 g_real_get_phys_feats2_khr = NULL;
static PFN_vkGetPhysicalDeviceProperties2 g_real_get_phys_props2 = NULL;
static PFN_vkGetPhysicalDeviceProperties2 g_real_get_phys_props2_khr = NULL;
static PFN_vkGetPhysicalDeviceMemoryProperties g_real_get_phys_mem_props = NULL;
static PFN_vkGetPhysicalDeviceMemoryProperties2 g_real_get_phys_mem_props2 = NULL;
static PFN_vkGetPhysicalDeviceMemoryProperties2 g_real_get_phys_mem_props2_khr = NULL;
static PFN_vkCreateDevice g_real_create_device = NULL;
static PFN_vkDestroyDevice g_real_destroy_device = NULL;
static PFN_vkCreateSampler g_real_create_sampler = NULL;

#define HOOK_CBC_SLOTS 32U
static pthread_mutex_t g_cbc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { void *phys; uint8_t native; uint8_t known; } g_cbc_phys[HOOK_CBC_SLOTS];
static struct { void *dev; uint8_t shimmed; } g_cbc_devs[HOOK_CBC_SLOTS];
static uint32_t g_pending_readback = 0;
static uint64_t g_pending_readback_size = 0;
static uint32_t g_pending_gpu_read = 1;
static uint32_t g_recorded_gpu_write = 0;
static uint32_t g_recorded_unmapped_gpu_write = 0;
static uint64_t g_gpu_write_submit_gen = 0;
static uint64_t g_gpu_write_synced_gen = 0;
static uint64_t g_unmapped_gpu_write_gen = 0;
static uint64_t g_unmapped_gpu_write_synced_gen = 0;
static uint32_t g_host_visible_type_mask = 0xFFFFFFFFU;
static uint32_t g_host_visible_mask_known = 0U;

/* Small lock-protected maps for VkDeviceMemory -> metadata and VkBuffer -> metadata */
#define HOOK_MEM_SLOTS 512U
#define HOOK_BUF_SLOTS 1024U
static pthread_mutex_t g_map_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	uint64_t mem;
	uint64_t size;
	uint8_t host_visible;
	uint8_t ever_mapped;
} g_mem_sizes[HOOK_MEM_SLOTS];
static struct {
	uint64_t buf;
	uint64_t mem;
	uint64_t size;
	uint8_t host_visible;
	uint8_t ever_mapped;
} g_buf_sizes[HOOK_BUF_SLOTS];
static PFN_poll g_real_poll = NULL;
static PFN_close g_real_close = NULL;
static uint8_t g_sync_fds[4096];

static pthread_mutex_t g_sem_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	uint64_t sem;
	uint64_t val;
} g_sem_cache[16];
static size_t g_sem_cache_next = 0;

static pthread_mutex_t g_sock_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_sync_fd = -1;
static pid_t g_sync_pid = 0;

static void
sync_barrier_payload(const void *buf, size_t len)
{
	const char *sock_name = getenv("RENKU_VENUS_SYNC_SOCK");
	if (sock_name == NULL || sock_name[0] == '\0')
		return;

	pthread_mutex_lock(&g_sock_lock);
	pid_t me = getpid();
	if (g_sync_fd >= 0 && g_sync_pid != me) {
		close(g_sync_fd);
		g_sync_fd = -1;
	}
	if (g_sync_fd < 0) {
		int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd >= 0) {
			struct sockaddr_un addr;
			memset(&addr, 0, sizeof(addr));
			addr.sun_family = AF_UNIX;
			size_t nlen = strlen(sock_name);
			if (nlen > sizeof(addr.sun_path) - 2U)
				nlen = sizeof(addr.sun_path) - 2U;
			addr.sun_path[0] = '\0';
			memcpy(addr.sun_path + 1, sock_name, nlen);
			socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + nlen);
			if (connect(fd, (const struct sockaddr *)&addr, alen) == 0) {
				g_sync_fd = fd;
				g_sync_pid = me;
			} else {
				close(fd);
			}
		}
	}
	if (g_sync_fd >= 0) {
		ssize_t w;
		do {
			w = send(g_sync_fd, buf, len, MSG_NOSIGNAL);
		} while (w < 0 && errno == EINTR);
		if (w == (ssize_t)len) {
			char ack = 0;
			ssize_t r;
			do {
				r = recv(g_sync_fd, &ack, 1, 0);
			} while (r < 0 && errno == EINTR);
			if (r != 1) {
				close(g_sync_fd);
				g_sync_fd = -1;
			}
		} else {
			close(g_sync_fd);
			g_sync_fd = -1;
		}
	}
	pthread_mutex_unlock(&g_sock_lock);
}

static void
sync_barrier(char op)
{
	sync_barrier_payload(&op, 1);
}

static int
always_sync_r_enabled(void)
{
	static int cached = -1;
	int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
	if (v < 0) {
		const char *e = getenv("RENKU_VENUS_ALWAYS_SYNC_R");
		v = (e != NULL && e[0] == '1') ? 1 : 0;
		__atomic_store_n(&cached, v, __ATOMIC_RELEASE);
	}
	return v;
}

static void
advance_atomic_max_u64(uint64_t *dst, uint64_t target)
{
	uint64_t cur = __atomic_load_n(dst, __ATOMIC_ACQUIRE);
	while (cur < target) {
		if (__atomic_compare_exchange_n(dst, &cur, target, 1,
				__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			break;
	}
}

static void
sync_barrier_readback_force(void)
{
	uint64_t mapped_gen = __atomic_load_n(&g_gpu_write_submit_gen, __ATOMIC_ACQUIRE);
	uint64_t unmapped_gen = __atomic_load_n(&g_unmapped_gpu_write_gen, __ATOMIC_ACQUIRE);
	sync_barrier('R');
	advance_atomic_max_u64(&g_gpu_write_synced_gen, mapped_gen);
	advance_atomic_max_u64(&g_unmapped_gpu_write_synced_gen, unmapped_gen);
}

static void
sync_barrier_readback_if_needed(void)
{
	if (always_sync_r_enabled()) {
		sync_barrier_readback_force();
		return;
	}
	uint64_t mapped_gen = __atomic_load_n(&g_gpu_write_submit_gen, __ATOMIC_ACQUIRE);
	uint64_t synced_gen = __atomic_load_n(&g_gpu_write_synced_gen, __ATOMIC_ACQUIRE);
	if (mapped_gen <= synced_gen)
		return;
	uint64_t unmapped_gen = __atomic_load_n(&g_unmapped_gpu_write_gen, __ATOMIC_ACQUIRE);
	sync_barrier('R');
	advance_atomic_max_u64(&g_gpu_write_synced_gen, mapped_gen);
	advance_atomic_max_u64(&g_unmapped_gpu_write_synced_gen, unmapped_gen);
}

static void
sync_barrier_readback_hint(uint32_t count, uint64_t mem_size)
{
	uint8_t pkt[9];
	pkt[0] = 'r';
	uint32_t sz32 = (mem_size <= 0xFFFFFFFFULL) ? (uint32_t)mem_size : 0U;
	memcpy(pkt + 1, &count, 4);
	memcpy(pkt + 5, &sz32, 4);
	sync_barrier_payload(pkt, sizeof(pkt));
}

static void
record_mem_props_host_visible(const struct venus_vk_mem_props *mp)
{
	if (mp == NULL)
		return;
	uint32_t count = mp->memoryTypeCount;
	if (count > 32U)
		count = 32U;
	uint32_t mask = 0U;
	for (uint32_t i = 0; i < count; i++) {
		if ((mp->memoryTypes[i].propertyFlags & VENUS_VK_MEM_HOST_VISIBLE) != 0U)
			mask |= (1U << i);
	}
	if (__atomic_exchange_n(&g_host_visible_mask_known, 1U, __ATOMIC_ACQ_REL) == 0U)
		__atomic_store_n(&g_host_visible_type_mask, mask, __ATOMIC_RELEASE);
	else
		__atomic_fetch_or(&g_host_visible_type_mask, mask, __ATOMIC_ACQ_REL);
}

static uint8_t
mem_type_is_host_visible(uint32_t memoryTypeIndex)
{
	if (memoryTypeIndex >= 32U)
		return 1U;
	uint32_t mask = __atomic_load_n(&g_host_visible_type_mask, __ATOMIC_ACQUIRE);
	return ((mask & (1U << memoryTypeIndex)) != 0U) ? 1U : 0U;
}

static void
note_gpu_buf_write(uint64_t dstBuffer)
{
	if (dstBuffer == 0ULL) {
		__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
		return;
	}
	int found = 0;
	uint8_t host_visible = 1U;
	uint8_t ever_mapped = 1U;
	pthread_mutex_lock(&g_map_lock);
	for (size_t i = 0; i < HOOK_BUF_SLOTS; i++) {
		if (g_buf_sizes[i].buf == dstBuffer) {
			found = 1;
			host_visible = g_buf_sizes[i].host_visible;
			ever_mapped = g_buf_sizes[i].ever_mapped;
			break;
		}
	}
	pthread_mutex_unlock(&g_map_lock);
	if (!found || ever_mapped != 0U) {
		__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
	} else if (host_visible != 0U) {
		__atomic_store_n(&g_recorded_unmapped_gpu_write, 1U, __ATOMIC_RELEASE);
	}
}

static void
note_memory_mapped(uint64_t memory)
{
	if (memory == 0ULL)
		return;
	int was_unmapped = 1;
	pthread_mutex_lock(&g_map_lock);
	for (size_t i = 0; i < HOOK_MEM_SLOTS; i++) {
		if (g_mem_sizes[i].mem == memory) {
			was_unmapped = (g_mem_sizes[i].ever_mapped == 0U) ? 1 : 0;
			g_mem_sizes[i].ever_mapped = 1U;
			break;
		}
	}
	for (size_t i = 0; i < HOOK_BUF_SLOTS; i++) {
		if (g_buf_sizes[i].buf != 0ULL && g_buf_sizes[i].mem == memory)
			g_buf_sizes[i].ever_mapped = 1U;
	}
	pthread_mutex_unlock(&g_map_lock);

	if (was_unmapped) {
		if (__atomic_load_n(&g_recorded_unmapped_gpu_write, __ATOMIC_ACQUIRE) != 0U)
			__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
		uint64_t ugen = __atomic_load_n(&g_unmapped_gpu_write_gen, __ATOMIC_ACQUIRE);
		uint64_t usync = __atomic_load_n(&g_unmapped_gpu_write_synced_gen, __ATOMIC_ACQUIRE);
		if (ugen > usync)
			sync_barrier_readback_force();
	}
}

static uint64_t
lookup_buf_mem_size(uint64_t buf)
{
	uint64_t sz = 0;
	pthread_mutex_lock(&g_map_lock);
	for (size_t i = 0; i < HOOK_BUF_SLOTS; i++) {
		if (g_buf_sizes[i].buf == buf) {
			sz = g_buf_sizes[i].size;
			break;
		}
	}
	pthread_mutex_unlock(&g_map_lock);
	return sz;
}

static void
note_readback_buffer(uint64_t dstBuffer)
{
	uint64_t sz = lookup_buf_mem_size(dstBuffer);
	uint32_t prev = __atomic_fetch_add(&g_pending_readback, 1U, __ATOMIC_ACQ_REL);
	if (prev == 0U) {
		__atomic_store_n(&g_pending_readback_size, sz, __ATOMIC_RELEASE);
	} else if (__atomic_load_n(&g_pending_readback_size, __ATOMIC_ACQUIRE) != sz) {
		__atomic_store_n(&g_pending_readback_size, 0ULL, __ATOMIC_RELEASE);
	}
}

static int32_t
hook_vkAllocateMemory(void *device, const void *pAllocateInfo,
	const void *pAllocator, uint64_t *pMemory)
{
	PFN_vkAllocateMemory real_fn = __atomic_load_n(&g_real_alloc_mem, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pAllocateInfo, pAllocator, pMemory);
	if (r == 0 && pAllocateInfo != NULL && pMemory != NULL && *pMemory != 0) {
		const struct hook_vk_mem_alloc_info *ai =
			(const struct hook_vk_mem_alloc_info *)pAllocateInfo;
		uint64_t mem = *pMemory;
		uint8_t host_vis = mem_type_is_host_visible(ai->memoryTypeIndex);
		pthread_mutex_lock(&g_map_lock);
		size_t empty = HOOK_MEM_SLOTS;
		for (size_t i = 0; i < HOOK_MEM_SLOTS; i++) {
			if (g_mem_sizes[i].mem == mem) {
				g_mem_sizes[i].size = ai->allocationSize;
				g_mem_sizes[i].host_visible = host_vis;
				g_mem_sizes[i].ever_mapped = 0U;
				empty = HOOK_MEM_SLOTS;
				break;
			}
			if (empty == HOOK_MEM_SLOTS && g_mem_sizes[i].mem == 0)
				empty = i;
		}
		if (empty < HOOK_MEM_SLOTS) {
			g_mem_sizes[empty].mem = mem;
			g_mem_sizes[empty].size = ai->allocationSize;
			g_mem_sizes[empty].host_visible = host_vis;
			g_mem_sizes[empty].ever_mapped = 0U;
		}
		pthread_mutex_unlock(&g_map_lock);
	}
	return r;
}

static void
hook_vkFreeMemory(void *device, uint64_t memory, const void *pAllocator)
{
	PFN_vkFreeMemory real_fn = __atomic_load_n(&g_real_free_mem, __ATOMIC_ACQUIRE);
	if (memory != 0) {
		pthread_mutex_lock(&g_map_lock);
		for (size_t i = 0; i < HOOK_MEM_SLOTS; i++) {
			if (g_mem_sizes[i].mem == memory) {
				g_mem_sizes[i].mem = 0;
				g_mem_sizes[i].size = 0;
				g_mem_sizes[i].host_visible = 0;
				g_mem_sizes[i].ever_mapped = 0;
				break;
			}
		}
		pthread_mutex_unlock(&g_map_lock);
	}
	real_fn(device, memory, pAllocator);
}

static int32_t
hook_vkMapMemory(void *device, uint64_t memory, uint64_t offset, uint64_t size,
	uint32_t flags, void **ppData)
{
	PFN_vkMapMemory real_fn = __atomic_load_n(&g_real_map_mem, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, memory, offset, size, flags, ppData);
	if (r == 0)
		note_memory_mapped(memory);
	return r;
}

static int32_t
hook_vkMapMemory2(void *device, const void *pMemoryMapInfo, void **ppData)
{
	PFN_vkMapMemory2 real_fn = __atomic_load_n(&g_real_map_mem2, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pMemoryMapInfo, ppData);
	if (r == 0 && pMemoryMapInfo != NULL) {
		const struct hook_vk_mem_map_info *mi =
			(const struct hook_vk_mem_map_info *)pMemoryMapInfo;
		note_memory_mapped(mi->memory);
	}
	return r;
}

static void
record_buf_mem_binding(uint64_t buffer, uint64_t memory)
{
	if (buffer == 0 || memory == 0)
		return;
	pthread_mutex_lock(&g_map_lock);
	uint64_t msz = 0;
	uint8_t host_vis = 1U;
	uint8_t ever_mapped = 1U;
	int mem_found = 0;
	for (size_t i = 0; i < HOOK_MEM_SLOTS; i++) {
		if (g_mem_sizes[i].mem == memory) {
			msz = g_mem_sizes[i].size;
			host_vis = g_mem_sizes[i].host_visible;
			ever_mapped = g_mem_sizes[i].ever_mapped;
			mem_found = 1;
			break;
		}
	}
	if (mem_found && msz != 0) {
		size_t empty = HOOK_BUF_SLOTS;
		for (size_t i = 0; i < HOOK_BUF_SLOTS; i++) {
			if (g_buf_sizes[i].buf == buffer) {
				g_buf_sizes[i].mem = memory;
				g_buf_sizes[i].size = msz;
				g_buf_sizes[i].host_visible = host_vis;
				g_buf_sizes[i].ever_mapped = ever_mapped;
				empty = HOOK_BUF_SLOTS;
				break;
			}
			if (empty == HOOK_BUF_SLOTS && g_buf_sizes[i].buf == 0)
				empty = i;
		}
		if (empty < HOOK_BUF_SLOTS) {
			g_buf_sizes[empty].buf = buffer;
			g_buf_sizes[empty].mem = memory;
			g_buf_sizes[empty].size = msz;
			g_buf_sizes[empty].host_visible = host_vis;
			g_buf_sizes[empty].ever_mapped = ever_mapped;
		}
	}
	pthread_mutex_unlock(&g_map_lock);
}

static int32_t
hook_vkBindBufferMemory(void *device, uint64_t buffer, uint64_t memory, uint64_t memoryOffset)
{
	PFN_vkBindBufferMemory real_fn = __atomic_load_n(&g_real_bind_buf_mem, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, buffer, memory, memoryOffset);
	if (r == 0)
		record_buf_mem_binding(buffer, memory);
	return r;
}

static int32_t
hook_vkBindBufferMemory2(void *device, uint32_t bindInfoCount, const void *pBindInfos)
{
	PFN_vkBindBufferMemory2 real_fn = __atomic_load_n(&g_real_bind_buf_mem2, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, bindInfoCount, pBindInfos);
	if (r == 0 && pBindInfos != NULL) {
		const struct hook_vk_bind_buf_mem_info *infos =
			(const struct hook_vk_bind_buf_mem_info *)pBindInfos;
		for (uint32_t i = 0; i < bindInfoCount; i++)
			record_buf_mem_binding(infos[i].buffer, infos[i].memory);
	}
	return r;
}

static void
hook_vkDestroyBuffer(void *device, uint64_t buffer, const void *pAllocator)
{
	PFN_vkDestroyBuffer real_fn = __atomic_load_n(&g_real_destroy_buf, __ATOMIC_ACQUIRE);
	if (buffer != 0) {
		pthread_mutex_lock(&g_map_lock);
		for (size_t i = 0; i < HOOK_BUF_SLOTS; i++) {
			if (g_buf_sizes[i].buf == buffer) {
				g_buf_sizes[i].buf = 0;
				g_buf_sizes[i].mem = 0;
				g_buf_sizes[i].size = 0;
				g_buf_sizes[i].host_visible = 0;
				g_buf_sizes[i].ever_mapped = 0;
				break;
			}
		}
		pthread_mutex_unlock(&g_map_lock);
	}
	real_fn(device, buffer, pAllocator);
}

struct hook_submit_state {
	uint32_t need_r;
	uint64_t r_size;
	uint32_t gpu_write;
	uint32_t unmapped_write;
};

static void
sync_pre_submit(int has_cmds, struct hook_submit_state *st)
{
	memset(st, 0, sizeof(*st));
	if (!has_cmds)
		return;
	st->need_r = __atomic_exchange_n(&g_pending_readback, 0U, __ATOMIC_ACQ_REL);
	st->r_size = st->need_r
		? __atomic_exchange_n(&g_pending_readback_size, 0ULL, __ATOMIC_ACQ_REL) : 0ULL;
	st->gpu_write = __atomic_exchange_n(&g_recorded_gpu_write, 0U, __ATOMIC_ACQ_REL);
	st->unmapped_write = __atomic_exchange_n(&g_recorded_unmapped_gpu_write, 0U, __ATOMIC_ACQ_REL);
	uint32_t gpu_read = __atomic_exchange_n(&g_pending_gpu_read, 0U, __ATOMIC_ACQ_REL);
	if (st->need_r == 0U || gpu_read != 0U)
		sync_barrier('U');
}

static void
sync_post_submit(void *queue, int32_t submit_rc, const struct hook_submit_state *st)
{
	if (submit_rc != 0)
		return;
	PFN_vkQueueWaitIdle real_wait = __atomic_load_n(&g_real_queue_wait_idle, __ATOMIC_ACQUIRE);
	if (st->need_r != 0U && real_wait != NULL) {
		(void)real_wait(queue);
		if (st->r_size != 0ULL && st->gpu_write == 0U) {
			sync_barrier_readback_hint(st->need_r, st->r_size);
		} else {
			sync_barrier_readback_force();
		}
	} else if (st->gpu_write != 0U || st->need_r != 0U) {
		__atomic_fetch_add(&g_gpu_write_submit_gen, 1ULL, __ATOMIC_ACQ_REL);
	}
	if (st->unmapped_write != 0U)
		__atomic_fetch_add(&g_unmapped_gpu_write_gen, 1ULL, __ATOMIC_ACQ_REL);
}

static int32_t
hook_vkQueueSubmit(void *queue, uint32_t submitCount, const void *pSubmits, uint64_t fence)
{
	PFN_vkQueueSubmit real_fn = __atomic_load_n(&g_real_queue_submit, __ATOMIC_ACQUIRE);
	int has_cmds = 0;
	if (submitCount > 0 && pSubmits != NULL) {
		const struct hook_vk_submit_info *subs =
			(const struct hook_vk_submit_info *)pSubmits;
		for (uint32_t i = 0; i < submitCount; i++) {
			if (subs[i].commandBufferCount > 0) {
				has_cmds = 1;
				break;
			}
		}
	}
	struct hook_submit_state st;
	sync_pre_submit(has_cmds, &st);
	int32_t r = real_fn(queue, submitCount, pSubmits, fence);
	sync_post_submit(queue, r, &st);
	return r;
}

static int32_t
hook_vkQueueSubmit2(void *queue, uint32_t submitCount, const void *pSubmits, uint64_t fence)
{
	PFN_vkQueueSubmit2 real_fn = __atomic_load_n(&g_real_queue_submit2, __ATOMIC_ACQUIRE);
	int has_cmds = 0;
	if (submitCount > 0 && pSubmits != NULL) {
		const struct hook_vk_submit_info2 *subs =
			(const struct hook_vk_submit_info2 *)pSubmits;
		for (uint32_t i = 0; i < submitCount; i++) {
			if (subs[i].commandBufferInfoCount > 0) {
				has_cmds = 1;
				break;
			}
		}
	}
	struct hook_submit_state st;
	sync_pre_submit(has_cmds, &st);
	int32_t r = real_fn(queue, submitCount, pSubmits, fence);
	sync_post_submit(queue, r, &st);
	return r;
}

static void
hook_vkCmdBeginRenderPass(void *cmdBuf, const void *pBeginInfo, uint32_t contents)
{
	PFN_vkCmdBeginRenderPass real_fn = __atomic_load_n(&g_real_cmd_begin_rp, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, pBeginInfo, contents);
}

static void
hook_vkCmdBeginRenderPass2(void *cmdBuf, const void *pBeginInfo, const void *pSubpassInfo)
{
	PFN_vkCmdBeginRenderPass2 real_fn = __atomic_load_n(&g_real_cmd_begin_rp2, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, pBeginInfo, pSubpassInfo);
}

static void
hook_vkCmdBeginRendering(void *cmdBuf, const void *pRenderingInfo)
{
	PFN_vkCmdBeginRendering real_fn = __atomic_load_n(&g_real_cmd_begin_rendering, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, pRenderingInfo);
}

static void
hook_vkCmdCopyBuffer(void *cmdBuf, uint64_t src, uint64_t dst, uint32_t count, const void *pRegions)
{
	PFN_vkCmdCopyBuffer real_fn = __atomic_load_n(&g_real_cmd_copy_buf, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	note_gpu_buf_write(dst);
	real_fn(cmdBuf, src, dst, count, pRegions);
}

static void
hook_vkCmdCopyBuffer2(void *cmdBuf, const void *pCopyInfo)
{
	PFN_vkCmdCopyBuffer2 real_fn = __atomic_load_n(&g_real_cmd_copy_buf2, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	uint64_t dst = (pCopyInfo != NULL)
		? ((const struct hook_vk_copy_buf_info2 *)pCopyInfo)->dstBuffer : 0ULL;
	note_gpu_buf_write(dst);
	real_fn(cmdBuf, pCopyInfo);
}

static void
hook_vkCmdCopyBufferToImage(void *cmdBuf, uint64_t src, uint64_t dst, uint32_t layout,
	uint32_t count, const void *pRegions)
{
	PFN_vkCmdCopyBufferToImage real_fn =
		__atomic_load_n(&g_real_cmd_copy_buf_to_img, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, src, dst, layout, count, pRegions);
}

static void
hook_vkCmdCopyBufferToImage2(void *cmdBuf, const void *pCopyInfo)
{
	PFN_vkCmdCopyBufferToImage2 real_fn =
		__atomic_load_n(&g_real_cmd_copy_buf_to_img2, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, pCopyInfo);
}

static void
hook_vkCmdFillBuffer(void *cmdBuf, uint64_t dstBuffer, uint64_t dstOffset,
	uint64_t size, uint32_t data)
{
	PFN_vkCmdFillBuffer real_fn = __atomic_load_n(&g_real_cmd_fill_buf, __ATOMIC_ACQUIRE);
	note_gpu_buf_write(dstBuffer);
	real_fn(cmdBuf, dstBuffer, dstOffset, size, data);
}

static void
hook_vkCmdUpdateBuffer(void *cmdBuf, uint64_t dstBuffer, uint64_t dstOffset,
	uint64_t dataSize, const void *pData)
{
	PFN_vkCmdUpdateBuffer real_fn = __atomic_load_n(&g_real_cmd_update_buf, __ATOMIC_ACQUIRE);
	note_gpu_buf_write(dstBuffer);
	real_fn(cmdBuf, dstBuffer, dstOffset, dataSize, pData);
}

static void
hook_vkCmdCopyQueryPoolResults(void *cmdBuf, uint64_t queryPool, uint32_t firstQuery,
	uint32_t queryCount, uint64_t dstBuffer, uint64_t dstOffset, uint64_t stride,
	uint32_t flags)
{
	PFN_vkCmdCopyQueryPoolResults real_fn =
		__atomic_load_n(&g_real_cmd_copy_query, __ATOMIC_ACQUIRE);
	note_gpu_buf_write(dstBuffer);
	real_fn(cmdBuf, queryPool, firstQuery, queryCount, dstBuffer, dstOffset, stride, flags);
}

static void
hook_vkCmdDispatch(void *cmdBuf, uint32_t x, uint32_t y, uint32_t z)
{
	PFN_vkCmdDispatch real_fn = __atomic_load_n(&g_real_cmd_dispatch, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, x, y, z);
}

static void
hook_vkCmdDispatchIndirect(void *cmdBuf, uint64_t buf, uint64_t off)
{
	PFN_vkCmdDispatchIndirect real_fn =
		__atomic_load_n(&g_real_cmd_dispatch_ind, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, buf, off);
}

static void
hook_vkCmdDispatchBase(void *cmdBuf, uint32_t baseX, uint32_t baseY, uint32_t baseZ,
	uint32_t groupX, uint32_t groupY, uint32_t groupZ)
{
	PFN_vkCmdDispatchBase real_fn =
		__atomic_load_n(&g_real_cmd_dispatch_base, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, baseX, baseY, baseZ, groupX, groupY, groupZ);
}

static void
hook_vkCmdBeginTransformFeedbackEXT(void *cmdBuf, uint32_t firstCounterBuffer,
	uint32_t counterBufferCount, const uint64_t *pCounterBuffers,
	const uint64_t *pCounterBufferOffsets)
{
	PFN_vkCmdBeginTransformFeedbackEXT real_fn =
		__atomic_load_n(&g_real_cmd_begin_xfb, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_gpu_read, 1U, __ATOMIC_RELEASE);
	__atomic_store_n(&g_recorded_gpu_write, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, firstCounterBuffer, counterBufferCount, pCounterBuffers,
		pCounterBufferOffsets);
}

static void
hook_vkCmdCopyImageToBuffer(void *cmdBuf, uint64_t srcImage, uint32_t srcLayout,
	uint64_t dstBuffer, uint32_t regionCount, const void *pRegions)
{
	PFN_vkCmdCopyImageToBuffer real_fn =
		__atomic_load_n(&g_real_cmd_copy_img_to_buf, __ATOMIC_ACQUIRE);
	note_readback_buffer(dstBuffer);
	real_fn(cmdBuf, srcImage, srcLayout, dstBuffer, regionCount, pRegions);
}

static void
hook_vkCmdCopyImageToBuffer2(void *cmdBuf, const void *pCopyInfo)
{
	PFN_vkCmdCopyImageToBuffer2 real_fn =
		__atomic_load_n(&g_real_cmd_copy_img_to_buf2, __ATOMIC_ACQUIRE);
	uint64_t dstBuffer = (pCopyInfo != NULL)
		? ((const struct hook_vk_copy_img_to_buf_info2 *)pCopyInfo)->dstBuffer : 0ULL;
	note_readback_buffer(dstBuffer);
	real_fn(cmdBuf, pCopyInfo);
}

static int32_t
hook_vkWaitForFences(void *device, uint32_t fenceCount, const uint64_t *pFences,
	uint32_t waitAll, uint64_t timeout)
{
	PFN_vkWaitForFences real_fn = __atomic_load_n(&g_real_wait_fences, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, fenceCount, pFences, waitAll, timeout);
	if (r == 0)
		sync_barrier_readback_if_needed();
	return r;
}

static int32_t
hook_vkGetFenceStatus(void *device, uint64_t fence)
{
	PFN_vkGetFenceStatus real_fn = __atomic_load_n(&g_real_get_fence_status, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, fence);
	if (r == 0)
		sync_barrier_readback_if_needed();
	return r;
}

static int32_t
hook_vkQueueWaitIdle(void *queue)
{
	PFN_vkQueueWaitIdle real_fn = __atomic_load_n(&g_real_queue_wait_idle, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(queue);
	if (r == 0)
		sync_barrier_readback_force();
	return r;
}

static int32_t
hook_vkDeviceWaitIdle(void *device)
{
	PFN_vkDeviceWaitIdle real_fn = __atomic_load_n(&g_real_device_wait_idle, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device);
	if (r == 0)
		sync_barrier_readback_force();
	return r;
}

static int32_t
hook_vkWaitSemaphores(void *device, const void *pWaitInfo, uint64_t timeout)
{
	PFN_vkWaitSemaphores real_fn = __atomic_load_n(&g_real_wait_semaphores, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pWaitInfo, timeout);
	if (r == 0)
		sync_barrier_readback_if_needed();
	return r;
}

static int32_t
hook_vkGetSemaphoreCounterValue(void *device, uint64_t semaphore, uint64_t *pValue)
{
	PFN_vkGetSemaphoreCounterValue real_fn =
		__atomic_load_n(&g_real_get_sem_value, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, semaphore, pValue);
	if (r == 0 && pValue != NULL) {
		uint64_t val = *pValue;
		int need_sync = 1;
		pthread_mutex_lock(&g_sem_lock);
		for (size_t i = 0; i < 16; i++) {
			if (g_sem_cache[i].sem == semaphore && g_sem_cache[i].val == val) {
				need_sync = 0;
				break;
			}
		}
		pthread_mutex_unlock(&g_sem_lock);
		if (need_sync) {
			sync_barrier_readback_if_needed();
			pthread_mutex_lock(&g_sem_lock);
			int updated = 0;
			for (size_t i = 0; i < 16; i++) {
				if (g_sem_cache[i].sem == semaphore) {
					if (val > g_sem_cache[i].val)
						g_sem_cache[i].val = val;
					updated = 1;
					break;
				}
			}
			if (!updated) {
				g_sem_cache[g_sem_cache_next].sem = semaphore;
				g_sem_cache[g_sem_cache_next].val = val;
				g_sem_cache_next = (g_sem_cache_next + 1U) & 15U;
			}
			pthread_mutex_unlock(&g_sem_lock);
		}
	}
	return r;
}

static int32_t
hook_vkInvalidateMappedMemoryRanges(void *device, uint32_t memoryRangeCount,
	const void *pMemoryRanges)
{
	PFN_vkInvalidateMappedMemoryRanges real_fn =
		__atomic_load_n(&g_real_invalidate_mapped, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, memoryRangeCount, pMemoryRanges);
	if (r == 0)
		sync_barrier_readback_force();
	return r;
}

static int32_t
hook_vkGetFenceFdKHR(void *device, const void *pGetFdInfo, int *pFd)
{
	PFN_vkGetFenceFdKHR real_fn = __atomic_load_n(&g_real_get_fence_fd, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pGetFdInfo, pFd);
	if (r == 0 && pFd != NULL && *pFd >= 0 && *pFd < 4096)
		__atomic_store_n(&g_sync_fds[*pFd], 1U, __ATOMIC_RELEASE);
	return r;
}

static int32_t
hook_vkGetSemaphoreFdKHR(void *device, const void *pGetFdInfo, int *pFd)
{
	PFN_vkGetSemaphoreFdKHR real_fn = __atomic_load_n(&g_real_get_sem_fd, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pGetFdInfo, pFd);
	if (r == 0 && pFd != NULL && *pFd >= 0 && *pFd < 4096)
		__atomic_store_n(&g_sync_fds[*pFd], 1U, __ATOMIC_RELEASE);
	return r;
}

__attribute__((visibility("default")))
int
poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	PFN_poll real_fn = __atomic_load_n(&g_real_poll, __ATOMIC_ACQUIRE);
	if (real_fn == NULL) {
		real_fn = (PFN_poll)dlsym(RTLD_NEXT, "poll");
		__atomic_store_n(&g_real_poll, real_fn, __ATOMIC_RELEASE);
	}
	if (real_fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	int r = real_fn(fds, nfds, timeout);
	if (r > 0 && fds != NULL) {
		int need_readback = 0;
		for (nfds_t i = 0; i < nfds; i++) {
			int fd = fds[i].fd;
			if (fd >= 0 && fd < 4096 && (fds[i].revents & POLLIN) != 0 &&
			    __atomic_load_n(&g_sync_fds[fd], __ATOMIC_ACQUIRE) != 0U) {
				__atomic_store_n(&g_sync_fds[fd], 0U, __ATOMIC_RELEASE);
				need_readback = 1;
			}
		}
		if (need_readback)
			sync_barrier_readback_if_needed();
	}
	return r;
}

__attribute__((visibility("default")))
int
close(int fd)
{
	if (fd >= 0 && fd < 4096)
		__atomic_store_n(&g_sync_fds[fd], 0U, __ATOMIC_RELEASE);
	PFN_close real_fn = __atomic_load_n(&g_real_close, __ATOMIC_ACQUIRE);
	if (real_fn == NULL) {
		real_fn = (PFN_close)dlsym(RTLD_NEXT, "close");
		__atomic_store_n(&g_real_close, real_fn, __ATOMIC_RELEASE);
	}
	if (real_fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return real_fn(fd);
}

/* -------------------------------------------------------------------------- */
/* VK_EXT_custom_border_color fallback shim (Intel Haswell hasvk / Mesa Zink) */
/* -------------------------------------------------------------------------- */

static int
cbc_shim_disabled(void)
{
	const char *env = getenv("RENKU_VENUS_NO_SHIM_BORDER_COLOR");
	return (env != NULL && env[0] == '1' && env[1] == '\0');
}

static int
cbc_phys_has_native(void *phys)
{
	if (phys == NULL)
		return 1;
	pthread_mutex_lock(&g_cbc_lock);
	for (size_t i = 0; i < HOOK_CBC_SLOTS; i++) {
		if (g_cbc_phys[i].known && g_cbc_phys[i].phys == phys) {
			int native = (int)g_cbc_phys[i].native;
			pthread_mutex_unlock(&g_cbc_lock);
			return native;
		}
	}
	pthread_mutex_unlock(&g_cbc_lock);

	PFN_vkEnumerateDeviceExtensionProperties real_fn =
		__atomic_load_n(&g_real_enum_dev_exts, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return 1;

	uint32_t count = 0;
	int native = 0;
	if (real_fn(phys, NULL, &count, NULL) == HOOK_VK_SUCCESS && count > 0 && count <= 4096U) {
		struct hook_vk_ext_props *props =
			(struct hook_vk_ext_props *)calloc(count, sizeof(*props));
		if (props != NULL) {
			uint32_t got = count;
			int32_t rc = real_fn(phys, NULL, &got, props);
			if (rc == HOOK_VK_SUCCESS || rc == HOOK_VK_INCOMPLETE) {
				for (uint32_t i = 0; i < got; i++) {
					if (strncmp(props[i].extensionName, HOOK_VK_EXT_CBC_NAME,
							sizeof(props[i].extensionName)) == 0) {
						native = 1;
						break;
					}
				}
			}
			free(props);
		}
	}

	pthread_mutex_lock(&g_cbc_lock);
	size_t slot = HOOK_CBC_SLOTS;
	for (size_t i = 0; i < HOOK_CBC_SLOTS; i++) {
		if (g_cbc_phys[i].known && g_cbc_phys[i].phys == phys) {
			slot = i;
			break;
		}
		if (!g_cbc_phys[i].known && slot == HOOK_CBC_SLOTS)
			slot = i;
	}
	if (slot == HOOK_CBC_SLOTS)
		slot = 0;
	g_cbc_phys[slot].phys = phys;
	g_cbc_phys[slot].native = (uint8_t)native;
	g_cbc_phys[slot].known = 1U;
	pthread_mutex_unlock(&g_cbc_lock);
	return native;
}

static void
cbc_dev_set_shimmed(void *dev, uint8_t shimmed)
{
	if (dev == NULL)
		return;
	pthread_mutex_lock(&g_cbc_lock);
	size_t slot = HOOK_CBC_SLOTS;
	for (size_t i = 0; i < HOOK_CBC_SLOTS; i++) {
		if (g_cbc_devs[i].dev == dev) {
			slot = i;
			break;
		}
		if (g_cbc_devs[i].dev == NULL && slot == HOOK_CBC_SLOTS)
			slot = i;
	}
	if (slot == HOOK_CBC_SLOTS)
		slot = 0;
	g_cbc_devs[slot].dev = shimmed ? dev : NULL;
	g_cbc_devs[slot].shimmed = shimmed;
	pthread_mutex_unlock(&g_cbc_lock);
}

static int
cbc_dev_is_shimmed(void *dev)
{
	if (dev == NULL)
		return 0;
	int res = 0;
	pthread_mutex_lock(&g_cbc_lock);
	for (size_t i = 0; i < HOOK_CBC_SLOTS; i++) {
		if (g_cbc_devs[i].dev == dev) {
			res = (int)g_cbc_devs[i].shimmed;
			break;
		}
	}
	pthread_mutex_unlock(&g_cbc_lock);
	return res;
}

static int32_t
hook_vkEnumerateDeviceExtensionProperties(void *phys, const char *pLayerName,
	uint32_t *pPropertyCount, void *pProperties)
{
	PFN_vkEnumerateDeviceExtensionProperties real_fn =
		__atomic_load_n(&g_real_enum_dev_exts, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return -1;
	if (pLayerName != NULL || pPropertyCount == NULL ||
	    cbc_shim_disabled() || cbc_phys_has_native(phys)) {
		return real_fn(phys, pLayerName, pPropertyCount, pProperties);
	}
	if (pProperties == NULL) {
		int32_t r = real_fn(phys, NULL, pPropertyCount, NULL);
		if (r == HOOK_VK_SUCCESS)
			*pPropertyCount += 1U;
		return r;
	}
	uint32_t cap = *pPropertyCount;
	int32_t r = real_fn(phys, NULL, pPropertyCount, pProperties);
	if (r != HOOK_VK_SUCCESS)
		return r;
	if (*pPropertyCount < cap) {
		struct hook_vk_ext_props *out = (struct hook_vk_ext_props *)pProperties;
		struct hook_vk_ext_props *dst = &out[*pPropertyCount];
		memset(dst, 0, sizeof(*dst));
		memcpy(dst->extensionName, HOOK_VK_EXT_CBC_NAME, sizeof(HOOK_VK_EXT_CBC_NAME));
		dst->specVersion = HOOK_VK_EXT_CBC_SPEC_VERSION;
		*pPropertyCount += 1U;
		return HOOK_VK_SUCCESS;
	}
	return HOOK_VK_INCOMPLETE;
}

static void
cbc_patch_features2(void *phys, void *pFeatures)
{
	if (pFeatures == NULL || cbc_shim_disabled() || cbc_phys_has_native(phys))
		return;
	struct hook_vk_base_struct *cur =
		(struct hook_vk_base_struct *)((struct hook_vk_base_struct *)pFeatures)->pNext;
	while (cur != NULL) {
		if (cur->sType == HOOK_VK_STYPE_PHYS_DEV_CUSTOM_BORDER_COLOR_FEATS_EXT) {
			struct hook_vk_cbc_features *f = (struct hook_vk_cbc_features *)cur;
			f->customBorderColors = 1U;
			f->customBorderColorWithoutFormat = 1U;
		}
		cur = (struct hook_vk_base_struct *)cur->pNext;
	}
}

static void
hook_vkGetPhysicalDeviceFeatures2(void *phys, void *pFeatures)
{
	PFN_vkGetPhysicalDeviceFeatures2 real_fn =
		__atomic_load_n(&g_real_get_phys_feats2, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pFeatures);
	cbc_patch_features2(phys, pFeatures);
}

static void
hook_vkGetPhysicalDeviceFeatures2KHR(void *phys, void *pFeatures)
{
	PFN_vkGetPhysicalDeviceFeatures2 real_fn =
		__atomic_load_n(&g_real_get_phys_feats2_khr, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pFeatures);
	cbc_patch_features2(phys, pFeatures);
}

static void
cbc_patch_props2(void *phys, void *pProps)
{
	if (pProps == NULL || cbc_shim_disabled() || cbc_phys_has_native(phys))
		return;
	struct hook_vk_base_struct *cur =
		(struct hook_vk_base_struct *)((struct hook_vk_base_struct *)pProps)->pNext;
	while (cur != NULL) {
		if (cur->sType == HOOK_VK_STYPE_PHYS_DEV_CUSTOM_BORDER_COLOR_PROPS_EXT) {
			struct hook_vk_cbc_props *p = (struct hook_vk_cbc_props *)cur;
			if (p->maxCustomBorderColorSamplers == 0U)
				p->maxCustomBorderColorSamplers = 4096U;
		}
		cur = (struct hook_vk_base_struct *)cur->pNext;
	}
}

struct hook_vk_phys_dev_props2_head {
	uint32_t sType;
	void *pNext;
	uint32_t apiVersion;
	uint32_t driverVersion;
	uint32_t vendorID;
};
_Static_assert(offsetof(struct hook_vk_phys_dev_props2_head, vendorID) == 24,
	"VkPhysicalDeviceProperties2.properties.vendorID offset must be 24");

static void
venus_patch_nvidia_vendor_id_props2(void *pProps)
{
	/*
	 * Mesa >= 26.2 Venus (vn_wsi.c) zeroes out VK_EXT_physical_device_drm
	 * (drmRenderMajor/Minor = 0:0) and VK_EXT_pci_bus_info whenever
	 * props->vendorID == 0x10de (NVIDIA) and app_name != "gamescope".
	 * That breaks Zink's zink_get_display_device() DRM node match on
	 * /dev/dri/renderD128 ("ZINK: failed to choose pdev").
	 * Remap 0x10de -> 0x1af4 (VirtIO) for Venus guests while preserving
	 * deviceName and driverID (NVK).
	 */
	if (pProps == NULL)
		return;
	const char *keep = getenv("RENKU_VENUS_KEEP_NVIDIA_VENDOR_ID");
	if (keep != NULL && keep[0] == '1')
		return;
	struct hook_vk_phys_dev_props2_head *props =
		(struct hook_vk_phys_dev_props2_head *)pProps;
	if (props->sType != 1000059001U) /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2 */
		return;
	if (props->vendorID == 0x10deU)
		props->vendorID = 0x1af4U;
}

static void
hook_vkGetPhysicalDeviceProperties2(void *phys, void *pProps)
{
	PFN_vkGetPhysicalDeviceProperties2 real_fn =
		__atomic_load_n(&g_real_get_phys_props2, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pProps);
	cbc_patch_props2(phys, pProps);
	venus_patch_nvidia_vendor_id_props2(pProps);
}

static void
hook_vkGetPhysicalDeviceProperties2KHR(void *phys, void *pProps)
{
	PFN_vkGetPhysicalDeviceProperties2 real_fn =
		__atomic_load_n(&g_real_get_phys_props2_khr, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pProps);
	cbc_patch_props2(phys, pProps);
	venus_patch_nvidia_vendor_id_props2(pProps);
}

static int32_t
hook_vkCreateDevice(void *phys, const void *pCreateInfo, const void *pAllocator, void **pDevice)
{
	PFN_vkCreateDevice real_fn = __atomic_load_n(&g_real_create_device, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return -1;
	if (pCreateInfo == NULL || cbc_shim_disabled() || cbc_phys_has_native(phys))
		return real_fn(phys, pCreateInfo, pAllocator, pDevice);

	const struct hook_vk_device_create_info *ci =
		(const struct hook_vk_device_create_info *)pCreateInfo;
	int has_ext = 0;
	for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
		if (ci->ppEnabledExtensionNames != NULL &&
		    ci->ppEnabledExtensionNames[i] != NULL &&
		    strcmp(ci->ppEnabledExtensionNames[i], HOOK_VK_EXT_CBC_NAME) == 0) {
			has_ext = 1;
			break;
		}
	}

	struct hook_vk_base_struct *prev_node = NULL;
	struct hook_vk_base_struct *cbc_node = NULL;
	for (struct hook_vk_base_struct *n = (struct hook_vk_base_struct *)(uintptr_t)ci->pNext;
	     n != NULL; prev_node = n, n = (struct hook_vk_base_struct *)n->pNext) {
		if (n->sType == HOOK_VK_STYPE_PHYS_DEV_CUSTOM_BORDER_COLOR_FEATS_EXT) {
			cbc_node = n;
			break;
		}
	}

	if (!has_ext && cbc_node == NULL)
		return real_fn(phys, pCreateInfo, pAllocator, pDevice);

	struct hook_vk_device_create_info ci_copy = *ci;
	const char **filtered_exts = NULL;
	if (has_ext && ci->enabledExtensionCount > 0) {
		filtered_exts = (const char **)calloc(ci->enabledExtensionCount, sizeof(*filtered_exts));
		if (filtered_exts != NULL) {
			uint32_t out_n = 0;
			for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
				if (ci->ppEnabledExtensionNames[i] != NULL &&
				    strcmp(ci->ppEnabledExtensionNames[i], HOOK_VK_EXT_CBC_NAME) == 0)
					continue;
				filtered_exts[out_n++] = ci->ppEnabledExtensionNames[i];
			}
			ci_copy.enabledExtensionCount = out_n;
			ci_copy.ppEnabledExtensionNames = filtered_exts;
		}
	}

	void *saved_next = NULL;
	if (cbc_node != NULL) {
		if (prev_node == NULL) {
			ci_copy.pNext = cbc_node->pNext;
		} else {
			saved_next = prev_node->pNext;
			prev_node->pNext = cbc_node->pNext;
		}
	}

	int32_t r = real_fn(phys, &ci_copy, pAllocator, pDevice);

	if (cbc_node != NULL && prev_node != NULL)
		prev_node->pNext = saved_next;
	free(filtered_exts);

	if (r == HOOK_VK_SUCCESS && pDevice != NULL && *pDevice != NULL)
		cbc_dev_set_shimmed(*pDevice, 1U);
	return r;
}

static void
hook_vkDestroyDevice(void *device, const void *pAllocator)
{
	PFN_vkDestroyDevice real_fn = __atomic_load_n(&g_real_destroy_device, __ATOMIC_ACQUIRE);
	cbc_dev_set_shimmed(device, 0U);
	if (real_fn != NULL)
		real_fn(device, pAllocator);
}

static uint32_t
cbc_lower_border_color(uint32_t border_color, const struct hook_vk_sampler_cbc_info *cbc)
{
	if (border_color == HOOK_VK_BORDER_COLOR_FLOAT_CUSTOM_EXT) {
		if (cbc == NULL)
			return HOOK_VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
		if (cbc->customBorderColor.float32[3] < 0.5f)
			return HOOK_VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
		if (cbc->customBorderColor.float32[0] >= 0.5f ||
		    cbc->customBorderColor.float32[1] >= 0.5f ||
		    cbc->customBorderColor.float32[2] >= 0.5f)
			return HOOK_VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE;
		return HOOK_VK_BORDER_COLOR_FLOAT_OPAQUE_BLACK;
	}
	if (cbc == NULL)
		return HOOK_VK_BORDER_COLOR_INT_TRANSPARENT_BLACK;
	if (cbc->customBorderColor.uint32[3] == 0U)
		return HOOK_VK_BORDER_COLOR_INT_TRANSPARENT_BLACK;
	if (cbc->customBorderColor.uint32[0] != 0U ||
	    cbc->customBorderColor.uint32[1] != 0U ||
	    cbc->customBorderColor.uint32[2] != 0U)
		return HOOK_VK_BORDER_COLOR_INT_OPAQUE_WHITE;
	return HOOK_VK_BORDER_COLOR_INT_OPAQUE_BLACK;
}

static int32_t
hook_vkCreateSampler(void *device, const void *pCreateInfo, const void *pAllocator,
	uint64_t *pSampler)
{
	PFN_vkCreateSampler real_fn = __atomic_load_n(&g_real_create_sampler, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return -1;
	if (pCreateInfo == NULL || !cbc_dev_is_shimmed(device))
		return real_fn(device, pCreateInfo, pAllocator, pSampler);

	const struct hook_vk_sampler_create_info *sci =
		(const struct hook_vk_sampler_create_info *)pCreateInfo;
	if (sci->borderColor != HOOK_VK_BORDER_COLOR_FLOAT_CUSTOM_EXT &&
	    sci->borderColor != HOOK_VK_BORDER_COLOR_INT_CUSTOM_EXT) {
		return real_fn(device, pCreateInfo, pAllocator, pSampler);
	}

	struct hook_vk_sampler_create_info sci_copy = *sci;
	struct hook_vk_base_struct *prev_node = NULL;
	struct hook_vk_base_struct *cbc_node = NULL;
	for (struct hook_vk_base_struct *n = (struct hook_vk_base_struct *)(uintptr_t)sci->pNext;
	     n != NULL; prev_node = n, n = (struct hook_vk_base_struct *)n->pNext) {
		if (n->sType == HOOK_VK_STYPE_SAMPLER_CUSTOM_BORDER_COLOR_EXT) {
			cbc_node = n;
			break;
		}
	}

	sci_copy.borderColor = cbc_lower_border_color(sci->borderColor,
		(const struct hook_vk_sampler_cbc_info *)cbc_node);

	void *saved_next = NULL;
	if (cbc_node != NULL) {
		if (prev_node == NULL) {
			sci_copy.pNext = cbc_node->pNext;
		} else {
			saved_next = prev_node->pNext;
			prev_node->pNext = cbc_node->pNext;
		}
	}

	int32_t r = real_fn(device, &sci_copy, pAllocator, pSampler);

	if (cbc_node != NULL && prev_node != NULL)
		prev_node->pNext = saved_next;
	return r;
}

static PFN_vkVoidFunction
wrap_device_proc(const char *pName, PFN_vkVoidFunction fn)
{
	if (fn == NULL || pName == NULL)
		return fn;
	if (strcmp(pName, "vkQueueSubmit") == 0) {
		__atomic_store_n(&g_real_queue_submit, (PFN_vkQueueSubmit)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkQueueSubmit;
	}
	if (strcmp(pName, "vkQueueSubmit2") == 0 || strcmp(pName, "vkQueueSubmit2KHR") == 0) {
		__atomic_store_n(&g_real_queue_submit2, (PFN_vkQueueSubmit2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkQueueSubmit2;
	}
	if (strcmp(pName, "vkWaitForFences") == 0) {
		__atomic_store_n(&g_real_wait_fences, (PFN_vkWaitForFences)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkWaitForFences;
	}
	if (strcmp(pName, "vkGetFenceStatus") == 0) {
		__atomic_store_n(&g_real_get_fence_status, (PFN_vkGetFenceStatus)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetFenceStatus;
	}
	if (strcmp(pName, "vkQueueWaitIdle") == 0) {
		__atomic_store_n(&g_real_queue_wait_idle, (PFN_vkQueueWaitIdle)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkQueueWaitIdle;
	}
	if (strcmp(pName, "vkDeviceWaitIdle") == 0) {
		__atomic_store_n(&g_real_device_wait_idle, (PFN_vkDeviceWaitIdle)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkDeviceWaitIdle;
	}
	if (strcmp(pName, "vkWaitSemaphores") == 0 || strcmp(pName, "vkWaitSemaphoresKHR") == 0) {
		__atomic_store_n(&g_real_wait_semaphores, (PFN_vkWaitSemaphores)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkWaitSemaphores;
	}
	if (strcmp(pName, "vkGetSemaphoreCounterValue") == 0 ||
	    strcmp(pName, "vkGetSemaphoreCounterValueKHR") == 0) {
		__atomic_store_n(&g_real_get_sem_value, (PFN_vkGetSemaphoreCounterValue)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetSemaphoreCounterValue;
	}
	if (strcmp(pName, "vkInvalidateMappedMemoryRanges") == 0) {
		__atomic_store_n(&g_real_invalidate_mapped, (PFN_vkInvalidateMappedMemoryRanges)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkInvalidateMappedMemoryRanges;
	}
	if (strcmp(pName, "vkGetFenceFdKHR") == 0) {
		__atomic_store_n(&g_real_get_fence_fd, (PFN_vkGetFenceFdKHR)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetFenceFdKHR;
	}
	if (strcmp(pName, "vkGetSemaphoreFdKHR") == 0) {
		__atomic_store_n(&g_real_get_sem_fd, (PFN_vkGetSemaphoreFdKHR)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetSemaphoreFdKHR;
	}
	if (strcmp(pName, "vkCmdCopyImageToBuffer") == 0) {
		__atomic_store_n(&g_real_cmd_copy_img_to_buf, (PFN_vkCmdCopyImageToBuffer)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyImageToBuffer;
	}
	if (strcmp(pName, "vkCmdCopyImageToBuffer2") == 0 ||
	    strcmp(pName, "vkCmdCopyImageToBuffer2KHR") == 0) {
		__atomic_store_n(&g_real_cmd_copy_img_to_buf2, (PFN_vkCmdCopyImageToBuffer2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyImageToBuffer2;
	}
	if (strcmp(pName, "vkAllocateMemory") == 0) {
		__atomic_store_n(&g_real_alloc_mem, (PFN_vkAllocateMemory)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkAllocateMemory;
	}
	if (strcmp(pName, "vkFreeMemory") == 0) {
		__atomic_store_n(&g_real_free_mem, (PFN_vkFreeMemory)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkFreeMemory;
	}
	if (strcmp(pName, "vkMapMemory") == 0) {
		__atomic_store_n(&g_real_map_mem, (PFN_vkMapMemory)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkMapMemory;
	}
	if (strcmp(pName, "vkMapMemory2") == 0 || strcmp(pName, "vkMapMemory2KHR") == 0) {
		__atomic_store_n(&g_real_map_mem2, (PFN_vkMapMemory2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkMapMemory2;
	}
	if (strcmp(pName, "vkBindBufferMemory") == 0) {
		__atomic_store_n(&g_real_bind_buf_mem, (PFN_vkBindBufferMemory)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkBindBufferMemory;
	}
	if (strcmp(pName, "vkBindBufferMemory2") == 0 ||
	    strcmp(pName, "vkBindBufferMemory2KHR") == 0) {
		__atomic_store_n(&g_real_bind_buf_mem2, (PFN_vkBindBufferMemory2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkBindBufferMemory2;
	}
	if (strcmp(pName, "vkDestroyBuffer") == 0) {
		__atomic_store_n(&g_real_destroy_buf, (PFN_vkDestroyBuffer)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkDestroyBuffer;
	}
	if (strcmp(pName, "vkCmdBeginRenderPass") == 0) {
		__atomic_store_n(&g_real_cmd_begin_rp, (PFN_vkCmdBeginRenderPass)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdBeginRenderPass;
	}
	if (strcmp(pName, "vkCmdBeginRenderPass2") == 0 ||
	    strcmp(pName, "vkCmdBeginRenderPass2KHR") == 0) {
		__atomic_store_n(&g_real_cmd_begin_rp2, (PFN_vkCmdBeginRenderPass2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdBeginRenderPass2;
	}
	if (strcmp(pName, "vkCmdBeginRendering") == 0 ||
	    strcmp(pName, "vkCmdBeginRenderingKHR") == 0) {
		__atomic_store_n(&g_real_cmd_begin_rendering, (PFN_vkCmdBeginRendering)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdBeginRendering;
	}
	if (strcmp(pName, "vkCmdCopyBuffer") == 0) {
		__atomic_store_n(&g_real_cmd_copy_buf, (PFN_vkCmdCopyBuffer)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyBuffer;
	}
	if (strcmp(pName, "vkCmdCopyBuffer2") == 0 ||
	    strcmp(pName, "vkCmdCopyBuffer2KHR") == 0) {
		__atomic_store_n(&g_real_cmd_copy_buf2, (PFN_vkCmdCopyBuffer2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyBuffer2;
	}
	if (strcmp(pName, "vkCmdCopyBufferToImage") == 0) {
		__atomic_store_n(&g_real_cmd_copy_buf_to_img, (PFN_vkCmdCopyBufferToImage)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyBufferToImage;
	}
	if (strcmp(pName, "vkCmdCopyBufferToImage2") == 0 ||
	    strcmp(pName, "vkCmdCopyBufferToImage2KHR") == 0) {
		__atomic_store_n(&g_real_cmd_copy_buf_to_img2, (PFN_vkCmdCopyBufferToImage2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyBufferToImage2;
	}
	if (strcmp(pName, "vkCmdFillBuffer") == 0) {
		__atomic_store_n(&g_real_cmd_fill_buf, (PFN_vkCmdFillBuffer)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdFillBuffer;
	}
	if (strcmp(pName, "vkCmdUpdateBuffer") == 0) {
		__atomic_store_n(&g_real_cmd_update_buf, (PFN_vkCmdUpdateBuffer)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdUpdateBuffer;
	}
	if (strcmp(pName, "vkCmdCopyQueryPoolResults") == 0) {
		__atomic_store_n(&g_real_cmd_copy_query, (PFN_vkCmdCopyQueryPoolResults)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdCopyQueryPoolResults;
	}
	if (strcmp(pName, "vkCmdDispatch") == 0) {
		__atomic_store_n(&g_real_cmd_dispatch, (PFN_vkCmdDispatch)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdDispatch;
	}
	if (strcmp(pName, "vkCmdDispatchIndirect") == 0) {
		__atomic_store_n(&g_real_cmd_dispatch_ind, (PFN_vkCmdDispatchIndirect)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdDispatchIndirect;
	}
	if (strcmp(pName, "vkCmdDispatchBase") == 0 ||
	    strcmp(pName, "vkCmdDispatchBaseKHR") == 0) {
		__atomic_store_n(&g_real_cmd_dispatch_base, (PFN_vkCmdDispatchBase)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdDispatchBase;
	}
	if (strcmp(pName, "vkCmdBeginTransformFeedbackEXT") == 0) {
		__atomic_store_n(&g_real_cmd_begin_xfb,
			(PFN_vkCmdBeginTransformFeedbackEXT)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCmdBeginTransformFeedbackEXT;
	}
	if (strcmp(pName, "vkDestroyDevice") == 0) {
		__atomic_store_n(&g_real_destroy_device, (PFN_vkDestroyDevice)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkDestroyDevice;
	}
	if (strcmp(pName, "vkCreateSampler") == 0) {
		__atomic_store_n(&g_real_create_sampler, (PFN_vkCreateSampler)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCreateSampler;
	}
	return fn;
}

static PFN_vkVoidFunction
hook_vkGetDeviceProcAddr(void *device, const char *pName)
{
	PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&g_real_gdpa, __ATOMIC_ACQUIRE);
	if (real_gdpa == NULL)
		return NULL;
	PFN_vkVoidFunction fn = real_gdpa(device, pName);
	return wrap_device_proc(pName, fn);
}

struct hook_vk_mem_props2 {
	uint32_t sType;
	uint32_t _pad0;
	void *pNext;
	struct venus_vk_mem_props memoryProperties;
};

_Static_assert(offsetof(struct hook_vk_mem_props2, memoryProperties) == 16,
	"hook_vk_mem_props2 must match VkPhysicalDeviceMemoryProperties2");

static int
hook_mask_bar1_enabled(void)
{
	static int cached = -1;
	int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
	if (v < 0) {
		const char *e = getenv("RENKU_VENUS_MASK_BAR1");
		v = (e != NULL && e[0] == '1') ? 1 : 0;
		__atomic_store_n(&cached, v, __ATOMIC_RELEASE);
	}
	return v;
}

static void
hook_vkGetPhysicalDeviceMemoryProperties(void *phys, void *pMemoryProperties)
{
	PFN_vkGetPhysicalDeviceMemoryProperties real_fn =
		__atomic_load_n(&g_real_get_phys_mem_props, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pMemoryProperties);
	if (pMemoryProperties != NULL) {
		struct venus_vk_mem_props *mp =
			(struct venus_vk_mem_props *)pMemoryProperties;
		if (hook_mask_bar1_enabled())
			(void)venus_vk_mask_dgpu_bar1_host_visible(mp);
		record_mem_props_host_visible(mp);
	}
}

static void
hook_vkGetPhysicalDeviceMemoryProperties2(void *phys, void *pMemoryProperties)
{
	PFN_vkGetPhysicalDeviceMemoryProperties2 real_fn =
		__atomic_load_n(&g_real_get_phys_mem_props2, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pMemoryProperties);
	if (pMemoryProperties != NULL) {
		struct hook_vk_mem_props2 *mp2 =
			(struct hook_vk_mem_props2 *)pMemoryProperties;
		if (hook_mask_bar1_enabled())
			(void)venus_vk_mask_dgpu_bar1_host_visible(&mp2->memoryProperties);
		record_mem_props_host_visible(&mp2->memoryProperties);
	}
}

static void
hook_vkGetPhysicalDeviceMemoryProperties2KHR(void *phys, void *pMemoryProperties)
{
	PFN_vkGetPhysicalDeviceMemoryProperties2 real_fn =
		__atomic_load_n(&g_real_get_phys_mem_props2_khr, __ATOMIC_ACQUIRE);
	if (real_fn == NULL)
		return;
	real_fn(phys, pMemoryProperties);
	if (pMemoryProperties != NULL) {
		struct hook_vk_mem_props2 *mp2 =
			(struct hook_vk_mem_props2 *)pMemoryProperties;
		if (hook_mask_bar1_enabled())
			(void)venus_vk_mask_dgpu_bar1_host_visible(&mp2->memoryProperties);
		record_mem_props_host_visible(&mp2->memoryProperties);
	}
}

__attribute__((visibility("default")))
PFN_vkVoidFunction
vkGetInstanceProcAddr(void *instance, const char *pName)
{
	PFN_vkGetInstanceProcAddr real_gipa = __atomic_load_n(&g_real_gipa, __ATOMIC_ACQUIRE);
	if (real_gipa == NULL) {
		real_gipa = (PFN_vkGetInstanceProcAddr)dlsym(RTLD_NEXT, "vkGetInstanceProcAddr");
		__atomic_store_n(&g_real_gipa, real_gipa, __ATOMIC_RELEASE);
	}
	if (real_gipa == NULL)
		return NULL;
	PFN_vkVoidFunction fn = real_gipa(instance, pName);
	if (fn == NULL || pName == NULL)
		return fn;
	if (strcmp(pName, "vkGetDeviceProcAddr") == 0) {
		__atomic_store_n(&g_real_gdpa, (PFN_vkGetDeviceProcAddr)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetDeviceProcAddr;
	}
	if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) {
		__atomic_store_n(&g_real_enum_dev_exts,
			(PFN_vkEnumerateDeviceExtensionProperties)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkEnumerateDeviceExtensionProperties;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0) {
		__atomic_store_n(&g_real_get_phys_feats2,
			(PFN_vkGetPhysicalDeviceFeatures2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceFeatures2;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0) {
		__atomic_store_n(&g_real_get_phys_feats2_khr,
			(PFN_vkGetPhysicalDeviceFeatures2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceFeatures2KHR;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0) {
		__atomic_store_n(&g_real_get_phys_props2,
			(PFN_vkGetPhysicalDeviceProperties2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceProperties2;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
		__atomic_store_n(&g_real_get_phys_props2_khr,
			(PFN_vkGetPhysicalDeviceProperties2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceProperties2KHR;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties") == 0) {
		__atomic_store_n(&g_real_get_phys_mem_props,
			(PFN_vkGetPhysicalDeviceMemoryProperties)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceMemoryProperties;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2") == 0) {
		__atomic_store_n(&g_real_get_phys_mem_props2,
			(PFN_vkGetPhysicalDeviceMemoryProperties2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceMemoryProperties2;
	}
	if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2KHR") == 0) {
		__atomic_store_n(&g_real_get_phys_mem_props2_khr,
			(PFN_vkGetPhysicalDeviceMemoryProperties2)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkGetPhysicalDeviceMemoryProperties2KHR;
	}
	if (strcmp(pName, "vkCreateDevice") == 0) {
		__atomic_store_n(&g_real_create_device,
			(PFN_vkCreateDevice)fn, __ATOMIC_RELEASE);
		return (PFN_vkVoidFunction)hook_vkCreateDevice;
	}
	return wrap_device_proc(pName, fn);
}
