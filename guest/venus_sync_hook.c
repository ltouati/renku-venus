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
typedef int (*PFN_poll)(struct pollfd *fds, nfds_t nfds, int timeout);
typedef int (*PFN_close)(int fd);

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
static uint32_t g_pending_readback = 0;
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
sync_barrier(char op)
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
			w = send(g_sync_fd, &op, 1, MSG_NOSIGNAL);
		} while (w < 0 && errno == EINTR);
		if (w == 1) {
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

static int32_t
hook_vkQueueSubmit(void *queue, uint32_t submitCount, const void *pSubmits, uint64_t fence)
{
	PFN_vkQueueSubmit real_fn = __atomic_load_n(&g_real_queue_submit, __ATOMIC_ACQUIRE);
	PFN_vkQueueWaitIdle real_wait = __atomic_load_n(&g_real_queue_wait_idle, __ATOMIC_ACQUIRE);
	uint32_t need_r = (submitCount > 0)
		? __atomic_exchange_n(&g_pending_readback, 0U, __ATOMIC_ACQ_REL) : 0U;
	sync_barrier('U');
	int32_t r = real_fn(queue, submitCount, pSubmits, fence);
	if (r == 0 && need_r != 0U && real_wait != NULL) {
		(void)real_wait(queue);
		sync_barrier('R');
	}
	return r;
}

static int32_t
hook_vkQueueSubmit2(void *queue, uint32_t submitCount, const void *pSubmits, uint64_t fence)
{
	PFN_vkQueueSubmit2 real_fn = __atomic_load_n(&g_real_queue_submit2, __ATOMIC_ACQUIRE);
	PFN_vkQueueWaitIdle real_wait = __atomic_load_n(&g_real_queue_wait_idle, __ATOMIC_ACQUIRE);
	uint32_t need_r = (submitCount > 0)
		? __atomic_exchange_n(&g_pending_readback, 0U, __ATOMIC_ACQ_REL) : 0U;
	sync_barrier('U');
	int32_t r = real_fn(queue, submitCount, pSubmits, fence);
	if (r == 0 && need_r != 0U && real_wait != NULL) {
		(void)real_wait(queue);
		sync_barrier('R');
	}
	return r;
}

static void
hook_vkCmdCopyImageToBuffer(void *cmdBuf, uint64_t srcImage, uint32_t srcLayout,
	uint64_t dstBuffer, uint32_t regionCount, const void *pRegions)
{
	PFN_vkCmdCopyImageToBuffer real_fn =
		__atomic_load_n(&g_real_cmd_copy_img_to_buf, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_readback, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, srcImage, srcLayout, dstBuffer, regionCount, pRegions);
}

static void
hook_vkCmdCopyImageToBuffer2(void *cmdBuf, const void *pCopyInfo)
{
	PFN_vkCmdCopyImageToBuffer2 real_fn =
		__atomic_load_n(&g_real_cmd_copy_img_to_buf2, __ATOMIC_ACQUIRE);
	__atomic_store_n(&g_pending_readback, 1U, __ATOMIC_RELEASE);
	real_fn(cmdBuf, pCopyInfo);
}

static int32_t
hook_vkWaitForFences(void *device, uint32_t fenceCount, const uint64_t *pFences,
	uint32_t waitAll, uint64_t timeout)
{
	PFN_vkWaitForFences real_fn = __atomic_load_n(&g_real_wait_fences, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, fenceCount, pFences, waitAll, timeout);
	if (r == 0)
		sync_barrier('R');
	return r;
}

static int32_t
hook_vkGetFenceStatus(void *device, uint64_t fence)
{
	PFN_vkGetFenceStatus real_fn = __atomic_load_n(&g_real_get_fence_status, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, fence);
	if (r == 0)
		sync_barrier('R');
	return r;
}

static int32_t
hook_vkQueueWaitIdle(void *queue)
{
	PFN_vkQueueWaitIdle real_fn = __atomic_load_n(&g_real_queue_wait_idle, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(queue);
	if (r == 0)
		sync_barrier('R');
	return r;
}

static int32_t
hook_vkDeviceWaitIdle(void *device)
{
	PFN_vkDeviceWaitIdle real_fn = __atomic_load_n(&g_real_device_wait_idle, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device);
	if (r == 0)
		sync_barrier('R');
	return r;
}

static int32_t
hook_vkWaitSemaphores(void *device, const void *pWaitInfo, uint64_t timeout)
{
	PFN_vkWaitSemaphores real_fn = __atomic_load_n(&g_real_wait_semaphores, __ATOMIC_ACQUIRE);
	int32_t r = real_fn(device, pWaitInfo, timeout);
	if (r == 0)
		sync_barrier('R');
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
			sync_barrier('R');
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
		sync_barrier('R');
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
			sync_barrier('R');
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
	return wrap_device_proc(pName, fn);
}
