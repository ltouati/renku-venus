/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * TDD test for readback ('R') barrier gating in guest/venus_sync_hook.c.
 * Verifies that pure render-pass and unmapped DEVICE_LOCAL upload submits do
 * not trigger redundant 'R' scans on fence/semaphore waits, while GPU writes
 * to mapped (or subsequently mapped) host-visible buffers, compute dispatches,
 * query readbacks, and explicit invalidation/wait-idle calls always sync.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef void (*PFN_vkVoidFunction)(void);

#define VK_SUCCESS 0

struct mock_vk_mem_type {
	uint32_t propertyFlags;
	uint32_t heapIndex;
};

struct mock_vk_mem_heap {
	uint64_t size;
	uint32_t flags;
};

struct mock_vk_mem_props {
	uint32_t memoryTypeCount;
	struct mock_vk_mem_type memoryTypes[32];
	uint32_t memoryHeapCount;
	struct mock_vk_mem_heap memoryHeaps[16];
};

struct mock_vk_mem_alloc_info {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t allocationSize;
	uint32_t memoryTypeIndex;
	uint32_t _pad1;
};

struct mock_vk_submit_info {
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

struct mock_vk_copy_buf_info2 {
	uint32_t sType;
	uint32_t _pad0;
	const void *pNext;
	uint64_t srcBuffer;
	uint64_t dstBuffer;
	uint32_t regionCount;
	uint32_t _pad1;
	const void *pRegions;
};

#ifdef MOCK_ICD_ONLY

static uint64_t g_next_mem = 0x100ULL;

static void
mock_vkGetPhysicalDeviceMemoryProperties(void *phys, struct mock_vk_mem_props *pProps)
{
	(void)phys;
	memset(pProps, 0, sizeof(*pProps));
	pProps->memoryTypeCount = 2;
	/* Type 0: UMA DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT */
	pProps->memoryTypes[0].propertyFlags = 0x1U | 0x2U | 0x4U;
	pProps->memoryTypes[0].heapIndex = 0;
	/* Type 1: Pure DEVICE_LOCAL */
	pProps->memoryTypes[1].propertyFlags = 0x1U;
	pProps->memoryTypes[1].heapIndex = 0;
	pProps->memoryHeapCount = 1;
	pProps->memoryHeaps[0].size = 1024ULL * 1024ULL * 1024ULL;
	pProps->memoryHeaps[0].flags = 0x1U;
}

static int32_t
mock_vkAllocateMemory(void *dev, const struct mock_vk_mem_alloc_info *ai,
	const void *alloc, uint64_t *pMem)
{
	(void)dev;
	(void)ai;
	(void)alloc;
	*pMem = __atomic_fetch_add(&g_next_mem, 1ULL, __ATOMIC_RELAXED);
	return VK_SUCCESS;
}

static void
mock_vkFreeMemory(void *dev, uint64_t mem, const void *alloc)
{
	(void)dev;
	(void)mem;
	(void)alloc;
}

static int32_t
mock_vkMapMemory(void *dev, uint64_t mem, uint64_t off, uint64_t sz, uint32_t flags, void **ppData)
{
	(void)dev;
	(void)mem;
	(void)off;
	(void)sz;
	(void)flags;
	if (ppData != NULL)
		*ppData = (void *)(uintptr_t)0xdeadbeefULL;
	return VK_SUCCESS;
}

static int32_t
mock_vkBindBufferMemory(void *dev, uint64_t buf, uint64_t mem, uint64_t off)
{
	(void)dev;
	(void)buf;
	(void)mem;
	(void)off;
	return VK_SUCCESS;
}

static void
mock_vkDestroyBuffer(void *dev, uint64_t buf, const void *alloc)
{
	(void)dev;
	(void)buf;
	(void)alloc;
}

static void
mock_vkCmdBeginRenderPass(void *cmd, const void *info, uint32_t contents)
{
	(void)cmd;
	(void)info;
	(void)contents;
}

static void
mock_vkCmdCopyBuffer(void *cmd, uint64_t src, uint64_t dst, uint32_t cnt, const void *regions)
{
	(void)cmd;
	(void)src;
	(void)dst;
	(void)cnt;
	(void)regions;
}

static void
mock_vkCmdCopyBuffer2(void *cmd, const void *info)
{
	(void)cmd;
	(void)info;
}

static void
mock_vkCmdCopyImageToBuffer(void *cmd, uint64_t src, uint32_t layout, uint64_t dst,
	uint32_t cnt, const void *regions)
{
	(void)cmd;
	(void)src;
	(void)layout;
	(void)dst;
	(void)cnt;
	(void)regions;
}

static void
mock_vkCmdFillBuffer(void *cmd, uint64_t dst, uint64_t off, uint64_t sz, uint32_t data)
{
	(void)cmd;
	(void)dst;
	(void)off;
	(void)sz;
	(void)data;
}

static void
mock_vkCmdCopyQueryPoolResults(void *cmd, uint64_t pool, uint32_t first, uint32_t count,
	uint64_t dst, uint64_t off, uint64_t stride, uint32_t flags)
{
	(void)cmd;
	(void)pool;
	(void)first;
	(void)count;
	(void)dst;
	(void)off;
	(void)stride;
	(void)flags;
}

static void
mock_vkCmdDispatch(void *cmd, uint32_t x, uint32_t y, uint32_t z)
{
	(void)cmd;
	(void)x;
	(void)y;
	(void)z;
}

static int32_t
mock_vkQueueSubmit(void *q, uint32_t cnt, const void *subs, uint64_t fence)
{
	(void)q;
	(void)cnt;
	(void)subs;
	(void)fence;
	return VK_SUCCESS;
}

static int32_t
mock_vkWaitForFences(void *dev, uint32_t cnt, const uint64_t *fences, uint32_t all, uint64_t to)
{
	(void)dev;
	(void)cnt;
	(void)fences;
	(void)all;
	(void)to;
	return VK_SUCCESS;
}

static int32_t
mock_vkGetFenceStatus(void *dev, uint64_t fence)
{
	(void)dev;
	(void)fence;
	return VK_SUCCESS;
}

static int32_t
mock_vkWaitSemaphores(void *dev, const void *info, uint64_t to)
{
	(void)dev;
	(void)info;
	(void)to;
	return VK_SUCCESS;
}

static int32_t
mock_vkGetSemaphoreCounterValue(void *dev, uint64_t sem, uint64_t *val)
{
	static uint64_t counter = 0;
	(void)dev;
	(void)sem;
	*val = ++counter;
	return VK_SUCCESS;
}

static int32_t
mock_vkQueueWaitIdle(void *q)
{
	(void)q;
	return VK_SUCCESS;
}

static int32_t
mock_vkDeviceWaitIdle(void *dev)
{
	(void)dev;
	return VK_SUCCESS;
}

static int32_t
mock_vkInvalidateMappedMemoryRanges(void *dev, uint32_t cnt, const void *ranges)
{
	(void)dev;
	(void)cnt;
	(void)ranges;
	return VK_SUCCESS;
}

static PFN_vkVoidFunction
mock_vkGetDeviceProcAddr(void *dev, const char *name)
{
	(void)dev;
	if (strcmp(name, "vkAllocateMemory") == 0)
		return (PFN_vkVoidFunction)mock_vkAllocateMemory;
	if (strcmp(name, "vkFreeMemory") == 0)
		return (PFN_vkVoidFunction)mock_vkFreeMemory;
	if (strcmp(name, "vkMapMemory") == 0)
		return (PFN_vkVoidFunction)mock_vkMapMemory;
	if (strcmp(name, "vkBindBufferMemory") == 0)
		return (PFN_vkVoidFunction)mock_vkBindBufferMemory;
	if (strcmp(name, "vkDestroyBuffer") == 0)
		return (PFN_vkVoidFunction)mock_vkDestroyBuffer;
	if (strcmp(name, "vkCmdBeginRenderPass") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdBeginRenderPass;
	if (strcmp(name, "vkCmdCopyBuffer") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdCopyBuffer;
	if (strcmp(name, "vkCmdCopyBuffer2") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdCopyBuffer2;
	if (strcmp(name, "vkCmdCopyImageToBuffer") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdCopyImageToBuffer;
	if (strcmp(name, "vkCmdFillBuffer") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdFillBuffer;
	if (strcmp(name, "vkCmdCopyQueryPoolResults") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdCopyQueryPoolResults;
	if (strcmp(name, "vkCmdDispatch") == 0)
		return (PFN_vkVoidFunction)mock_vkCmdDispatch;
	if (strcmp(name, "vkQueueSubmit") == 0)
		return (PFN_vkVoidFunction)mock_vkQueueSubmit;
	if (strcmp(name, "vkWaitForFences") == 0)
		return (PFN_vkVoidFunction)mock_vkWaitForFences;
	if (strcmp(name, "vkGetFenceStatus") == 0)
		return (PFN_vkVoidFunction)mock_vkGetFenceStatus;
	if (strcmp(name, "vkWaitSemaphores") == 0)
		return (PFN_vkVoidFunction)mock_vkWaitSemaphores;
	if (strcmp(name, "vkGetSemaphoreCounterValue") == 0)
		return (PFN_vkVoidFunction)mock_vkGetSemaphoreCounterValue;
	if (strcmp(name, "vkQueueWaitIdle") == 0)
		return (PFN_vkVoidFunction)mock_vkQueueWaitIdle;
	if (strcmp(name, "vkDeviceWaitIdle") == 0)
		return (PFN_vkVoidFunction)mock_vkDeviceWaitIdle;
	if (strcmp(name, "vkInvalidateMappedMemoryRanges") == 0)
		return (PFN_vkVoidFunction)mock_vkInvalidateMappedMemoryRanges;
	return NULL;
}

PFN_vkVoidFunction
vkGetInstanceProcAddr(void *inst, const char *name)
{
	(void)inst;
	if (strcmp(name, "vkGetDeviceProcAddr") == 0)
		return (PFN_vkVoidFunction)mock_vkGetDeviceProcAddr;
	if (strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
		return (PFN_vkVoidFunction)mock_vkGetPhysicalDeviceMemoryProperties;
	return mock_vkGetDeviceProcAddr(NULL, name);
}

#else

extern PFN_vkVoidFunction vkGetInstanceProcAddr(void *inst, const char *name);

static int g_failures = 0;
#define CHECK(cond, msg, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

struct sync_server {
	int listen_fd;
	int stop;
	uint32_t u_count;
	uint32_t r_count;
	uint32_t r_hint_count;
};

static void *
sync_server_thread(void *arg)
{
	struct sync_server *srv = (struct sync_server *)arg;
	while (!__atomic_load_n(&srv->stop, __ATOMIC_ACQUIRE)) {
		struct pollfd lpfd = { .fd = srv->listen_fd, .events = POLLIN };
		if (poll(&lpfd, 1, 50) <= 0)
			continue;
		int cfd = accept(srv->listen_fd, NULL, NULL);
		if (cfd < 0)
			break;
		while (!__atomic_load_n(&srv->stop, __ATOMIC_ACQUIRE)) {
			struct pollfd cpfd = { .fd = cfd, .events = POLLIN };
			if (poll(&cpfd, 1, 50) <= 0)
				continue;
			uint8_t op = 0;
			ssize_t n = recv(cfd, &op, 1, 0);
			if (n != 1)
				break;
			if (op == 'U') {
				__atomic_fetch_add(&srv->u_count, 1U, __ATOMIC_RELAXED);
			} else if (op == 'R') {
				__atomic_fetch_add(&srv->r_count, 1U, __ATOMIC_RELAXED);
			} else if (op == 'r') {
				uint8_t extra[8];
				size_t got = 0;
				while (got < sizeof(extra)) {
					ssize_t m = recv(cfd, extra + got, sizeof(extra) - got, 0);
					if (m <= 0)
						break;
					got += (size_t)m;
				}
				__atomic_fetch_add(&srv->r_hint_count, 1U, __ATOMIC_RELAXED);
			}
			char ack = 'A';
			if (send(cfd, &ack, 1, MSG_NOSIGNAL) != 1)
				break;
		}
		close(cfd);
	}
	return NULL;
}

static void
reset_counts(struct sync_server *srv)
{
	__atomic_store_n(&srv->u_count, 0U, __ATOMIC_SEQ_CST);
	__atomic_store_n(&srv->r_count, 0U, __ATOMIC_SEQ_CST);
	__atomic_store_n(&srv->r_hint_count, 0U, __ATOMIC_SEQ_CST);
}

int
main(void)
{
	char sock_name[64];
	snprintf(sock_name, sizeof(sock_name), "renku_venus_sync_test_%ld", (long)getpid());
	setenv("RENKU_VENUS_SYNC_SOCK", sock_name, 1);

	struct sync_server srv;
	memset(&srv, 0, sizeof(srv));
	srv.listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(srv.listen_fd >= 0, "socket");
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	addr.sun_path[0] = '\0';
	memcpy(addr.sun_path + 1, sock_name, strlen(sock_name));
	socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + strlen(sock_name));
	CHECK(bind(srv.listen_fd, (const struct sockaddr *)&addr, alen) == 0, "bind");
	CHECK(listen(srv.listen_fd, 4) == 0, "listen");

	pthread_t tid;
	CHECK(pthread_create(&tid, NULL, sync_server_thread, &srv) == 0, "pthread_create");

	typedef PFN_vkVoidFunction (*PFN_gipa)(void *, const char *);
	typedef PFN_vkVoidFunction (*PFN_gdpa)(void *, const char *);
	PFN_gipa gipa = (PFN_gipa)dlsym(RTLD_DEFAULT, "vkGetInstanceProcAddr");
	CHECK(gipa != NULL, "dlsym(vkGetInstanceProcAddr)");
	if (gipa == NULL)
		return 1;

	PFN_gdpa gdpa = (PFN_gdpa)gipa(NULL, "vkGetDeviceProcAddr");
	typedef void (*PFN_mem_props)(void *, struct mock_vk_mem_props *);
	typedef int32_t (*PFN_alloc)(void *, const struct mock_vk_mem_alloc_info *, const void *, uint64_t *);
	typedef int32_t (*PFN_map)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **);
	typedef int32_t (*PFN_bind)(void *, uint64_t, uint64_t, uint64_t);
	typedef void (*PFN_begin_rp)(void *, const void *, uint32_t);
	typedef void (*PFN_copy_buf)(void *, uint64_t, uint64_t, uint32_t, const void *);
	typedef void (*PFN_copy_buf2)(void *, const void *);
	typedef void (*PFN_copy_img_buf)(void *, uint64_t, uint32_t, uint64_t, uint32_t, const void *);
	typedef void (*PFN_fill_buf)(void *, uint64_t, uint64_t, uint64_t, uint32_t);
	typedef void (*PFN_copy_query)(void *, uint64_t, uint32_t, uint32_t, uint64_t, uint64_t, uint64_t, uint32_t);
	typedef void (*PFN_dispatch)(void *, uint32_t, uint32_t, uint32_t);
	typedef int32_t (*PFN_submit)(void *, uint32_t, const void *, uint64_t);
	typedef int32_t (*PFN_wait_fences)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t);
	typedef int32_t (*PFN_fence_status)(void *, uint64_t);
	typedef int32_t (*PFN_wait_sems)(void *, const void *, uint64_t);
	typedef int32_t (*PFN_sem_val)(void *, uint64_t, uint64_t *);
	typedef int32_t (*PFN_q_idle)(void *);
	typedef int32_t (*PFN_d_idle)(void *);
	typedef int32_t (*PFN_inval)(void *, uint32_t, const void *);

	PFN_mem_props fn_mem_props = (PFN_mem_props)gipa(NULL, "vkGetPhysicalDeviceMemoryProperties");
	PFN_alloc fn_alloc = (PFN_alloc)gdpa(NULL, "vkAllocateMemory");
	PFN_map fn_map = (PFN_map)gdpa(NULL, "vkMapMemory");
	PFN_bind fn_bind = (PFN_bind)gdpa(NULL, "vkBindBufferMemory");
	PFN_begin_rp fn_begin_rp = (PFN_begin_rp)gdpa(NULL, "vkCmdBeginRenderPass");
	PFN_copy_buf fn_copy_buf = (PFN_copy_buf)gdpa(NULL, "vkCmdCopyBuffer");
	PFN_copy_buf2 fn_copy_buf2 = (PFN_copy_buf2)gdpa(NULL, "vkCmdCopyBuffer2");
	PFN_copy_img_buf fn_copy_img_buf = (PFN_copy_img_buf)gdpa(NULL, "vkCmdCopyImageToBuffer");
	PFN_fill_buf fn_fill_buf = (PFN_fill_buf)gdpa(NULL, "vkCmdFillBuffer");
	PFN_copy_query fn_copy_query = (PFN_copy_query)gdpa(NULL, "vkCmdCopyQueryPoolResults");
	PFN_dispatch fn_dispatch = (PFN_dispatch)gdpa(NULL, "vkCmdDispatch");
	PFN_submit fn_submit = (PFN_submit)gdpa(NULL, "vkQueueSubmit");
	PFN_wait_fences fn_wait_fences = (PFN_wait_fences)gdpa(NULL, "vkWaitForFences");
	PFN_fence_status fn_fence_status = (PFN_fence_status)gdpa(NULL, "vkGetFenceStatus");
	PFN_wait_sems fn_wait_sems = (PFN_wait_sems)gdpa(NULL, "vkWaitSemaphores");
	PFN_sem_val fn_sem_val = (PFN_sem_val)gdpa(NULL, "vkGetSemaphoreCounterValue");
	PFN_q_idle fn_q_idle = (PFN_q_idle)gdpa(NULL, "vkQueueWaitIdle");
	PFN_d_idle fn_d_idle = (PFN_d_idle)gdpa(NULL, "vkDeviceWaitIdle");
	PFN_inval fn_inval = (PFN_inval)gdpa(NULL, "vkInvalidateMappedMemoryRanges");

	struct mock_vk_mem_props mp;
	fn_mem_props((void *)1, &mp);

	const void *fake_cmd_c = (const void *)0x10;
	void *fake_cmd = (void *)0x10;
	struct mock_vk_submit_info sub;
	memset(&sub, 0, sizeof(sub));
	sub.commandBufferCount = 1;
	sub.pCommandBuffers = &fake_cmd_c;
	uint64_t fence = 1;
	uint64_t sem_v = 0;

	/* 1. Pure render pass submit + fence/semaphore waits: must NOT send 'R' */
	reset_counts(&srv);
	fn_begin_rp(fake_cmd, NULL, 0);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	fn_fence_status((void *)1, fence);
	fn_wait_sems((void *)1, NULL, 1000);
	fn_sem_val((void *)1, 1, &sem_v);
	CHECK(srv.u_count == 1U, "render pass U expected 1 got %u", srv.u_count);
	CHECK(srv.r_count == 0U, "render pass R expected 0 got %u", srv.r_count);

	/* 2. CopyBuffer to unmapped UMA buffer (VBO upload): must NOT send 'R' */
	struct mock_vk_mem_alloc_info ai = { .allocationSize = 4096, .memoryTypeIndex = 0 };
	uint64_t mem_vbo = 0;
	uint64_t buf_vbo = 0x2001ULL;
	fn_alloc((void *)1, &ai, NULL, &mem_vbo);
	fn_bind((void *)1, buf_vbo, mem_vbo, 0);
	reset_counts(&srv);
	fn_copy_buf(fake_cmd, 0x1000ULL, buf_vbo, 1, NULL);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	fn_fence_status((void *)1, fence);
	CHECK(srv.u_count == 1U, "unmapped upload U expected 1 got %u", srv.u_count);
	CHECK(srv.r_count == 0U, "unmapped upload R expected 0 got %u", srv.r_count);

	/* 3. CopyBuffer to persistently mapped host-visible buffer: MUST send 'R' once */
	uint64_t mem_rb = 0;
	uint64_t buf_rb = 0x2002ULL;
	void *mapped_ptr = NULL;
	fn_alloc((void *)1, &ai, NULL, &mem_rb);
	fn_map((void *)1, mem_rb, 0, 4096, 0, &mapped_ptr);
	fn_bind((void *)1, buf_rb, mem_rb, 0);
	reset_counts(&srv);
	fn_copy_buf(fake_cmd, 0x1000ULL, buf_rb, 1, NULL);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	fn_fence_status((void *)1, fence); /* duplicate poll must NOT send second 'R' */
	CHECK(srv.u_count == 1U, "mapped copy U expected 1 got %u", srv.u_count);
	CHECK(srv.r_count == 1U, "mapped copy R expected 1 got %u", srv.r_count);

	/* 3b. CopyBuffer2 to persistently mapped buffer: MUST send 'R' once */
	reset_counts(&srv);
	struct mock_vk_copy_buf_info2 cbi2;
	memset(&cbi2, 0, sizeof(cbi2));
	cbi2.srcBuffer = 0x1000ULL;
	cbi2.dstBuffer = buf_rb;
	cbi2.regionCount = 1;
	fn_copy_buf2(fake_cmd, &cbi2);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 1U, "mapped copy2 R expected 1 got %u", srv.r_count);

	/* 4. CopyBuffer to unmapped buffer, then vkMapMemory AFTER vkWaitForFences */
	uint64_t mem_late = 0;
	uint64_t buf_late = 0x2003ULL;
	fn_alloc((void *)1, &ai, NULL, &mem_late);
	fn_bind((void *)1, buf_late, mem_late, 0);
	reset_counts(&srv);
	fn_copy_buf(fake_cmd, 0x1000ULL, buf_late, 1, NULL);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 0U, "late-map pre-map R expected 0 got %u", srv.r_count);
	fn_map((void *)1, mem_late, 0, 4096, 0, &mapped_ptr);
	CHECK(srv.r_count == 1U, "late-map post-map R expected 1 got %u", srv.r_count);

	/* 5. CopyBuffer to unmapped buffer, then vkMapMemory BEFORE vkQueueSubmit */
	uint64_t mem_pre = 0;
	uint64_t buf_pre = 0x2004ULL;
	fn_alloc((void *)1, &ai, NULL, &mem_pre);
	fn_bind((void *)1, buf_pre, mem_pre, 0);
	reset_counts(&srv);
	fn_copy_buf(fake_cmd, 0x1000ULL, buf_pre, 1, NULL);
	fn_map((void *)1, mem_pre, 0, 4096, 0, &mapped_ptr);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 1U, "pre-submit map R expected 1 got %u", srv.r_count);

	/* 6. Compute dispatch, fill buffer (mapped), query pool copy (mapped) */
	reset_counts(&srv);
	fn_dispatch(fake_cmd, 1, 1, 1);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 1U, "dispatch R expected 1 got %u", srv.r_count);

	reset_counts(&srv);
	fn_fill_buf(fake_cmd, buf_rb, 0, 64, 0);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 1U, "fill mapped buf R expected 1 got %u", srv.r_count);

	reset_counts(&srv);
	fn_copy_query(fake_cmd, 1, 0, 1, buf_rb, 0, 8, 0);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.r_count == 1U, "copy query R expected 1 got %u", srv.r_count);

	/* 7. Explicit invalidate / queueWaitIdle / deviceWaitIdle always send 'R' */
	reset_counts(&srv);
	fn_inval((void *)1, 1, NULL);
	CHECK(srv.r_count == 1U, "invalidate R expected 1 got %u", srv.r_count);
	fn_q_idle((void *)1);
	CHECK(srv.r_count == 2U, "queueWaitIdle R expected 2 got %u", srv.r_count);
	fn_d_idle((void *)1);
	CHECK(srv.r_count == 3U, "deviceWaitIdle R expected 3 got %u", srv.r_count);

	/* 8. vkCmdCopyImageToBuffer uses inline 'r' hint in vkQueueSubmit; fence wait must not re-'R'.
	 * Even on a standalone copy (no render pass / gpu_read==0), 'U' must still run before submit
	 * so ref_base == shm_base and readback's concurrent-guest-write guard never drops GPU pixels. */
	reset_counts(&srv);
	fn_copy_img_buf(fake_cmd, 0x3000ULL, 0, buf_rb, 1, NULL);
	fn_submit((void *)1, 1, &sub, fence);
	fn_wait_fences((void *)1, 1, &fence, 1, 1000);
	CHECK(srv.u_count == 1U, "standalone img2buf U expected 1 got %u", srv.u_count);
	CHECK(srv.r_hint_count == 1U, "img2buf r_hint expected 1 got %u", srv.r_hint_count);
	CHECK(srv.r_count == 0U, "img2buf redundant R expected 0 got %u", srv.r_count);

	__atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
	shutdown(srv.listen_fd, SHUT_RDWR);
	close(srv.listen_fd);
	pthread_join(tid, NULL);

	if (g_failures > 0) {
		fprintf(stderr, "venus_sync_hook_readback_test: %d failure(s)\n", g_failures);
		return 1;
	}
	printf("venus_sync_hook_readback_test: ALL PASS\n");
	return 0;
}
#endif
