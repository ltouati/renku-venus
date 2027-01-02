/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef GRND_NONBLOCK
#define GRND_NONBLOCK 0x0001U
#endif

#define VENUS_NO_LEGACY_RING_BIND 1
#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>
#include <graphics/venus/venus_kms_wire.h>
#include <graphics/venus/venus_hybrid_policy.h>
#include "venus_crash_diag.h"

/* -------------------------------------------------------------------------- */
/* Minimal ABI-exact Vulkan 1.0/1.3 definitions for dlopen("libvulkan.so.1")  */
/* -------------------------------------------------------------------------- */

typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef int32_t VkResult;

typedef struct VkInstance_T *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T *VkDevice;
typedef struct VkQueue_T *VkQueue;
typedef struct VkCommandPool_T *VkCommandPool;
typedef struct VkCommandBuffer_T *VkCommandBuffer;
typedef struct VkFence_T *VkFence;
typedef struct VkSemaphore_T *VkSemaphore;
typedef uint64_t VkImage;
typedef uint64_t VkImageView;
typedef uint64_t VkBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkRenderPass;
typedef uint64_t VkFramebuffer;
typedef uint64_t VkShaderModule;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkPipelineCache;

#define VK_SUCCESS				0
#define VK_INCOMPLETE				5
#define VK_WHOLE_SIZE				(~0ULL)
#define VK_API_VERSION_1_0			((1U << 22) | (0U << 12) | 0U)
#define VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU	1U
#define VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU	2U
#define VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU	3U
#define VK_PHYSICAL_DEVICE_TYPE_CPU		4U

#define VK_STRUCTURE_TYPE_APPLICATION_INFO		0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO		1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO	2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO		3
#define VK_STRUCTURE_TYPE_SUBMIT_INFO			4
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO		5
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO		8
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO		12
#define VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO		14
#define VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO	15
#define VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO	16
#define VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO 18
#define VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO 19
#define VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO 20
#define VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO 22
#define VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO 23
#define VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO 24
#define VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO 26
#define VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO	28
#define VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO	30
#define VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO	37
#define VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO	38
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO	39
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO	40
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO	42
#define VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO	43
#define VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER		45
#define VK_STRUCTURE_TYPE_MEMORY_BARRIER		46
#define VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO	1000072000
#define VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO	1000072001
#define VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO		1000072002
#define VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR		1000074002
#define VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR		1000074000
#define VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR		1000074001
#define VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO	1000127001
#define VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT	1000158004
#define VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT	1000178000
#define VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT	1000178001
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT	0x00000080U
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT		0x00000200U

#define VK_QUEUE_GRAPHICS_BIT			0x00000001U
#define VK_QUEUE_TRANSFER_BIT			0x00000004U
#define VK_FORMAT_R8G8B8A8_UNORM		37
#define VK_FORMAT_B8G8R8A8_UNORM		44
#define VK_FORMAT_R32G32B32_SFLOAT		106
#define VK_IMAGE_TYPE_2D			1
#define VK_IMAGE_VIEW_TYPE_2D			1
#define VK_IMAGE_TILING_OPTIMAL			0
#define VK_IMAGE_TILING_LINEAR			1
#define VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT	1000158000
#define VK_IMAGE_USAGE_TRANSFER_SRC_BIT		0x00000001U
#define VK_IMAGE_USAGE_TRANSFER_DST_BIT		0x00000002U
#define VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT	0x00000010U
#ifndef VK_BUFFER_USAGE_TRANSFER_SRC_BIT
#define VK_BUFFER_USAGE_TRANSFER_SRC_BIT	0x00000001U
#endif
#define VK_BUFFER_USAGE_TRANSFER_DST_BIT	0x00000002U
#define VK_BUFFER_USAGE_VERTEX_BUFFER_BIT	0x00000080U
#define VK_SHARING_MODE_EXCLUSIVE		0
#define VK_SAMPLE_COUNT_1_BIT			1
#define VK_IMAGE_LAYOUT_UNDEFINED		0
#define VK_IMAGE_LAYOUT_GENERAL			1
#define VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL 2
#define VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL	6
#define VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL	7
#define VK_IMAGE_ASPECT_COLOR_BIT		0x00000001U
#define VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT	0x00000001U
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT	0x00000002U
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT	0x00000004U
#define VK_MEMORY_PROPERTY_HOST_CACHED_BIT	0x00000008U
#define VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT 0x00000002U
#define VK_COMMAND_BUFFER_LEVEL_PRIMARY		0
#define VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT 0x00000001U
#define VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT	0x00000001U
#define VK_PIPELINE_STAGE_TRANSFER_BIT		0x00001000U
#define VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT	0x00002000U
#define VK_PIPELINE_STAGE_HOST_BIT		0x00004000U
#define VK_ACCESS_TRANSFER_READ_BIT		0x00000800U
#define VK_ACCESS_TRANSFER_WRITE_BIT		0x00001000U
#define VK_ACCESS_HOST_READ_BIT			0x00002000U
#define VK_ACCESS_MEMORY_WRITE_BIT		0x00010000U
#define VK_QUEUE_FAMILY_IGNORED			(~0U)
#define VK_ATTACHMENT_LOAD_OP_CLEAR		1
#define VK_ATTACHMENT_LOAD_OP_DONT_CARE		2
#define VK_ATTACHMENT_STORE_OP_STORE		0
#define VK_ATTACHMENT_STORE_OP_DONT_CARE	1
#define VK_PIPELINE_BIND_POINT_GRAPHICS		0
#define VK_SHADER_STAGE_VERTEX_BIT		0x00000001U
#define VK_SHADER_STAGE_FRAGMENT_BIT		0x00000010U
#define VK_VERTEX_INPUT_RATE_VERTEX		0
#define VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST	3
#define VK_POLYGON_MODE_FILL			0
#define VK_CULL_MODE_BACK_BIT			2
#define VK_FRONT_FACE_COUNTER_CLOCKWISE		0
#define VK_SUBPASS_CONTENTS_INLINE		0

struct VkApplicationInfo {
	int sType;
	const void *pNext;
	const char *pApplicationName;
	uint32_t applicationVersion;
	const char *pEngineName;
	uint32_t engineVersion;
	uint32_t apiVersion;
};

struct VkInstanceCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	const struct VkApplicationInfo *pApplicationInfo;
	uint32_t enabledLayerCount;
	const char *const *ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	const char *const *ppEnabledExtensionNames;
};

struct VkPhysicalDeviceProperties {
	uint32_t apiVersion;
	uint32_t driverVersion;
	uint32_t vendorID;
	uint32_t deviceID;
	uint32_t deviceType;
	char deviceName[256];
	uint8_t pipelineCacheUUID[16];
	uint8_t limits_and_sparse[1024]; /* oversized safe padding */
};

struct VkQueueFamilyProperties {
	VkFlags queueFlags;
	uint32_t queueCount;
	uint32_t timestampValidBits;
	uint32_t minImageTransferGranularity[3];
};

struct VkDeviceQueueCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t queueFamilyIndex;
	uint32_t queueCount;
	const float *pQueuePriorities;
};

struct VkDeviceCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t queueCreateInfoCount;
	const struct VkDeviceQueueCreateInfo *pQueueCreateInfos;
	uint32_t enabledLayerCount;
	const char *const *ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	const char *const *ppEnabledExtensionNames;
	const void *pEnabledFeatures;
};

struct VkMemoryType {
	VkFlags propertyFlags;
	uint32_t heapIndex;
};

struct VkMemoryHeap {
	VkDeviceSize size;
	VkFlags flags;
};

struct VkPhysicalDeviceMemoryProperties {
	uint32_t memoryTypeCount;
	struct VkMemoryType memoryTypes[32];
	uint32_t memoryHeapCount;
	struct VkMemoryHeap memoryHeaps[16];
};

struct VkMemoryRequirements {
	VkDeviceSize size;
	VkDeviceSize alignment;
	uint32_t memoryTypeBits;
};

struct VkMemoryAllocateInfo {
	int sType;
	const void *pNext;
	VkDeviceSize allocationSize;
	uint32_t memoryTypeIndex;
};

struct VkExtent3D {
	uint32_t width;
	uint32_t height;
	uint32_t depth;
};

struct VkOffset3D {
	int32_t x;
	int32_t y;
	int32_t z;
};

struct VkImageCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	int imageType;
	int format;
	struct VkExtent3D extent;
	uint32_t mipLevels;
	uint32_t arrayLayers;
	int samples;
	int tiling;
	VkFlags usage;
	int sharingMode;
	uint32_t queueFamilyIndexCount;
	const uint32_t *pQueueFamilyIndices;
	int initialLayout;
};

struct VkBufferCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkDeviceSize size;
	VkFlags usage;
	int sharingMode;
	uint32_t queueFamilyIndexCount;
	const uint32_t *pQueueFamilyIndices;
};

struct VkCommandPoolCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t queueFamilyIndex;
};

struct VkCommandBufferAllocateInfo {
	int sType;
	const void *pNext;
	VkCommandPool commandPool;
	int level;
	uint32_t commandBufferCount;
};

struct VkCommandBufferBeginInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	const void *pInheritanceInfo;
};

struct VkFenceCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
};

struct VkExternalMemoryImageCreateInfo {
	int sType;
	const void *pNext;
	VkFlags handleTypes;
};

struct VkExportMemoryAllocateInfo {
	int sType;
	const void *pNext;
	VkFlags handleTypes;
};

struct VkMemoryDedicatedAllocateInfo {
	int sType;
	const void *pNext;
	VkImage image;
	VkBuffer buffer;
};

struct VkMemoryGetFdInfoKHR {
	int sType;
	const void *pNext;
	VkDeviceMemory memory;
	VkFlags handleType;
};

#define VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO	1000113000
#define VK_STRUCTURE_TYPE_FENCE_GET_FD_INFO_KHR		1000115001
#define VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT	0x00000002U

struct VkExportFenceCreateInfo {
	int sType;
	const void *pNext;
	VkFlags handleTypes;
};
_Static_assert(offsetof(struct VkExportFenceCreateInfo, handleTypes) == 16,
	"VkExportFenceCreateInfo.handleTypes offset must be 16");

struct VkFenceGetFdInfoKHR {
	int sType;
	const void *pNext;
	VkFence fence;
	VkFlags handleType;
};
_Static_assert(offsetof(struct VkFenceGetFdInfoKHR, handleType) == 24,
	"VkFenceGetFdInfoKHR.handleType offset must be 24");

struct VkImageSubresource {
	VkFlags aspectMask;
	uint32_t mipLevel;
	uint32_t arrayLayer;
};

struct VkSubresourceLayout {
	VkDeviceSize offset;
	VkDeviceSize size;
	VkDeviceSize rowPitch;
	VkDeviceSize arrayPitch;
	VkDeviceSize depthPitch;
};

struct VkImageDrmFormatModifierExplicitCreateInfoEXT {
	int sType;
	const void *pNext;
	uint64_t drmFormatModifier;
	uint32_t drmFormatModifierPlaneCount;
	const struct VkSubresourceLayout *pPlaneLayouts;
};

struct VkImageSubresourceRange {
	VkFlags aspectMask;
	uint32_t baseMipLevel;
	uint32_t levelCount;
	uint32_t baseArrayLayer;
	uint32_t layerCount;
};

struct VkImageSubresourceLayers {
	VkFlags aspectMask;
	uint32_t mipLevel;
	uint32_t baseArrayLayer;
	uint32_t layerCount;
};

struct VkImageMemoryBarrier {
	int sType;
	const void *pNext;
	VkFlags srcAccessMask;
	VkFlags dstAccessMask;
	int oldLayout;
	int newLayout;
	uint32_t srcQueueFamilyIndex;
	uint32_t dstQueueFamilyIndex;
	VkImage image;
	struct VkImageSubresourceRange subresourceRange;
};

union VkClearColorValue {
	float float32[4];
	int32_t int32[4];
	uint32_t uint32[4];
};

struct VkBufferImageCopy {
	VkDeviceSize bufferOffset;
	uint32_t bufferRowLength;
	uint32_t bufferImageHeight;
	struct VkImageSubresourceLayers imageSubresource;
	struct VkOffset3D imageOffset;
	struct VkExtent3D imageExtent;
};

struct VkImageCopy {
	struct VkImageSubresourceLayers srcSubresource;
	struct VkOffset3D srcOffset;
	struct VkImageSubresourceLayers dstSubresource;
	struct VkOffset3D dstOffset;
	struct VkExtent3D extent;
};

struct VkSubmitInfo {
	int sType;
	const void *pNext;
	uint32_t waitSemaphoreCount;
	const VkSemaphore *pWaitSemaphores;
	const VkFlags *pWaitDstStageMask;
	uint32_t commandBufferCount;
	const VkCommandBuffer *pCommandBuffers;
	uint32_t signalSemaphoreCount;
	const VkSemaphore *pSignalSemaphores;
};

struct VkComponentMapping {
	int r, g, b, a;
};

struct VkImageViewCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkImage image;
	int viewType;
	int format;
	struct VkComponentMapping components;
	struct VkImageSubresourceRange subresourceRange;
};

struct VkShaderModuleCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	size_t codeSize;
	const uint32_t *pCode;
};

struct VkAttachmentDescription {
	VkFlags flags;
	int format;
	int samples;
	int loadOp;
	int storeOp;
	int stencilLoadOp;
	int stencilStoreOp;
	int initialLayout;
	int finalLayout;
};

struct VkAttachmentReference {
	uint32_t attachment;
	int layout;
};

struct VkSubpassDescription {
	VkFlags flags;
	int pipelineBindPoint;
	uint32_t inputAttachmentCount;
	const struct VkAttachmentReference *pInputAttachments;
	uint32_t colorAttachmentCount;
	const struct VkAttachmentReference *pColorAttachments;
	const struct VkAttachmentReference *pResolveAttachments;
	const struct VkAttachmentReference *pDepthStencilAttachment;
	uint32_t preserveAttachmentCount;
	const uint32_t *pPreserveAttachments;
};

struct VkRenderPassCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t attachmentCount;
	const struct VkAttachmentDescription *pAttachments;
	uint32_t subpassCount;
	const struct VkSubpassDescription *pSubpasses;
	uint32_t dependencyCount;
	const void *pDependencies;
};

struct VkFramebufferCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkRenderPass renderPass;
	uint32_t attachmentCount;
	const VkImageView *pAttachments;
	uint32_t width;
	uint32_t height;
	uint32_t layers;
};

struct VkPushConstantRange {
	VkFlags stageFlags;
	uint32_t offset;
	uint32_t size;
};

struct VkPipelineLayoutCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t setLayoutCount;
	const void *pSetLayouts;
	uint32_t pushConstantRangeCount;
	const struct VkPushConstantRange *pPushConstantRanges;
};

struct VkPipelineShaderStageCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkFlags stage;
	VkShaderModule module;
	const char *pName;
	const void *pSpecializationInfo;
};

struct VkVertexInputBindingDescription {
	uint32_t binding;
	uint32_t stride;
	int inputRate;
};

struct VkVertexInputAttributeDescription {
	uint32_t location;
	uint32_t binding;
	int format;
	uint32_t offset;
};

struct VkPipelineVertexInputStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t vertexBindingDescriptionCount;
	const struct VkVertexInputBindingDescription *pVertexBindingDescriptions;
	uint32_t vertexAttributeDescriptionCount;
	const struct VkVertexInputAttributeDescription *pVertexAttributeDescriptions;
};

struct VkPipelineInputAssemblyStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	int topology;
	VkBool32 primitiveRestartEnable;
};

struct VkViewport {
	float x, y, width, height, minDepth, maxDepth;
};

struct VkOffset2D {
	int32_t x, y;
};

struct VkExtent2D {
	uint32_t width, height;
};

struct VkRect2D {
	struct VkOffset2D offset;
	struct VkExtent2D extent;
};

struct VkPipelineViewportStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t viewportCount;
	const struct VkViewport *pViewports;
	uint32_t scissorCount;
	const struct VkRect2D *pScissors;
};

struct VkPipelineRasterizationStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkBool32 depthClampEnable;
	VkBool32 rasterizerDiscardEnable;
	int polygonMode;
	VkFlags cullMode;
	int frontFace;
	VkBool32 depthBiasEnable;
	float depthBiasConstantFactor;
	float depthBiasClamp;
	float depthBiasSlopeFactor;
	float lineWidth;
};

struct VkPipelineMultisampleStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	int rasterizationSamples;
	VkBool32 sampleShadingEnable;
	float minSampleShading;
	const uint32_t *pSampleMask;
	VkBool32 alphaToCoverageEnable;
	VkBool32 alphaToOneEnable;
};

struct VkPipelineColorBlendAttachmentState {
	VkBool32 blendEnable;
	int srcColorBlendFactor;
	int dstColorBlendFactor;
	int colorBlendOp;
	int srcAlphaBlendFactor;
	int dstAlphaBlendFactor;
	int alphaBlendOp;
	VkFlags colorWriteMask;
};

struct VkPipelineColorBlendStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	VkBool32 logicOpEnable;
	int logicOp;
	uint32_t attachmentCount;
	const struct VkPipelineColorBlendAttachmentState *pAttachments;
	float blendConstants[4];
};

struct VkGraphicsPipelineCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t stageCount;
	const struct VkPipelineShaderStageCreateInfo *pStages;
	const struct VkPipelineVertexInputStateCreateInfo *pVertexInputState;
	const struct VkPipelineInputAssemblyStateCreateInfo *pInputAssemblyState;
	const void *pTessellationState;
	const struct VkPipelineViewportStateCreateInfo *pViewportState;
	const struct VkPipelineRasterizationStateCreateInfo *pRasterizationState;
	const struct VkPipelineMultisampleStateCreateInfo *pMultisampleState;
	const void *pDepthStencilState;
	const struct VkPipelineColorBlendStateCreateInfo *pColorBlendState;
	const void *pDynamicState;
	VkPipelineLayout layout;
	VkRenderPass renderPass;
	uint32_t subpass;
	VkPipeline basePipelineHandle;
	int32_t basePipelineIndex;
};

union VkClearValue {
	union VkClearColorValue color;
	struct { float depth; uint32_t stencil; } depthStencil;
};

struct VkRenderPassBeginInfo {
	int sType;
	const void *pNext;
	VkRenderPass renderPass;
	VkFramebuffer framebuffer;
	struct VkRect2D renderArea;
	uint32_t clearValueCount;
	const union VkClearValue *pClearValues;
};

struct VkExtensionProperties {
	char extensionName[256];
	uint32_t specVersion;
};

struct VkDescriptorSetLayoutBinding {
	uint32_t binding;
	int descriptorType;
	uint32_t descriptorCount;
	VkFlags stageFlags;
	const void *pImmutableSamplers;
};

struct VkDescriptorSetLayoutCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t bindingCount;
	const struct VkDescriptorSetLayoutBinding *pBindings;
};

struct VkDescriptorPoolSize {
	int type;
	uint32_t descriptorCount;
};

struct VkDescriptorPoolCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t maxSets;
	uint32_t poolSizeCount;
	const struct VkDescriptorPoolSize *pPoolSizes;
};

struct VkDescriptorSetAllocateInfo {
	int sType;
	const void *pNext;
	uint64_t descriptorPool;
	uint32_t descriptorSetCount;
	const uint64_t *pSetLayouts;
};

struct VkDescriptorBufferInfo {
	VkBuffer buffer;
	VkDeviceSize offset;
	VkDeviceSize range;
};

struct VkWriteDescriptorSet {
	int sType;
	const void *pNext;
	uint64_t dstSet;
	uint32_t dstBinding;
	uint32_t dstArrayElement;
	uint32_t descriptorCount;
	int descriptorType;
	const void *pImageInfo;
	const struct VkDescriptorBufferInfo *pBufferInfo;
	const void *pTexelBufferView;
};

struct VkPipelineDynamicStateCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	uint32_t dynamicStateCount;
	const int *pDynamicStates;
};

struct VkComputePipelineCreateInfo {
	int sType;
	const void *pNext;
	VkFlags flags;
	struct VkPipelineShaderStageCreateInfo stage;
	VkPipelineLayout layout;
	VkPipeline basePipelineHandle;
	int32_t basePipelineIndex;
};

struct VkBufferCopy {
	VkDeviceSize srcOffset;
	VkDeviceSize dstOffset;
	VkDeviceSize size;
};

struct VkMemoryBarrier {
	int sType;
	const void *pNext;
	VkFlags srcAccessMask;
	VkFlags dstAccessMask;
};

struct VkExternalMemoryBufferCreateInfo {
	int sType;
	const void *pNext;
	VkFlags handleTypes;
};

struct VkImportMemoryHostPointerInfoEXT {
	int sType;
	const void *pNext;
	VkFlags handleType;
	void *pHostPointer;
};

struct VkMemoryHostPointerPropertiesEXT {
	int sType;
	void *pNext;
	uint32_t memoryTypeBits;
};

struct VkImportMemoryFdInfoKHR {
	int sType;
	const void *pNext;
	VkFlags handleType;
	int fd;
};

struct VkMemoryFdPropertiesKHR {
	int sType;
	void *pNext;
	uint32_t memoryTypeBits;
};

struct vk_funcs {
	void *lib;
	VkResult (*CreateInstance)(const struct VkInstanceCreateInfo *, const void *, VkInstance *);
	void (*DestroyInstance)(VkInstance, const void *);
	VkResult (*EnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
	void (*GetPhysicalDeviceProperties)(VkPhysicalDevice, struct VkPhysicalDeviceProperties *);
	void (*GetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, struct VkPhysicalDeviceMemoryProperties *);
	void (*GetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t *, struct VkQueueFamilyProperties *);
	VkResult (*CreateDevice)(VkPhysicalDevice, const struct VkDeviceCreateInfo *, const void *, VkDevice *);
	void (*DestroyDevice)(VkDevice, const void *);
	void (*GetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
	VkResult (*CreateCommandPool)(VkDevice, const struct VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
	void (*DestroyCommandPool)(VkDevice, VkCommandPool, const void *);
	VkResult (*AllocateCommandBuffers)(VkDevice, const struct VkCommandBufferAllocateInfo *, VkCommandBuffer *);
	void (*FreeCommandBuffers)(VkDevice, VkCommandPool, uint32_t, const VkCommandBuffer *);
	VkResult (*CreateImage)(VkDevice, const struct VkImageCreateInfo *, const void *, VkImage *);
	void (*DestroyImage)(VkDevice, VkImage, const void *);
	void (*GetImageMemoryRequirements)(VkDevice, VkImage, struct VkMemoryRequirements *);
	VkResult (*BindImageMemory)(VkDevice, VkImage, VkDeviceMemory, VkDeviceSize);
	VkResult (*CreateImageView)(VkDevice, const struct VkImageViewCreateInfo *, const void *, VkImageView *);
	void (*DestroyImageView)(VkDevice, VkImageView, const void *);
	VkResult (*CreateShaderModule)(VkDevice, const struct VkShaderModuleCreateInfo *, const void *, VkShaderModule *);
	void (*DestroyShaderModule)(VkDevice, VkShaderModule, const void *);
	VkResult (*CreateRenderPass)(VkDevice, const struct VkRenderPassCreateInfo *, const void *, VkRenderPass *);
	void (*DestroyRenderPass)(VkDevice, VkRenderPass, const void *);
	VkResult (*CreateFramebuffer)(VkDevice, const struct VkFramebufferCreateInfo *, const void *, VkFramebuffer *);
	void (*DestroyFramebuffer)(VkDevice, VkFramebuffer, const void *);
	VkResult (*CreatePipelineLayout)(VkDevice, const struct VkPipelineLayoutCreateInfo *, const void *, VkPipelineLayout *);
	void (*DestroyPipelineLayout)(VkDevice, VkPipelineLayout, const void *);
	VkResult (*CreateGraphicsPipelines)(VkDevice, VkPipelineCache, uint32_t,
		const struct VkGraphicsPipelineCreateInfo *, const void *, VkPipeline *);
	void (*DestroyPipeline)(VkDevice, VkPipeline, const void *);
	VkResult (*CreateBuffer)(VkDevice, const struct VkBufferCreateInfo *, const void *, VkBuffer *);
	void (*DestroyBuffer)(VkDevice, VkBuffer, const void *);
	void (*GetBufferMemoryRequirements)(VkDevice, VkBuffer, struct VkMemoryRequirements *);
	VkResult (*BindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
	VkResult (*AllocateMemory)(VkDevice, const struct VkMemoryAllocateInfo *, const void *, VkDeviceMemory *);
	void (*FreeMemory)(VkDevice, VkDeviceMemory, const void *);
	VkResult (*MapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
	void (*UnmapMemory)(VkDevice, VkDeviceMemory);
	VkResult (*CreateFence)(VkDevice, const struct VkFenceCreateInfo *, const void *, VkFence *);
	void (*DestroyFence)(VkDevice, VkFence, const void *);
	VkResult (*ResetFences)(VkDevice, uint32_t, const VkFence *);
	VkResult (*WaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
	VkResult (*ResetCommandBuffer)(VkCommandBuffer, VkFlags);
	VkResult (*BeginCommandBuffer)(VkCommandBuffer, const struct VkCommandBufferBeginInfo *);
	VkResult (*EndCommandBuffer)(VkCommandBuffer);
	void (*CmdBeginRenderPass)(VkCommandBuffer, const struct VkRenderPassBeginInfo *, int);
	void (*CmdEndRenderPass)(VkCommandBuffer);
	void (*CmdBindPipeline)(VkCommandBuffer, int, VkPipeline);
	void (*CmdBindVertexBuffers)(VkCommandBuffer, uint32_t, uint32_t, const VkBuffer *, const VkDeviceSize *);
	void (*CmdPushConstants)(VkCommandBuffer, VkPipelineLayout, VkFlags, uint32_t, uint32_t, const void *);
	void (*CmdDraw)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, uint32_t);
	void (*CmdPipelineBarrier)(VkCommandBuffer, VkFlags, VkFlags, VkFlags,
		uint32_t, const void *, uint32_t, const void *,
		uint32_t, const struct VkImageMemoryBarrier *);
	void (*CmdClearColorImage)(VkCommandBuffer, VkImage, int,
		const union VkClearColorValue *, uint32_t,
		const struct VkImageSubresourceRange *);
	void (*CmdCopyImageToBuffer)(VkCommandBuffer, VkImage, int, VkBuffer,
		uint32_t, const struct VkBufferImageCopy *);
	VkResult (*QueueSubmit)(VkQueue, uint32_t, const struct VkSubmitInfo *, VkFence);
	/* Milestone 3 optional/extended core Vulkan 1.0 procs for RVKS */
	VkResult (*EnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char *,
		uint32_t *, struct VkExtensionProperties *);
	VkResult (*DeviceWaitIdle)(VkDevice);
	VkResult (*CreateDescriptorSetLayout)(VkDevice,
		const struct VkDescriptorSetLayoutCreateInfo *, const void *, uint64_t *);
	void (*DestroyDescriptorSetLayout)(VkDevice, uint64_t, const void *);
	VkResult (*CreateDescriptorPool)(VkDevice,
		const struct VkDescriptorPoolCreateInfo *, const void *, uint64_t *);
	void (*DestroyDescriptorPool)(VkDevice, uint64_t, const void *);
	VkResult (*AllocateDescriptorSets)(VkDevice,
		const struct VkDescriptorSetAllocateInfo *, uint64_t *);
	void (*UpdateDescriptorSets)(VkDevice, uint32_t,
		const struct VkWriteDescriptorSet *, uint32_t, const void *);
	VkResult (*CreateComputePipelines)(VkDevice, VkPipelineCache, uint32_t,
		const struct VkComputePipelineCreateInfo *, const void *, VkPipeline *);
	void (*CmdSetViewport)(VkCommandBuffer, uint32_t, uint32_t, const struct VkViewport *);
	void (*CmdSetScissor)(VkCommandBuffer, uint32_t, uint32_t, const struct VkRect2D *);
	void (*CmdBindIndexBuffer)(VkCommandBuffer, VkBuffer, VkDeviceSize, int);
	void (*CmdBindDescriptorSets)(VkCommandBuffer, int, VkPipelineLayout, uint32_t,
		uint32_t, const uint64_t *, uint32_t, const uint32_t *);
	void (*CmdDrawIndexed)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, int32_t, uint32_t);
	void (*CmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
	void (*CmdCopyBuffer)(VkCommandBuffer, VkBuffer, VkBuffer, uint32_t,
		const struct VkBufferCopy *);
	void (*CmdCopyBufferToImage)(VkCommandBuffer, VkBuffer, VkImage, int,
		uint32_t, const struct VkBufferImageCopy *);
	void (*CmdCopyImage)(VkCommandBuffer, VkImage, int, VkImage, int,
		uint32_t, const struct VkImageCopy *);
	void (*CmdBlitImage)(VkCommandBuffer, VkImage, int, VkImage, int,
		uint32_t, const void *, int);
	void (*GetImageSubresourceLayout)(VkDevice, VkImage,
		const struct VkImageSubresource *, struct VkSubresourceLayout *);
	void *(*GetDeviceProcAddr)(VkDevice, const char *);
	VkResult (*GetMemoryHostPointerPropertiesEXT)(VkDevice, VkFlags,
		const void *, struct VkMemoryHostPointerPropertiesEXT *);
	VkResult (*GetMemoryFdKHR)(VkDevice, const struct VkMemoryGetFdInfoKHR *,
		int *);
	VkResult (*GetMemoryFdPropertiesKHR)(VkDevice, VkFlags, int,
		struct VkMemoryFdPropertiesKHR *);
	VkResult (*GetFenceFdKHR)(VkDevice, const struct VkFenceGetFdInfoKHR *,
		int *);
};

/* -------------------------------------------------------------------------- */
/* Optional virglrenderer dynamic ABI (VIRGL_RENDERER_VENUS)                  */
/* -------------------------------------------------------------------------- */

#include "venus_guestd_blob_import.h"
#include "venus_s3_helpers.h"
#include "venus_guestd_vk_mem.h"
#include "venus_exact_sync.h"

/* Exact virglrenderer 1.2.0 init flags (verified from virglrenderer.h) */
#define VIRGL_RENDERER_THREAD_SYNC		(1U << 1)
#define VIRGL_RENDERER_USE_EXTERNAL_BLOB	(1U << 5)
#define VIRGL_RENDERER_VENUS			(1U << 6)
#define VIRGL_RENDERER_NO_VIRGL			(1U << 7)
#define VIRGL_RENDERER_ASYNC_FENCE_CB		(1U << 8)
#define VIRGL_RENDERER_RENDER_SERVER		(1U << 9)

struct virgl_renderer_callbacks {
	int version;
	void (*write_fence)(void *cookie, uint32_t fence);
	void *(*create_gl_context)(void *cookie, int scanout_idx, void *param);
	void (*destroy_gl_context)(void *cookie, void *ctx);
	int (*make_current)(void *cookie, int scanout_idx, void *ctx);
	int (*get_drm_fd)(void *cookie);
	void (*write_context_fence)(void *cookie, uint32_t ctx_id,
		uint32_t ring_idx, uint64_t fence_id);
	int (*get_server_fd)(void *cookie, uint32_t version);
};

struct virgl_renderer_resource_create_blob_args {
	uint32_t res_handle;
	uint32_t ctx_id;
	uint32_t blob_mem;
	uint32_t blob_flags;
	uint64_t blob_id;
	uint64_t size;
	const struct iovec *iovecs;
	uint32_t num_iovs;
};

struct virgl_funcs {
	void *lib;
	bool active;
	int (*init)(void *cookie, int flags, struct virgl_renderer_callbacks *cb);
	void (*cleanup)(void *cookie);
	void (*poll)(void);
	void (*get_cap_set)(uint32_t set, uint32_t *max_ver, uint32_t *max_size);
	void (*fill_caps)(uint32_t set, uint32_t version, void *caps);
	int (*context_create_with_flags)(uint32_t ctx_id, uint32_t ctx_flags,
		uint32_t nlen, const char *name);
	void (*context_destroy)(uint32_t handle);
	void (*context_poll)(uint32_t ctx_id);
	int (*context_get_poll_fd)(uint32_t ctx_id);
	int (*resource_create_blob)(
		const struct virgl_renderer_resource_create_blob_args *args);
	int (*resource_import_blob)(
		const struct virgl_renderer_resource_import_blob_args *args);
	int (*resource_map)(uint32_t res_handle, void **map, uint64_t *out_size);
	int (*resource_unmap)(uint32_t res_handle);
	int (*resource_get_map_info)(uint32_t res_handle, uint32_t *map_info);
	int (*resource_export_blob)(uint32_t res_id, uint32_t *fd_type, int *fd);
	void (*resource_unref)(uint32_t res_handle);
	void (*ctx_attach_resource)(int ctx_id, int res_handle);
	void (*ctx_detach_resource)(int ctx_id, int res_handle);
	int (*submit_cmd)(void *buffer, int ctx_id, int ndw);
	int (*context_create_fence)(uint32_t ctx_id, uint32_t flags,
		uint32_t ring_idx, uint64_t fence_id);
};

/* -------------------------------------------------------------------------- */
/* Guest Daemon State                                                         */
/* -------------------------------------------------------------------------- */

#define GUESTD_MAX_CONTEXTS		128U
#define GUESTD_MAX_BLOBS		512U
#define GUESTD_MAX_LOOPBACK_CONNS	32U
#define GUESTD_CLIENT_BURST_LIMIT	4U

struct guest_blob_entry {
	bool in_use;
	bool use_virgl;
	bool exact_res_id;
	bool dmabuf_scanout;
	uint32_t owner_ch;
	uint32_t resource_id;
	uint32_t ctx_id;
	uint32_t blob_mem;
	uint32_t blob_flags;
	uint64_t shm_offset;
	uint64_t size;
	struct iovec iov;
	void *virgl_map;
	uint64_t virgl_map_size;
	uint32_t virgl_map_info;
	uint8_t *sync_shadow;
	size_t sync_shadow_size;
	uint64_t stat_u_dirty_bytes;
	uint64_t stat_r_dirty_bytes;
	int export_fd;
	uint32_t export_fd_type;
	uint32_t scanout_token;
	uint32_t scanout_delegate_pid;
	/* Mode-B zero-readback GPU scanout import state */
	uint32_t scanout_width;
	uint32_t scanout_height;
	uint32_t scanout_stride;
	uint32_t scanout_format;
	uint64_t scanout_offset;
	VkBuffer scanout_vk_buf;
	VkDeviceMemory scanout_vk_mem;
	void *scanout_vk_buf_ptr;	/* Non-NULL only for SHM staging fallback */
	VkImage scanout_vk_img;
	VkDeviceMemory scanout_vk_img_mem;
	void *scanout_shm_map;		/* Non-NULL only for VIRGL_BLOB_FD_TYPE_SHM */
	size_t scanout_shm_size;
};

struct guest_ctx_entry {
	bool in_use;
	bool use_virgl;
	uint32_t owner_ch;
	uint32_t ctx_id;
	uint32_t capset_id;
	int virgl_poll_fd;
	char name[64];
};

#include <graphics/venus/venus_vk_wire.h>

#define GUESTD_MAX_CTXS_PER_CLIENT		32U
#define GUESTD_MAX_BLOBS_PER_CLIENT		256U
#define GUESTD_MAX_SCANOUT_BLOBS_PER_CLIENT	8U
#define GUESTD_MAX_DETACHED_BLOB_BYTES		(512ULL << 20)
#define GUESTD_MAX_CS_BYTES			(4U << 20)

struct guestd_state;
struct rvk_exec_state;
struct rvk_img_entry;
struct kms_state;
struct guest_video_state;
struct guest_audio_state;
static bool guestd_video_token_in_use(struct guestd_state *g, uint32_t tok);
static bool guestd_video_find_scanout(struct guestd_state *g, uint32_t owner_ch,
	uint32_t scanout_token, VkBuffer *out_buf, VkImage *out_img,
	uint32_t *out_w, uint32_t *out_h, uint32_t *out_stride);
static void guestd_video_cleanup_channel(struct guestd_state *g, uint32_t ch);
static void guestd_audio_cleanup_channel(struct guestd_state *g, uint32_t ch);
static bool guestd_shm_range_valid(const struct guestd_state *g, uint64_t offset, uint64_t len);
static bool guestd_shm_range_valid_ch(const struct guestd_state *g, uint32_t ch, uint64_t offset, uint64_t len);
static void guestd_push_g2h(struct guestd_state *g, const struct venus_msg_header *hdr,
	const void *payload, uint32_t payload_len);
static void guestd_push_g2h_ch(struct guestd_state *g, uint32_t ch,
	const struct venus_msg_header *hdr, const void *payload, uint32_t payload_len);
static bool guestd_kms_worker_submit(struct guestd_state *g,
	const struct venus_msg_header *req, const struct venus_cmd_kms_present_frame *cmd);
static void guestd_kms_worker_wait_idle(struct guestd_state *g);
static bool guestd_kms_worker_is_busy(struct guestd_state *g);
static void guestd_drain_kms_wake_pipe(struct guestd_state *g);
static void guestd_signal_fence(struct guestd_state *g, uint32_t ctx_id,
	uint32_t ring_idx, uint64_t fence_id);
static struct rvk_img_entry *guestd_find_overlay_img(struct guestd_state *g,
	uint32_t owner_ch, uint32_t vk_image_id);
static struct guest_blob_entry *guestd_find_scanout_blob(struct guestd_state *g,
	uint32_t owner_ch, uint32_t scanout_token);
static uint64_t monotonic_ns(void);
static uint32_t vk_find_memory_type(const struct VkPhysicalDeviceMemoryProperties *props,
	uint32_t type_filter, VkFlags required);
static uint32_t vk_find_host_staging_memory_type(
	const struct VkPhysicalDeviceMemoryProperties *props, uint32_t type_filter);

#define GUESTD_MAX_PENDING_FENCES	64U
#define GUESTD_INTERNAL_BARRIER_FENCE_BIT	(1ULL << 63)

struct guestd_pending_fence {
	uint64_t fence_id;
	uint32_t ctx_id;
};

struct guestd_channel {
	bool active;
	bool faulted;			/* SEC-25/SEC-26: quarantined on protocol/ring fault */
	uint32_t failed_gen;		/* SEC-26/SEC-49: last rejected directory generation */
	uint32_t g2h_head_shadow;	/* SEC-25: guest-private G2H head shadow */
	uint32_t channel_id;
	uint32_t generation;
	uint32_t peer_pid;		/* Broker-authenticated host PID snapshot */
	uint32_t flags;			/* VENUS_CHAN_FLAG_* */
	uint8_t *shm_base;
	uint64_t shm_size;
	uint64_t bar4_offset;		/* BAR4 byte offset for PCI ch >= 1 */
	struct venus_shm_layout shm_layout;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;
	struct rvk_exec_state *rvk;
	uint64_t highest_completed_fence;
	uint64_t max_signaled_fence;
	struct guestd_pending_fence pending_fences[GUESTD_MAX_PENDING_FENCES];
	uint32_t pending_fence_count;
	int shm_fd;			/* Loopback private SHM fd, or -1 */
	int client_fd;			/* Loopback attached socket fd, or -1 */
	pthread_mutex_t g2h_lock;	/* Serializes G2H pushes (e.g. ch0 KMS worker) */
};

struct guestd_kms_worker {
	pthread_t thread;
	bool started;
	pthread_mutex_t lock;
	pthread_cond_t work_cond;
	pthread_cond_t idle_cond;
	bool stop;
	bool busy;
	struct venus_msg_header req;
	struct venus_cmd_kms_present_frame cmd;
};

struct guestd_lb_conn {
	int fd;
	bool attached;
	uint32_t channel_id;
	uint32_t peer_pid;
	uint32_t peer_uid;
	uint8_t rx_buf[sizeof(struct venus_ctrl_msg)];
	size_t rx_len;
};

struct guestd_state {
	bool loopback;
	bool allow_legacy_vk;		/* SEC-52: opt-in for legacy VK_EXEC/PRESENT_BLIT in --pci */
	bool prefer_lavapipe;
	const char *gpu_selector;
	bool verbose;
	uint32_t test_kms_delay_ms;	/* Loopback-only TDD latency injection */
	uint8_t *cs_bounce;		/* SEC-28: guest-private CS bounce buffer */
	size_t cs_bounce_cap;

	/* Currently bound active channel view (points into channels[active_ch]) */
	uint32_t active_ch;
	uint32_t rr_next_ch;
	uint8_t *shm_base;
	uint64_t shm_size;
	struct venus_shm_layout shm_layout;
	struct venus_shm_header *hdr;
	struct venus_ring_view h2g;
	struct venus_ring_view g2h;

	/* Permanent Channel 0 (BAR2) anchor for shutdown + Channel Directory */
	uint8_t *ch0_base;
	uint64_t ch0_size;
	struct venus_shm_header *ch0_hdr;
	struct guestd_channel channels[VENUS_MAX_CHANNELS];

	/* PCI mode */
	volatile uint32_t *bar0;
	int bar0_fd;
	int bar2_fd;
	int bar4_fd;
	int power_fd;
	uint64_t bar4_size;
	bool bar2_has_irq;
	int uio_fd;

	/* Loopback mode */
	int shm_fd;
	int listen_fd;
	struct guestd_lb_conn lb_conns[GUESTD_MAX_LOOPBACK_CONNS];
	char socket_path[108];

	/* Renderer backends */
	struct virgl_funcs virgl;
	struct vk_funcs vk;
	bool vk_ready;
	VkInstance vk_instance;
	VkPhysicalDevice vk_phys;
	VkDevice vk_device;
	VkQueue vk_queue;
	VkCommandPool vk_cmd_pool;
	VkCommandBuffer vk_reusable_cmd[2];
	VkFence vk_reusable_fence[2];
	int vk_slot_sync_fd[2];
	bool vk_slot_in_flight[2];
	uint32_t vk_next_slot;
	uint32_t vk_active_slot;
	uint32_t vk_queue_family;
	uint32_t vk_queue_flags;
	bool vk_has_ext_mem_host;
	bool vk_has_dmabuf_export;
	bool vk_has_drm_modifier;
	bool vk_has_sync_fd_export;
	bool vk_has_video_decode;
	bool vk_has_video_encode;
	bool vk_has_kms_capture;
	bool vk_is_hw_gpu;
	uint32_t next_scanout_token;
	struct VkPhysicalDeviceProperties vk_props;
	struct VkPhysicalDeviceMemoryProperties vk_mem_props;
	struct rvk_exec_state *rvk;
	struct kms_state *kms;
	struct guest_video_state *video;
	struct guest_audio_state *audio;
	struct guestd_kms_worker kms_worker;
	int kms_wake_pipe[2];
	pthread_mutex_t bar0_lock;
	pthread_mutex_t vk_lock;
	pthread_mutex_t blob_sync_locks[GUESTD_MAX_BLOBS];
	uint64_t exact_eligible_mask[GUESTD_MAX_BLOBS / 64U];
	size_t sync_shadow_total_bytes;
	size_t last_rhit_idx;
	uint64_t exact_stat_u_calls;
	uint64_t exact_stat_u_ns;
	uint64_t exact_stat_u_scan_bytes;
	uint64_t exact_stat_u_dirty_bytes;
	uint64_t exact_stat_r_calls;
	uint64_t exact_stat_rhint_calls;
	uint64_t exact_stat_r_ns;
	uint64_t exact_stat_r_dirty_bytes;
	int exact_sync_listen_fd;
	pthread_t exact_sync_thread;
	bool exact_sync_thread_started;

	/* Active contexts & blobs (tagged with owner_ch) */
	struct guest_ctx_entry contexts[GUESTD_MAX_CONTEXTS];
	struct guest_blob_entry blobs[GUESTD_MAX_BLOBS];
	uint64_t highest_completed_fence;
	uint32_t internal_barrier_vctx;
	uint64_t internal_barrier_fence;
	uint64_t internal_barrier_seq;
	bool internal_barrier_done;

	/* Hybrid Multi-GPU PRIME Offload & Battery-Aware dGPU Policy */
	bool hybrid_has_igpu;
	bool hybrid_has_dgpu;
	bool hybrid_dgpu_active;
	bool hybrid_dgpu_runtime_pm;
	bool hybrid_host_on_ac;
	bool test_hybrid_dgpu;
	uint32_t hybrid_dgpu_policy;
	VkPhysicalDevice vk_phys_igpu;
	VkPhysicalDevice vk_phys_dgpu;
	char hybrid_igpu_name[64];
	char hybrid_dgpu_name[64];
	char hybrid_dgpu_pci_bdf[32];
	char hybrid_dgpu_hda_pci_bdf[32];
};

static bool read_hex_file(const char *path, uint32_t *out_val);
static bool is_valid_pci_bdf(const char *s);

static volatile sig_atomic_t g_quit = 0;


static void
on_signal(int sig)
{
	(void)sig;
	__atomic_store_n(&g_quit, 1, __ATOMIC_RELEASE);
}


static uint64_t
monotonic_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}


static void
guestd_select_channel(struct guestd_state *g, uint32_t ch)
{
	struct guestd_channel *c = &g->channels[ch];
	g->active_ch = ch;
	g->shm_base = c->shm_base;
	g->shm_size = c->shm_size;
	g->shm_layout = c->shm_layout;
	g->hdr = c->hdr;
	g->h2g = c->h2g;
	g->g2h = c->g2h;
	g->rvk = c->rvk;
	g->highest_completed_fence = c->highest_completed_fence;
}


static void
guestd_save_channel(struct guestd_state *g)
{
	struct guestd_channel *c = &g->channels[g->active_ch];
	if (c->rvk != g->rvk) {
		pthread_mutex_lock(&g->vk_lock);
		c->rvk = g->rvk;
		pthread_mutex_unlock(&g->vk_lock);
	}
	c->highest_completed_fence = g->highest_completed_fence;
}


static void
guestd_kick_host_ch(struct guestd_state *g, uint32_t ch)
{
	if (ch >= VENUS_MAX_CHANNELS)
		ch = 0;
	struct guestd_channel *c = &g->channels[ch];
	uint32_t ch_bit = 1U << ch;

	if (!g->loopback && g->bar0 != NULL) {
		/* Suppress costly nested BAR0 MMIO VM-exits while host is spinning. */
		venus_atomic_fence_seq();
		if (c->hdr != NULL &&
		    venus_atomic_load_acq(&c->hdr->host_waiting) != 0) {
			if (g->ch0_hdr != NULL &&
			    g->ch0_hdr->channel_dir.magic == VENUS_CHAN_DIR_MAGIC) {
				venus_atomic_fetch_or_acq_rel(
					&g->ch0_hdr->channel_dir.g2h_notify_mask, ch_bit);
			}
			pthread_mutex_lock(&g->bar0_lock);
			g->bar0[VENUS_REG_DOORBELL_G2H / 4U] = ch_bit;
			pthread_mutex_unlock(&g->bar0_lock);
			venus_atomic_fetch_add_rlx(&c->hdr->g2h_doorbells, 1);
		}
		return;
	} else if (g->loopback) {
		struct venus_ctrl_msg ev;
		memset(&ev, 0, sizeof(ev));
		ev.magic = VENUS_CTRL_MAGIC;
		ev.type = VENUS_CTRL_GUEST_EVENT;
		ev.channel_id = ch;
		int cfd = c->client_fd;
		if (cfd >= 0) {
			(void)send(cfd, &ev, sizeof(ev),
				MSG_DONTWAIT | MSG_NOSIGNAL);
		}
	}
	if (c->hdr != NULL)
		venus_atomic_fetch_add_rlx(&c->hdr->g2h_doorbells, 1);
}


static void
guestd_fault_channel_ex(struct guestd_state *g, uint32_t ch,
	const char *reason, int err)
{
	if (ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[ch];
	if (c->faulted)
		return;
	c->faulted = true;

	uint32_t h2g_head = (c->h2g.head != NULL)
		? venus_atomic_load_acq(c->h2g.head) : 0U;
	uint32_t h2g_tail = (c->h2g.tail != NULL)
		? venus_atomic_load_rlx(c->h2g.tail) : 0U;
	uint32_t g2h_head = (c->g2h.head != NULL)
		? venus_atomic_load_rlx(c->g2h.head) : 0U;
	uint32_t g2h_tail = (c->g2h.tail != NULL)
		? venus_atomic_load_acq(c->g2h.tail) : 0U;

	if (reason != NULL && strcmp(reason, "h2g_pop") == 0 &&
	    c->h2g.buf != NULL && venus_is_power_of_two(c->h2g.capacity)) {
		struct venus_msg_header raw_hdr;
		memset(&raw_hdr, 0, sizeof(raw_hdr));
		venus_ring_copy_out(c->h2g.buf, c->h2g.capacity, h2g_tail,
			&raw_hdr, (uint32_t)sizeof(raw_hdr));
		fprintf(stderr,
			"venus_guestd: faulting ch=%u (%s rc=%d gen=%u "
			"h2g=%u/%u(cap=%u) g2h=%u/%u(cap=%u) "
			"hdr.magic=0x%08x hdr.opcode=%u hdr.payload=%u hdr.req=%llu)\n",
			ch, reason, err, c->generation,
			h2g_head, h2g_tail, c->h2g.capacity,
			g2h_head, g2h_tail, c->g2h.capacity,
			raw_hdr.magic, raw_hdr.opcode, raw_hdr.payload_size,
			(unsigned long long)raw_hdr.request_id);
	} else {
		fprintf(stderr,
			"venus_guestd: faulting ch=%u (%s rc=%d gen=%u "
			"h2g=%u/%u(cap=%u) g2h=%u/%u(cap=%u))\n",
			ch, reason != NULL ? reason : "unknown", err, c->generation,
			h2g_head, h2g_tail, c->h2g.capacity,
			g2h_head, g2h_tail, c->g2h.capacity);
	}

	if (c->hdr != NULL) {
		uint32_t st = venus_atomic_load_rlx(&c->hdr->guest_status);
		venus_atomic_store_rel(&c->hdr->guest_status, st | VENUS_STATUS_ERROR);
	}
	guestd_kick_host_ch(g, ch);
}


static void
guestd_push_g2h_ch(struct guestd_state *g, uint32_t ch,
	const struct venus_msg_header *hdr,
	const void *payload, uint32_t payload_len)
{
	if (ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[ch];
	if (c->faulted || c->hdr == NULL)
		return;
	bool need_notify = false;
	int tries = 0;
	/* SEC-25: Bound G2H stall retries on client channels so a malicious client
	 * cannot freeze the single-threaded event loop or starve Channel 0 KMS. */
	int max_tries = (ch == 0) ? 200 : 4;
	useconds_t backoff_us = (ch == 0) ? 200U : 100U;

	while (tries++ < max_tries && !__atomic_load_n(&g_quit, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&c->g2h_lock);
		if (ch > 0 && venus_atomic_load_rlx(c->g2h.head) != c->g2h_head_shadow) {
			pthread_mutex_unlock(&c->g2h_lock);
			guestd_fault_channel_ex(g, ch, "g2h_head_tampered", VENUS_ERR_PROTO);
			return;
		}
		int rc = venus_ring_push(&c->g2h, hdr, payload, payload_len,
			&need_notify);
		if (rc == 0) {
			c->g2h_head_shadow = venus_atomic_load_rlx(c->g2h.head);
			if (c->hdr != NULL)
				venus_atomic_fetch_add_rlx(&c->hdr->g2h_messages, 1);
		}
		pthread_mutex_unlock(&c->g2h_lock);

		if (rc == 0) {
			if (need_notify)
				guestd_kick_host_ch(g, ch);
			return;
		}
		if (rc == VENUS_ERR_PROTO) {
			guestd_fault_channel_ex(g, ch, "g2h_push_proto", rc);
			return;
		}
		if (rc != VENUS_ERR_AGAIN)
			return;
		guestd_kick_host_ch(g, ch);
		if (tries < max_tries)
			usleep(backoff_us);
	}
	if (ch > 0)
		guestd_fault_channel_ex(g, ch, "g2h_full_timeout", VENUS_ERR_AGAIN);
}


static void
guestd_push_g2h(struct guestd_state *g, const struct venus_msg_header *hdr,
	const void *payload, uint32_t payload_len)
{
	guestd_push_g2h_ch(g, g->active_ch, hdr, payload, payload_len);
}


static void
guestd_track_pending_fence(struct guestd_state *g, uint32_t ctx_id,
	uint64_t fence_id)
{
	if (fence_id == 0 || g->active_ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[g->active_ch];
	for (uint32_t i = 0; i < c->pending_fence_count; i++) {
		if (c->pending_fences[i].fence_id == fence_id)
			return;
	}
	if (c->pending_fence_count < GUESTD_MAX_PENDING_FENCES) {
		c->pending_fences[c->pending_fence_count].fence_id = fence_id;
		c->pending_fences[c->pending_fence_count].ctx_id = ctx_id;
		c->pending_fence_count++;
	}
}


static void
guestd_untrack_pending_fence(struct guestd_state *g, uint64_t fence_id)
{
	if (fence_id == 0 || g->active_ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[g->active_ch];
	for (uint32_t i = 0; i < c->pending_fence_count; i++) {
		if (c->pending_fences[i].fence_id == fence_id) {
			c->pending_fences[i] =
				c->pending_fences[c->pending_fence_count - 1U];
			c->pending_fence_count--;
			return;
		}
	}
}


static void
guestd_advance_fence_watermark(struct guestd_state *g)
{
	if (g->active_ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[g->active_ch];
	uint64_t watermark = c->max_signaled_fence;
	for (uint32_t i = 0; i < c->pending_fence_count; i++) {
		uint64_t p = c->pending_fences[i].fence_id;
		if (p > 0 && p - 1ULL < watermark)
			watermark = p - 1ULL;
	}
	if (watermark > g->highest_completed_fence) {
		g->highest_completed_fence = watermark;
		venus_atomic_store_rel(&g->hdr->completed_fence, watermark);
	}
}


static void
guestd_purge_ctx_pending_fences(struct guestd_state *g, uint32_t ctx_id)
{
	if (ctx_id == 0 || g->active_ch >= VENUS_MAX_CHANNELS)
		return;
	struct guestd_channel *c = &g->channels[g->active_ch];
	uint32_t i = 0;
	while (i < c->pending_fence_count) {
		if (c->pending_fences[i].ctx_id == ctx_id) {
			c->pending_fences[i] =
				c->pending_fences[c->pending_fence_count - 1U];
			c->pending_fence_count--;
		} else {
			i++;
		}
	}
	guestd_advance_fence_watermark(g);
}


static void
guestd_signal_fence(struct guestd_state *g, uint32_t ctx_id,
	uint32_t ring_idx, uint64_t fence_id)
{
	if (fence_id == 0)
		return;

	if (g->active_ch < VENUS_MAX_CHANNELS) {
		struct guestd_channel *c = &g->channels[g->active_ch];
		guestd_untrack_pending_fence(g, fence_id);
		if (fence_id > c->max_signaled_fence)
			c->max_signaled_fence = fence_id;
		guestd_advance_fence_watermark(g);
	} else if (fence_id > g->highest_completed_fence) {
		g->highest_completed_fence = fence_id;
		venus_atomic_store_rel(&g->hdr->completed_fence, fence_id);
	}

	struct venus_msg_header hdr;
	struct venus_evt_fence_signal evt;
	memset(&hdr, 0, sizeof(hdr));
	hdr.opcode = VENUS_EVT_FENCE_SIGNAL;
	hdr.ctx_id = ctx_id;

	evt.fence_id = fence_id;
	evt.ring_idx = ring_idx;
	evt.flags = 0;

	guestd_push_g2h(g, &hdr, &evt, sizeof(evt));
}


/* -------------------------------------------------------------------------- */
/* Vulkan / lavapipe Direct Backend                                           */
/* -------------------------------------------------------------------------- */

static uint32_t
vk_find_memory_type(const struct VkPhysicalDeviceMemoryProperties *props,
	uint32_t type_filter, VkFlags required)
{
	uint32_t i;
	for (i = 0; i < props->memoryTypeCount; i++) {
		if ((type_filter & (1U << i)) != 0 &&
		    (props->memoryTypes[i].propertyFlags & required) == required)
			return i;
	}
	return UINT32_MAX;
}

static uint32_t
vk_find_host_staging_memory_type(
	const struct VkPhysicalDeviceMemoryProperties *props, uint32_t type_filter)
{
	if (props == NULL)
		return UINT32_MAX;
	struct venus_vk_mem_props vp;
	memset(&vp, 0, sizeof(vp));
	vp.memoryTypeCount = props->memoryTypeCount <= 32U ? props->memoryTypeCount : 32U;
	for (uint32_t i = 0; i < vp.memoryTypeCount; i++) {
		vp.memoryTypes[i].propertyFlags = props->memoryTypes[i].propertyFlags;
		vp.memoryTypes[i].heapIndex = props->memoryTypes[i].heapIndex;
	}
	return venus_vk_find_host_staging_memory_type(&vp, type_filter);
}


static bool
guestd_init_vulkan(struct guestd_state *g)
{
	venus_crash_set_stage("vk:dlopen");
	g->vk_slot_sync_fd[0] = -1;
	g->vk_slot_sync_fd[1] = -1;
	struct vk_funcs *vk = &g->vk;
	vk->lib = dlopen("libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL);
	if (vk->lib == NULL)
		return false;

#define LOAD_VK(name) do { \
	*(void **)(&vk->name) = dlsym(vk->lib, "vk" #name); \
	if (vk->name == NULL) goto fail; \
} while (0)

	LOAD_VK(CreateInstance);
	LOAD_VK(DestroyInstance);
	LOAD_VK(EnumeratePhysicalDevices);
	LOAD_VK(GetPhysicalDeviceProperties);
	LOAD_VK(GetPhysicalDeviceMemoryProperties);
	LOAD_VK(GetPhysicalDeviceQueueFamilyProperties);
	LOAD_VK(CreateDevice);
	LOAD_VK(DestroyDevice);
	LOAD_VK(GetDeviceQueue);
	LOAD_VK(CreateCommandPool);
	LOAD_VK(DestroyCommandPool);
	LOAD_VK(AllocateCommandBuffers);
	LOAD_VK(FreeCommandBuffers);
	LOAD_VK(CreateImage);
	LOAD_VK(DestroyImage);
	LOAD_VK(GetImageMemoryRequirements);
	LOAD_VK(BindImageMemory);
	LOAD_VK(CreateImageView);
	LOAD_VK(DestroyImageView);
	LOAD_VK(CreateShaderModule);
	LOAD_VK(DestroyShaderModule);
	LOAD_VK(CreateRenderPass);
	LOAD_VK(DestroyRenderPass);
	LOAD_VK(CreateFramebuffer);
	LOAD_VK(DestroyFramebuffer);
	LOAD_VK(CreatePipelineLayout);
	LOAD_VK(DestroyPipelineLayout);
	LOAD_VK(CreateGraphicsPipelines);
	LOAD_VK(DestroyPipeline);
	LOAD_VK(CreateBuffer);
	LOAD_VK(DestroyBuffer);
	LOAD_VK(GetBufferMemoryRequirements);
	LOAD_VK(BindBufferMemory);
	LOAD_VK(AllocateMemory);
	LOAD_VK(FreeMemory);
	LOAD_VK(MapMemory);
	LOAD_VK(UnmapMemory);
	LOAD_VK(CreateFence);
	LOAD_VK(DestroyFence);
	LOAD_VK(ResetFences);
	LOAD_VK(WaitForFences);
	LOAD_VK(ResetCommandBuffer);
	LOAD_VK(BeginCommandBuffer);
	LOAD_VK(EndCommandBuffer);
	LOAD_VK(CmdBeginRenderPass);
	LOAD_VK(CmdEndRenderPass);
	LOAD_VK(CmdBindPipeline);
	LOAD_VK(CmdBindVertexBuffers);
	LOAD_VK(CmdPushConstants);
	LOAD_VK(CmdDraw);
	LOAD_VK(CmdPipelineBarrier);
	LOAD_VK(CmdClearColorImage);
	LOAD_VK(CmdCopyImageToBuffer);
	LOAD_VK(QueueSubmit);
#undef LOAD_VK

#define LOAD_VK_OPT(name) do { \
	*(void **)(&vk->name) = dlsym(vk->lib, "vk" #name); \
} while (0)
	LOAD_VK_OPT(EnumerateDeviceExtensionProperties);
	LOAD_VK_OPT(DeviceWaitIdle);
	LOAD_VK_OPT(CreateDescriptorSetLayout);
	LOAD_VK_OPT(DestroyDescriptorSetLayout);
	LOAD_VK_OPT(CreateDescriptorPool);
	LOAD_VK_OPT(DestroyDescriptorPool);
	LOAD_VK_OPT(AllocateDescriptorSets);
	LOAD_VK_OPT(UpdateDescriptorSets);
	LOAD_VK_OPT(CreateComputePipelines);
	LOAD_VK_OPT(CmdSetViewport);
	LOAD_VK_OPT(CmdSetScissor);
	LOAD_VK_OPT(CmdBindIndexBuffer);
	LOAD_VK_OPT(CmdBindDescriptorSets);
	LOAD_VK_OPT(CmdDrawIndexed);
	LOAD_VK_OPT(CmdDispatch);
	LOAD_VK_OPT(CmdCopyBuffer);
	LOAD_VK_OPT(CmdCopyBufferToImage);
	LOAD_VK_OPT(CmdCopyImage);
	LOAD_VK_OPT(CmdBlitImage);
	LOAD_VK_OPT(GetImageSubresourceLayout);
	LOAD_VK_OPT(GetDeviceProcAddr);
#undef LOAD_VK_OPT

	uint32_t api_ver = VK_API_VERSION_1_0;
	VkResult (*fn_enum_inst_ver)(uint32_t *) = NULL;
	*(void **)(&fn_enum_inst_ver) = dlsym(vk->lib, "vkEnumerateInstanceVersion");
	if (fn_enum_inst_ver != NULL) {
		uint32_t inst_ver = 0;
		if (fn_enum_inst_ver(&inst_ver) == VK_SUCCESS && inst_ver >= ((1U << 22) | (1U << 12)))
			api_ver = (1U << 22) | (1U << 12); /* Vulkan 1.1 */
	}

	struct VkApplicationInfo app;
	memset(&app, 0, sizeof(app));
	app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
	app.pApplicationName = "renku-venus-guestd";
	app.applicationVersion = 1;
	app.pEngineName = "RenkuOS-ReverseVenus";
	app.engineVersion = 1;
	app.apiVersion = api_ver;

	struct VkInstanceCreateInfo ici;
	memset(&ici, 0, sizeof(ici));
	ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
	ici.pApplicationInfo = &app;

	venus_crash_set_stage("vk:create_instance");
	g->vk_instance = NULL;
	if (vk->CreateInstance(&ici, NULL, &g->vk_instance) != VK_SUCCESS ||
	    g->vk_instance == NULL) {
		g->vk_instance = NULL;
		goto fail;
	}

	venus_crash_set_stage("vk:enum_phys");
	uint32_t dev_count = 0;
	if (vk->EnumeratePhysicalDevices(g->vk_instance, &dev_count, NULL) != VK_SUCCESS ||
	    dev_count == 0)
		goto fail;

	if (dev_count > 16)
		dev_count = 16;
	VkPhysicalDevice devs[16];
	memset(devs, 0, sizeof(devs));
	VkResult enum_rc = vk->EnumeratePhysicalDevices(g->vk_instance, &dev_count, devs);
	if ((enum_rc != VK_SUCCESS && enum_rc != VK_INCOMPLETE) || dev_count == 0)
		goto fail;

	/* Select GPU according to --gpu (auto|discrete|integrated|cpu|<substr>). */
	uint32_t chosen = 0;
	int best_score = -1;
	uint32_t i;
	for (i = 0; i < dev_count; i++) {
		struct VkPhysicalDeviceProperties props;
		memset(&props, 0, sizeof(props));
		vk->GetPhysicalDeviceProperties(devs[i], &props);
		if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
		    && !g->hybrid_has_igpu) {
			g->hybrid_has_igpu = true;
			g->vk_phys_igpu = devs[i];
			snprintf(g->hybrid_igpu_name, sizeof(g->hybrid_igpu_name), "%.*s",
				(int)(sizeof(g->hybrid_igpu_name) - 1), props.deviceName);
		} else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
		    && !g->hybrid_has_dgpu) {
			g->hybrid_has_dgpu = true;
			g->vk_phys_dgpu = devs[i];
			snprintf(g->hybrid_dgpu_name, sizeof(g->hybrid_dgpu_name), "%.*s",
				(int)(sizeof(g->hybrid_dgpu_name) - 1), props.deviceName);
		}
		bool is_cpu = (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU)
			|| (strstr(props.deviceName, "llvmpipe") != NULL)
			|| (strstr(props.deviceName, "lavapipe") != NULL);
		int score = 0;

		if (g->gpu_selector != NULL && g->gpu_selector[0] != '\0') {
			if (strcmp(g->gpu_selector, "discrete") == 0) {
				score = (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) ? 100 : 1;
			} else if (strcmp(g->gpu_selector, "integrated") == 0) {
				score = (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) ? 100 : 1;
			} else if (strcmp(g->gpu_selector, "cpu") == 0) {
				score = is_cpu ? 100 : 1;
			} else if (strcmp(g->gpu_selector, "auto") == 0) {
				if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU)
					score = 100;
				else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU)
					score = 80;
				else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU)
					score = 50;
				else
					score = 20;
			} else {
				score = (strstr(props.deviceName, g->gpu_selector) != NULL) ? 100 : 1;
			}
		} else if (g->prefer_lavapipe) {
			score = is_cpu ? 100 : 10;
		} else {
			if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU)
				score = 100;
			else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU)
				score = 80;
			else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU)
				score = 50;
			else
				score = 20;
		}

		if (score > best_score) {
			best_score = score;
			chosen = i;
		}
	}

	g->vk_phys = devs[chosen];
	/*
	 * On hybrid iGPU+dGPU topologies (when not explicitly pinned to discrete),
	 * keep the always-on KMS compositor VkDevice on the iGPU so the dGPU holds
	 * zero persistent FDs and can enter PCI D3cold when inactive on battery.
	 */
	if (g->hybrid_has_igpu && g->hybrid_has_dgpu && g->vk_phys_igpu != NULL
	    && !g->prefer_lavapipe
	    && (g->gpu_selector == NULL || strcmp(g->gpu_selector, "auto") == 0)) {
		g->vk_phys = g->vk_phys_igpu;
	}
	if (g->vk_phys == NULL)
		goto fail;
	memset(&g->vk_props, 0, sizeof(g->vk_props));
	vk->GetPhysicalDeviceProperties(g->vk_phys, &g->vk_props);
	vk->GetPhysicalDeviceMemoryProperties(g->vk_phys, &g->vk_mem_props);
	{
		char mline[384];
		int pos = snprintf(mline, sizeof(mline), "venus_guestd: VkMemoryTypes (%u):",
			g->vk_mem_props.memoryTypeCount);
		uint32_t ntypes = g->vk_mem_props.memoryTypeCount;
		if (ntypes > 32U)
			ntypes = 32U;
		for (uint32_t mi = 0; mi < ntypes && pos > 0 && (size_t)pos < sizeof(mline) - 24U; mi++) {
			int w = snprintf(mline + pos, sizeof(mline) - (size_t)pos,
				" [%u:h%u=0x%x]", mi,
				g->vk_mem_props.memoryTypes[mi].heapIndex,
				g->vk_mem_props.memoryTypes[mi].propertyFlags);
			if (w <= 0)
				break;
			pos += w;
		}
		fprintf(stderr, "%s\n", mline);
	}
	g->vk_is_hw_gpu = (g->vk_props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU)
		|| (g->vk_props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU);

	/* Probe optional zero-copy, DMA-BUF export, and Vulkan Video extensions */
	g->vk_has_ext_mem_host = false;
	g->vk_has_dmabuf_export = false;
	g->vk_has_drm_modifier = false;
	g->vk_has_video_decode = false;
	bool has_ext_mem = false;
	bool has_ext_mem_fd = false;
	bool has_ext_mem_dmabuf = false;
	bool has_get_mem_req2 = false;
	bool has_dedicated_alloc = false;
	bool has_drm_modifier = false;
	bool has_img_fmt_list = false;
	bool has_bind_mem2 = false;
	bool has_ycbcr_conv = false;
	bool has_maint1 = false;
	bool has_ext_fence = false;
	bool has_ext_fence_fd = false;
	venus_crash_set_stage("vk:enum_dev_exts");
	if (vk->EnumerateDeviceExtensionProperties != NULL) {
		uint32_t ext_cnt = 0;
		if (vk->EnumerateDeviceExtensionProperties(g->vk_phys, NULL, &ext_cnt, NULL) == VK_SUCCESS &&
		    ext_cnt > 0 && ext_cnt < 1024) {
			struct VkExtensionProperties *exts = (struct VkExtensionProperties *)
				calloc(ext_cnt, sizeof(*exts));
			if (exts != NULL) {
				if (vk->EnumerateDeviceExtensionProperties(g->vk_phys, NULL, &ext_cnt, exts) == VK_SUCCESS) {
					for (uint32_t e = 0; e < ext_cnt; e++) {
						if (strcmp(exts[e].extensionName, "VK_EXT_external_memory_host") == 0)
							g->vk_has_ext_mem_host = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_external_memory") == 0)
							has_ext_mem = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_external_memory_fd") == 0)
							has_ext_mem_fd = true;
						else if (strcmp(exts[e].extensionName, "VK_EXT_external_memory_dma_buf") == 0)
							has_ext_mem_dmabuf = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_get_memory_requirements2") == 0)
							has_get_mem_req2 = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_dedicated_allocation") == 0)
							has_dedicated_alloc = true;
						else if (strcmp(exts[e].extensionName, "VK_EXT_image_drm_format_modifier") == 0)
							has_drm_modifier = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_image_format_list") == 0)
							has_img_fmt_list = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_bind_memory2") == 0)
							has_bind_mem2 = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_sampler_ycbcr_conversion") == 0)
							has_ycbcr_conv = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_maintenance1") == 0)
							has_maint1 = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_external_fence") == 0)
							has_ext_fence = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_external_fence_fd") == 0)
							has_ext_fence_fd = true;
						else if (strcmp(exts[e].extensionName, "VK_KHR_video_decode_queue") == 0)
							g->vk_has_video_decode = true;
					}
				}
				free(exts);
			}
		}
	}
	bool want_dmabuf = g->vk_is_hw_gpu && has_ext_mem_fd && has_ext_mem_dmabuf
		&& vk->GetImageSubresourceLayout != NULL && vk->CmdBlitImage != NULL;
	bool want_drm_modifier = want_dmabuf && has_drm_modifier;

	venus_crash_set_stage("vk:queue_families");
	uint32_t qcount = 0;
	vk->GetPhysicalDeviceQueueFamilyProperties(g->vk_phys, &qcount, NULL);
	if (qcount == 0)
		goto fail;
	if (qcount > 16)
		qcount = 16;
	struct VkQueueFamilyProperties qprops[16];
	memset(qprops, 0, sizeof(qprops));
	vk->GetPhysicalDeviceQueueFamilyProperties(g->vk_phys, &qcount, qprops);
	if (qcount == 0)
		goto fail;

	g->vk_queue_family = UINT32_MAX;
	g->vk_queue_flags = 0;
	for (i = 0; i < qcount; i++) {
		if ((qprops[i].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_TRANSFER_BIT)) != 0) {
			g->vk_queue_family = i;
			g->vk_queue_flags = qprops[i].queueFlags;
			break;
		}
	}
	if (g->vk_queue_family == UINT32_MAX)
		goto fail;

	float prio = 1.0f;
	struct VkDeviceQueueCreateInfo qci;
	memset(&qci, 0, sizeof(qci));
	qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
	qci.queueFamilyIndex = g->vk_queue_family;
	qci.queueCount = 1;
	qci.pQueuePriorities = &prio;

	const char *dev_exts[20];
	uint32_t dev_ext_count = 0;
	if (g->vk_has_ext_mem_host)
		dev_exts[dev_ext_count++] = "VK_EXT_external_memory_host";
	if (want_dmabuf) {
		if (has_ext_mem)
			dev_exts[dev_ext_count++] = "VK_KHR_external_memory";
		dev_exts[dev_ext_count++] = "VK_KHR_external_memory_fd";
		dev_exts[dev_ext_count++] = "VK_EXT_external_memory_dma_buf";
		if (has_get_mem_req2)
			dev_exts[dev_ext_count++] = "VK_KHR_get_memory_requirements2";
		if (has_dedicated_alloc)
			dev_exts[dev_ext_count++] = "VK_KHR_dedicated_allocation";
	}
	bool want_sync_fd = has_ext_fence_fd;
	if (want_sync_fd) {
		if (has_ext_fence)
			dev_exts[dev_ext_count++] = "VK_KHR_external_fence";
		dev_exts[dev_ext_count++] = "VK_KHR_external_fence_fd";
	}
	uint32_t base_dmabuf_ext_count = dev_ext_count;
	if (want_drm_modifier) {
		if (has_img_fmt_list)
			dev_exts[dev_ext_count++] = "VK_KHR_image_format_list";
		if (has_bind_mem2)
			dev_exts[dev_ext_count++] = "VK_KHR_bind_memory2";
		if (has_ycbcr_conv)
			dev_exts[dev_ext_count++] = "VK_KHR_sampler_ycbcr_conversion";
		if (has_maint1)
			dev_exts[dev_ext_count++] = "VK_KHR_maintenance1";
		dev_exts[dev_ext_count++] = "VK_EXT_image_drm_format_modifier";
	}

	struct VkPhysicalDeviceFeatures_min {
		VkBool32 robustBufferAccess;
		VkBool32 reserved[54];
	};
	struct VkPhysicalDeviceFeatures_min avail_feats;
	struct VkPhysicalDeviceFeatures_min enabled_feats;
	memset(&avail_feats, 0, sizeof(avail_feats));
	memset(&enabled_feats, 0, sizeof(enabled_feats));
	venus_crash_set_stage("vk:phys_features");
	void (*fn_get_phys_feats)(VkPhysicalDevice, struct VkPhysicalDeviceFeatures_min *) = NULL;
	*(void **)(&fn_get_phys_feats) = dlsym(vk->lib, "vkGetPhysicalDeviceFeatures");
	if (fn_get_phys_feats != NULL) {
		fn_get_phys_feats(g->vk_phys, &avail_feats);
		if (avail_feats.robustBufferAccess != 0)
			enabled_feats.robustBufferAccess = 1U;
	}

	struct VkDeviceCreateInfo dci;
	memset(&dci, 0, sizeof(dci));
	dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
	dci.queueCreateInfoCount = 1;
	dci.pQueueCreateInfos = &qci;
	dci.enabledExtensionCount = dev_ext_count;
	dci.ppEnabledExtensionNames = dev_ext_count ? dev_exts : NULL;
	dci.pEnabledFeatures = enabled_feats.robustBufferAccess ? &enabled_feats : NULL;

	venus_crash_set_stage("vk:create_device");
	g->vk_device = NULL;
	if (vk->CreateDevice(g->vk_phys, &dci, NULL, &g->vk_device) != VK_SUCCESS ||
	    g->vk_device == NULL) {
		bool created = false;
		g->vk_device = NULL;
		if (want_drm_modifier) {
			/* Retry with base DMA-BUF extensions (without DRM format modifier) */
			want_drm_modifier = false;
			dci.enabledExtensionCount = base_dmabuf_ext_count;
			dci.ppEnabledExtensionNames = base_dmabuf_ext_count ? dev_exts : NULL;
			created = (vk->CreateDevice(g->vk_phys, &dci, NULL, &g->vk_device) == VK_SUCCESS &&
				g->vk_device != NULL);
			if (!created)
				g->vk_device = NULL;
		}
		if (!created && dev_ext_count > 0) {
			/* Retry without optional external-memory/fence extensions */
			g->vk_has_ext_mem_host = false;
			want_dmabuf = false;
			want_drm_modifier = false;
			want_sync_fd = false;
			dci.enabledExtensionCount = 0;
			dci.ppEnabledExtensionNames = NULL;
			created = (vk->CreateDevice(g->vk_phys, &dci, NULL, &g->vk_device) == VK_SUCCESS &&
				g->vk_device != NULL);
			if (!created)
				g->vk_device = NULL;
		}
		if (!created)
			goto fail;
	}

	venus_crash_set_stage("vk:dev_procs");
	if (g->vk_has_ext_mem_host && vk->GetDeviceProcAddr != NULL) {
		*(void **)(&vk->GetMemoryHostPointerPropertiesEXT) =
			vk->GetDeviceProcAddr(g->vk_device,
				"vkGetMemoryHostPointerPropertiesEXT");
		if (vk->GetMemoryHostPointerPropertiesEXT == NULL)
			g->vk_has_ext_mem_host = false;
	} else {
		g->vk_has_ext_mem_host = false;
	}

	if (want_dmabuf && vk->GetDeviceProcAddr != NULL) {
		*(void **)(&vk->GetMemoryFdKHR) =
			vk->GetDeviceProcAddr(g->vk_device, "vkGetMemoryFdKHR");
		*(void **)(&vk->GetMemoryFdPropertiesKHR) =
			vk->GetDeviceProcAddr(g->vk_device, "vkGetMemoryFdPropertiesKHR");
		if (vk->GetMemoryFdKHR != NULL)
			g->vk_has_dmabuf_export = true;
		if (want_drm_modifier && vk->GetMemoryFdPropertiesKHR != NULL)
			g->vk_has_drm_modifier = true;
	}
	if (want_sync_fd && vk->GetDeviceProcAddr != NULL) {
		*(void **)(&vk->GetFenceFdKHR) =
			vk->GetDeviceProcAddr(g->vk_device, "vkGetFenceFdKHR");
		if (vk->GetFenceFdKHR != NULL)
			g->vk_has_sync_fd_export = true;
	}

	venus_crash_set_stage("vk:get_queue");
	g->vk_queue = NULL;
	vk->GetDeviceQueue(g->vk_device, g->vk_queue_family, 0, &g->vk_queue);
	if (g->vk_queue == NULL)
		goto fail;

	venus_crash_set_stage("vk:cmd_pool");
	struct VkCommandPoolCreateInfo cpci;
	memset(&cpci, 0, sizeof(cpci));
	cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
	cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
	cpci.queueFamilyIndex = g->vk_queue_family;
	if (vk->CreateCommandPool(g->vk_device, &cpci, NULL, &g->vk_cmd_pool) != VK_SUCCESS ||
	    g->vk_cmd_pool == NULL)
		goto fail;

	venus_crash_set_stage("vk:alloc_cmd");
	struct VkCommandBufferAllocateInfo cbai;
	memset(&cbai, 0, sizeof(cbai));
	cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
	cbai.commandPool = g->vk_cmd_pool;
	cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
	cbai.commandBufferCount = 2;
	if (vk->AllocateCommandBuffers(g->vk_device, &cbai, g->vk_reusable_cmd) != VK_SUCCESS ||
	    g->vk_reusable_cmd[0] == NULL || g->vk_reusable_cmd[1] == NULL) {
		g->vk_reusable_cmd[0] = NULL;
		g->vk_reusable_cmd[1] = NULL;
		goto fail;
	}

	venus_crash_set_stage("vk:create_fence");
	struct VkExportFenceCreateInfo efci;
	memset(&efci, 0, sizeof(efci));
	efci.sType = VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO;
	efci.handleTypes = VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT;

	struct VkFenceCreateInfo fci;
	memset(&fci, 0, sizeof(fci));
	fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
	if (g->vk_has_sync_fd_export)
		fci.pNext = &efci;
	for (uint32_t i = 0; i < 2; i++) {
		g->vk_slot_sync_fd[i] = -1;
		g->vk_reusable_fence[i] = NULL;
		if (vk->CreateFence(g->vk_device, &fci, NULL, &g->vk_reusable_fence[i]) != VK_SUCCESS ||
		    g->vk_reusable_fence[i] == NULL) {
			g->vk_reusable_fence[i] = NULL;
			if (g->vk_has_sync_fd_export) {
				/* Driver rejected SYNC_FD exportable fence: disable and retry plain fence. */
				g->vk_has_sync_fd_export = false;
				fci.pNext = NULL;
				if (vk->CreateFence(g->vk_device, &fci, NULL, &g->vk_reusable_fence[i]) != VK_SUCCESS ||
				    g->vk_reusable_fence[i] == NULL) {
					g->vk_reusable_fence[i] = NULL;
					goto fail;
				}
			} else {
				goto fail;
			}
		}
		g->vk_slot_in_flight[i] = false;
	}
	g->vk_next_slot = 0;
	g->vk_active_slot = 0;

	g->vk_ready = true;
	fprintf(stderr, "venus_guestd: Vulkan ready on '%s' (API %u.%u.%u, dmabuf_export=%d, sync_fd=%d)\n",
		g->vk_props.deviceName,
		g->vk_props.apiVersion >> 22,
		(g->vk_props.apiVersion >> 12) & 0x3FFU,
		g->vk_props.apiVersion & 0xFFFU,
		g->vk_has_dmabuf_export ? 1 : 0,
		g->vk_has_sync_fd_export ? 1 : 0);
	return true;

fail:
	fprintf(stderr, "venus_guestd: Vulkan init failed at stage '%s'\n",
		venus_crash_get_stage());
	for (uint32_t i = 0; i < 2; i++) {
		if (g->vk_slot_sync_fd[i] >= 0) {
			close(g->vk_slot_sync_fd[i]);
			g->vk_slot_sync_fd[i] = -1;
		}
		if (g->vk_reusable_fence[i] != NULL) {
			vk->DestroyFence(g->vk_device, g->vk_reusable_fence[i], NULL);
			g->vk_reusable_fence[i] = NULL;
		}
	}
	if (g->vk_reusable_cmd[0] != NULL || g->vk_reusable_cmd[1] != NULL) {
		vk->FreeCommandBuffers(g->vk_device, g->vk_cmd_pool, 2, g->vk_reusable_cmd);
		g->vk_reusable_cmd[0] = NULL;
		g->vk_reusable_cmd[1] = NULL;
	}
	if (g->vk_cmd_pool != NULL) {
		vk->DestroyCommandPool(g->vk_device, g->vk_cmd_pool, NULL);
		g->vk_cmd_pool = NULL;
	}
	if (g->vk_device != NULL) {
		vk->DestroyDevice(g->vk_device, NULL);
		g->vk_device = NULL;
	}
	if (g->vk_instance != NULL) {
		vk->DestroyInstance(g->vk_instance, NULL);
		g->vk_instance = NULL;
	}
	g->vk_queue = NULL;
	g->vk_phys = NULL;
	g->vk_phys_igpu = NULL;
	g->vk_phys_dgpu = NULL;
	if (vk->lib != NULL)
		dlclose(vk->lib);
	memset(vk, 0, sizeof(*vk));
	g->vk_ready = false;
	return false;
}


static VkResult
guestd_vk_wait_slot(struct guestd_state *g, uint32_t slot)
{
	struct vk_funcs *vk = &g->vk;
	if (!g->vk_slot_in_flight[slot])
		return VK_SUCCESS;
	VkResult vr = VK_SUCCESS;
	if (g->vk_slot_sync_fd[slot] >= 0) {
		int sfd = g->vk_slot_sync_fd[slot];
		g->vk_slot_sync_fd[slot] = -1;
		struct pollfd pfd;
		pfd.fd = sfd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int prc;
		do {
			prc = poll(&pfd, 1, 10000);
		} while (prc < 0 && errno == EINTR);
		close(sfd);
		if (prc <= 0) {
			vr = -1;
			if (vk->DeviceWaitIdle != NULL)
				(void)vk->DeviceWaitIdle(g->vk_device);
		}
	} else {
		vr = vk->WaitForFences(g->vk_device, 1,
			&g->vk_reusable_fence[slot], 1, 10000000000ULL);
		if (vr != VK_SUCCESS && vk->DeviceWaitIdle != NULL)
			(void)vk->DeviceWaitIdle(g->vk_device);
	}
	g->vk_slot_in_flight[slot] = false;
	return vr;
}


static VkResult
guestd_vk_drain_in_flight(struct guestd_state *g)
{
	VkResult vr0 = guestd_vk_wait_slot(g, 0);
	VkResult vr1 = guestd_vk_wait_slot(g, 1);
	return (vr0 != VK_SUCCESS) ? vr0 : vr1;
}


static bool
guestd_vk_has_in_flight(const struct guestd_state *g)
{
	return g->vk_slot_in_flight[0] || g->vk_slot_in_flight[1];
}


/*
 * Reset and begin the next persistent command buffer & fence slot (2-slot pool).
 * Allows async RVK_OP_SUBMIT_CMDS to pipeline with RVK_OP_PRESENT_IMAGE.
 */
static VkResult
guestd_vk_begin_reusable(struct guestd_state *g, VkCommandBuffer *out_cb)
{
	struct vk_funcs *vk = &g->vk;
	uint32_t slot = g->vk_next_slot & 1U;
	if (g->vk_reusable_cmd[slot] == NULL || g->vk_reusable_fence[slot] == NULL)
		return -1;
	VkResult vr = guestd_vk_wait_slot(g, slot);
	if (vr != VK_SUCCESS)
		return vr;
	vr = vk->ResetCommandBuffer(g->vk_reusable_cmd[slot], 0);
	if (vr != VK_SUCCESS)
		return vr;
	vr = vk->ResetFences(g->vk_device, 1, &g->vk_reusable_fence[slot]);
	if (vr != VK_SUCCESS)
		return vr;
	struct VkCommandBufferBeginInfo cbbi;
	memset(&cbbi, 0, sizeof(cbbi));
	cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
	cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
	vr = vk->BeginCommandBuffer(g->vk_reusable_cmd[slot], &cbbi);
	if (vr == VK_SUCCESS) {
		g->vk_active_slot = slot;
		g->vk_next_slot = slot ^ 1U;
		*out_cb = g->vk_reusable_cmd[slot];
	}
	return vr;
}


static VkResult
guestd_vk_submit_reusable_async(struct guestd_state *g)
{
	struct vk_funcs *vk = &g->vk;
	uint32_t slot = g->vk_active_slot & 1U;
	struct VkSubmitInfo si;
	memset(&si, 0, sizeof(si));
	si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
	si.commandBufferCount = 1;
	si.pCommandBuffers = &g->vk_reusable_cmd[slot];
	VkResult vr = vk->QueueSubmit(g->vk_queue, 1, &si,
		g->vk_reusable_fence[slot]);
	if (vr == VK_SUCCESS)
		g->vk_slot_in_flight[slot] = true;
	return vr;
}


static VkResult
guestd_vk_submit_reusable_async_fd(struct guestd_state *g, int *out_in_fence_fd)
{
	if (out_in_fence_fd != NULL)
		*out_in_fence_fd = -1;
	VkResult vr = guestd_vk_submit_reusable_async(g);
	if (vr != VK_SUCCESS)
		return vr;
	struct vk_funcs *vk = &g->vk;
	uint32_t slot = g->vk_active_slot & 1U;
	if (out_in_fence_fd != NULL && g->vk_has_sync_fd_export && vk->GetFenceFdKHR != NULL) {
		struct VkFenceGetFdInfoKHR fgfi;
		memset(&fgfi, 0, sizeof(fgfi));
		fgfi.sType = VK_STRUCTURE_TYPE_FENCE_GET_FD_INFO_KHR;
		fgfi.fence = g->vk_reusable_fence[slot];
		fgfi.handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT;
		int sync_fd = -1;
		if (vk->GetFenceFdKHR(g->vk_device, &fgfi, &sync_fd) == VK_SUCCESS &&
		    sync_fd >= 0) {
			/*
			 * SYNC_FD export has transference semantics (resets vk_reusable_fence[slot]).
			 * Keep a duplicated CLOEXEC handle in vk_slot_sync_fd[slot] so the next
			 * guestd_vk_wait_slot() waits on poll() instead of hanging on the reset fence.
			 */
			int dup_fd = fcntl(sync_fd, F_DUPFD_CLOEXEC, 0);
			if (dup_fd >= 0) {
				if (g->vk_slot_sync_fd[slot] >= 0)
					close(g->vk_slot_sync_fd[slot]);
				g->vk_slot_sync_fd[slot] = dup_fd;
				*out_in_fence_fd = sync_fd;
				return VK_SUCCESS;
			}
			/* dup failed after transference: wait synchronously on sync_fd */
			struct pollfd pfd = { .fd = sync_fd, .events = POLLIN, .revents = 0 };
			int prc;
			do {
				prc = poll(&pfd, 1, 10000);
			} while (prc < 0 && errno == EINTR);
			close(sync_fd);
			g->vk_slot_in_flight[slot] = false;
			return VK_SUCCESS;
		}
	}
	/* Fallback if fence export failed: wait synchronously before DRM flip */
	return guestd_vk_drain_in_flight(g);
}


static VkResult
guestd_vk_submit_reusable(struct guestd_state *g)
{
	VkResult vr = guestd_vk_submit_reusable_async(g);
	if (vr == VK_SUCCESS)
		vr = guestd_vk_drain_in_flight(g);
	return vr;
}


/* Embedded SPIR-V 1.0 vertex & fragment shaders for 3D shaded cube */
static const uint32_t kCubeVertSpv[186] = {
	0x07230203U, 0x00010000U, 0x00000000U, 0x00000028U, 0x00000000U, 0x00020011U,
	0x00000001U, 0x0003000eU, 0x00000000U, 0x00000001U, 0x0009000fU, 0x00000000U,
	0x00000003U, 0x6e69616dU, 0x00000000U, 0x0000000cU, 0x0000000eU, 0x0000000fU,
	0x00000011U, 0x00040047U, 0x0000000cU, 0x0000000bU, 0x00000000U, 0x00040047U,
	0x0000000eU, 0x0000001eU, 0x00000000U, 0x00040047U, 0x0000000fU, 0x0000001eU,
	0x00000001U, 0x00040047U, 0x00000011U, 0x0000001eU, 0x00000000U, 0x00030047U,
	0x00000012U, 0x00000002U, 0x00040048U, 0x00000012U, 0x00000000U, 0x00000005U,
	0x00050048U, 0x00000012U, 0x00000000U, 0x00000023U, 0x00000000U, 0x00050048U,
	0x00000012U, 0x00000000U, 0x00000007U, 0x00000010U, 0x00020013U, 0x00000001U,
	0x00030021U, 0x00000002U, 0x00000001U, 0x00030016U, 0x00000004U, 0x00000020U,
	0x00040017U, 0x00000005U, 0x00000004U, 0x00000003U, 0x00040017U, 0x00000006U,
	0x00000004U, 0x00000004U, 0x00040018U, 0x00000007U, 0x00000006U, 0x00000004U,
	0x00040015U, 0x00000009U, 0x00000020U, 0x00000001U, 0x0004002bU, 0x00000004U,
	0x00000008U, 0x3f800000U, 0x0004002bU, 0x00000009U, 0x0000000aU, 0x00000000U,
	0x00040020U, 0x0000000bU, 0x00000003U, 0x00000006U, 0x0004003bU, 0x0000000bU,
	0x0000000cU, 0x00000003U, 0x00040020U, 0x0000000dU, 0x00000001U, 0x00000005U,
	0x0004003bU, 0x0000000dU, 0x0000000eU, 0x00000001U, 0x0004003bU, 0x0000000dU,
	0x0000000fU, 0x00000001U, 0x00040020U, 0x00000010U, 0x00000003U, 0x00000005U,
	0x0004003bU, 0x00000010U, 0x00000011U, 0x00000003U, 0x0003001eU, 0x00000012U,
	0x00000007U, 0x00040020U, 0x00000013U, 0x00000009U, 0x00000012U, 0x0004003bU,
	0x00000013U, 0x00000014U, 0x00000009U, 0x00040020U, 0x00000015U, 0x00000009U,
	0x00000007U, 0x00050036U, 0x00000001U, 0x00000003U, 0x00000000U, 0x00000002U,
	0x000200f8U, 0x00000016U, 0x0004003dU, 0x00000005U, 0x00000017U, 0x0000000eU,
	0x00050051U, 0x00000004U, 0x00000018U, 0x00000017U, 0x00000000U, 0x00050051U,
	0x00000004U, 0x00000019U, 0x00000017U, 0x00000001U, 0x00050051U, 0x00000004U,
	0x0000001aU, 0x00000017U, 0x00000002U, 0x00070050U, 0x00000006U, 0x0000001bU,
	0x00000018U, 0x00000019U, 0x0000001aU, 0x00000008U, 0x00050041U, 0x00000015U,
	0x0000001cU, 0x00000014U, 0x0000000aU, 0x0004003dU, 0x00000007U, 0x0000001dU,
	0x0000001cU, 0x00050091U, 0x00000006U, 0x0000001eU, 0x0000001dU, 0x0000001bU,
	0x0003003eU, 0x0000000cU, 0x0000001eU, 0x0004003dU, 0x00000005U, 0x0000001fU,
	0x0000000fU, 0x0003003eU, 0x00000011U, 0x0000001fU, 0x000100fdU, 0x00010038U,
};

static const uint32_t kCubeFragSpv[102] = {
	0x07230203U, 0x00010000U, 0x00000000U, 0x00000019U, 0x00000000U, 0x00020011U,
	0x00000001U, 0x0003000eU, 0x00000000U, 0x00000001U, 0x0007000fU, 0x00000004U,
	0x00000003U, 0x6e69616dU, 0x00000000U, 0x0000000aU, 0x0000000cU, 0x00030010U,
	0x00000003U, 0x00000007U, 0x00040047U, 0x0000000aU, 0x0000001eU, 0x00000000U,
	0x00040047U, 0x0000000cU, 0x0000001eU, 0x00000000U, 0x00020013U, 0x00000001U,
	0x00030021U, 0x00000002U, 0x00000001U, 0x00030016U, 0x00000004U, 0x00000020U,
	0x00040017U, 0x00000005U, 0x00000004U, 0x00000003U, 0x00040017U, 0x00000006U,
	0x00000004U, 0x00000004U, 0x0004002bU, 0x00000004U, 0x00000008U, 0x3f800000U,
	0x00040020U, 0x00000009U, 0x00000001U, 0x00000005U, 0x0004003bU, 0x00000009U,
	0x0000000aU, 0x00000001U, 0x00040020U, 0x0000000bU, 0x00000003U, 0x00000006U,
	0x0004003bU, 0x0000000bU, 0x0000000cU, 0x00000003U, 0x00050036U, 0x00000001U,
	0x00000003U, 0x00000000U, 0x00000002U, 0x000200f8U, 0x0000000dU, 0x0004003dU,
	0x00000005U, 0x0000000eU, 0x0000000aU, 0x00050051U, 0x00000004U, 0x0000000fU,
	0x0000000eU, 0x00000000U, 0x00050051U, 0x00000004U, 0x00000010U, 0x0000000eU,
	0x00000001U, 0x00050051U, 0x00000004U, 0x00000011U, 0x0000000eU, 0x00000002U,
	0x00070050U, 0x00000006U, 0x00000012U, 0x0000000fU, 0x00000010U, 0x00000011U,
	0x00000008U, 0x0003003eU, 0x0000000cU, 0x00000012U, 0x000100fdU, 0x00010038U,
};

struct cube_vertex {
	float pos[3];
	float color[3];
};

/* 6 faces * 2 CCW triangles = 36 vertices with vibrant per-vertex shading */
static const struct cube_vertex kCubeVertices[36] = {
	/* +Z Front (Coral -> Gold) */
	{{ -1.0f, -1.0f,  1.0f }, { 0.96f, 0.30f, 0.28f }},
	{{  1.0f, -1.0f,  1.0f }, { 0.98f, 0.56f, 0.22f }},
	{{  1.0f,  1.0f,  1.0f }, { 1.00f, 0.85f, 0.28f }},
	{{ -1.0f, -1.0f,  1.0f }, { 0.96f, 0.30f, 0.28f }},
	{{  1.0f,  1.0f,  1.0f }, { 1.00f, 0.85f, 0.28f }},
	{{ -1.0f,  1.0f,  1.0f }, { 0.98f, 0.42f, 0.55f }},
	/* -Z Back (Cyan -> Indigo) */
	{{  1.0f, -1.0f, -1.0f }, { 0.14f, 0.78f, 0.92f }},
	{{ -1.0f, -1.0f, -1.0f }, { 0.22f, 0.45f, 0.96f }},
	{{ -1.0f,  1.0f, -1.0f }, { 0.48f, 0.32f, 0.98f }},
	{{  1.0f, -1.0f, -1.0f }, { 0.14f, 0.78f, 0.92f }},
	{{ -1.0f,  1.0f, -1.0f }, { 0.48f, 0.32f, 0.98f }},
	{{  1.0f,  1.0f, -1.0f }, { 0.18f, 0.92f, 0.76f }},
	/* +X Right (Emerald -> Lime) */
	{{  1.0f, -1.0f,  1.0f }, { 0.14f, 0.72f, 0.48f }},
	{{  1.0f, -1.0f, -1.0f }, { 0.10f, 0.58f, 0.62f }},
	{{  1.0f,  1.0f, -1.0f }, { 0.36f, 0.90f, 0.64f }},
	{{  1.0f, -1.0f,  1.0f }, { 0.14f, 0.72f, 0.48f }},
	{{  1.0f,  1.0f, -1.0f }, { 0.36f, 0.90f, 0.64f }},
	{{  1.0f,  1.0f,  1.0f }, { 0.68f, 0.96f, 0.36f }},
	/* -X Left (Magenta -> Violet) */
	{{ -1.0f, -1.0f, -1.0f }, { 0.58f, 0.20f, 0.88f }},
	{{ -1.0f, -1.0f,  1.0f }, { 0.88f, 0.22f, 0.68f }},
	{{ -1.0f,  1.0f,  1.0f }, { 0.98f, 0.44f, 0.80f }},
	{{ -1.0f, -1.0f, -1.0f }, { 0.58f, 0.20f, 0.88f }},
	{{ -1.0f,  1.0f,  1.0f }, { 0.98f, 0.44f, 0.80f }},
	{{ -1.0f,  1.0f, -1.0f }, { 0.44f, 0.46f, 0.98f }},
	/* +Y Top (Sky -> Pearl) */
	{{ -1.0f,  1.0f,  1.0f }, { 0.34f, 0.76f, 1.00f }},
	{{  1.0f,  1.0f,  1.0f }, { 0.72f, 0.92f, 1.00f }},
	{{  1.0f,  1.0f, -1.0f }, { 0.94f, 0.98f, 1.00f }},
	{{ -1.0f,  1.0f,  1.0f }, { 0.34f, 0.76f, 1.00f }},
	{{  1.0f,  1.0f, -1.0f }, { 0.94f, 0.98f, 1.00f }},
	{{ -1.0f,  1.0f, -1.0f }, { 0.54f, 0.66f, 0.98f }},
	/* -Y Bottom (Amber -> Deep Orange) */
	{{ -1.0f, -1.0f, -1.0f }, { 0.80f, 0.36f, 0.12f }},
	{{  1.0f, -1.0f, -1.0f }, { 0.95f, 0.62f, 0.16f }},
	{{  1.0f, -1.0f,  1.0f }, { 0.98f, 0.80f, 0.24f }},
	{{ -1.0f, -1.0f, -1.0f }, { 0.80f, 0.36f, 0.12f }},
	{{  1.0f, -1.0f,  1.0f }, { 0.98f, 0.80f, 0.24f }},
	{{ -1.0f, -1.0f,  1.0f }, { 0.76f, 0.24f, 0.26f }},
};

static void
mat4_mul(float out[16], const float a[16], const float b[16])
{
	int c, r, k;
	float res[16];
	for (c = 0; c < 4; c++) {
		for (r = 0; r < 4; r++) {
			float sum = 0.0f;
			for (k = 0; k < 4; k++)
				sum += a[k * 4 + r] * b[c * 4 + k];
			res[c * 4 + r] = sum;
		}
	}
	memcpy(out, res, sizeof(res));
}

static void
build_cube_mvp(float mvp[16], uint32_t width, uint32_t height,
	uint32_t frame_index)
{
	float aspect = (float)width / (float)height;
	float fov = 45.0f * (3.14159265f / 180.0f);
	float f = 1.0f / tanf(fov * 0.5f);
	float znear = 0.1f, zfar = 20.0f;

	/* Vulkan clip-space perspective matrix (Y flipped downward, Z in [0, 1]) */
	float proj[16];
	memset(proj, 0, sizeof(proj));
	proj[0] = f / aspect;
	proj[5] = -f;
	proj[10] = zfar / (znear - zfar);
	proj[11] = -1.0f;
	proj[14] = (zfar * znear) / (znear - zfar);

	float angle_y = 0.55f + (float)frame_index * 0.14f;
	float angle_x = 0.42f + (float)frame_index * 0.07f;
	float cy = cosf(angle_y), sy = sinf(angle_y);
	float cx = cosf(angle_x), sx = sinf(angle_x);

	float rot_y[16] = {
		 cy, 0, -sy, 0,
		  0, 1,   0, 0,
		 sy, 0,  cy, 0,
		  0, 0,   0, 1
	};
	float rot_x[16] = {
		1,   0,  0, 0,
		0,  cx, sx, 0,
		0, -sx, cx, 0,
		0,   0,  0, 1
	};
	float trans[16] = {
		1, 0, 0, 0,
		0, 1, 0, 0,
		0, 0, 1, 0,
		0, 0, -4.4f, 1
	};

	float rot[16], mv[16];
	mat4_mul(rot, rot_x, rot_y);
	mat4_mul(mv, trans, rot);
	mat4_mul(mvp, proj, mv);
}

/*
 * Execute a full Vulkan 3D graphics pipeline (SPIR-V vertex + fragment shaders,
 * backface-culled shaded rotating cube) on lavapipe/GPU and copy the rendered
 * framebuffer into the zero-copy BAR2 shared-memory blob.
 */
static bool
guestd_vulkan_render_frame(struct guestd_state *g, uint8_t *dst_pixels,
	uint32_t width, uint32_t height, uint32_t stride, uint32_t format,
	uint32_t frame_index)
{
	if (!g->vk_ready)
		return false;

	struct vk_funcs *vk = &g->vk;
	VkImage image = 0;
	VkImageView image_view = 0;
	VkDeviceMemory image_mem = 0;
	VkBuffer staging_buf = 0;
	VkDeviceMemory staging_mem = 0;
	VkBuffer vbo = 0;
	VkDeviceMemory vbo_mem = 0;
	VkRenderPass render_pass = 0;
	VkFramebuffer framebuffer = 0;
	VkShaderModule vert_mod = 0;
	VkShaderModule frag_mod = 0;
	VkPipelineLayout pipe_layout = 0;
	VkPipeline pipeline = 0;
	VkCommandBuffer cmd_buf = NULL;
	VkFence fence = NULL;
	bool submitted = false;
	bool ok = false;

	int vk_format = (format == VENUS_PIXEL_FORMAT_BGRA8888)
		? VK_FORMAT_B8G8R8A8_UNORM : VK_FORMAT_R8G8B8A8_UNORM;
	VkDeviceSize pixel_bytes = (VkDeviceSize)width * (VkDeviceSize)height * 4ULL;

	/* 1. Offscreen color attachment image */
	struct VkImageCreateInfo ici;
	memset(&ici, 0, sizeof(ici));
	ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
	ici.imageType = VK_IMAGE_TYPE_2D;
	ici.format = vk_format;
	ici.extent.width = width;
	ici.extent.height = height;
	ici.extent.depth = 1;
	ici.mipLevels = 1;
	ici.arrayLayers = 1;
	ici.samples = VK_SAMPLE_COUNT_1_BIT;
	ici.tiling = VK_IMAGE_TILING_OPTIMAL;
	ici.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
	ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
	ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
	if (vk->CreateImage(g->vk_device, &ici, NULL, &image) != VK_SUCCESS)
		goto cleanup;

	struct VkMemoryRequirements img_req;
	vk->GetImageMemoryRequirements(g->vk_device, image, &img_req);
	uint32_t img_mem_idx = vk_find_memory_type(&g->vk_mem_props,
		img_req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
	if (img_mem_idx == UINT32_MAX)
		img_mem_idx = vk_find_memory_type(&g->vk_mem_props, img_req.memoryTypeBits, 0);
	if (img_mem_idx == UINT32_MAX)
		goto cleanup;

	struct VkMemoryAllocateInfo img_alloc;
	memset(&img_alloc, 0, sizeof(img_alloc));
	img_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	img_alloc.allocationSize = img_req.size;
	img_alloc.memoryTypeIndex = img_mem_idx;
	if (vk->AllocateMemory(g->vk_device, &img_alloc, NULL, &image_mem) != VK_SUCCESS ||
	    vk->BindImageMemory(g->vk_device, image, image_mem, 0) != VK_SUCCESS)
		goto cleanup;

	struct VkImageViewCreateInfo ivci;
	memset(&ivci, 0, sizeof(ivci));
	ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
	ivci.image = image;
	ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
	ivci.format = vk_format;
	ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
	ivci.subresourceRange.levelCount = 1;
	ivci.subresourceRange.layerCount = 1;
	if (vk->CreateImageView(g->vk_device, &ivci, NULL, &image_view) != VK_SUCCESS)
		goto cleanup;

	/* 2. Vertex buffer (host-visible cube geometry) */
	struct VkBufferCreateInfo vbci;
	memset(&vbci, 0, sizeof(vbci));
	vbci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
	vbci.size = sizeof(kCubeVertices);
	vbci.usage = VK_BUFFER_USAGE_VERTEX_BUFFER_BIT;
	vbci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
	if (vk->CreateBuffer(g->vk_device, &vbci, NULL, &vbo) != VK_SUCCESS)
		goto cleanup;

	struct VkMemoryRequirements vbo_req;
	vk->GetBufferMemoryRequirements(g->vk_device, vbo, &vbo_req);
	uint32_t host_mem_idx = vk_find_host_staging_memory_type(&g->vk_mem_props,
		vbo_req.memoryTypeBits);
	if (host_mem_idx == UINT32_MAX)
		goto cleanup;

	struct VkMemoryAllocateInfo vbo_alloc;
	memset(&vbo_alloc, 0, sizeof(vbo_alloc));
	vbo_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	vbo_alloc.allocationSize = vbo_req.size;
	vbo_alloc.memoryTypeIndex = host_mem_idx;
	if (vk->AllocateMemory(g->vk_device, &vbo_alloc, NULL, &vbo_mem) != VK_SUCCESS ||
	    vk->BindBufferMemory(g->vk_device, vbo, vbo_mem, 0) != VK_SUCCESS)
		goto cleanup;

	void *vbo_ptr = NULL;
	if (vk->MapMemory(g->vk_device, vbo_mem, 0, sizeof(kCubeVertices), 0, &vbo_ptr) != VK_SUCCESS)
		goto cleanup;
	memcpy(vbo_ptr, kCubeVertices, sizeof(kCubeVertices));
	vk->UnmapMemory(g->vk_device, vbo_mem);

	/* 3. Staging readback buffer */
	struct VkBufferCreateInfo bci;
	memset(&bci, 0, sizeof(bci));
	bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
	bci.size = pixel_bytes;
	bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
	bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
	if (vk->CreateBuffer(g->vk_device, &bci, NULL, &staging_buf) != VK_SUCCESS)
		goto cleanup;

	struct VkMemoryRequirements buf_req;
	vk->GetBufferMemoryRequirements(g->vk_device, staging_buf, &buf_req);
	uint32_t buf_mem_idx = vk_find_host_staging_memory_type(&g->vk_mem_props,
		buf_req.memoryTypeBits);
	if (buf_mem_idx == UINT32_MAX)
		goto cleanup;

	struct VkMemoryAllocateInfo buf_alloc;
	memset(&buf_alloc, 0, sizeof(buf_alloc));
	buf_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	buf_alloc.allocationSize = buf_req.size;
	buf_alloc.memoryTypeIndex = buf_mem_idx;
	if (vk->AllocateMemory(g->vk_device, &buf_alloc, NULL, &staging_mem) != VK_SUCCESS ||
	    vk->BindBufferMemory(g->vk_device, staging_buf, staging_mem, 0) != VK_SUCCESS)
		goto cleanup;

	/* 4. RenderPass & Framebuffer (transitions finalLayout -> TRANSFER_SRC_OPTIMAL) */
	struct VkAttachmentDescription att;
	memset(&att, 0, sizeof(att));
	att.format = vk_format;
	att.samples = VK_SAMPLE_COUNT_1_BIT;
	att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
	att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
	att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
	att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
	att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
	att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

	struct VkAttachmentReference color_ref;
	color_ref.attachment = 0;
	color_ref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

	struct VkSubpassDescription subpass;
	memset(&subpass, 0, sizeof(subpass));
	subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
	subpass.colorAttachmentCount = 1;
	subpass.pColorAttachments = &color_ref;

	struct VkRenderPassCreateInfo rpci;
	memset(&rpci, 0, sizeof(rpci));
	rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
	rpci.attachmentCount = 1;
	rpci.pAttachments = &att;
	rpci.subpassCount = 1;
	rpci.pSubpasses = &subpass;
	if (vk->CreateRenderPass(g->vk_device, &rpci, NULL, &render_pass) != VK_SUCCESS)
		goto cleanup;

	struct VkFramebufferCreateInfo fbci;
	memset(&fbci, 0, sizeof(fbci));
	fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
	fbci.renderPass = render_pass;
	fbci.attachmentCount = 1;
	fbci.pAttachments = &image_view;
	fbci.width = width;
	fbci.height = height;
	fbci.layers = 1;
	if (vk->CreateFramebuffer(g->vk_device, &fbci, NULL, &framebuffer) != VK_SUCCESS)
		goto cleanup;

	/* 5. SPIR-V Shader Modules & Graphics Pipeline */
	struct VkShaderModuleCreateInfo smci;
	memset(&smci, 0, sizeof(smci));
	smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
	smci.codeSize = sizeof(kCubeVertSpv);
	smci.pCode = kCubeVertSpv;
	if (vk->CreateShaderModule(g->vk_device, &smci, NULL, &vert_mod) != VK_SUCCESS)
		goto cleanup;

	smci.codeSize = sizeof(kCubeFragSpv);
	smci.pCode = kCubeFragSpv;
	if (vk->CreateShaderModule(g->vk_device, &smci, NULL, &frag_mod) != VK_SUCCESS)
		goto cleanup;

	struct VkPushConstantRange pcr;
	pcr.stageFlags = VK_SHADER_STAGE_VERTEX_BIT;
	pcr.offset = 0;
	pcr.size = 64; /* mat4 */

	struct VkPipelineLayoutCreateInfo plci;
	memset(&plci, 0, sizeof(plci));
	plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
	plci.pushConstantRangeCount = 1;
	plci.pPushConstantRanges = &pcr;
	if (vk->CreatePipelineLayout(g->vk_device, &plci, NULL, &pipe_layout) != VK_SUCCESS)
		goto cleanup;

	struct VkPipelineShaderStageCreateInfo stages[2];
	memset(stages, 0, sizeof(stages));
	stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
	stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
	stages[0].module = vert_mod;
	stages[0].pName = "main";
	stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
	stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
	stages[1].module = frag_mod;
	stages[1].pName = "main";

	struct VkVertexInputBindingDescription bind_desc;
	bind_desc.binding = 0;
	bind_desc.stride = sizeof(struct cube_vertex);
	bind_desc.inputRate = VK_VERTEX_INPUT_RATE_VERTEX;

	struct VkVertexInputAttributeDescription attr_desc[2];
	attr_desc[0].location = 0;
	attr_desc[0].binding = 0;
	attr_desc[0].format = VK_FORMAT_R32G32B32_SFLOAT;
	attr_desc[0].offset = 0;
	attr_desc[1].location = 1;
	attr_desc[1].binding = 0;
	attr_desc[1].format = VK_FORMAT_R32G32B32_SFLOAT;
	attr_desc[1].offset = 12;

	struct VkPipelineVertexInputStateCreateInfo vi;
	memset(&vi, 0, sizeof(vi));
	vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
	vi.vertexBindingDescriptionCount = 1;
	vi.pVertexBindingDescriptions = &bind_desc;
	vi.vertexAttributeDescriptionCount = 2;
	vi.pVertexAttributeDescriptions = attr_desc;

	struct VkPipelineInputAssemblyStateCreateInfo ia;
	memset(&ia, 0, sizeof(ia));
	ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
	ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

	struct VkViewport vp;
	vp.x = 0.0f; vp.y = 0.0f;
	vp.width = (float)width; vp.height = (float)height;
	vp.minDepth = 0.0f; vp.maxDepth = 1.0f;

	struct VkRect2D scissor;
	scissor.offset.x = 0; scissor.offset.y = 0;
	scissor.extent.width = width; scissor.extent.height = height;

	struct VkPipelineViewportStateCreateInfo vps;
	memset(&vps, 0, sizeof(vps));
	vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
	vps.viewportCount = 1;
	vps.pViewports = &vp;
	vps.scissorCount = 1;
	vps.pScissors = &scissor;

	struct VkPipelineRasterizationStateCreateInfo rs;
	memset(&rs, 0, sizeof(rs));
	rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
	rs.polygonMode = VK_POLYGON_MODE_FILL;
	rs.cullMode = VK_CULL_MODE_BACK_BIT;
	rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
	rs.lineWidth = 1.0f;

	struct VkPipelineMultisampleStateCreateInfo ms;
	memset(&ms, 0, sizeof(ms));
	ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
	ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

	struct VkPipelineColorBlendAttachmentState cba;
	memset(&cba, 0, sizeof(cba));
	cba.colorWriteMask = 0xFU;

	struct VkPipelineColorBlendStateCreateInfo cb;
	memset(&cb, 0, sizeof(cb));
	cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
	cb.attachmentCount = 1;
	cb.pAttachments = &cba;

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
	gpci.layout = pipe_layout;
	gpci.renderPass = render_pass;
	if (vk->CreateGraphicsPipelines(g->vk_device, 0, 1, &gpci, NULL, &pipeline) != VK_SUCCESS)
		goto cleanup;

	/* 6. Record & submit render pass + copy to readback buffer */
	struct VkCommandBufferAllocateInfo cbai;
	memset(&cbai, 0, sizeof(cbai));
	cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
	cbai.commandPool = g->vk_cmd_pool;
	cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
	cbai.commandBufferCount = 1;
	if (vk->AllocateCommandBuffers(g->vk_device, &cbai, &cmd_buf) != VK_SUCCESS)
		goto cleanup;

	struct VkCommandBufferBeginInfo cbbi;
	memset(&cbbi, 0, sizeof(cbbi));
	cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
	cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
	if (vk->BeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS)
		goto cleanup;

	union VkClearValue clear_val;
	clear_val.color.float32[0] = 0.07f;
	clear_val.color.float32[1] = 0.09f;
	clear_val.color.float32[2] = 0.14f;
	clear_val.color.float32[3] = 1.0f;

	struct VkRenderPassBeginInfo rpbi;
	memset(&rpbi, 0, sizeof(rpbi));
	rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
	rpbi.renderPass = render_pass;
	rpbi.framebuffer = framebuffer;
	rpbi.renderArea = scissor;
	rpbi.clearValueCount = 1;
	rpbi.pClearValues = &clear_val;

	float mvp[16];
	build_cube_mvp(mvp, width, height, frame_index);
	VkDeviceSize vbo_off = 0;

	vk->CmdBeginRenderPass(cmd_buf, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
	vk->CmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
	vk->CmdPushConstants(cmd_buf, pipe_layout, VK_SHADER_STAGE_VERTEX_BIT,
		0, sizeof(mvp), mvp);
	vk->CmdBindVertexBuffers(cmd_buf, 0, 1, &vbo, &vbo_off);
	vk->CmdDraw(cmd_buf, 36, 1, 0, 0);
	vk->CmdEndRenderPass(cmd_buf);

	struct VkBufferImageCopy region;
	memset(&region, 0, sizeof(region));
	region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
	region.imageSubresource.layerCount = 1;
	region.imageExtent.width = width;
	region.imageExtent.height = height;
	region.imageExtent.depth = 1;
	vk->CmdCopyImageToBuffer(cmd_buf, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
		staging_buf, 1, &region);

	if (vk->EndCommandBuffer(cmd_buf) != VK_SUCCESS)
		goto cleanup;

	struct VkFenceCreateInfo fci;
	memset(&fci, 0, sizeof(fci));
	fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
	if (vk->CreateFence(g->vk_device, &fci, NULL, &fence) != VK_SUCCESS)
		goto cleanup;

	struct VkSubmitInfo si;
	memset(&si, 0, sizeof(si));
	si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
	si.commandBufferCount = 1;
	si.pCommandBuffers = &cmd_buf;
	if (vk->QueueSubmit(g->vk_queue, 1, &si, fence) != VK_SUCCESS)
		goto cleanup;
	submitted = true;

	if (vk->WaitForFences(g->vk_device, 1, &fence, 1, 5000000000ULL) != VK_SUCCESS)
		goto cleanup;

	void *mapped = NULL;
	if (vk->MapMemory(g->vk_device, staging_mem, 0, pixel_bytes, 0, &mapped) != VK_SUCCESS)
		goto cleanup;

	uint32_t y;
	const uint8_t *src = (const uint8_t *)mapped;
	for (y = 0; y < height; y++)
		memcpy(dst_pixels + (size_t)y * stride, src + (size_t)y * width * 4U,
			(size_t)width * 4U);

	vk->UnmapMemory(g->vk_device, staging_mem);
	ok = true;

cleanup:
	/* SEC-51: Never destroy in-flight Vulkan objects after fence timeout. */
	if (submitted && !ok && vk->DeviceWaitIdle != NULL)
		(void)vk->DeviceWaitIdle(g->vk_device);
	if (fence != NULL)
		vk->DestroyFence(g->vk_device, fence, NULL);
	if (cmd_buf != NULL)
		vk->FreeCommandBuffers(g->vk_device, g->vk_cmd_pool, 1, &cmd_buf);
	if (pipeline != 0)
		vk->DestroyPipeline(g->vk_device, pipeline, NULL);
	if (pipe_layout != 0)
		vk->DestroyPipelineLayout(g->vk_device, pipe_layout, NULL);
	if (vert_mod != 0)
		vk->DestroyShaderModule(g->vk_device, vert_mod, NULL);
	if (frag_mod != 0)
		vk->DestroyShaderModule(g->vk_device, frag_mod, NULL);
	if (framebuffer != 0)
		vk->DestroyFramebuffer(g->vk_device, framebuffer, NULL);
	if (render_pass != 0)
		vk->DestroyRenderPass(g->vk_device, render_pass, NULL);
	if (vbo != 0)
		vk->DestroyBuffer(g->vk_device, vbo, NULL);
	if (vbo_mem != 0)
		vk->FreeMemory(g->vk_device, vbo_mem, NULL);
	if (staging_buf != 0)
		vk->DestroyBuffer(g->vk_device, staging_buf, NULL);
	if (staging_mem != 0)
		vk->FreeMemory(g->vk_device, staging_mem, NULL);
	if (image_view != 0)
		vk->DestroyImageView(g->vk_device, image_view, NULL);
	if (image != 0)
		vk->DestroyImage(g->vk_device, image, NULL);
	if (image_mem != 0)
		vk->FreeMemory(g->vk_device, image_mem, NULL);
	return ok;
}


/* -------------------------------------------------------------------------- */
/* Optional virglrenderer Venus Backend                                       */
/* -------------------------------------------------------------------------- */

static void
virgl_cb_write_fence(void *cookie, uint32_t fence)
{
	/* SEC-59: Route global virgl fence strictly to Channel 0. */
	struct guestd_state *g = (struct guestd_state *)cookie;
	if (!g->channels[0].active)
		return;
	uint32_t prev_ch = g->active_ch;
	if (prev_ch != 0) {
		guestd_save_channel(g);
		guestd_select_channel(g, 0);
	}
	guestd_signal_fence(g, 0, 0, (uint64_t)fence);
	if (prev_ch != 0) {
		guestd_save_channel(g);
		if (prev_ch < VENUS_MAX_CHANNELS && g->channels[prev_ch].active)
			guestd_select_channel(g, prev_ch);
	}
}


static bool
guestd_sync_exact_host3d_blobs(struct guestd_state *g, uint32_t ch_filter,
	uint32_t ctx_filter, bool prefer_to_device);


static void
virgl_cb_write_context_fence(void *cookie, uint32_t vctx,
	uint32_t ring_idx, uint64_t fence_id)
{
	struct guestd_state *g = (struct guestd_state *)cookie;
	if ((fence_id & GUESTD_INTERNAL_BARRIER_FENCE_BIT) != 0ULL) {
		if (vctx == g->internal_barrier_vctx &&
		    fence_id == g->internal_barrier_fence) {
			g->internal_barrier_done = true;
		}
		return;
	}
	uint32_t ch = (vctx >> 24) & 0xFFU;
	uint32_t local_ctx = vctx & 0x00FFFFFFU;

	if (ch >= VENUS_MAX_CHANNELS || !g->channels[ch].active)
		return;

	uint32_t prev_ch = g->active_ch;
	if (prev_ch != ch) {
		guestd_save_channel(g);
		guestd_select_channel(g, ch);
	}
	if (!g->exact_sync_thread_started)
		(void)guestd_sync_exact_host3d_blobs(g, ch, 0, false);
	guestd_signal_fence(g, local_ctx, ring_idx, fence_id);
	if (prev_ch != ch) {
		guestd_save_channel(g);
		if (prev_ch < VENUS_MAX_CHANNELS && g->channels[prev_ch].active)
			guestd_select_channel(g, prev_ch);
	}
}


static inline void
guestd_snapshot_copy_tiled(uint8_t *dst, uint8_t *ref,
	const uint8_t *src, size_t len)
{
	/*
	 * Tile in 32 KiB L1-resident strips so `ref` stays hot in L1d when
	 * immediately read for `dst`, while preserving the exact single-snapshot
	 * race-free ordering (src -> ref, then ref -> dst).
	 */
	const size_t tile = 32768U;
	for (size_t t = 0; t < len; t += tile) {
		size_t n = (len - t < tile) ? (len - t) : tile;
		memcpy(ref + t, src + t, n);
		memcpy(dst + t, ref + t, n);
	}
}

static inline pthread_mutex_t *
guestd_blob_sync_lock(struct guestd_state *g, const struct guest_blob_entry *b)
{
	return &g->blob_sync_locks[(size_t)(b - g->blobs)];
}

static inline void
guestd_exact_mask_set(struct guestd_state *g, const struct guest_blob_entry *b,
	bool eligible)
{
	size_t idx = (size_t)(b - g->blobs);
	uint64_t bit = 1ULL << (idx & 63U);
	if (eligible)
		__atomic_fetch_or(&g->exact_eligible_mask[idx >> 6], bit, __ATOMIC_RELEASE);
	else
		__atomic_fetch_and(&g->exact_eligible_mask[idx >> 6], ~bit, __ATOMIC_RELEASE);
}

static bool
guestd_sync_exact_host3d_blobs_ex(struct guestd_state *g, uint32_t ch_filter,
	uint32_t ctx_filter, bool prefer_to_device,
	uint64_t size_filter, uint32_t max_dirty_blobs);

static bool
guestd_sync_exact_host3d_blobs(struct guestd_state *g, uint32_t ch_filter,
	uint32_t ctx_filter, bool prefer_to_device)
{
	return guestd_sync_exact_host3d_blobs_ex(g, ch_filter, ctx_filter,
		prefer_to_device, 0ULL, 0U);
}

static void *
guestd_exact_sync_thread_main(void *arg)
{
	struct guestd_state *g = (struct guestd_state *)arg;
	int clients[64];
	size_t nclients = 0;

	while (!__atomic_load_n(&g_quit, __ATOMIC_ACQUIRE)) {
		struct pollfd pfds[65];
		pfds[0].fd = g->exact_sync_listen_fd;
		pfds[0].events = POLLIN;
		pfds[0].revents = 0;
		for (size_t i = 0; i < nclients; i++) {
			pfds[1 + i].fd = clients[i];
			pfds[1 + i].events = POLLIN;
			pfds[1 + i].revents = 0;
		}
		int prc = poll(pfds, (nfds_t)(1 + nclients), 250);
		if (prc <= 0)
			continue;
		if ((pfds[0].revents & POLLIN) != 0) {
			int cfd = accept4(g->exact_sync_listen_fd, NULL, NULL, SOCK_CLOEXEC);
			if (cfd >= 0) {
				if (nclients < 64) {
					clients[nclients++] = cfd;
				} else {
					close(cfd);
				}
			}
		}
		for (size_t i = 0; i < nclients; ) {
			if ((pfds[1 + i].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
				i++;
				continue;
			}
			char op = 0;
			ssize_t r = recv(clients[i], &op, 1, 0);
			if (r != 1) {
				close(clients[i]);
				clients[i] = clients[--nclients];
				continue;
			}
			uint32_t r_count_hint = 0, r_size_hint = 0;
			if (op == 'r') {
				uint8_t extra[8];
				size_t got = 0;
				while (got < sizeof(extra)) {
					ssize_t er = recv(clients[i], extra + got, sizeof(extra) - got, 0);
					if (er <= 0) {
						if (er < 0 && errno == EINTR)
							continue;
						break;
					}
					got += (size_t)er;
				}
				if (got != sizeof(extra)) {
					close(clients[i]);
					clients[i] = clients[--nclients];
					continue;
				}
				memcpy(&r_count_hint, extra, 4);
				memcpy(&r_size_hint, extra + 4, 4);
			}
			if (op == 'U') {
				(void)guestd_sync_exact_host3d_blobs(g, 0xFFFFFFFFU, 0, true);
			} else if (op == 'R') {
				(void)guestd_sync_exact_host3d_blobs(g, 0xFFFFFFFFU, 0, false);
			} else if (op == 'r') {
				(void)guestd_sync_exact_host3d_blobs_ex(g, 0xFFFFFFFFU, 0, false,
					(uint64_t)r_size_hint, r_count_hint);
			}
			char ack = 'K';
			if (send(clients[i], &ack, 1, MSG_NOSIGNAL) != 1) {
				close(clients[i]);
				clients[i] = clients[--nclients];
				continue;
			}
			i++;
		}
	}
	for (size_t i = 0; i < nclients; i++)
		close(clients[i]);
	return NULL;
}

static void
guestd_stop_exact_sync_server(struct guestd_state *g)
{
	if (g == NULL)
		return;
	__atomic_store_n(&g_quit, 1, __ATOMIC_RELEASE);
	if (g->exact_sync_listen_fd >= 0)
		shutdown(g->exact_sync_listen_fd, SHUT_RDWR);
	if (g->exact_sync_thread_started) {
		pthread_join(g->exact_sync_thread, NULL);
		g->exact_sync_thread_started = false;
	}
	if (g->exact_sync_listen_fd >= 0) {
		close(g->exact_sync_listen_fd);
		g->exact_sync_listen_fd = -1;
	}
}

static void
guestd_start_exact_sync_server(struct guestd_state *g)
{
	if (g->exact_sync_thread_started)
		return;
	int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		return;
	char sock_name[64];
	snprintf(sock_name, sizeof(sock_name), "renku_venus_sync_%ld", (long)getpid());
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	size_t nlen = strlen(sock_name);
	addr.sun_path[0] = '\0';
	memcpy(addr.sun_path + 1, sock_name, nlen);
	socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + nlen);
	if (bind(lfd, (const struct sockaddr *)&addr, alen) != 0 || listen(lfd, 16) != 0) {
		close(lfd);
		return;
	}
	g->exact_sync_listen_fd = lfd;
	setenv("RENKU_VENUS_SYNC_SOCK", sock_name, 1);
	if (pthread_create(&g->exact_sync_thread, NULL, guestd_exact_sync_thread_main, g) == 0) {
		g->exact_sync_thread_started = true;
		fprintf(stderr, "venus_guestd: exact sync server listening on @%s\n", sock_name);
	} else {
		close(lfd);
		g->exact_sync_listen_fd = -1;
	}
}

static bool
guestd_find_hw_vk_icds(uint32_t vendor_id, char *out, size_t out_len)
{
	if (out == NULL || out_len == 0)
		return false;
	static const char *const icd_dir = "/usr/share/vulkan/icd.d";
	const char *vendor_prefix = NULL;
	switch (vendor_id) {
	case 0x10de:
		vendor_prefix = "nouveau_icd";
		break;
	case 0x1002:
		vendor_prefix = "radeon_icd";
		break;
	case 0x8086:
		vendor_prefix = "intel_";
		break;
	default:
		break;
	}

	DIR *d = opendir(icd_dir);
	if (d == NULL)
		return false;

	size_t pos = 0;
	out[0] = '\0';
	for (int pass = 0; pass < 2 && pos == 0; pass++) {
		if (pass == 0 && vendor_prefix == NULL)
			continue;
		rewinddir(d);
		struct dirent *ent;
		while ((ent = readdir(d)) != NULL) {
			const char *name = ent->d_name;
			size_t nlen = strlen(name);
			if (nlen < 6 || strcmp(name + nlen - 5, ".json") != 0)
				continue;
			if (strncmp(name, "lvp_icd", 7) == 0)
				continue;
			if (pass == 0 && strncmp(name, vendor_prefix, strlen(vendor_prefix)) != 0)
				continue;
			int n = snprintf(out + pos, out_len - pos, "%s%s/%s",
				pos > 0 ? ":" : "", icd_dir, name);
			if (n <= 0 || (size_t)n >= out_len - pos) {
				out[pos] = '\0';
				break;
			}
			pos += (size_t)n;
		}
	}
	closedir(d);
	return pos > 0;
}

static bool
guestd_init_virgl(struct guestd_state *g)
{
	struct virgl_funcs *v = &g->virgl;

	/*
	 * virglrenderer's Venus server runs out-of-process via virgl_render_server.
	 * Only enable it if the render server binary is available.
	 */
	const char *srv_path = g->loopback ? getenv("RENDER_SERVER_EXEC_PATH") : NULL;
	if (srv_path == NULL || srv_path[0] == '\0')
		srv_path = "/usr/libexec/virgl_render_server";
	if (access(srv_path, X_OK) != 0)
		return false;

	v->lib = dlopen("libvirglrenderer.so.1", RTLD_LAZY | RTLD_LOCAL);
	if (v->lib == NULL)
		return false;

#define LOAD_V(field, sym) do { \
	*(void **)(&v->field) = dlsym(v->lib, sym); \
	if (v->field == NULL) goto fail; \
} while (0)

	LOAD_V(init, "virgl_renderer_init");
	*(void **)(&v->cleanup) = dlsym(v->lib, "virgl_renderer_cleanup");
	LOAD_V(poll, "virgl_renderer_poll");
	*(void **)(&v->get_cap_set) = dlsym(v->lib, "virgl_renderer_get_cap_set");
	LOAD_V(fill_caps, "virgl_renderer_fill_caps");
	LOAD_V(context_create_with_flags, "virgl_renderer_context_create_with_flags");
	LOAD_V(context_destroy, "virgl_renderer_context_destroy");
	*(void **)(&v->context_poll) = dlsym(v->lib, "virgl_renderer_context_poll");
	*(void **)(&v->context_get_poll_fd) = dlsym(v->lib, "virgl_renderer_context_get_poll_fd");
	LOAD_V(resource_create_blob, "virgl_renderer_resource_create_blob");
	*(void **)(&v->resource_import_blob) = dlsym(v->lib, "virgl_renderer_resource_import_blob");
	*(void **)(&v->resource_map) = dlsym(v->lib, "virgl_renderer_resource_map");
	*(void **)(&v->resource_unmap) = dlsym(v->lib, "virgl_renderer_resource_unmap");
	*(void **)(&v->resource_get_map_info) = dlsym(v->lib, "virgl_renderer_resource_get_map_info");
	*(void **)(&v->resource_export_blob) = dlsym(v->lib, "virgl_renderer_resource_export_blob");
	LOAD_V(resource_unref, "virgl_renderer_resource_unref");
	LOAD_V(ctx_attach_resource, "virgl_renderer_ctx_attach_resource");
	LOAD_V(ctx_detach_resource, "virgl_renderer_ctx_detach_resource");
	LOAD_V(submit_cmd, "virgl_renderer_submit_cmd");
	LOAD_V(context_create_fence, "virgl_renderer_context_create_fence");
#undef LOAD_V

	static struct virgl_renderer_callbacks cbs;
	memset(&cbs, 0, sizeof(cbs));
	cbs.version = 3;
	cbs.write_fence = virgl_cb_write_fence;
	cbs.write_context_fence = virgl_cb_write_context_fence;
	/* Leave get_server_fd NULL so virglrenderer spawns virgl_render_server. */

	int flags = VIRGL_RENDERER_VENUS | VIRGL_RENDERER_NO_VIRGL
		| VIRGL_RENDERER_RENDER_SERVER | VIRGL_RENDERER_USE_EXTERNAL_BLOB
		| VIRGL_RENDERER_THREAD_SYNC;
	const char *hook_path = "/lib/libvenus_sync_hook.so";
	bool used_hook = false;
	if (access(hook_path, R_OK) == 0) {
		guestd_start_exact_sync_server(g);
		if (g->exact_sync_thread_started) {
			setenv("LD_PRELOAD", hook_path, 1);
			used_hook = true;
		}
	}
	bool pinned_icd = false;
	if (g->vk_is_hw_gpu
	    && getenv("VK_ICD_FILENAMES") == NULL
	    && getenv("VK_DRIVER_FILES") == NULL) {
		char icd_list[512];
		if (guestd_find_hw_vk_icds(g->vk_props.vendorID, icd_list, sizeof(icd_list))) {
			setenv("VK_ICD_FILENAMES", icd_list, 1);
			pinned_icd = true;
			fprintf(stderr, "venus_guestd: pinned virgl_render_server VK_ICD_FILENAMES=%s\n",
				icd_list);
		}
	}
	int init_rc = v->init(g, flags, &cbs);
	if (pinned_icd)
		unsetenv("VK_ICD_FILENAMES");
	if (used_hook)
		unsetenv("LD_PRELOAD");
	if (init_rc != 0)
		goto fail;

	v->active = true;
	uint32_t max_ver = 0, max_size = 0;
	if (v->get_cap_set != NULL)
		v->get_cap_set(VENUS_CAPSET_ID_VENUS, &max_ver, &max_size);
	fprintf(stderr, "venus_guestd: virglrenderer Venus active (capset v%u, %u bytes, video=%u)\n",
		max_ver, max_size, g->vk_has_video_decode ? 1U : 0U);
	return true;

fail:
	if (v->lib != NULL)
		dlclose(v->lib);
	memset(v, 0, sizeof(*v));
	return false;
}


/* -------------------------------------------------------------------------- */
/* Command Dispatcher                                                         */
/* -------------------------------------------------------------------------- */

static bool
guestd_shm_range_valid_ch(const struct guestd_state *g, uint32_t ch,
	uint64_t offset, uint64_t len)
{
	if (ch >= VENUS_MAX_CHANNELS)
		return false;
	const struct venus_shm_layout *lay = &g->channels[ch].shm_layout;
	uint64_t arena_start = lay->arena_offset;
	uint64_t arena_end = arena_start + lay->arena_size;

	if (len == 0)
		return false;
	if (offset < arena_start || offset > arena_end)
		return false;
	if (len > arena_end - offset)
		return false;
	return true;
}


static bool
guestd_shm_range_valid(const struct guestd_state *g, uint64_t offset,
	uint64_t len)
{
	return guestd_shm_range_valid_ch(g, g->active_ch, offset, len);
}


static struct guest_ctx_entry *
find_ctx(struct guestd_state *g, uint32_t ctx_id)
{
	if (ctx_id == 0)
		return NULL;
	for (size_t i = 0; i < GUESTD_MAX_CONTEXTS; i++) {
		if (g->contexts[i].in_use &&
		    g->contexts[i].owner_ch == g->active_ch &&
		    g->contexts[i].ctx_id == ctx_id)
			return &g->contexts[i];
	}
	return NULL;
}


static struct guest_blob_entry *
find_blob(struct guestd_state *g, uint32_t res_id)
{
	if (res_id == 0)
		return NULL;
	for (size_t i = 0; i < GUESTD_MAX_BLOBS; i++) {
		if (g->blobs[i].in_use &&
		    g->blobs[i].owner_ch == g->active_ch &&
		    g->blobs[i].resource_id == res_id)
			return &g->blobs[i];
	}
	return NULL;
}


static uint32_t
guestd_virgl_id(uint32_t ch, uint32_t local_id)
{
	return ((ch & 0xFFU) << 24) | (local_id & 0x00FFFFFFU);
}


static void
guestd_virgl_sync_ctx_attach(struct guestd_state *g,
	const struct guest_ctx_entry *ctx, uint32_t vctx)
{
	if (!g->virgl.active || g->virgl.context_create_fence == NULL)
		return;
	uint64_t seq = (++g->internal_barrier_seq) & ~GUESTD_INTERNAL_BARRIER_FENCE_BIT;
	if (seq == 0ULL)
		seq = 1ULL;
	uint64_t bf = GUESTD_INTERNAL_BARRIER_FENCE_BIT | seq;
	g->internal_barrier_vctx = vctx;
	g->internal_barrier_fence = bf;
	g->internal_barrier_done = false;
	int frc = g->virgl.context_create_fence(vctx, 0, 0, bf);
	if (frc == 0) {
		uint64_t deadline = monotonic_ns() + 2000ULL * 1000000ULL;
		while (!g->internal_barrier_done) {
			if (g->virgl.context_poll != NULL)
				g->virgl.context_poll(vctx);
			g->virgl.poll();
			if (g->internal_barrier_done)
				break;
			if (monotonic_ns() >= deadline)
				break;
			if (ctx != NULL && ctx->virgl_poll_fd >= 0) {
				struct pollfd pfd;
				pfd.fd = ctx->virgl_poll_fd;
				pfd.events = POLLIN;
				pfd.revents = 0;
				(void)poll(&pfd, 1, 2);
			} else {
				usleep(200);
			}
		}
	}
	g->internal_barrier_vctx = 0;
	g->internal_barrier_fence = 0;
}


static uint32_t
guestd_blob_virgl_id(const struct guest_blob_entry *b)
{
	return b->exact_res_id
		? (b->resource_id & 0x00FFFFFFU)
		: guestd_virgl_id(b->owner_ch, b->resource_id);
}


static void
send_generic_reply(struct guestd_state *g, const struct venus_msg_header *req,
	int32_t status)
{
	if ((req->flags & VENUS_MSG_FLAG_SYNC) == 0)
		return;
	struct venus_msg_header rsp;
	memset(&rsp, 0, sizeof(rsp));
	rsp.opcode = VENUS_RSP_GENERIC;
	rsp.request_id = req->request_id;
	rsp.ctx_id = req->ctx_id;
	rsp.status = status;
	guestd_push_g2h(g, &rsp, NULL, 0);
}


/* Include Reverse-Venus Vulkan CS Execution Engine (RVKS) & Mode-B KMS */
#include "venus_guestd_vk_exec.h"
#include "venus_guestd_kms.h"


static bool
guestd_channel_matches_owner(const struct guestd_state *g, uint32_t obj_ch,
	uint32_t req_owner_ch)
{
	/* Caller holds g->vk_lock. */
	if (req_owner_ch == 0 || obj_ch == req_owner_ch)
		return true;
	if (g == NULL || g->loopback)
		return false;
	if (obj_ch == 0 || obj_ch >= VENUS_MAX_CHANNELS ||
	    req_owner_ch >= VENUS_MAX_CHANNELS)
		return false;
	if (!g->channels[obj_ch].active || !g->channels[req_owner_ch].active)
		return false;
	uint32_t pid_a = g->channels[obj_ch].peer_pid;
	uint32_t pid_b = g->channels[req_owner_ch].peer_pid;
	return pid_a != 0 && pid_a == pid_b;
}


static struct rvk_img_entry *
guestd_find_overlay_img(struct guestd_state *g, uint32_t owner_ch,
	uint32_t vk_image_id)
{
	if (vk_image_id == 0)
		return NULL;
	if (owner_ch > 0 && owner_ch < VENUS_MAX_CHANNELS) {
		struct guestd_channel *c = &g->channels[owner_ch];
		if (c->active && c->rvk != NULL) {
			struct rvk_img_entry *im = rvk_find_img(c->rvk, vk_image_id);
			if (im != NULL && im->shareable && im->mem_id != 0 && !im->mem_invalid)
				return im;
		}
		if (!g->loopback) {
			for (uint32_t ch = 1U; ch < VENUS_MAX_CHANNELS; ch++) {
				if (ch == owner_ch || !g->channels[ch].active ||
				    g->channels[ch].rvk == NULL)
					continue;
				if (!guestd_channel_matches_owner(g, ch, owner_ch))
					continue;
				struct rvk_img_entry *im =
					rvk_find_img(g->channels[ch].rvk, vk_image_id);
				if (im != NULL && im->shareable && im->mem_id != 0 && !im->mem_invalid)
					return im;
			}
		}
		return NULL;
	}
	/* SEC-50: Never wildcard-scan ch 1..15 when owner_ch == 0; ch0 only. */
	if (owner_ch == 0 && g->channels[0].rvk != NULL) {
		struct rvk_img_entry *im = rvk_find_img(g->channels[0].rvk, vk_image_id);
		if (im != NULL && im->shareable && im->mem_id != 0 && !im->mem_invalid)
			return im;
	}
	return NULL;
}


static uint32_t
guestd_alloc_scanout_token(struct guestd_state *g)
{
	/* Caller holds g->vk_lock. Draw an unpredictable non-zero 32-bit token
	 * via getrandom(2) so one client cannot guess another client's token. */
	for (int attempt = 0; attempt < 16; attempt++) {
		uint32_t tok = 0;
#ifdef SYS_getrandom
		long gr = syscall(SYS_getrandom, &tok, sizeof(tok), GRND_NONBLOCK);
		if (gr != (long)sizeof(tok))
			tok = 0;
#endif
		if (tok == 0) {
			int urfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
			if (urfd >= 0) {
				ssize_t n = read(urfd, &tok, sizeof(tok));
				close(urfd);
				if (n != (ssize_t)sizeof(tok))
					tok = 0;
			}
		}
		if (tok == 0) {
			/* Fallback mix if entropy source is absent in minimal initramfs */
			uint64_t t = monotonic_ns() ^ ((uint64_t)(++g->next_scanout_token) * 0x9E3779B97F4A7C15ULL);
			t ^= t >> 33;
			t *= 0xFF51AFD7ED558CCDULL;
			t ^= t >> 33;
			tok = (uint32_t)(t & 0xFFFFFFFFU);
			if (tok == 0)
				tok = 1U;
		}
		bool collision = guestd_video_token_in_use(g, tok);
		for (size_t i = 0; !collision && i < GUESTD_MAX_BLOBS; i++) {
			if (g->blobs[i].in_use && g->blobs[i].scanout_token == tok) {
				collision = true;
				break;
			}
		}
		if (!collision)
			return tok;
	}
	/* Guaranteed non-zero unique fallback */
	for (uint32_t i = 0; i < GUESTD_MAX_BLOBS + 2U; i++) {
		if (++g->next_scanout_token == 0)
			g->next_scanout_token = 1U;
		bool collision = guestd_video_token_in_use(g, g->next_scanout_token);
		for (size_t j = 0; !collision && j < GUESTD_MAX_BLOBS; j++) {
			if (g->blobs[j].in_use && g->blobs[j].scanout_token == g->next_scanout_token) {
				collision = true;
				break;
			}
		}
		if (!collision)
			return g->next_scanout_token;
	}
	return 0;
}

#include "venus_guestd_video.h"
#include "venus_guestd_audio.h"


static struct guest_blob_entry *
guestd_find_scanout_blob(struct guestd_state *g, uint32_t owner_ch,
	uint32_t scanout_token)
{
	/* Caller holds g->vk_lock. SEC-50: enforce in_use and owner_ch match. */
	if (scanout_token == 0)
		return NULL;
	for (size_t i = 0; i < GUESTD_MAX_BLOBS; i++) {
		struct guest_blob_entry *b = &g->blobs[i];
		if (!b->in_use || b->scanout_token != scanout_token ||
		    b->scanout_vk_buf == 0 || b->scanout_vk_img == 0)
			continue;
		bool owner_ok = guestd_channel_matches_owner(g, b->owner_ch, owner_ch);
		if (!owner_ok && b->scanout_delegate_pid != 0 &&
		    owner_ch > 0 && owner_ch < VENUS_MAX_CHANNELS &&
		    g->channels[owner_ch].active &&
		    g->channels[owner_ch].peer_pid == b->scanout_delegate_pid) {
			owner_ok = true;
		}
		if (owner_ok)
			return b;
	}
	return NULL;
}


static void
guestd_blob_release_scanout_vk(struct guestd_state *g, struct guest_blob_entry *b,
	bool clear_token)
{
	if (b == NULL)
		return;
	bool has_vk = (b->scanout_vk_buf != 0 || b->scanout_vk_mem != 0 ||
		b->scanout_vk_img != 0 || b->scanout_vk_img_mem != 0);
	if (has_vk || b->scanout_shm_map != NULL || clear_token) {
		guestd_kms_worker_wait_idle(g);
		pthread_mutex_lock(&g->vk_lock);
		if (clear_token) {
			b->scanout_token = 0;
			b->scanout_delegate_pid = 0;
		}
		b->scanout_width = 0;
		b->scanout_height = 0;
		b->scanout_stride = 0;
		b->scanout_format = 0;
		b->scanout_offset = 0;
		if (g->vk_ready && has_vk) {
			(void)guestd_vk_drain_in_flight(g);
			if (b->scanout_vk_buf_ptr != NULL && b->scanout_vk_mem != 0) {
				g->vk.UnmapMemory(g->vk_device, b->scanout_vk_mem);
				b->scanout_vk_buf_ptr = NULL;
			}
			if (b->scanout_vk_buf != 0) {
				g->vk.DestroyBuffer(g->vk_device, b->scanout_vk_buf, NULL);
				b->scanout_vk_buf = 0;
			}
			if (b->scanout_vk_mem != 0) {
				g->vk.FreeMemory(g->vk_device, b->scanout_vk_mem, NULL);
				b->scanout_vk_mem = 0;
			}
			if (b->scanout_vk_img != 0) {
				g->vk.DestroyImage(g->vk_device, b->scanout_vk_img, NULL);
				b->scanout_vk_img = 0;
			}
			if (b->scanout_vk_img_mem != 0) {
				g->vk.FreeMemory(g->vk_device, b->scanout_vk_img_mem, NULL);
				b->scanout_vk_img_mem = 0;
			}
		}
		void *shm_map = b->scanout_shm_map;
		size_t shm_size = b->scanout_shm_size;
		b->scanout_shm_map = NULL;
		b->scanout_shm_size = 0;
		pthread_mutex_unlock(&g->vk_lock);
		if (shm_map != NULL)
			munmap(shm_map, shm_size);
	}
}


static bool
guestd_blob_import_scanout(struct guestd_state *g, struct guest_blob_entry *b,
	const struct venus_cmd_blob_export_scanout *cmd)
{
	guestd_blob_release_scanout_vk(g, b, false);
	if (!g->vk_ready || g->vk.CmdCopyBufferToImage == NULL || g->vk.CmdBlitImage == NULL)
		return false;

	if (cmd->width == 0 || cmd->height == 0 ||
	    cmd->width > 8192U || cmd->height > 8192U ||
	    (cmd->stride & 3U) != 0 ||
	    (uint64_t)cmd->stride < (uint64_t)cmd->width * 4ULL ||
	    cmd->stride > 65536U)
		return false;

	uint64_t needed = (uint64_t)cmd->stride * (uint64_t)cmd->height;
	if (needed == 0 || needed > b->size)
		return false;

	struct vk_funcs *vk = &g->vk;
	bool is_rgba = (cmd->drm_format == VENUS_PIXEL_FORMAT_RGBA8888 ||
		cmd->drm_format == 0x34324241U /* AB24 */ ||
		cmd->drm_format == 0x34324258U /* XB24 */);
	int vk_fmt = is_rgba ? VK_FORMAT_R8G8B8A8_UNORM : VK_FORMAT_B8G8R8A8_UNORM;

	VkImage vk_img = 0;
	VkDeviceMemory vk_img_mem = 0;
	VkBuffer vk_buf = 0;
	VkDeviceMemory vk_buf_mem = 0;
	void *vk_buf_ptr = NULL;
	void *shm_map = NULL;
	size_t shm_size = 0;

	/* 1. Create target VkImage matching source pixel format for GPU blit/swizzle */
	struct VkImageCreateInfo ici;
	memset(&ici, 0, sizeof(ici));
	ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
	ici.imageType = VK_IMAGE_TYPE_2D;
	ici.format = vk_fmt;
	ici.extent.width = cmd->width;
	ici.extent.height = cmd->height;
	ici.extent.depth = 1;
	ici.mipLevels = 1;
	ici.arrayLayers = 1;
	ici.samples = VK_SAMPLE_COUNT_1_BIT;
	ici.tiling = VK_IMAGE_TILING_OPTIMAL;
	ici.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
	ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
	ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

	/* Pre-validate SHM export fd before locking g->vk_lock (SEC-51). */
	if (b->export_fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_SHM && b->export_fd >= 0) {
		struct stat st;
		if (fstat(b->export_fd, &st) != 0 || !S_ISREG(st.st_mode) ||
		    st.st_size < 0 || (uint64_t)st.st_size < b->size ||
		    (uint64_t)st.st_size < needed)
			return false;
		void *mapped = mmap(NULL, (size_t)b->size, PROT_READ, MAP_SHARED,
			b->export_fd, 0);
		if (mapped == MAP_FAILED)
			return false;
		shm_map = mapped;
		shm_size = (size_t)b->size;
	}

	/* Hold g->vk_lock across Vulkan resource creation + publication (SEC-06). */
	pthread_mutex_lock(&g->vk_lock);
	if (vk->CreateImage(g->vk_device, &ici, NULL, &vk_img) != VK_SUCCESS)
		goto fail_locked;

	struct VkMemoryRequirements imr;
	vk->GetImageMemoryRequirements(g->vk_device, vk_img, &imr);
	uint32_t imt = vk_find_memory_type(&g->vk_mem_props, imr.memoryTypeBits,
		VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
	if (imt == UINT32_MAX)
		imt = vk_find_memory_type(&g->vk_mem_props, imr.memoryTypeBits, 0);
	if (imt == UINT32_MAX)
		goto fail_locked;

	struct VkMemoryAllocateInfo imai;
	memset(&imai, 0, sizeof(imai));
	imai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
	imai.allocationSize = imr.size;
	imai.memoryTypeIndex = imt;
	if (vk->AllocateMemory(g->vk_device, &imai, NULL, &vk_img_mem) != VK_SUCCESS ||
	    vk->BindImageMemory(g->vk_device, vk_img, vk_img_mem, 0) != VK_SUCCESS)
		goto fail_locked;

	/* 2. Zero-copy DMA-BUF VkBuffer import on real GPUs, or SHM fallback for llvmpipe */
	if (b->export_fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF &&
	    g->vk_has_dmabuf_export && b->export_fd >= 0) {
		struct VkExternalMemoryBufferCreateInfo emb;
		memset(&emb, 0, sizeof(emb));
		emb.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO;
		emb.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;

		struct VkBufferCreateInfo bci;
		memset(&bci, 0, sizeof(bci));
		bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
		bci.pNext = &emb;
		bci.size = b->size;
		bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
		bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
		if (vk->CreateBuffer(g->vk_device, &bci, NULL, &vk_buf) != VK_SUCCESS)
			goto fail_locked;

		struct VkMemoryRequirements bmr;
		vk->GetBufferMemoryRequirements(g->vk_device, vk_buf, &bmr);
		uint32_t type_mask = bmr.memoryTypeBits;
		if (vk->GetMemoryFdPropertiesKHR != NULL) {
			struct VkMemoryFdPropertiesKHR fp;
			memset(&fp, 0, sizeof(fp));
			fp.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR;
			if (vk->GetMemoryFdPropertiesKHR(g->vk_device,
			    VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
			    b->export_fd, &fp) == VK_SUCCESS)
				type_mask &= fp.memoryTypeBits;
		}
		uint32_t bmt = vk_find_memory_type(&g->vk_mem_props, type_mask, 0);
		if (bmt == UINT32_MAX)
			goto fail_locked;

		int dup_fd = fcntl(b->export_fd, F_DUPFD_CLOEXEC, 0);
		if (dup_fd < 0)
			goto fail_locked;

		struct VkImportMemoryFdInfoKHR imp;
		memset(&imp, 0, sizeof(imp));
		imp.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR;
		imp.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
		imp.fd = dup_fd;

		struct VkMemoryAllocateInfo bmai;
		memset(&bmai, 0, sizeof(bmai));
		bmai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
		bmai.pNext = &imp;
		bmai.allocationSize = (bmr.size > b->size) ? bmr.size : b->size;
		bmai.memoryTypeIndex = bmt;
		if (vk->AllocateMemory(g->vk_device, &bmai, NULL, &vk_buf_mem) != VK_SUCCESS) {
			close(dup_fd);
			goto fail_locked;
		}
		if (vk->BindBufferMemory(g->vk_device, vk_buf, vk_buf_mem, 0) != VK_SUCCESS)
			goto fail_locked;
	} else if (b->export_fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_SHM && shm_map != NULL) {
		VkDeviceSize compact = (VkDeviceSize)cmd->width * (VkDeviceSize)cmd->height * 4ULL;
		struct VkBufferCreateInfo bci;
		memset(&bci, 0, sizeof(bci));
		bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
		bci.size = compact;
		bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
		bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
		if (vk->CreateBuffer(g->vk_device, &bci, NULL, &vk_buf) != VK_SUCCESS)
			goto fail_locked;

		struct VkMemoryRequirements bmr;
		vk->GetBufferMemoryRequirements(g->vk_device, vk_buf, &bmr);
		uint32_t bmt = vk_find_host_staging_memory_type(&g->vk_mem_props,
			bmr.memoryTypeBits);
		if (bmt == UINT32_MAX)
			goto fail_locked;

		struct VkMemoryAllocateInfo bmai;
		memset(&bmai, 0, sizeof(bmai));
		bmai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
		bmai.allocationSize = bmr.size;
		bmai.memoryTypeIndex = bmt;
		if (vk->AllocateMemory(g->vk_device, &bmai, NULL, &vk_buf_mem) != VK_SUCCESS ||
		    vk->BindBufferMemory(g->vk_device, vk_buf, vk_buf_mem, 0) != VK_SUCCESS ||
		    vk->MapMemory(g->vk_device, vk_buf_mem, 0, compact, 0, &vk_buf_ptr) != VK_SUCCESS)
			goto fail_locked;
	} else {
		goto fail_locked;
	}

	/* Publish atomically while still holding g->vk_lock. */
	b->scanout_vk_img = vk_img;
	b->scanout_vk_img_mem = vk_img_mem;
	b->scanout_vk_buf = vk_buf;
	b->scanout_vk_mem = vk_buf_mem;
	b->scanout_vk_buf_ptr = vk_buf_ptr;
	b->scanout_shm_map = shm_map;
	b->scanout_shm_size = shm_size;
	b->scanout_width = cmd->width;
	b->scanout_height = cmd->height;
	b->scanout_stride = cmd->stride;
	b->scanout_format = cmd->drm_format;
	b->scanout_offset = 0;
	if (b->scanout_token == 0) {
		b->scanout_token = guestd_alloc_scanout_token(g);
		if (b->scanout_token == 0) {
			b->scanout_vk_img = 0;
			b->scanout_vk_img_mem = 0;
			b->scanout_vk_buf = 0;
			b->scanout_vk_mem = 0;
			b->scanout_vk_buf_ptr = NULL;
			b->scanout_shm_map = NULL;
			b->scanout_shm_size = 0;
			b->scanout_width = 0;
			b->scanout_height = 0;
			b->scanout_stride = 0;
			b->scanout_format = 0;
			goto fail_locked;
		}
	}
	pthread_mutex_unlock(&g->vk_lock);
	return true;

fail_locked:
	if (vk_buf_ptr != NULL && vk_buf_mem != 0)
		vk->UnmapMemory(g->vk_device, vk_buf_mem);
	if (vk_buf != 0)
		vk->DestroyBuffer(g->vk_device, vk_buf, NULL);
	if (vk_buf_mem != 0)
		vk->FreeMemory(g->vk_device, vk_buf_mem, NULL);
	if (vk_img != 0)
		vk->DestroyImage(g->vk_device, vk_img, NULL);
	if (vk_img_mem != 0)
		vk->FreeMemory(g->vk_device, vk_img_mem, NULL);
	pthread_mutex_unlock(&g->vk_lock);
	if (shm_map != NULL)
		munmap(shm_map, shm_size);
	return false;
}


static void
guestd_destroy_blob_entry(struct guestd_state *g, struct guest_blob_entry *b)
{
	if (b == NULL || !b->in_use)
		return;
	guestd_blob_release_scanout_vk(g, b, true);
	if (b->export_fd >= 0) {
		pthread_mutex_lock(&g->vk_lock);
		int drop_efd = b->export_fd;
		b->export_fd = -1;
		b->export_fd_type = 0;
		pthread_mutex_unlock(&g->vk_lock);
		if (drop_efd >= 0)
			close(drop_efd);
	}
	if (b->use_virgl && g->virgl.active) {
		uint32_t vres = guestd_blob_virgl_id(b);
		guestd_exact_mask_set(g, b, false);
		pthread_mutex_t *bsl = guestd_blob_sync_lock(g, b);
		pthread_mutex_lock(bsl);
		bool had_map = (b->virgl_map != NULL);
		b->virgl_map = NULL;
		b->virgl_map_size = 0;
		uint8_t *old_shadow = b->sync_shadow;
		if (g->sync_shadow_total_bytes >= b->sync_shadow_size)
			g->sync_shadow_total_bytes -= b->sync_shadow_size;
		else
			g->sync_shadow_total_bytes = 0;
		b->sync_shadow = NULL;
		b->sync_shadow_size = 0;
		pthread_mutex_unlock(bsl);
		free(old_shadow);
		if (had_map && g->virgl.resource_unmap != NULL) {
			(void)g->virgl.resource_unmap(vres);
		}
		if (b->ctx_id != 0) {
			g->virgl.ctx_detach_resource(
				(int)guestd_virgl_id(b->owner_ch, b->ctx_id),
				(int)vres);
		}
		g->virgl.resource_unref(vres);
	}
	bool had_scanout = (b->scanout_token != 0);
	pthread_mutex_t *bsl = guestd_blob_sync_lock(g, b);
	if (had_scanout)
		pthread_mutex_lock(&g->vk_lock);
	pthread_mutex_lock(bsl);
	b->virgl_map = NULL;
	b->virgl_map_size = 0;
	if (b->sync_shadow != NULL) {
		if (g->sync_shadow_total_bytes >= b->sync_shadow_size)
			g->sync_shadow_total_bytes -= b->sync_shadow_size;
		else
			g->sync_shadow_total_bytes = 0;
		free(b->sync_shadow);
		b->sync_shadow = NULL;
		b->sync_shadow_size = 0;
	}
	b->stat_u_dirty_bytes = 0;
	b->stat_r_dirty_bytes = 0;
	b->use_virgl = false;
	b->scanout_token = 0;
	b->scanout_delegate_pid = 0;
	guestd_exact_mask_set(g, b, false);
	__atomic_store_n(&b->dmabuf_scanout, false, __ATOMIC_RELEASE);
	__atomic_store_n(&b->in_use, false, __ATOMIC_RELEASE);
	pthread_mutex_unlock(bsl);
	if (had_scanout)
		pthread_mutex_unlock(&g->vk_lock);
}


static void
guestd_cleanup_channel_resources(struct guestd_state *g, uint32_t ch)
{
	if (ch >= VENUS_MAX_CHANNELS)
		return;

	guestd_video_cleanup_channel(g, ch);
	guestd_audio_cleanup_channel(g, ch);

	for (size_t i = 0; i < GUESTD_MAX_BLOBS; i++) {
		if (g->blobs[i].in_use && g->blobs[i].owner_ch == ch)
			guestd_destroy_blob_entry(g, &g->blobs[i]);
	}
	for (size_t i = 0; i < GUESTD_MAX_CONTEXTS; i++) {
		if (g->contexts[i].in_use && g->contexts[i].owner_ch == ch) {
			if (g->contexts[i].use_virgl && g->virgl.active)
				g->virgl.context_destroy(
					guestd_virgl_id(ch, g->contexts[i].ctx_id));
			g->contexts[i].virgl_poll_fd = -1;
			g->contexts[i].use_virgl = false;
			g->contexts[i].in_use = false;
		}
	}
	if (g->channels[ch].rvk != NULL) {
		guestd_vk_exec_destroy_state(g, &g->channels[ch].rvk);
		if (g->active_ch == ch)
			g->rvk = NULL;
	}
}


static void
guestd_teardown_channel(struct guestd_state *g, uint32_t ch)
{
	if (ch >= VENUS_MAX_CHANNELS)
		return;
	/* SEC-06: Always drain KMS worker before tearing down ANY channel's resources. */
	guestd_kms_worker_wait_idle(g);
	struct guestd_channel *c = &g->channels[ch];
	guestd_cleanup_channel_resources(g, ch);

	if (ch > 0) {
		if (c->shm_base != NULL && c->shm_size > 0) {
			munmap(c->shm_base, (size_t)c->shm_size);
			c->shm_base = NULL;
		}
		c->shm_size = 0;
		c->bar4_offset = 0;
		c->hdr = NULL;
		if (c->shm_fd >= 0) {
			close(c->shm_fd);
			c->shm_fd = -1;
		}
		if (c->client_fd >= 0) {
			close(c->client_fd);
			c->client_fd = -1;
		}
		c->active = false;
		c->faulted = false;
		c->failed_gen = 0;
		c->g2h_head_shadow = 0;
		c->flags = 0;
		c->highest_completed_fence = 0;
		c->max_signaled_fence = 0;
		c->pending_fence_count = 0;
	}
	if (g->active_ch == ch && ch > 0)
		guestd_select_channel(g, 0);
}


static void
guestd_reset_channel0(struct guestd_state *g, uint32_t new_gen)
{
	struct guestd_channel *c0 = &g->channels[0];
	if (!c0->active || c0->hdr == NULL)
		return;

	bool was_faulted = c0->faulted;

	/* Drain any in-flight KMS worker before cleaning Channel 0 state and rings. */
	guestd_kms_worker_wait_idle(g);
	guestd_cleanup_channel_resources(g, 0);

	pthread_mutex_lock(&c0->g2h_lock);
	venus_atomic_store_rel(&c0->hdr->h2g_head, 0U);
	venus_atomic_store_rel(&c0->hdr->h2g_tail, 0U);
	venus_atomic_store_rel(&c0->hdr->g2h_head, 0U);
	venus_atomic_store_rel(&c0->hdr->g2h_tail, 0U);
	venus_atomic_store_rel(&c0->hdr->host_waiting, 0U);
	venus_atomic_store_rel(&c0->hdr->guest_waiting, 0U);
	venus_atomic_store_rel(&c0->hdr->completed_fence, 0ULL);

	c0->g2h_head_shadow = 0U;
	c0->highest_completed_fence = 0ULL;
	c0->max_signaled_fence = 0ULL;
	c0->pending_fence_count = 0U;
	c0->faulted = false;
	c0->failed_gen = 0U;
	if (new_gen != 0U)
		c0->generation = new_gen;

	uint32_t st = venus_atomic_load_rlx(&c0->hdr->guest_status);
	st = (st & ~VENUS_STATUS_ERROR) | VENUS_STATUS_GUEST_READY;
	venus_atomic_store_rel(&c0->hdr->guest_status, st);
	pthread_mutex_unlock(&c0->g2h_lock);

	if (g->active_ch == 0)
		guestd_select_channel(g, 0);

	if (!g->loopback && g->ch0_hdr != NULL &&
	    g->ch0_hdr->channel_dir.magic == VENUS_CHAN_DIR_MAGIC) {
		struct venus_channel_slot *ds0 = &g->ch0_hdr->channel_dir.slots[0];
		venus_atomic_store_rel(&ds0->guest_gen, c0->generation);
		venus_atomic_store_rel(&ds0->guest_state, VENUS_CHAN_GUEST_ATTACHED);
		if (g->bar0 != NULL) {
			pthread_mutex_lock(&g->bar0_lock);
			g->bar0[VENUS_REG_DOORBELL_G2H / 4U] = 1U;
			pthread_mutex_unlock(&g->bar0_lock);
		}
	}

	fprintf(stderr,
		"venus_guestd: reset ch=0 for reconnect (gen=%u, was_faulted=%d)\n",
		c0->generation, was_faulted ? 1 : 0);
}


static bool
guestd_sysfs_write_str(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return false;
	size_t len = strlen(val);
	size_t off = 0;
	bool ok = true;
	while (off < len) {
		ssize_t n = write(fd, val + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			ok = false;
			break;
		}
		if (n == 0) {
			ok = false;
			break;
		}
		off += (size_t)n;
	}
	if (close(fd) != 0)
		ok = false;
	return ok;
}


static bool
guestd_read_cmdline_param(const char *key, char *out, size_t cap)
{
	if (key == NULL || out == NULL || cap == 0)
		return false;
	out[0] = '\0';

	int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	char buf[2048];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';

	size_t klen = strlen(key);
	char *p = buf;
	while (*p != '\0') {
		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
			p++;
		if (*p == '\0')
			break;
		char *tok = p;
		while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
			p++;
		size_t tlen = (size_t)(p - tok);
		if (tlen > klen + 1 && strncmp(tok, key, klen) == 0 && tok[klen] == '=') {
			size_t vlen = tlen - (klen + 1);
			if (vlen >= cap)
				vlen = cap - 1;
			memcpy(out, tok + klen + 1, vlen);
			out[vlen] = '\0';
			return true;
		}
	}
	return false;
}


static bool
guestd_apply_pci_runtime_pm(const char *bdf, bool active)
{
	if (bdf == NULL || bdf[0] == '\0' || !is_valid_pci_bdf(bdf))
		return false;

	char pm_path[256];
	if (active) {
		snprintf(pm_path, sizeof(pm_path),
			"/sys/bus/pci/devices/%s/power/control", bdf);
		return guestd_sysfs_write_str(pm_path, "on\n");
	}
	snprintf(pm_path, sizeof(pm_path),
		"/sys/bus/pci/devices/%s/power/autosuspend_delay_ms", bdf);
	(void)guestd_sysfs_write_str(pm_path, "1000\n");
	snprintf(pm_path, sizeof(pm_path),
		"/sys/bus/pci/devices/%s/power/control", bdf);
	return guestd_sysfs_write_str(pm_path, "auto\n");
}


static void
guestd_probe_hybrid_pci_dgpu(struct guestd_state *g)
{
	if (g->loopback)
		return;

	/* Prefer explicit BDFs passed by gpu_microvm on /proc/cmdline. */
	char bdf[32];
	if (guestd_read_cmdline_param("renku.dgpu_bdf", bdf, sizeof(bdf))
	    && is_valid_pci_bdf(bdf)) {
		snprintf(g->hybrid_dgpu_pci_bdf, sizeof(g->hybrid_dgpu_pci_bdf),
			"%s", bdf);
		if (guestd_read_cmdline_param("renku.dgpu_hda_bdf", bdf, sizeof(bdf))
		    && is_valid_pci_bdf(bdf)) {
			snprintf(g->hybrid_dgpu_hda_pci_bdf,
				sizeof(g->hybrid_dgpu_hda_pci_bdf), "%s", bdf);
		}
		return;
	}

	/*
	 * Fallback when launched manually without renku.dgpu_bdf=: only accept an
	 * unambiguous PCI 3D controller (subclass 0x02) when >= 2 display devices
	 * exist, never relying on arbitrary readdir() order across VGA controllers.
	 */
	DIR *dir = opendir("/sys/bus/pci/devices");
	if (dir == NULL)
		return;

	char discrete_bdf[32] = "";
	uint32_t display_count = 0;
	struct dirent *de;

	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.' || !is_valid_pci_bdf(de->d_name))
			continue;
		char path[512];
		uint32_t cls = 0, vid = 0;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", de->d_name);
		if (!read_hex_file(path, &cls))
			continue;
		if (((cls >> 16) & 0xffU) != 0x03U)
			continue;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/vendor", de->d_name);
		if (!read_hex_file(path, &vid) || vid == RENKU_VENUS_PCI_VENDOR_ID)
			continue;

		display_count++;
		uint32_t subclass = (cls >> 8) & 0xffU;
		if (subclass == 0x02U && discrete_bdf[0] == '\0') {
			snprintf(discrete_bdf, sizeof(discrete_bdf), "%.*s",
				(int)(sizeof(discrete_bdf) - 1), de->d_name);
		}
	}
	closedir(dir);

	if (display_count >= 2 && discrete_bdf[0] != '\0') {
		snprintf(g->hybrid_dgpu_pci_bdf, sizeof(g->hybrid_dgpu_pci_bdf), "%s",
			discrete_bdf);
	}
}


static void
guestd_apply_hybrid_policy(struct guestd_state *g, uint32_t policy, bool on_ac)
{
	if (!venus_dgpu_policy_valid(policy))
		policy = VENUS_DGPU_POLICY_AUTO;

	bool want_dgpu = venus_dgpu_should_enable((enum venus_dgpu_policy)policy,
		on_ac, g->hybrid_has_dgpu);

	g->hybrid_dgpu_policy = policy;
	g->hybrid_host_on_ac = on_ac;
	g->hybrid_dgpu_active = want_dgpu;

	if (g->hybrid_has_dgpu) {
		if (g->hybrid_dgpu_pci_bdf[0] != '\0') {
			bool pm_ok = guestd_apply_pci_runtime_pm(
				g->hybrid_dgpu_pci_bdf, want_dgpu);
			if (g->hybrid_dgpu_hda_pci_bdf[0] != '\0') {
				(void)guestd_apply_pci_runtime_pm(
					g->hybrid_dgpu_hda_pci_bdf, want_dgpu);
			}
			g->hybrid_dgpu_runtime_pm = (!want_dgpu && pm_ok);
		} else if (g->loopback && g->test_hybrid_dgpu) {
			g->hybrid_dgpu_runtime_pm = !want_dgpu;
		} else {
			g->hybrid_dgpu_runtime_pm = false;
		}
	} else {
		g->hybrid_dgpu_runtime_pm = false;
	}

	if (g->verbose || g->hybrid_has_dgpu) {
		fprintf(stderr,
			"venus_guestd: hybrid GPU policy=%s on_ac=%u has_dgpu=%u -> "
			"dgpu_active=%u runtime_pm=%u%s%s\n",
			venus_dgpu_policy_name((enum venus_dgpu_policy)policy),
			on_ac ? 1U : 0U, g->hybrid_has_dgpu ? 1U : 0U,
			g->hybrid_dgpu_active ? 1U : 0U,
			g->hybrid_dgpu_runtime_pm ? 1U : 0U,
			g->hybrid_dgpu_pci_bdf[0] != '\0' ? " bdf=" : "",
			g->hybrid_dgpu_pci_bdf);
	}
}


static void
guestd_init_hybrid_state(struct guestd_state *g)
{
	guestd_probe_hybrid_pci_dgpu(g);
	if (g->loopback && g->test_hybrid_dgpu) {
		if (!g->hybrid_has_igpu) {
			g->hybrid_has_igpu = true;
			snprintf(g->hybrid_igpu_name, sizeof(g->hybrid_igpu_name),
				"Synthetic-iGPU");
		}
		if (!g->hybrid_has_dgpu) {
			g->hybrid_has_dgpu = true;
			snprintf(g->hybrid_dgpu_name, sizeof(g->hybrid_dgpu_name),
				"Synthetic-dGPU");
		}
	}
	guestd_apply_hybrid_policy(g, VENUS_DGPU_POLICY_AUTO, true);
}


static void
guestd_handle_gpu_policy(struct guestd_state *g,
	const struct venus_msg_header *req, const uint8_t *payload)
{
	struct venus_cmd_gpu_policy cmd;
	if (req->payload_size < sizeof(cmd)) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}
	memcpy(&cmd, payload, sizeof(cmd));

	if (cmd.action == VENUS_GPU_POLICY_ACTION_SET) {
		if ((g->channels[g->active_ch].flags
		    & (VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
			send_generic_reply(g, req, VENUS_ERR_PERM);
			return;
		}
		if (!venus_dgpu_policy_valid(cmd.policy)) {
			send_generic_reply(g, req, VENUS_ERR_INVALID);
			return;
		}
		guestd_apply_hybrid_policy(g, cmd.policy, cmd.on_ac != 0);
	} else if (cmd.action != VENUS_GPU_POLICY_ACTION_QUERY) {
		send_generic_reply(g, req, VENUS_ERR_INVALID);
		return;
	}

	struct venus_msg_header rsp_hdr;
	struct venus_rsp_gpu_policy rsp;
	memset(&rsp_hdr, 0, sizeof(rsp_hdr));
	memset(&rsp, 0, sizeof(rsp));
	rsp_hdr.opcode = VENUS_RSP_GPU_POLICY;
	rsp_hdr.request_id = req->request_id;
	rsp.has_igpu = g->hybrid_has_igpu ? 1U : 0U;
	rsp.has_dgpu = g->hybrid_has_dgpu ? 1U : 0U;
	rsp.dgpu_active = g->hybrid_dgpu_active ? 1U : 0U;
	rsp.policy = g->hybrid_dgpu_policy;
	rsp.on_ac = g->hybrid_host_on_ac ? 1U : 0U;
	rsp.dgpu_runtime_pm = g->hybrid_dgpu_runtime_pm ? 1U : 0U;
	snprintf(rsp.igpu_name, sizeof(rsp.igpu_name), "%.*s",
		(int)(sizeof(rsp.igpu_name) - 1), g->hybrid_igpu_name);
	snprintf(rsp.dgpu_name, sizeof(rsp.dgpu_name), "%.*s",
		(int)(sizeof(rsp.dgpu_name) - 1), g->hybrid_dgpu_name);
	guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
}


static bool
guestd_sync_exact_one_blob(struct guestd_state *g, size_t i,
	uint32_t ch_filter, uint32_t ctx_filter, bool prefer_to_device,
	uint64_t size_filter, uint32_t *scanned_blobs, uint64_t *scan_bytes,
	uint64_t *dirty_bytes, bool *blob_dirty_out)
{
	struct guest_blob_entry *b = &g->blobs[i];
	pthread_mutex_t *bsl = &g->blob_sync_locks[i];
	pthread_mutex_lock(bsl);
	if (!__atomic_load_n(&b->in_use, __ATOMIC_ACQUIRE) || !b->exact_res_id ||
	    b->virgl_map == NULL || b->shm_offset == 0 ||
	    b->size == 0 || b->size > b->virgl_map_size ||
	    __atomic_load_n(&b->dmabuf_scanout, __ATOMIC_ACQUIRE)) {
		pthread_mutex_unlock(bsl);
		return false;
	}
	if ((size_filter != 0ULL && b->size != size_filter) ||
	    (ch_filter != 0xFFFFFFFFU && b->owner_ch != ch_filter) ||
	    (ctx_filter != 0 && b->ctx_id != ctx_filter) ||
	    b->owner_ch > VENUS_MAX_CLIENT_CHANNELS) {
		pthread_mutex_unlock(bsl);
		return false;
	}
	struct guestd_channel *ch = &g->channels[b->owner_ch];
	if (ch->shm_base == NULL || b->shm_offset > ch->shm_size ||
	    b->size > ch->shm_size - b->shm_offset) {
		pthread_mutex_unlock(bsl);
		return false;
	}
	if (!prefer_to_device &&
	    b->virgl_map_info != 0U && b->virgl_map_info != 1U) {
		pthread_mutex_unlock(bsl);
		return false;
	}
	(*scanned_blobs)++;
	*scan_bytes += b->size;
	uint8_t *shm_base = ch->shm_base + b->shm_offset;
	uint8_t *gpu_base = (uint8_t *)b->virgl_map;
	uint64_t bd = 0ULL;
	if (b->sync_shadow == NULL || b->sync_shadow_size < (size_t)b->size) {
		if (prefer_to_device)
			memcpy(gpu_base, shm_base, (size_t)b->size);
		else
			memcpy(shm_base, gpu_base, (size_t)b->size);
		bd = b->size;
	} else if (prefer_to_device) {
		bd = venus_exact_sync_upload_pages(gpu_base, b->sync_shadow,
			shm_base, (size_t)b->size);
	} else {
		bd = venus_exact_sync_readback_pages(shm_base, b->sync_shadow,
			gpu_base, (size_t)b->size);
	}
	*dirty_bytes += bd;
	if (bd > 0ULL) {
		if (prefer_to_device)
			b->stat_u_dirty_bytes += bd;
		else
			b->stat_r_dirty_bytes += bd;
	}
	if (blob_dirty_out != NULL)
		*blob_dirty_out = (bd > 0ULL);
	pthread_mutex_unlock(bsl);
	return true;
}


static bool
guestd_sync_exact_host3d_blobs_ex(struct guestd_state *g, uint32_t ch_filter,
	uint32_t ctx_filter, bool prefer_to_device,
	uint64_t size_filter, uint32_t max_dirty_blobs)
{
	uint64_t t0_ns = monotonic_ns();
	uint64_t scan_bytes = 0ULL;
	uint64_t dirty_bytes = 0ULL;
	uint32_t scanned_blobs = 0U;
	bool any_active = false;
	size_t tried_rhit = GUESTD_MAX_BLOBS;

	if (!prefer_to_device && max_dirty_blobs > 0) {
		size_t rhit = __atomic_load_n(&g->last_rhit_idx, __ATOMIC_RELAXED);
		if (rhit < GUESTD_MAX_BLOBS &&
		    (__atomic_load_n(&g->exact_eligible_mask[rhit >> 6], __ATOMIC_ACQUIRE) &
		     (1ULL << (rhit & 63U))) != 0ULL) {
			tried_rhit = rhit;
			bool blob_dirty_r = false;
			if (guestd_sync_exact_one_blob(g, rhit, ch_filter, ctx_filter, false,
					size_filter, &scanned_blobs, &scan_bytes,
					&dirty_bytes, &blob_dirty_r)) {
				any_active = true;
			}
		}
	}

	const size_t nwords = GUESTD_MAX_BLOBS / 64U;
	for (size_t w = 0; w < nwords; w++) {
		uint64_t mask = __atomic_load_n(&g->exact_eligible_mask[w], __ATOMIC_ACQUIRE);
		while (mask != 0ULL) {
			unsigned bit = (unsigned)__builtin_ctzll(mask);
			mask &= (mask - 1ULL);
			size_t i = (w << 6) + bit;
			if (i == tried_rhit)
				continue;
			bool blob_dirty_r = false;
			if (!guestd_sync_exact_one_blob(g, i, ch_filter, ctx_filter,
					prefer_to_device, size_filter, &scanned_blobs,
					&scan_bytes, &dirty_bytes, &blob_dirty_r)) {
				continue;
			}
			any_active = true;
			if (!prefer_to_device && blob_dirty_r)
				__atomic_store_n(&g->last_rhit_idx, i, __ATOMIC_RELAXED);
		}
	}
	uint64_t elapsed_ns = monotonic_ns() - t0_ns;
	if (prefer_to_device) {
		uint64_t u_calls = __atomic_add_fetch(&g->exact_stat_u_calls, 1ULL, __ATOMIC_RELAXED);
		uint64_t u_ns = __atomic_add_fetch(&g->exact_stat_u_ns, elapsed_ns, __ATOMIC_RELAXED);
		uint64_t u_scan = __atomic_add_fetch(&g->exact_stat_u_scan_bytes, scan_bytes, __ATOMIC_RELAXED);
		uint64_t u_dirty = __atomic_add_fetch(&g->exact_stat_u_dirty_bytes, dirty_bytes, __ATOMIC_RELAXED);
		if (u_calls == 500ULL || (u_calls > 0ULL && (u_calls % 5000ULL) == 0ULL)) {
			uint64_t r_calls = __atomic_load_n(&g->exact_stat_r_calls, __ATOMIC_RELAXED);
			uint64_t rh_calls = __atomic_load_n(&g->exact_stat_rhint_calls, __ATOMIC_RELAXED);
			uint64_t r_ns = __atomic_load_n(&g->exact_stat_r_ns, __ATOMIC_RELAXED);
			uint64_t r_dirty = __atomic_load_n(&g->exact_stat_r_dirty_bytes, __ATOMIC_RELAXED);
			fprintf(stderr,
				"venus_guestd: exact_sync stats: U=%llu (avg=%.2fms scan=%.1fMiB dirty=%.1fKiB blobs=%u) R=%llu (hint=%llu avg=%.2fms dirty=%.1fKiB)\n",
				(unsigned long long)u_calls,
				(double)u_ns / ((double)u_calls * 1e6),
				(double)u_scan / ((double)u_calls * 1048576.0),
				(double)u_dirty / ((double)u_calls * 1024.0),
				scanned_blobs,
				(unsigned long long)r_calls,
				(unsigned long long)rh_calls,
				r_calls ? ((double)r_ns / ((double)r_calls * 1e6)) : 0.0,
				r_calls ? ((double)r_dirty / ((double)r_calls * 1024.0)) : 0.0);
			if (u_calls == 500ULL) {
				for (size_t bw = 0; bw < nwords; bw++) {
					uint64_t bm = __atomic_load_n(&g->exact_eligible_mask[bw], __ATOMIC_ACQUIRE);
					while (bm != 0ULL) {
						unsigned bbit = (unsigned)__builtin_ctzll(bm);
						bm &= (bm - 1ULL);
						size_t bi = (bw << 6) + bbit;
						struct guest_blob_entry *be = &g->blobs[bi];
						pthread_mutex_t *bbsl = &g->blob_sync_locks[bi];
						pthread_mutex_lock(bbsl);
						if (__atomic_load_n(&be->in_use, __ATOMIC_ACQUIRE)) {
							fprintf(stderr,
								"venus_guestd: exact_blob[%zu] res=%u size=%lluKiB mi=%u u_dirty=%lluKiB r_dirty=%lluKiB\n",
								bi, be->resource_id,
								(unsigned long long)(be->size >> 10),
								be->virgl_map_info,
								(unsigned long long)(be->stat_u_dirty_bytes >> 10),
								(unsigned long long)(be->stat_r_dirty_bytes >> 10));
						}
						pthread_mutex_unlock(bbsl);
					}
				}
			}
		}
	} else {
		__atomic_add_fetch(&g->exact_stat_r_calls, 1ULL, __ATOMIC_RELAXED);
		if (max_dirty_blobs > 0)
			__atomic_add_fetch(&g->exact_stat_rhint_calls, 1ULL, __ATOMIC_RELAXED);
		__atomic_add_fetch(&g->exact_stat_r_ns, elapsed_ns, __ATOMIC_RELAXED);
		__atomic_add_fetch(&g->exact_stat_r_dirty_bytes, dirty_bytes, __ATOMIC_RELAXED);
	}
	return any_active;
}

static int
guestd_bar_export_slice_ioctl(void *opaque, struct renku_venus_export_slice *req)
{
	struct guestd_state *g = (struct guestd_state *)opaque;
	return ioctl(g->bar2_fd, RENKU_VENUS_IOC_EXPORT_SLICE, req);
}

static int
guestd_bar_import_blob_virgl(void *opaque,
	const struct virgl_renderer_resource_import_blob_args *args)
{
	struct guestd_state *g = (struct guestd_state *)opaque;
	return g->virgl.resource_import_blob(args);
}

static int
guestd_bar_close_fd(void *opaque, int fd)
{
	(void)opaque;
	return close(fd);
}

static void
handle_command(struct guestd_state *g, const struct venus_msg_header *req,
	const uint8_t *payload)
{
	switch (req->opcode) {
		case VENUS_CMD_HELLO: {
			if (req->payload_size >= sizeof(struct venus_cmd_hello)) {
				struct venus_cmd_hello cmd;
				memcpy(&cmd, payload, sizeof(cmd));
				if (cmd.protocol_version != VENUS_PROTOCOL_VERSION) {
					send_generic_reply(g, req, VENUS_ERR_PROTONOSUPPORT);
					break;
				}
			}
			struct venus_msg_header rsp_hdr;
			struct venus_rsp_hello rsp;
			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			memset(&rsp, 0, sizeof(rsp));

			rsp_hdr.opcode = VENUS_RSP_HELLO;
			rsp_hdr.request_id = req->request_id;
			rsp.protocol_version = VENUS_PROTOCOL_VERSION;
			rsp.max_contexts = GUESTD_MAX_CONTEXTS;
			rsp.server_features = VENUS_FEAT_BLOB_ZERO_COPY
				| VENUS_FEAT_TIMELINE_FENCE
				| VENUS_FEAT_KMS_DISPLAY | VENUS_FEAT_SUSPEND_RESUME
				| VENUS_FEAT_MULTI_CLIENT | VENUS_FEAT_KMS_HOTPLUG
				| VENUS_FEAT_KMS_COLOR_MGMT | VENUS_FEAT_HDMI_AUDIO
				| VENUS_FEAT_HYBRID_PRIME;
			if (g->loopback || g->allow_legacy_vk)
				rsp.server_features |= VENUS_FEAT_PRESENT_BLIT;

			/* If the out-of-process VA-API worker previously died (e.g. OOM or
			 * driver fault), attempt a rate-limited respawn on HELLO so clients
			 * see VIDEO_DECODE / VIDEO_ENCODE / KMS_CAPTURE restored. */
			(void)guestd_video_ensure_worker(g);

			if (g->virgl.active)
				rsp.server_features |= VENUS_FEAT_VIRGL_VENUS;
			if (g->vk_ready) {
				rsp.server_features |= VENUS_FEAT_VULKAN_DIRECT
					| VENUS_FEAT_VRAM_COMPOSITE;
				if (g->loopback || g->allow_legacy_vk)
					rsp.server_features |= VENUS_FEAT_VK_CS_EXEC;
				if (g->vk_is_hw_gpu)
					rsp.server_features |= VENUS_FEAT_HW_GPU;
				if (g->vk_has_ext_mem_host)
					rsp.server_features |= VENUS_FEAT_EXT_MEM_HOST;
				if (g->vk_has_video_decode)
					rsp.server_features |= VENUS_FEAT_VIDEO_DECODE;
				rsp.vk_api_version = g->vk_props.apiVersion;
				rsp.vk_driver_version = g->vk_props.driverVersion;
				rsp.vk_vendor_id = g->vk_props.vendorID;
				rsp.vk_device_id = g->vk_props.deviceID;
				rsp.vk_device_type = g->vk_props.deviceType;
				snprintf(rsp.device_name, sizeof(rsp.device_name), "%.*s",
					(int)(sizeof(rsp.device_name) - 1),
					g->vk_props.deviceName);
			} else {
				snprintf(rsp.device_name, sizeof(rsp.device_name),
					"RenkuOS-Software-Fallback");
			}
			if (g->vk_has_video_encode)
				rsp.server_features |= VENUS_FEAT_VIDEO_ENCODE;
			if (g->vk_has_kms_capture)
				rsp.server_features |= VENUS_FEAT_KMS_CAPTURE;

			snprintf(rsp.backend_name, sizeof(rsp.backend_name), "%s",
				g->virgl.active ? "virglrenderer+venus"
				: (g->vk_ready ? "vulkan-direct" : "software-fallback"));

			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			break;
		}

		case VENUS_CMD_PING: {
			struct venus_msg_header rsp_hdr;
			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			rsp_hdr.opcode = VENUS_RSP_PONG;
			rsp_hdr.request_id = req->request_id;
			guestd_push_g2h(g, &rsp_hdr, payload, req->payload_size);
			break;
		}

		case VENUS_CMD_GET_CAPSET: {
			struct venus_cmd_get_capset cmd;
			struct venus_msg_header rsp_hdr;
			struct venus_rsp_get_capset rsp;

			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			memset(&rsp, 0, sizeof(rsp));
			rsp_hdr.opcode = VENUS_RSP_GET_CAPSET;
			rsp_hdr.request_id = req->request_id;

			if (req->payload_size < sizeof(cmd)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp,
					offsetof(struct venus_rsp_get_capset, data));
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));
			rsp.capset_id = cmd.capset_id;
			rsp.capset_version = cmd.capset_version;
			if (cmd.capset_id != VENUS_CAPSET_ID_VENUS) {
				rsp_hdr.status = VENUS_ERR_NOTSUP;
				guestd_push_g2h(g, &rsp_hdr, &rsp,
					offsetof(struct venus_rsp_get_capset, data));
				break;
			}

			if (g->virgl.active) {
				uint32_t max_ver = 0, max_size = 0;
				if (g->virgl.get_cap_set != NULL)
					g->virgl.get_cap_set(cmd.capset_id, &max_ver, &max_size);
				if (max_size == 0) {
					rsp_hdr.status = VENUS_ERR_NOTSUP;
					guestd_push_g2h(g, &rsp_hdr, &rsp,
						offsetof(struct venus_rsp_get_capset, data));
					break;
				}
				if (max_size > VENUS_CAPSET_MAX_DATA) {
					rsp_hdr.status = VENUS_ERR_NOBUFS;
					guestd_push_g2h(g, &rsp_hdr, &rsp,
						offsetof(struct venus_rsp_get_capset, data));
					break;
				}
				if (cmd.capset_version > max_ver)
					cmd.capset_version = max_ver;
				rsp.capset_version = cmd.capset_version;
				g->virgl.fill_caps(cmd.capset_id, cmd.capset_version, rsp.data);
				rsp.data_size = max_size;
			} else {
				/* Minimal Venus capset v0 descriptor for direct/PoC mode */
				uint32_t caps[8];
				memset(caps, 0, sizeof(caps));
				caps[0] = 1U;	/* wire_format_version */
				caps[1] = g->vk_ready ? g->vk_props.apiVersion : VK_API_VERSION_1_0;
				caps[2] = 1U;	/* vk_ext_command_serialization_spec_version */
				caps[3] = 1U;	/* vk_mesa_venus_protocol_spec_version */
				caps[4] = 1U;	/* supports_blob_id_0 */
				memcpy(rsp.data, caps, sizeof(caps));
				rsp.data_size = sizeof(caps);
			}

			guestd_push_g2h(g, &rsp_hdr, &rsp,
				(uint32_t)(offsetof(struct venus_rsp_get_capset, data)
					+ rsp.data_size));
			break;
		}

		case VENUS_CMD_CTX_CREATE: {
			struct venus_cmd_ctx_create cmd;
			int32_t status = VENUS_OK;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));
			cmd.name[sizeof(cmd.name) - 1] = '\0';
			uint32_t safe_name_len = (uint32_t)strnlen(cmd.name,
				sizeof(cmd.name) - 1);
			if (cmd.name_len < safe_name_len) {
				safe_name_len = cmd.name_len;
				cmd.name[safe_name_len] = '\0';
			}

			/* SEC-51: Strictly allowlist Venus capset and context flags. */
			if (cmd.ctx_id == 0 || cmd.ctx_id >= 0x01000000U ||
			    cmd.capset_id != VENUS_CAPSET_ID_VENUS ||
			    (cmd.flags & ~VENUS_CTX_FLAG_VIRGL_VENUS) != 0) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}

			size_t i;
			uint32_t ch_ctxs = 0;
			struct guest_ctx_entry *slot = NULL;
			for (i = 0; i < GUESTD_MAX_CONTEXTS; i++) {
				if (g->contexts[i].in_use &&
				    g->contexts[i].owner_ch == g->active_ch) {
					ch_ctxs++;
					if (g->contexts[i].ctx_id == cmd.ctx_id) {
						status = VENUS_ERR_INVALID;
						break;
					}
				}
				if (!g->contexts[i].in_use && slot == NULL)
					slot = &g->contexts[i];
			}
			/* SEC-31: Enforce per-channel context quota on unprivileged channels. */
			if (status == VENUS_OK && g->active_ch > 0 &&
			    ch_ctxs >= GUESTD_MAX_CTXS_PER_CLIENT) {
				status = VENUS_ERR_NOSPC;
			} else if (status == VENUS_OK && slot == NULL) {
				status = VENUS_ERR_NOSPC;
			} else if (status == VENUS_OK) {
				bool want_virgl = g->virgl.active
					&& ((cmd.flags & VENUS_CTX_FLAG_VIRGL_VENUS) != 0);
				int poll_fd = -1;
				if (want_virgl) {
					uint32_t vctx = guestd_virgl_id(g->active_ch, cmd.ctx_id);
					int rc = g->virgl.context_create_with_flags(
						vctx, cmd.capset_id & 0xFFU, safe_name_len, cmd.name);
					if (rc != 0) {
						status = (rc < 0) ? rc : VENUS_ERR_IO;
					} else if (g->virgl.context_get_poll_fd != NULL) {
						poll_fd = g->virgl.context_get_poll_fd(vctx);
					}
				}
				if (status == VENUS_OK) {
					slot->in_use = true;
					slot->use_virgl = want_virgl;
					slot->owner_ch = g->active_ch;
					slot->ctx_id = cmd.ctx_id;
					slot->capset_id = cmd.capset_id;
					slot->virgl_poll_fd = poll_fd;
					snprintf(slot->name, sizeof(slot->name), "%s", cmd.name);
				}
			}
			send_generic_reply(g, req, status);
			break;
		}

		case VENUS_CMD_CTX_DESTROY: {
			struct venus_cmd_ctx_destroy cmd;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			bool found = false;
			size_t i, active_ctxs = 0;
			for (i = 0; i < GUESTD_MAX_CONTEXTS; i++) {
				if (g->contexts[i].in_use &&
				    g->contexts[i].owner_ch == g->active_ch) {
					if (g->contexts[i].ctx_id == cmd.ctx_id) {
						/* Detach/unref blobs bound to this context first */
						for (size_t b = 0; b < GUESTD_MAX_BLOBS; b++) {
							if (g->blobs[b].in_use &&
							    g->blobs[b].owner_ch == g->active_ch &&
							    g->blobs[b].ctx_id == cmd.ctx_id) {
								guestd_destroy_blob_entry(g, &g->blobs[b]);
							}
						}
						if (g->contexts[i].use_virgl && g->virgl.active) {
							g->virgl.context_destroy(
								guestd_virgl_id(g->active_ch, cmd.ctx_id));
						}
						guestd_purge_ctx_pending_fences(g, cmd.ctx_id);
						g->contexts[i].virgl_poll_fd = -1;
						g->contexts[i].use_virgl = false;
						g->contexts[i].in_use = false;
						found = true;
					} else {
						active_ctxs++;
					}
				}
			}
			if (!found) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			if (active_ctxs == 0 && g->rvk != NULL) {
				guestd_vk_exec_destroy(g);
				g->channels[g->active_ch].rvk = NULL;
			}
			send_generic_reply(g, req, VENUS_OK);
			break;
		}

		case VENUS_CMD_BLOB_CREATE: {
			struct venus_cmd_blob_create cmd;
			int32_t status = VENUS_OK;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			struct guest_ctx_entry *ctx = NULL;
			if (req->ctx_id != 0) {
				ctx = find_ctx(g, req->ctx_id);
				if (ctx == NULL) {
					send_generic_reply(g, req, VENUS_ERR_PERM);
					break;
				}
			}
			cmd.blob_flags &= ~VENUS_BLOB_FLAG_HOST_SHADOW;
			/* SEC-51: Strictly allowlist blob_mem and blob_flags. */
			if ((cmd.blob_mem != VENUS_BLOB_MEM_GUEST &&
			     cmd.blob_mem != VENUS_BLOB_MEM_HOST3D &&
			     cmd.blob_mem != VENUS_BLOB_MEM_HOST3D_GUEST) ||
			    (cmd.blob_flags & ~(VENUS_BLOB_FLAG_MAPPABLE |
			        VENUS_BLOB_FLAG_SHAREABLE |
			        VENUS_BLOB_FLAG_CROSS_DEVICE |
			        VENUS_BLOB_FLAG_EXACT_RES_ID)) != 0) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			bool exact_res_id = (cmd.blob_flags & VENUS_BLOB_FLAG_EXACT_RES_ID) != 0;
			uint32_t virgl_blob_flags = cmd.blob_flags & ~VENUS_BLOB_FLAG_EXACT_RES_ID;
			bool detached = (cmd.blob_mem == VENUS_BLOB_MEM_HOST3D &&
				cmd.shm_offset == 0);
			if (cmd.resource_id == 0 || cmd.resource_id >= 0x01000000U ||
			    find_blob(g, cmd.resource_id) != NULL) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			bool want_virgl = guestd_blob_want_virgl(g->virgl.active,
				ctx != NULL, ctx != NULL && ctx->use_virgl,
				cmd.blob_mem, cmd.blob_id, virgl_blob_flags);
			if (want_virgl) {
				uint32_t candidate_vres = exact_res_id
					? cmd.resource_id
					: guestd_virgl_id(g->active_ch, cmd.resource_id);
				bool vres_conflict = false;
				for (size_t i = 0; i < GUESTD_MAX_BLOBS; i++) {
					if (g->blobs[i].in_use &&
					    g->blobs[i].use_virgl &&
					    guestd_blob_virgl_id(&g->blobs[i]) == candidate_vres) {
						vres_conflict = true;
						break;
					}
				}
				if (vres_conflict) {
					send_generic_reply(g, req, VENUS_ERR_INVALID);
					break;
				}
			}
			uint64_t max_detached = (g->active_ch > 0)
				? GUESTD_MAX_DETACHED_BLOB_BYTES : (1ULL << 30);
			if (detached) {
				if (cmd.size == 0 || cmd.size > max_detached ||
				    (cmd.size & (VENUS_PAGE_SIZE - 1ULL)) != 0) {
					send_generic_reply(g, req, VENUS_ERR_INVALID);
					break;
				}
			} else if (!guestd_shm_range_valid(g, cmd.shm_offset, cmd.size)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}

			size_t i;
			uint32_t ch_blobs = 0;
			uint64_t ch_detached_bytes = 0;
			struct guest_blob_entry *slot = NULL;
			for (i = 0; i < GUESTD_MAX_BLOBS; i++) {
				if (g->blobs[i].in_use) {
					if (g->blobs[i].owner_ch == g->active_ch) {
						ch_blobs++;
						if (g->blobs[i].blob_mem == VENUS_BLOB_MEM_HOST3D &&
						    g->blobs[i].shm_offset == 0)
							ch_detached_bytes += g->blobs[i].size;
					}
				} else if (slot == NULL) {
					slot = &g->blobs[i];
				}
			}
			/* SEC-31: Enforce per-channel blob & detached VRAM quotas on ch >= 1. */
			if (g->active_ch > 0 &&
			    (ch_blobs >= GUESTD_MAX_BLOBS_PER_CLIENT ||
			     (detached && cmd.size > GUESTD_MAX_DETACHED_BLOB_BYTES - ch_detached_bytes))) {
				status = VENUS_ERR_NOSPC;
			} else if (slot == NULL) {
				status = VENUS_ERR_NOSPC;
			} else {
				/* Leave slot->in_use (already false) untouched so exact_sync_thread's
				 * atomic acquire load on in_use never races with a non-atomic memset. */
				memset((uint8_t *)slot + offsetof(struct guest_blob_entry, use_virgl),
					0, sizeof(*slot) - offsetof(struct guest_blob_entry, use_virgl));
				slot->owner_ch = g->active_ch;
				slot->exact_res_id = exact_res_id;
				slot->resource_id = cmd.resource_id;
				slot->ctx_id = req->ctx_id;
				slot->blob_mem = cmd.blob_mem;
				slot->blob_flags = virgl_blob_flags;
				slot->shm_offset = cmd.shm_offset;
				slot->size = cmd.size;
				if (!detached) {
					slot->iov.iov_base = g->shm_base + cmd.shm_offset;
					slot->iov.iov_len = (size_t)cmd.size;
				}
				slot->export_fd = -1;

				if (want_virgl) {
					uint32_t vres = exact_res_id
						? cmd.resource_id
						: guestd_virgl_id(g->active_ch, cmd.resource_id);
					uint32_t vctx = (ctx != NULL)
						? guestd_virgl_id(g->active_ch, req->ctx_id) : 0U;
					int rc = -1;
					bool imported_shm = false;

					/*
					 * Zero-copy path for MEM_GUEST (blob_id == 0) on PCI WB SHM:
					 * export an exact BAR2/BAR4 slice via /dev/renku_venus_shm and
					 * import into virglrenderer as GUEST_VRAM. Shareable/cross-device
					 * pixel buffers request a kernel dma-buf (FD_TYPE_DMABUF) so
					 * virgl_render_server Vulkan/Zink vkAllocateMemory succeeds;
					 * MAPPABLE-only Venus rings/CS stay FD_TYPE_SHM.
					 */
					if (!detached &&
					    cmd.blob_id == 0 &&
					    g->bar2_has_irq && g->bar2_fd >= 0 &&
					    g->virgl.resource_import_blob != NULL &&
					    (cmd.shm_offset & (VENUS_PAGE_SIZE - 1ULL)) == 0 &&
					    (cmd.size & (VENUS_PAGE_SIZE - 1ULL)) == 0 &&
					    (g->active_ch == 0 ||
					     (g->channels[g->active_ch].bar4_offset <= g->bar4_size &&
					      cmd.shm_offset <= g->bar4_size - g->channels[g->active_ch].bar4_offset))) {
						uint64_t dev_off = (g->active_ch == 0)
							? cmd.shm_offset
							: (g->ch0_size
								+ g->channels[g->active_ch].bar4_offset
								+ cmd.shm_offset);
						struct guestd_bar_slice_import_ops imp_ops = {
							.export_slice = guestd_bar_export_slice_ioctl,
							.import_blob = guestd_bar_import_blob_virgl,
							.close_fd = guestd_bar_close_fd,
							.opaque = g,
						};
						imported_shm = guestd_import_bar_slice_blob(&imp_ops,
							ctx != NULL, vres, dev_off, cmd.size,
							cmd.blob_mem, cmd.blob_id, virgl_blob_flags, &rc);
					}

					if (!imported_shm &&
					    !detached &&
					    cmd.blob_id == 0 &&
					    g->bar2_has_irq && g->bar2_fd >= 0 &&
					    g->virgl.resource_import_blob != NULL) {
						fprintf(stderr,
							"venus_guestd: shmem import failed for vctx=0x%x vres=%u off=0x%llx sz=%llu\n",
							vctx, vres,
							(unsigned long long)cmd.shm_offset,
							(unsigned long long)cmd.size);
						rc = VENUS_ERR_IO;
					} else if (!imported_shm) {
						struct virgl_renderer_resource_create_blob_args args;
						memset(&args, 0, sizeof(args));
						args.res_handle = vres;
						args.ctx_id = vctx;
						args.blob_mem = cmd.blob_mem;
						args.blob_flags = virgl_blob_flags;
						args.blob_id = cmd.blob_id;
						args.size = cmd.size;
						if (cmd.blob_mem != VENUS_BLOB_MEM_HOST3D) {
							args.iovecs = &slot->iov;
							args.num_iovs = 1;
						}
						rc = g->virgl.resource_create_blob(&args);
					}
					if (rc != 0) {
						status = (rc < 0) ? rc : VENUS_ERR_IO;
					} else {
						if (ctx != NULL) {
							g->virgl.ctx_attach_resource((int)vctx, (int)vres);
							if (cmd.blob_id == 0) {
								guestd_virgl_sync_ctx_attach(g, ctx, vctx);
							}
						}
						if (!imported_shm &&
						    (cmd.blob_mem == VENUS_BLOB_MEM_HOST3D ||
						     cmd.blob_mem == VENUS_BLOB_MEM_HOST3D_GUEST) &&
						    (cmd.blob_flags & VENUS_BLOB_FLAG_MAPPABLE) != 0 &&
						    g->virgl.resource_map != NULL) {
							void *vmap = NULL;
							uint64_t vsize = 0;
							if (g->virgl.resource_map(vres, &vmap, &vsize) == 0) {
								if (vmap != NULL && vsize >= cmd.size) {
									uint32_t mi = 0;
									if (g->virgl.resource_get_map_info != NULL &&
									    g->virgl.resource_get_map_info(vres, &mi) == 0)
										mi &= 0x0FU;
									uint8_t *sh = NULL;
									size_t sh_size = 0;
									const size_t k_max_total_shadow = 256U * 1024U * 1024U;
									if (exact_res_id && !detached &&
									    cmd.size > 0 && cmd.size <= (32ULL << 20) &&
									    guestd_shm_range_valid(g, cmd.shm_offset, cmd.size)) {
										if (g->sync_shadow_total_bytes <= k_max_total_shadow &&
										    (size_t)cmd.size <= k_max_total_shadow - g->sync_shadow_total_bytes) {
											sh = (uint8_t *)calloc(1, (size_t)cmd.size);
											if (sh != NULL) {
												g->sync_shadow_total_bytes += (size_t)cmd.size;
												if (mi == 0U || mi == 1U) {
													memcpy(sh, vmap, (size_t)cmd.size);
													memcpy(g->shm_base + cmd.shm_offset, vmap, (size_t)cmd.size);
												} else {
													memset(g->shm_base + cmd.shm_offset, 0, (size_t)cmd.size);
												}
												sh_size = (size_t)cmd.size;
											}
										}
									}
									slot->virgl_map = vmap;
									slot->virgl_map_size = vsize;
									slot->virgl_map_info = mi;
									slot->sync_shadow = sh;
									slot->sync_shadow_size = sh_size;
								} else if (g->virgl.resource_unmap != NULL) {
									(void)g->virgl.resource_unmap(vres);
								}
							}
						}
					}
				}
				if (status == VENUS_OK) {
					slot->use_virgl = want_virgl;
					__atomic_store_n(&slot->in_use, true, __ATOMIC_RELEASE);
					if (slot->exact_res_id && slot->virgl_map != NULL &&
					    slot->shm_offset != 0 && slot->size > 0 &&
					    slot->size <= slot->virgl_map_size) {
						guestd_exact_mask_set(g, slot, true);
					}
				}
			}
			send_generic_reply(g, req, status);
			break;
		}

		case VENUS_CMD_BLOB_DESTROY: {
			struct venus_cmd_blob_op cmd;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			struct guest_blob_entry *b = find_blob(g, cmd.resource_id);
			if (b == NULL) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_destroy_blob_entry(g, b);
			send_generic_reply(g, req, VENUS_OK);
			break;
		}

		case VENUS_CMD_BLOB_ATTACH:
		case VENUS_CMD_BLOB_DETACH: {
			struct venus_cmd_blob_op cmd;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			struct guest_ctx_entry *ctx = find_ctx(g, req->ctx_id);
			struct guest_blob_entry *b = find_blob(g, cmd.resource_id);
			if (ctx == NULL || b == NULL) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			if (ctx->use_virgl && b->use_virgl && g->virgl.active) {
				uint32_t vctx = guestd_virgl_id(g->active_ch, req->ctx_id);
				uint32_t vres = guestd_blob_virgl_id(b);
				if (req->opcode == VENUS_CMD_BLOB_ATTACH) {
					g->virgl.ctx_attach_resource((int)vctx, (int)vres);
					guestd_virgl_sync_ctx_attach(g, ctx, vctx);
				} else {
					g->virgl.ctx_detach_resource((int)vctx, (int)vres);
				}
			}
			send_generic_reply(g, req, VENUS_OK);
			break;
		}

		case VENUS_CMD_BLOB_SYNC: {
			struct venus_cmd_blob_sync cmd;
			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));
			uint32_t dir = cmd.direction & 0xFFFFU;
			bool want_dirty = (cmd.direction & VENUS_BLOB_SYNC_FLAG_DIRTY_RANGE) != 0;
			struct guest_blob_entry *b = find_blob(g, cmd.resource_id);
			if (b == NULL) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			if (cmd.size == 0 || cmd.offset > b->size ||
			    cmd.size > b->size - cmd.offset ||
			    (cmd.direction & ~(0xFFFFU | VENUS_BLOB_SYNC_FLAG_DIRTY_RANGE)) != 0 ||
			    (dir != VENUS_BLOB_SYNC_TO_DEVICE &&
			     dir != VENUS_BLOB_SYNC_FROM_DEVICE)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			if (b->virgl_map != NULL) {
				if (cmd.offset > b->virgl_map_size ||
				    cmd.size > b->virgl_map_size - cmd.offset) {
					send_generic_reply(g, req, VENUS_ERR_INVALID);
					break;
				}
				uint64_t sync_shm_off = 0;
				bool explicit_shm = false;
				if (req->payload_size >= sizeof(cmd) + sizeof(uint64_t)) {
					memcpy(&sync_shm_off, payload + sizeof(cmd),
						sizeof(sync_shm_off));
					explicit_shm = true;
				} else {
					if (b->shm_offset == 0 ||
					    cmd.offset > UINT64_MAX - b->shm_offset) {
						send_generic_reply(g, req, VENUS_ERR_INVALID);
						break;
					}
					sync_shm_off = b->shm_offset + cmd.offset;
				}
				if (!guestd_shm_range_valid(g, sync_shm_off, cmd.size)) {
					send_generic_reply(g, req, VENUS_ERR_INVALID);
					break;
				}
				bool lock_exact = ((b->exact_res_id && b->shm_offset != 0) ||
					b->sync_shadow != NULL);
				pthread_mutex_t *bsl = lock_exact ? guestd_blob_sync_lock(g, b) : NULL;
				if (bsl != NULL)
					pthread_mutex_lock(bsl);
				uint8_t *shm_ptr = g->shm_base + sync_shm_off;
				uint8_t *dev_ptr = (uint8_t *)b->virgl_map + cmd.offset;
				bool have_shadow = (b->sync_shadow != NULL &&
					cmd.offset <= b->sync_shadow_size &&
					cmd.size <= b->sync_shadow_size - cmd.offset);
				uint8_t *sh_ptr = have_shadow ? (b->sync_shadow + cmd.offset) : NULL;
				if (dir == VENUS_BLOB_SYNC_TO_DEVICE) {
					if (sh_ptr != NULL) {
						guestd_snapshot_copy_tiled(dev_ptr, sh_ptr,
							shm_ptr, (size_t)cmd.size);
					} else {
						memcpy(dev_ptr, shm_ptr, (size_t)cmd.size);
					}
					if (bsl != NULL)
						pthread_mutex_unlock(bsl);
					send_generic_reply(g, req, VENUS_OK);
				} else if (want_dirty && !explicit_shm && b->shm_offset != 0) {
					uint64_t dirty_rsp[2] = { 0, 0 };
					bool any_dirty = false;
					uint64_t off = 0;
					while (off < cmd.size) {
						uint64_t chunk = cmd.size - off;
						if (chunk > VENUS_PAGE_SIZE)
							chunk = VENUS_PAGE_SIZE;
						if (memcmp(shm_ptr + off, dev_ptr + off,
								(size_t)chunk) != 0) {
							if (sh_ptr != NULL) {
								guestd_snapshot_copy_tiled(
									shm_ptr + off, sh_ptr + off,
									dev_ptr + off, (size_t)chunk);
							} else {
								memcpy(shm_ptr + off, dev_ptr + off,
									(size_t)chunk);
							}
							if (!any_dirty) {
								dirty_rsp[0] = cmd.offset + off;
								any_dirty = true;
							}
							dirty_rsp[1] = cmd.offset + off + chunk;
						}
						off += chunk;
					}
					if (bsl != NULL)
						pthread_mutex_unlock(bsl);
					if ((req->flags & VENUS_MSG_FLAG_SYNC) != 0) {
						struct venus_msg_header rsp;
						memset(&rsp, 0, sizeof(rsp));
						rsp.opcode = VENUS_RSP_GENERIC;
						rsp.request_id = req->request_id;
						rsp.ctx_id = req->ctx_id;
						rsp.status = VENUS_OK;
						guestd_push_g2h(g, &rsp, dirty_rsp,
							(uint32_t)sizeof(dirty_rsp));
					}
				} else {
					if (sh_ptr != NULL) {
						guestd_snapshot_copy_tiled(shm_ptr, sh_ptr,
							dev_ptr, (size_t)cmd.size);
					} else {
						memcpy(shm_ptr, dev_ptr, (size_t)cmd.size);
					}
					if (bsl != NULL)
						pthread_mutex_unlock(bsl);
					if (want_dirty && (req->flags & VENUS_MSG_FLAG_SYNC) != 0) {
						uint64_t dirty_rsp[2] = {
							cmd.offset, cmd.offset + cmd.size
						};
						struct venus_msg_header rsp;
						memset(&rsp, 0, sizeof(rsp));
						rsp.opcode = VENUS_RSP_GENERIC;
						rsp.request_id = req->request_id;
						rsp.ctx_id = req->ctx_id;
						rsp.status = VENUS_OK;
						guestd_push_g2h(g, &rsp, dirty_rsp,
							(uint32_t)sizeof(dirty_rsp));
					} else {
						send_generic_reply(g, req, VENUS_OK);
					}
				}
			} else if (b->blob_mem == VENUS_BLOB_MEM_GUEST || !b->use_virgl) {
				/* WB guest SHM is already hardware-coherent */
				if (want_dirty && (req->flags & VENUS_MSG_FLAG_SYNC) != 0) {
					uint64_t dirty_rsp[2] = { 0, 0 };
					struct venus_msg_header rsp;
					memset(&rsp, 0, sizeof(rsp));
					rsp.opcode = VENUS_RSP_GENERIC;
					rsp.request_id = req->request_id;
					rsp.ctx_id = req->ctx_id;
					rsp.status = VENUS_OK;
					guestd_push_g2h(g, &rsp, dirty_rsp,
						(uint32_t)sizeof(dirty_rsp));
				} else {
					send_generic_reply(g, req, VENUS_OK);
				}
			} else {
				send_generic_reply(g, req, VENUS_ERR_NOTSUP);
			}
			break;
		}

		case VENUS_CMD_BLOB_GET_MAP_INFO: {
			struct venus_cmd_blob_op cmd;
			struct venus_msg_header rsp_hdr;
			struct venus_rsp_blob_map_info rsp;
			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			memset(&rsp, 0, sizeof(rsp));
			rsp_hdr.opcode = VENUS_RSP_BLOB_GET_MAP_INFO;
			rsp_hdr.request_id = req->request_id;
			rsp_hdr.ctx_id = req->ctx_id;

			if (req->payload_size < sizeof(cmd)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));
			struct guest_blob_entry *b = find_blob(g, cmd.resource_id);
			if (b == NULL) {
				rsp_hdr.status = VENUS_ERR_PERM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			rsp.resource_id = b->resource_id;
			rsp.map_info = VENUS_MAP_CACHE_CACHED;
			rsp.mapped_size = b->size;
			if (b->use_virgl && g->virgl.active &&
			    g->virgl.resource_get_map_info != NULL) {
				uint32_t vres = guestd_blob_virgl_id(b);
				uint32_t mi = 0;
				if (g->virgl.resource_get_map_info(vres, &mi) == 0)
					rsp.map_info = mi & 0x0FU;
				if (b->virgl_map != NULL)
					rsp.mapped_size = b->virgl_map_size;
			}
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			break;
		}

		case VENUS_CMD_BLOB_EXPORT_SCANOUT: {
			struct venus_cmd_blob_export_scanout cmd;
			struct venus_msg_header rsp_hdr;
			struct venus_rsp_blob_export_scanout rsp;
			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			memset(&rsp, 0, sizeof(rsp));
			rsp_hdr.opcode = VENUS_RSP_BLOB_EXPORT_SCANOUT;
			rsp_hdr.request_id = req->request_id;
			rsp_hdr.ctx_id = req->ctx_id;

			if (req->payload_size < sizeof(cmd)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));
			struct guest_blob_entry *b = find_blob(g, cmd.resource_id);
			if (b == NULL || (b->blob_flags & VENUS_BLOB_FLAG_SHAREABLE) == 0) {
				rsp_hdr.status = VENUS_ERR_PERM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			if (cmd.width == 0 || cmd.height == 0 ||
			    cmd.width > 8192U || cmd.height > 8192U ||
			    (cmd.stride & 3U) != 0 ||
			    (uint64_t)cmd.stride < (uint64_t)cmd.width * 4ULL ||
			    cmd.stride > 65536U) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			if (!b->use_virgl || !g->virgl.active ||
			    g->virgl.resource_export_blob == NULL) {
				rsp_hdr.status = VENUS_ERR_NOTSUP;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			/* SEC-31: Cap concurrent exported scanout blobs per client channel. */
			if (g->active_ch > 0 && b->scanout_token == 0) {
				uint32_t ch_scanouts = 0;
				for (size_t si = 0; si < GUESTD_MAX_BLOBS; si++) {
					if (g->blobs[si].in_use &&
					    g->blobs[si].owner_ch == g->active_ch &&
					    g->blobs[si].scanout_token != 0)
						ch_scanouts++;
				}
				if (ch_scanouts >= GUESTD_MAX_SCANOUT_BLOBS_PER_CLIENT) {
					rsp_hdr.status = VENUS_ERR_NOSPC;
					guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
					break;
				}
			}
			if (b->export_fd >= 0) {
				guestd_kms_worker_wait_idle(g);
				pthread_mutex_lock(&g->vk_lock);
				int old_efd = b->export_fd;
				b->export_fd = -1;
				b->export_fd_type = 0;
				pthread_mutex_unlock(&g->vk_lock);
				if (old_efd >= 0)
					close(old_efd);
			}
			uint32_t vres = guestd_blob_virgl_id(b);
			uint32_t fd_type = 0;
			int efd = -1;
			int erc = g->virgl.resource_export_blob(vres, &fd_type, &efd);
			if (erc != 0 || efd < 0) {
				if (efd >= 0)
					close(efd);
				rsp_hdr.status = (erc < 0) ? erc : VENUS_ERR_NOTSUP;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			(void)fcntl(efd, F_SETFD, FD_CLOEXEC);
			pthread_mutex_lock(&g->vk_lock);
			b->export_fd = efd;
			b->export_fd_type = fd_type;
			pthread_mutex_unlock(&g->vk_lock);
			if (!guestd_blob_import_scanout(g, b, &cmd)) {
				pthread_mutex_lock(&g->vk_lock);
				int fail_efd = b->export_fd;
				b->export_fd = -1;
				b->export_fd_type = 0;
				pthread_mutex_unlock(&g->vk_lock);
				if (fail_efd >= 0)
					close(fail_efd);
				rsp_hdr.status = VENUS_ERR_NOTSUP;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			/* SEC-59: Close non-DMABUF export FDs immediately after import;
			 * retain DMABUF export_fd (FD_CLOEXEC, capped per client, closed on
			 * destroy/re-export) so kms_worker can wait on dma_resv write fences
			 * outside g->vk_lock before scanning out 3D overlays. */
			pthread_mutex_lock(&g->vk_lock);
			int drop_efd = -1;
			if (b->export_fd >= 0 &&
			    b->export_fd_type != VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF) {
				drop_efd = b->export_fd;
				b->export_fd = -1;
			}
			bool is_dmabuf_scanout = (fd_type == VIRGL_RENDERER_BLOB_FD_TYPE_DMABUF);
			__atomic_store_n(&b->dmabuf_scanout, is_dmabuf_scanout,
				__ATOMIC_RELEASE);
			if (is_dmabuf_scanout)
				guestd_exact_mask_set(g, b, false);
			if ((cmd.flags & VENUS_BLOB_EXPORT_FLAG_DELEGATE_PID) != 0U)
				b->scanout_delegate_pid = cmd.flags & VENUS_BLOB_EXPORT_DELEGATE_PID_MASK;
			else
				b->scanout_delegate_pid = 0;
			pthread_mutex_unlock(&g->vk_lock);
			if (drop_efd >= 0)
				close(drop_efd);
			rsp.resource_id = b->resource_id;
			rsp.scanout_token = b->scanout_token;
			rsp.fd_type = fd_type;
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			break;
		}

		case VENUS_CMD_SUBMIT_CS: {
			struct venus_cmd_submit_cs cmd;
			int32_t status = VENUS_OK;
			const void *cs_ptr = NULL;

			if (req->payload_size < sizeof(cmd)) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			struct guest_ctx_entry *ctx = NULL;
			if (req->ctx_id != 0) {
				ctx = find_ctx(g, req->ctx_id);
				if (ctx == NULL) {
					send_generic_reply(g, req, VENUS_ERR_PERM);
					break;
				}
			}
			if ((cmd.fence_id & GUESTD_INTERNAL_BARRIER_FENCE_BIT) != 0ULL ||
			    (cmd.cs_size == 0 && (cmd.fence_id == 0 || cmd.inline_size != 0))) {
				send_generic_reply(g, req, VENUS_ERR_INVALID);
				break;
			}
			/* SEC-28: Bound command stream size and snapshot SHM once into private bounce buffer. */
			if (cmd.cs_size > GUESTD_MAX_CS_BYTES) {
				send_generic_reply(g, req, VENUS_ERR_MSGSIZE);
				break;
			}

			if (cmd.cs_size > 0) {
				if (cmd.inline_size > 0) {
					if (cmd.cs_size != cmd.inline_size ||
					    (uint64_t)req->payload_size < sizeof(cmd) + (uint64_t)cmd.inline_size) {
						send_generic_reply(g, req, VENUS_ERR_INVALID);
						break;
					}
					cs_ptr = payload + sizeof(cmd);
				} else {
					if (cmd.cs_resource_id != 0) {
						struct guest_blob_entry *b = find_blob(g, cmd.cs_resource_id);
						if (b == NULL) {
							send_generic_reply(g, req, VENUS_ERR_PERM);
							break;
						}
						if (b->shm_offset == 0 ||
						    cmd.cs_shm_offset < b->shm_offset ||
						    cmd.cs_shm_offset > b->shm_offset + b->size ||
						    cmd.cs_size > (b->shm_offset + b->size) - cmd.cs_shm_offset) {
							send_generic_reply(g, req, VENUS_ERR_INVALID);
							break;
						}
					}
					if (!guestd_shm_range_valid(g, cmd.cs_shm_offset, cmd.cs_size)) {
						send_generic_reply(g, req, VENUS_ERR_INVALID);
						break;
					}
					if (g->cs_bounce_cap < (size_t)cmd.cs_size) {
						uint8_t *nb = (uint8_t *)realloc(g->cs_bounce, (size_t)cmd.cs_size);
						if (nb == NULL) {
							send_generic_reply(g, req, VENUS_ERR_NOMEM);
							break;
						}
						g->cs_bounce = nb;
						g->cs_bounce_cap = (size_t)cmd.cs_size;
					}
					memcpy(g->cs_bounce, g->shm_base + cmd.cs_shm_offset,
						(size_t)cmd.cs_size);
					cs_ptr = g->cs_bounce;
				}
			}

			if (ctx != NULL && ctx->use_virgl && g->virgl.active) {
				uint32_t vctx = guestd_virgl_id(g->active_ch, req->ctx_id);
				if (!g->exact_sync_thread_started)
					(void)guestd_sync_exact_host3d_blobs(g, g->active_ch, req->ctx_id, true);
				if (cmd.cs_size > 0) {
					if ((cmd.cs_size & 3U) != 0) {
						send_generic_reply(g, req, VENUS_ERR_INVALID);
						break;
					}
					int rc = g->virgl.submit_cmd((void *)cs_ptr,
						(int)vctx, (int)(cmd.cs_size / 4U));
					if (rc != 0)
						status = (rc < 0) ? rc : VENUS_ERR_IO;
				}
				if (status == VENUS_OK && cmd.fence_id != 0) {
					guestd_track_pending_fence(g, req->ctx_id, cmd.fence_id);
					int frc = g->virgl.context_create_fence(
						vctx, 0, cmd.ring_idx, cmd.fence_id);
					if (frc != 0) {
						guestd_untrack_pending_fence(g, cmd.fence_id);
						status = (frc < 0) ? frc : VENUS_ERR_IO;
					}
				}
				if (status == VENUS_OK) {
					if (g->virgl.context_poll != NULL)
						g->virgl.context_poll(vctx);
					g->virgl.poll();
					if (!g->exact_sync_thread_started)
						(void)guestd_sync_exact_host3d_blobs(g, g->active_ch, req->ctx_id, false);
				}
			} else if (cmd.fence_id != 0) {
				guestd_signal_fence(g, req->ctx_id, cmd.ring_idx,
					cmd.fence_id);
			}

			send_generic_reply(g, req, status);
			break;
		}

		case VENUS_CMD_PRESENT_BLIT: {
			struct venus_cmd_present_blit cmd;
			struct venus_msg_header rsp_hdr;
			struct venus_rsp_present_blit rsp;

			memset(&rsp_hdr, 0, sizeof(rsp_hdr));
			memset(&rsp, 0, sizeof(rsp));
			rsp_hdr.opcode = VENUS_RSP_PRESENT_BLIT;
			rsp_hdr.request_id = req->request_id;
			rsp_hdr.ctx_id = req->ctx_id;

			/* SEC-52: Disable legacy PRESENT_BLIT in production --pci mode
			 * and require KMS/PRIVILEGED channel in loopback/test mode. */
			if (!g->loopback && !g->allow_legacy_vk) {
				rsp_hdr.status = VENUS_ERR_NOTSUP;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			if ((g->channels[g->active_ch].flags &
			     (VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
				rsp_hdr.status = VENUS_ERR_PERM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}

			if (req->payload_size < sizeof(cmd)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			memcpy(&cmd, payload, sizeof(cmd));

			if (req->ctx_id != 0 && find_ctx(g, req->ctx_id) == NULL) {
				rsp_hdr.status = VENUS_ERR_PERM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			if (cmd.src_resource_id != 0 &&
			    find_blob(g, cmd.src_resource_id) == NULL) {
				rsp_hdr.status = VENUS_ERR_PERM;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}
			uint64_t row_bytes = (uint64_t)cmd.width * 4ULL;
			uint64_t needed = (uint64_t)cmd.stride * (uint64_t)cmd.height;
			if (cmd.dst_resource_id != 0) {
				struct guest_blob_entry *db = find_blob(g, cmd.dst_resource_id);
				if (db == NULL) {
					rsp_hdr.status = VENUS_ERR_PERM;
					guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
					break;
				}
				if (db->shm_offset == 0 ||
				    cmd.dst_shm_offset < db->shm_offset ||
				    cmd.dst_shm_offset > db->shm_offset + db->size ||
				    needed > (db->shm_offset + db->size) - cmd.dst_shm_offset) {
					rsp_hdr.status = VENUS_ERR_INVALID;
					guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
					break;
				}
			}
			if (cmd.width == 0 || cmd.height == 0 ||
			    cmd.width > 8192U || cmd.height > 8192U ||
			    (cmd.stride & 3U) != 0 ||
			    (uint64_t)cmd.stride < row_bytes ||
			    !guestd_shm_range_valid(g, cmd.dst_shm_offset, needed)) {
				rsp_hdr.status = VENUS_ERR_INVALID;
				guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
				break;
			}

			uint8_t *dst = g->shm_base + cmd.dst_shm_offset;
			uint64_t t0 = monotonic_ns();
			pthread_mutex_lock(&g->vk_lock);
			bool used_vk = guestd_vulkan_render_frame(g, dst,
				cmd.width, cmd.height, cmd.stride, cmd.format,
				cmd.frame_index);
			pthread_mutex_unlock(&g->vk_lock);
			if (!used_vk) {
				/* Deterministic software fallback pattern */
				uint32_t y, x;
				for (y = 0; y < cmd.height; y++) {
					uint32_t *row = (uint32_t *)(dst + (size_t)y * cmd.stride);
					for (x = 0; x < cmd.width; x++) {
						uint8_t r = (uint8_t)((x + cmd.frame_index * 7U) & 0xFFU);
						uint8_t gr = (uint8_t)((y + cmd.frame_index * 3U) & 0xFFU);
						uint8_t b = (uint8_t)(((x ^ y) + cmd.frame_index * 11U) & 0xFFU);
						row[x] = (0xFFU << 24) | ((uint32_t)r << 16)
							| ((uint32_t)gr << 8) | b;
					}
				}
			}
			uint64_t t1 = monotonic_ns();

			rsp.frame_index = cmd.frame_index;
			rsp.pixel_crc32 = venus_crc32(dst, (size_t)needed);
			rsp.render_time_ns = (t1 >= t0) ? (t1 - t0) : 0;
			rsp.width = cmd.width;
			rsp.height = cmd.height;
			rsp.used_vulkan = used_vk ? 1U : 0U;

			guestd_signal_fence(g, req->ctx_id, 0, cmd.fence_id);
			guestd_push_g2h(g, &rsp_hdr, &rsp, sizeof(rsp));
			break;
		}

		case VENUS_CMD_VK_EXEC:
			/* SEC-52: Legacy RVKS disabled in production --pci unless opted in;
			 * always require a valid non-zero context owned by active_ch. */
			if (!g->loopback && !g->allow_legacy_vk) {
				send_generic_reply(g, req, VENUS_ERR_NOTSUP);
				break;
			}
			if (req->ctx_id == 0 || find_ctx(g, req->ctx_id) == NULL) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_vk_exec(g, req, payload);
			break;

		case VENUS_CMD_KMS_GET_CONFIG:
			guestd_handle_kms_get_config(g, req);
			break;

		case VENUS_CMD_KMS_SET_MODE:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_set_mode(g, req, payload);
			break;

		case VENUS_CMD_KMS_PRESENT_FRAME:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_present_frame(g, req, payload);
			break;

		case VENUS_CMD_KMS_CAPTURE_FRAME:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_capture_frame(g, req, payload);
			break;

		case VENUS_CMD_KMS_SET_CURSOR:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_set_cursor(g, req, payload);
			break;

		case VENUS_CMD_KMS_HOTPLUG_TEST:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_hotplug_test(g, req, payload);
			break;

		case VENUS_CMD_KMS_SET_COLOR:
			if (g->active_ch != 0 ||
			    (g->channels[0].flags & VENUS_CHAN_FLAG_KMS) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_kms_set_color(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_QUERY_CAPS:
			guestd_handle_video_query_caps(g, req);
			break;

		case VENUS_CMD_VIDEO_SESSION_CREATE:
			guestd_handle_video_session_create(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_DECODE:
			guestd_handle_video_decode(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_SESSION_DESTROY:
			guestd_handle_video_session_destroy(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_ENC_QUERY_CAPS:
			guestd_handle_video_enc_query_caps(g, req);
			break;

		case VENUS_CMD_VIDEO_ENC_SESSION_CREATE:
			guestd_handle_video_enc_session_create(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_ENC_RECONFIG:
			guestd_handle_video_enc_reconfig(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_ENC_ENCODE:
			guestd_handle_video_enc_encode(g, req, payload);
			break;

		case VENUS_CMD_VIDEO_ENC_SESSION_DESTROY:
			guestd_handle_video_enc_session_destroy(g, req, payload);
			break;

		case VENUS_CMD_AUDIO_QUERY: {
			bool audio_priv = (g->channels[g->active_ch].flags &
				(VENUS_CHAN_FLAG_AUDIO | VENUS_CHAN_FLAG_PRIVILEGED |
				 VENUS_CHAN_FLAG_KMS)) != 0;
			guestd_handle_audio_query(g, req, audio_priv);
			break;
		}

		case VENUS_CMD_AUDIO_OPEN:
			/* SEC-30: Gate exclusive HDMI/DP audio stream behind AUDIO|PRIVILEGED. */
			if ((g->channels[g->active_ch].flags &
			     (VENUS_CHAN_FLAG_AUDIO | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_audio_open(g, req, payload);
			break;

		case VENUS_CMD_AUDIO_WRITE:
			if ((g->channels[g->active_ch].flags &
			     (VENUS_CHAN_FLAG_AUDIO | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_audio_write(g, req, payload);
			break;

		case VENUS_CMD_AUDIO_CLOSE:
			if ((g->channels[g->active_ch].flags &
			     (VENUS_CHAN_FLAG_AUDIO | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_audio_close(g, req, payload);
			break;

		case VENUS_CMD_POWER_STATE:
			if ((g->channels[g->active_ch].flags
			    & (VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED)) == 0) {
				send_generic_reply(g, req, VENUS_ERR_PERM);
				break;
			}
			guestd_handle_power_state(g, req, payload);
			break;

		case VENUS_CMD_GPU_POLICY:
			guestd_handle_gpu_policy(g, req, payload);
			break;

		default:
			send_generic_reply(g, req, VENUS_ERR_NOSYS);
			break;
	}
}


/* -------------------------------------------------------------------------- */
/* PCI Device Transport Setup (Inside Linux MicroVM)                          */
/* -------------------------------------------------------------------------- */

static bool
read_hex_file(const char *path, uint32_t *out_val)
{
	FILE *f = fopen(path, "re");
	if (f == NULL)
		return false;
	unsigned int v = 0;
	bool ok = (fscanf(f, "%x", &v) == 1);
	fclose(f);
	if (ok)
		*out_val = (uint32_t)v;
	return ok;
}


static int
find_venus_pci_device(char *bdf_out, size_t bdf_cap)
{
	DIR *dir = opendir("/sys/bus/pci/devices");
	if (dir == NULL)
		return -errno;

	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char path[512];
		uint32_t vid = 0, did = 0;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/vendor", de->d_name);
		if (!read_hex_file(path, &vid) || vid != RENKU_VENUS_PCI_VENDOR_ID)
			continue;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/device", de->d_name);
		if (!read_hex_file(path, &did) || did != RENKU_VENUS_PCI_DEVICE_ID)
			continue;
		snprintf(bdf_out, bdf_cap, "%.*s", (int)(bdf_cap - 1), de->d_name);
		closedir(dir);
		return 0;
	}

	closedir(dir);
	return -ENOENT;
}


static bool
is_hex_digit(char ch)
{
	return (ch >= '0' && ch <= '9')
		|| (ch >= 'a' && ch <= 'f')
		|| (ch >= 'A' && ch <= 'F');
}


static bool
is_valid_pci_bdf(const char *s)
{
	if (s == NULL || s[0] == '\0')
		return false;
	/* Exact Linux PCI sysfs BDF grammar: DDDD[DDDD]:BB:DD.F */
	size_t i = 0;
	size_t dom_digits = 0;
	while (is_hex_digit(s[i]) && dom_digits < 8) {
		i++;
		dom_digits++;
	}
	if (dom_digits < 4 || s[i] != ':')
		return false;
	i++;
	if (!is_hex_digit(s[i]) || !is_hex_digit(s[i + 1]) || s[i + 2] != ':')
		return false;
	i += 3;
	if (!is_hex_digit(s[i]) || !is_hex_digit(s[i + 1]) || s[i + 2] != '.')
		return false;
	i += 3;
	if (s[i] < '0' || s[i] > '7' || s[i + 1] != '\0')
		return false;
	return true;
}


static int
open_pci_transport(struct guestd_state *g, const char *explicit_bdf)
{
	char bdf[64];
	if (explicit_bdf != NULL && explicit_bdf[0] != '\0') {
		if (!is_valid_pci_bdf(explicit_bdf))
			return VENUS_ERR_INVALID;
		snprintf(bdf, sizeof(bdf), "%s", explicit_bdf);
	} else {
		int rc = find_venus_pci_device(bdf, sizeof(bdf));
		if (rc < 0) {
			fprintf(stderr, "venus_guestd: renku-venus PCI device (%04x:%04x) not found\n",
				RENKU_VENUS_PCI_VENDOR_ID, RENKU_VENUS_PCI_DEVICE_ID);
			return rc;
		}
	}

	char path[512];
	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/enable", bdf);
	int en_fd = open(path, O_WRONLY | O_CLOEXEC);
	if (en_fd >= 0) {
		ssize_t wn = write(en_fd, "1\n", 2);
		(void)wn;
		close(en_fd);
	}

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource0", bdf);
	g->bar0_fd = open(path, O_RDWR | O_SYNC | O_CLOEXEC);
	if (g->bar0_fd < 0)
		return venus_from_errno(errno);
	g->bar0 = (volatile uint32_t *)mmap(NULL, VENUS_BAR0_SIZE,
		PROT_READ | PROT_WRITE, MAP_SHARED, g->bar0_fd, 0);
	if (g->bar0 == MAP_FAILED) {
		g->bar0 = NULL;
		return venus_from_errno(errno);
	}

	if (g->bar0[VENUS_REG_MAGIC / 4U] != VENUS_SHM_MAGIC) {
		fprintf(stderr, "venus_guestd: unexpected BAR0 magic 0x%08x\n",
			g->bar0[VENUS_REG_MAGIC / 4U]);
		return VENUS_ERR_PROTO;
	}

	uint64_t shm_size = ((uint64_t)g->bar0[VENUS_REG_SHM_SIZE_HI / 4U] << 32)
		| (uint64_t)g->bar0[VENUS_REG_SHM_SIZE_LO / 4U];
	const char *map_mode = "UC-";

	/*
	 * Fast path: when renku_venus.ko is loaded inside the microVM, it exposes
	 * BAR2 via /dev/renku_venus_shm with Write-Back (WB) caching matching
	 * NVMM's WB EPT/NPT mapping (>20 GB/s vs ~100 MB/s WC under nested NPT).
	 */
	const char *no_wb = getenv("RENKU_VENUS_NO_WB_SHM");
	bool try_wb = (no_wb == NULL || no_wb[0] == '\0' || strcmp(no_wb, "0") == 0);
	if (try_wb && shm_size >= VENUS_SHM_HEADER_SIZE && shm_size <= (512ULL << 20)) {
		int kfd = open("/dev/renku_venus_shm", O_RDWR | O_NONBLOCK | O_CLOEXEC);
		if (kfd >= 0) {
			void *map = mmap(NULL, (size_t)shm_size,
				PROT_READ | PROT_WRITE, MAP_SHARED, kfd, 0);
			if (map != MAP_FAILED) {
				struct venus_shm_header *hdr = (struct venus_shm_header *)map;
				if (venus_shm_validate_layout(hdr, shm_size,
						&g->shm_layout) == 0) {
					g->bar2_fd = kfd;
					g->bar2_has_irq = true;
					g->shm_base = (uint8_t *)map;
					g->shm_size = shm_size;
					g->hdr = hdr;
					map_mode = "WB";
				} else {
					munmap(map, (size_t)shm_size);
					close(kfd);
				}
			} else {
				close(kfd);
			}
		}
	}

	if (g->shm_base == NULL) {
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource2_wc", bdf);
		g->bar2_fd = open(path, O_RDWR | O_CLOEXEC);
		if (g->bar2_fd >= 0) {
			map_mode = "WC";
		} else {
			snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource2", bdf);
			g->bar2_fd = open(path, O_RDWR | O_CLOEXEC);
			map_mode = "UC-";
		}
		if (g->bar2_fd < 0)
			return venus_from_errno(errno);

		struct stat st;
		if (fstat(g->bar2_fd, &st) == 0 && st.st_size > 0)
			shm_size = (uint64_t)st.st_size;

		if (shm_size < VENUS_SHM_HEADER_SIZE || shm_size > (512ULL << 20))
			return VENUS_ERR_INVALID;

		g->shm_base = (uint8_t *)mmap(NULL, (size_t)shm_size,
			PROT_READ | PROT_WRITE, MAP_SHARED, g->bar2_fd, 0);
		if (g->shm_base == MAP_FAILED) {
			g->shm_base = NULL;
			return venus_from_errno(errno);
		}
		g->shm_size = shm_size;
		g->hdr = (struct venus_shm_header *)g->shm_base;

		int rc = venus_shm_validate_layout(g->hdr, g->shm_size, &g->shm_layout);
		if (rc < 0)
			return rc;
	}

	g->ch0_base = g->shm_base;
	g->ch0_size = g->shm_size;
	g->ch0_hdr = g->hdr;

	struct guestd_channel *c0 = &g->channels[0];
	c0->active = true;
	c0->channel_id = 0;
	c0->generation = 1U;
	c0->flags = VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED;
	c0->shm_base = g->ch0_base;
	c0->shm_size = g->ch0_size;
	c0->shm_layout = g->shm_layout;
	c0->hdr = g->ch0_hdr;
	venus_ring_bind_h2g_layout(c0->hdr, &c0->shm_layout, false, &c0->h2g);
	venus_ring_bind_g2h_layout(c0->hdr, &c0->shm_layout, false, &c0->g2h);
	c0->faulted = false;
	c0->failed_gen = 0;
	c0->g2h_head_shadow = venus_atomic_load_rlx(c0->g2h.head);
	guestd_select_channel(g, 0);

	uint64_t bar4_size = ((uint64_t)g->bar0[VENUS_REG_BAR4_SIZE_HI / 4U] << 32)
		| (uint64_t)g->bar0[VENUS_REG_BAR4_SIZE_LO / 4U];
	if (bar4_size >= VENUS_SHM_HEADER_SIZE && bar4_size <= (512ULL << 20)) {
		g->bar4_size = bar4_size;
		if (!g->bar2_has_irq) {
			snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource4_wc", bdf);
			g->bar4_fd = open(path, O_RDWR | O_CLOEXEC);
			if (g->bar4_fd < 0) {
				snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource4", bdf);
				g->bar4_fd = open(path, O_RDWR | O_CLOEXEC);
			}
		}
	}

	g->bar0[VENUS_REG_STATUS / 4U] = VENUS_STATUS_GUEST_READY;
	venus_atomic_store_rel(&g->ch0_hdr->guest_status, VENUS_STATUS_GUEST_READY);

	fprintf(stderr, "venus_guestd: attached PCI %s (BAR2 %llu MiB %s, BAR4 %llu MiB)\n",
		bdf, (unsigned long long)(shm_size >> 20), map_mode,
		(unsigned long long)(g->bar4_size >> 20));
	return 0;
}


static bool
guestd_sync_pci_channels(struct guestd_state *g)
{
	if (g->loopback || g->ch0_hdr == NULL)
		return false;
	struct venus_channel_dir *dir = &g->ch0_hdr->channel_dir;
	if (dir->magic != VENUS_CHAN_DIR_MAGIC)
		return false;

	bool changed = false;
	{
		struct venus_channel_slot *ds0 = &dir->slots[0];
		uint32_t hstate0 = venus_atomic_load_acq(&ds0->host_state);
		uint32_t hgen0 = venus_atomic_load_acq(&ds0->generation);
		if (hstate0 == VENUS_CHAN_STATE_ACTIVE && hgen0 != 0U &&
		    g->channels[0].active && g->channels[0].generation != hgen0) {
			guestd_reset_channel0(g, hgen0);
			changed = true;
		}
	}
	for (uint32_t ch = 1; ch < VENUS_MAX_CHANNELS; ch++) {
		struct venus_channel_slot *ds = &dir->slots[ch];
		struct guestd_channel *c = &g->channels[ch];
		uint32_t hstate = venus_atomic_load_acq(&ds->host_state);
		uint32_t hgen = venus_atomic_load_acq(&ds->generation);

		if (hstate == VENUS_CHAN_STATE_CLOSING) {
			if (c->active) {
				guestd_teardown_channel(g, ch);
				changed = true;
			}
			c->failed_gen = 0;
			uint32_t cur_gs = venus_atomic_load_acq(&ds->guest_state);
			uint32_t cur_gg = venus_atomic_load_acq(&ds->guest_gen);
			if (cur_gs != VENUS_CHAN_GUEST_DETACHED || cur_gg != hgen) {
				venus_atomic_store_rel(&ds->guest_gen, hgen);
				venus_atomic_store_rel(&ds->guest_state,
					VENUS_CHAN_GUEST_DETACHED);
				if (g->bar0 != NULL) {
					pthread_mutex_lock(&g->bar0_lock);
					g->bar0[VENUS_REG_DOORBELL_G2H / 4U] = (1U << ch);
					pthread_mutex_unlock(&g->bar0_lock);
				}
				changed = true;
			}
		} else if (hstate == VENUS_CHAN_STATE_ACTIVE &&
		           (!c->active || c->generation != hgen)) {
			/* SEC-26/SEC-49: Never spin retrying a permanently invalid generation. */
			if (!c->active && c->failed_gen == hgen)
				continue;
			if (c->active)
				guestd_teardown_channel(g, ch);

			uint64_t bar4_off = ds->bar4_offset;
			uint64_t slot_sz = ds->shm_size;
			uint32_t spid = ds->peer_pid;
			/* SEC-49: Strip VENUS_CHAN_FLAG_KMS on all client channels ch >= 1. */
			uint32_t sflags = ds->flags
				& (VENUS_CHAN_FLAG_PRIVILEGED | VENUS_CHAN_FLAG_AUDIO |
				   VENUS_CHAN_FLAG_CAPTURE);
			venus_atomic_fence_seq();
			if (venus_atomic_load_acq(&ds->host_state) != VENUS_CHAN_STATE_ACTIVE ||
			    venus_atomic_load_acq(&ds->generation) != hgen) {
				continue;
			}
			if (g->bar4_size == 0 ||
			    slot_sz < VENUS_SHM_HEADER_SIZE ||
			    (bar4_off & (VENUS_PAGE_SIZE - 1ULL)) != 0 ||
			    (slot_sz & (VENUS_PAGE_SIZE - 1ULL)) != 0 ||
			    bar4_off > g->bar4_size ||
			    slot_sz > g->bar4_size - bar4_off ||
			    bar4_off != (uint64_t)(ch - 1U) * slot_sz) {
				c->failed_gen = hgen;
				continue;
			}

			/* SEC-49: Reject any BAR4 range overlapping another active channel. */
			bool overlaps = false;
			for (uint32_t other = 1; other < VENUS_MAX_CHANNELS; other++) {
				if (other == ch || !g->channels[other].active)
					continue;
				uint64_t o_start = g->channels[other].bar4_offset;
				uint64_t o_end = o_start + g->channels[other].shm_size;
				if (bar4_off < o_end && o_start < bar4_off + slot_sz) {
					overlaps = true;
					break;
				}
			}
			if (overlaps) {
				c->failed_gen = hgen;
				continue;
			}

			int map_fd = g->bar2_has_irq ? g->bar2_fd : g->bar4_fd;
			off_t map_off = g->bar2_has_irq
				? (off_t)(g->ch0_size + bar4_off) : (off_t)bar4_off;
			if (map_fd < 0) {
				c->failed_gen = hgen;
				continue;
			}

			void *map = mmap(NULL, (size_t)slot_sz, PROT_READ | PROT_WRITE,
				MAP_SHARED, map_fd, map_off);
			if (map == MAP_FAILED) {
				c->failed_gen = hgen;
				continue;
			}

			struct venus_shm_header *shdr = (struct venus_shm_header *)map;
			struct venus_shm_layout slayout;
			if (venus_shm_validate_layout(shdr, slot_sz, &slayout) != 0) {
				munmap(map, (size_t)slot_sz);
				c->failed_gen = hgen;
				continue;
			}

			pthread_mutex_lock(&g->vk_lock);
			c->faulted = false;
			c->failed_gen = 0;
			c->channel_id = ch;
			c->generation = hgen;
			c->peer_pid = spid;
			c->flags = sflags;
			c->shm_base = (uint8_t *)map;
			c->shm_size = slot_sz;
			c->bar4_offset = bar4_off;
			c->shm_layout = slayout;
			c->hdr = shdr;
			c->highest_completed_fence = 0;
			c->max_signaled_fence = 0;
			c->pending_fence_count = 0;
			venus_ring_bind_h2g_layout(c->hdr, &c->shm_layout, false, &c->h2g);
			venus_ring_bind_g2h_layout(c->hdr, &c->shm_layout, false, &c->g2h);
			c->g2h_head_shadow = venus_atomic_load_rlx(c->g2h.head);
			c->active = true;
			pthread_mutex_unlock(&g->vk_lock);
			venus_atomic_store_rel(&c->hdr->guest_status, VENUS_STATUS_GUEST_READY);
			venus_atomic_store_rel(&ds->guest_gen, hgen);
			venus_atomic_store_rel(&ds->guest_state, VENUS_CHAN_GUEST_ATTACHED);
			changed = true;
		}
	}
	return changed;
}


/* -------------------------------------------------------------------------- */
/* Loopback Shared-Memory Transport (For Host End-to-End Verification)        */
/* -------------------------------------------------------------------------- */

static int
send_attach_fd(int sock_fd, const struct venus_ctrl_msg *rsp, int shm_fd)
{
	struct iovec iov;
	struct msghdr msgh;
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} cmsg_buf;

	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = (void *)rsp;
	iov.iov_len = sizeof(*rsp);
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;

	if (shm_fd >= 0 && rsp->status == VENUS_OK) {
		memset(&cmsg_buf, 0, sizeof(cmsg_buf));
		msgh.msg_control = cmsg_buf.buf;
		msgh.msg_controllen = sizeof(cmsg_buf.buf);
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &shm_fd, sizeof(int));
	}

	ssize_t n;
	do {
		n = sendmsg(sock_fd, &msgh, MSG_NOSIGNAL | MSG_DONTWAIT);
	} while (n < 0 && errno == EINTR);
	return (n == (ssize_t)sizeof(*rsp)) ? 0 : -errno;
}


static int
open_loopback_transport(struct guestd_state *g, const char *socket_path,
	uint64_t shm_size)
{
	char tmpl[] = "/tmp/renku-venus-shm-XXXXXX";
	g->shm_fd = mkostemp(tmpl, O_CLOEXEC);
	if (g->shm_fd < 0)
		return -errno;
	unlink(tmpl);

	if (ftruncate(g->shm_fd, (off_t)shm_size) < 0)
		return -errno;

	g->ch0_base = (uint8_t *)mmap(NULL, (size_t)shm_size,
		PROT_READ | PROT_WRITE, MAP_SHARED, g->shm_fd, 0);
	if (g->ch0_base == MAP_FAILED) {
		g->ch0_base = NULL;
		return -errno;
	}
	g->ch0_size = shm_size;

	int rc = venus_shm_init(g->ch0_base, shm_size, VENUS_DEFAULT_RING_SIZE);
	if (rc < 0)
		return rc;

	g->ch0_hdr = (struct venus_shm_header *)g->ch0_base;
	struct guestd_channel *c0 = &g->channels[0];
	rc = venus_shm_validate_layout(g->ch0_hdr, g->ch0_size, &c0->shm_layout);
	if (rc < 0)
		return rc;

	c0->active = true;
	c0->channel_id = 0;
	c0->generation = 1U;
	c0->flags = VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED;
	c0->shm_base = g->ch0_base;
	c0->shm_size = g->ch0_size;
	c0->hdr = g->ch0_hdr;
	c0->shm_fd = -1; /* Owned by g->shm_fd */
	c0->client_fd = -1;
	venus_ring_bind_h2g_layout(c0->hdr, &c0->shm_layout, false, &c0->h2g);
	venus_ring_bind_g2h_layout(c0->hdr, &c0->shm_layout, false, &c0->g2h);
	c0->faulted = false;
	c0->failed_gen = 0;
	c0->g2h_head_shadow = venus_atomic_load_rlx(c0->g2h.head);
	venus_atomic_store_rel(&c0->hdr->guest_status, VENUS_STATUS_GUEST_READY);
	guestd_select_channel(g, 0);

	unlink(socket_path);
	g->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (g->listen_fd < 0)
		return venus_from_errno(errno);

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(socket_path) >= sizeof(addr.sun_path))
		return VENUS_ERR_NAMETOOLONG;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

	mode_t prev_umask = umask(0177);
	int bind_rc = bind(g->listen_fd, (struct sockaddr *)&addr, sizeof(addr));
	int bind_err = errno;
	umask(prev_umask);
	if (bind_rc < 0)
		return venus_from_errno(bind_err);
	(void)chmod(socket_path, 0600);
	if (listen(g->listen_fd, 16) < 0)
		return venus_from_errno(errno);

	snprintf(g->socket_path, sizeof(g->socket_path), "%s", socket_path);
	fprintf(stderr, "venus_guestd: loopback listening on %s (SHM %llu MiB, multi-client)\n",
		socket_path, (unsigned long long)(shm_size >> 20));
	return 0;
}


static void
loopback_disconnect_conn(struct guestd_state *g, uint32_t idx)
{
	struct guestd_lb_conn *conn = &g->lb_conns[idx];
	int fd = conn->fd;
	bool was_attached = conn->attached;
	uint32_t ch = conn->channel_id;

	conn->fd = -1;
	conn->attached = false;
	conn->channel_id = 0;

	if (was_attached && ch < VENUS_MAX_CHANNELS) {
		if (ch == 0) {
			if (g->channels[0].client_fd == fd)
				g->channels[0].client_fd = -1;
			uint32_t next_gen = g->channels[0].generation + 1U;
			if (next_gen == 0U)
				next_gen = 1U;
			guestd_reset_channel0(g, next_gen);
		} else {
			if (g->channels[ch].client_fd == fd)
				g->channels[ch].client_fd = -1;
			guestd_teardown_channel(g, ch);
		}
	}
	if (fd >= 0)
		close(fd);
}


static void
loopback_handle_attach(struct guestd_state *g, uint32_t idx,
	const struct venus_ctrl_msg *req)
{
	struct guestd_lb_conn *conn = &g->lb_conns[idx];
	struct venus_ctrl_msg rsp;
	memset(&rsp, 0, sizeof(rsp));
	rsp.magic = VENUS_CTRL_MAGIC;
	rsp.type = VENUS_CTRL_ATTACH_RSP;
	rsp.area_id = -1;

	if (conn->attached ||
	    (req->channel_class != VENUS_CHAN_CLASS_CLIENT_NORMAL &&
	     req->channel_class != VENUS_CHAN_CLASS_KMS_REALTIME &&
	     req->channel_class != VENUS_CHAN_CLASS_AUDIO &&
	     req->channel_class != VENUS_CHAN_CLASS_CAPTURE)) {
		rsp.status = VENUS_ERR_INVALID;
		(void)send_attach_fd(conn->fd, &rsp, -1);
		loopback_disconnect_conn(g, idx);
		return;
	}

	uint32_t granted_flags = 0;
	bool want_ch0 = false;
	if (req->channel_class == VENUS_CHAN_CLASS_KMS_REALTIME) {
		uint32_t my_uid = (uint32_t)geteuid();
		if (conn->peer_uid != 0U && conn->peer_uid != my_uid) {
			rsp.status = VENUS_ERR_PERM;
			(void)send_attach_fd(conn->fd, &rsp, -1);
			loopback_disconnect_conn(g, idx);
			return;
		}
		if (conn->peer_pid == (uint32_t)getpid()) {
			want_ch0 = false;
			granted_flags = VENUS_CHAN_FLAG_PRIVILEGED;
		} else if (g->channels[0].client_fd < 0) {
			want_ch0 = true;
			granted_flags = VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED;
		} else {
			rsp.status = VENUS_ERR_PERM;
			(void)send_attach_fd(conn->fd, &rsp, -1);
			loopback_disconnect_conn(g, idx);
			return;
		}
	} else if (req->channel_class == VENUS_CHAN_CLASS_AUDIO) {
		uint32_t my_uid = (uint32_t)geteuid();
		if (conn->peer_uid != 0U && conn->peer_uid != my_uid) {
			rsp.status = VENUS_ERR_PERM;
			(void)send_attach_fd(conn->fd, &rsp, -1);
			loopback_disconnect_conn(g, idx);
			return;
		}
		granted_flags = VENUS_CHAN_FLAG_AUDIO;
	} else if (req->channel_class == VENUS_CHAN_CLASS_CAPTURE) {
		uint32_t my_uid = (uint32_t)geteuid();
		if (conn->peer_uid != 0U && conn->peer_uid != my_uid) {
			rsp.status = VENUS_ERR_PERM;
			(void)send_attach_fd(conn->fd, &rsp, -1);
			loopback_disconnect_conn(g, idx);
			return;
		}
		granted_flags = VENUS_CHAN_FLAG_CAPTURE;
	}

	if (want_ch0) {
		g->channels[0].client_fd = conn->fd;
		conn->attached = true;
		conn->channel_id = 0;
		rsp.status = VENUS_OK;
		rsp.shm_size = g->ch0_size;
		rsp.shm_gpa = 0;
		rsp.channel_id = 0;
		rsp.channel_class = granted_flags;
		if (send_attach_fd(conn->fd, &rsp, g->shm_fd) != 0)
			loopback_disconnect_conn(g, idx);
		return;
	}

	uint32_t ch = 0;
	for (uint32_t i = 1; i < VENUS_MAX_CHANNELS; i++) {
		if (!g->channels[i].active) {
			ch = i;
			break;
		}
	}
	if (ch == 0) {
		rsp.status = VENUS_ERR_NOSPC;
		(void)send_attach_fd(conn->fd, &rsp, -1);
		return;
	}

	uint64_t slot_sz = 4ULL * 1024ULL * 1024ULL;
	char tmpl[] = "/tmp/renku-venus-ch-XXXXXX";
	int sfd = mkostemp(tmpl, O_CLOEXEC);
	if (sfd < 0) {
		rsp.status = venus_from_errno(errno);
		(void)send_attach_fd(conn->fd, &rsp, -1);
		return;
	}
	unlink(tmpl);
	if (ftruncate(sfd, (off_t)slot_sz) < 0) {
		rsp.status = venus_from_errno(errno);
		close(sfd);
		(void)send_attach_fd(conn->fd, &rsp, -1);
		return;
	}
	void *map = mmap(NULL, (size_t)slot_sz, PROT_READ | PROT_WRITE,
		MAP_SHARED, sfd, 0);
	if (map == MAP_FAILED) {
		rsp.status = venus_from_errno(errno);
		close(sfd);
		(void)send_attach_fd(conn->fd, &rsp, -1);
		return;
	}

	struct guestd_channel *c = &g->channels[ch];
	int irc = venus_shm_init(map, slot_sz, VENUS_CLIENT_RING_SIZE);
	if (irc == 0)
		irc = venus_shm_validate_layout((struct venus_shm_header *)map,
			slot_sz, &c->shm_layout);
	if (irc < 0) {
		munmap(map, (size_t)slot_sz);
		close(sfd);
		rsp.status = irc;
		(void)send_attach_fd(conn->fd, &rsp, -1);
		return;
	}

	pthread_mutex_lock(&g->vk_lock);
	c->faulted = false;
	c->failed_gen = 0;
	c->channel_id = ch;
	c->generation++;
	c->peer_pid = 0;
	c->flags = granted_flags;
	c->shm_base = (uint8_t *)map;
	c->shm_size = slot_sz;
	c->hdr = (struct venus_shm_header *)map;
	c->shm_fd = sfd;
	c->client_fd = conn->fd;
	c->highest_completed_fence = 0;
	c->max_signaled_fence = 0;
	c->pending_fence_count = 0;
	venus_ring_bind_h2g_layout(c->hdr, &c->shm_layout, false, &c->h2g);
	venus_ring_bind_g2h_layout(c->hdr, &c->shm_layout, false, &c->g2h);
	c->g2h_head_shadow = venus_atomic_load_rlx(c->g2h.head);
	c->active = true;
	pthread_mutex_unlock(&g->vk_lock);
	venus_atomic_store_rel(&c->hdr->guest_status, VENUS_STATUS_GUEST_READY);

	conn->attached = true;
	conn->channel_id = ch;

	rsp.status = VENUS_OK;
	rsp.shm_size = slot_sz;
	rsp.shm_gpa = 0;
	rsp.channel_id = ch;
	rsp.channel_class = granted_flags;
	if (send_attach_fd(conn->fd, &rsp, sfd) < 0)
		loopback_disconnect_conn(g, idx);
}


static void
poll_loopback_ctrl(struct guestd_state *g, int timeout_ms)
{
	struct pollfd pfds[2 + GUESTD_MAX_LOOPBACK_CONNS];
	int slot_map[2 + GUESTD_MAX_LOOPBACK_CONNS];
	nfds_t nfds = 0;

	pfds[nfds].fd = g->listen_fd;
	pfds[nfds].events = POLLIN;
	pfds[nfds].revents = 0;
	slot_map[nfds] = -1;
	nfds++;

	int wake_idx = -1;
	if (g->kms_wake_pipe[0] >= 0) {
		wake_idx = (int)nfds;
		pfds[nfds].fd = g->kms_wake_pipe[0];
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		slot_map[nfds] = -2;
		nfds++;
	}

	for (uint32_t i = 0; i < GUESTD_MAX_LOOPBACK_CONNS; i++) {
		if (g->lb_conns[i].fd >= 0) {
			pfds[nfds].fd = g->lb_conns[i].fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			slot_map[nfds] = (int)i;
			nfds++;
		}
	}

	if (poll(pfds, nfds, timeout_ms) <= 0)
		return;

	if ((pfds[0].revents & POLLIN) != 0) {
		int nfd = accept4(g->listen_fd, NULL, NULL, SOCK_CLOEXEC);
		if (nfd >= 0) {
			struct ucred cred;
			socklen_t clen = sizeof(cred);
			memset(&cred, 0, sizeof(cred));
			if (getsockopt(nfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
			    clen != sizeof(cred)) {
				close(nfd);
			} else {
				bool placed = false;
				for (uint32_t i = 0; i < GUESTD_MAX_LOOPBACK_CONNS; i++) {
					if (g->lb_conns[i].fd < 0) {
						memset(&g->lb_conns[i], 0, sizeof(g->lb_conns[i]));
						g->lb_conns[i].fd = nfd;
						g->lb_conns[i].peer_pid = (uint32_t)cred.pid;
						g->lb_conns[i].peer_uid = (uint32_t)cred.uid;
						placed = true;
						break;
					}
				}
				if (!placed)
					close(nfd);
			}
		}
	}

	if (wake_idx >= 0 && (pfds[wake_idx].revents & POLLIN) != 0)
		guestd_drain_kms_wake_pipe(g);

	for (nfds_t p = 1; p < nfds; p++) {
		if (slot_map[p] < 0 || pfds[p].revents == 0)
			continue;
		uint32_t idx = (uint32_t)slot_map[p];
		struct guestd_lb_conn *lc = &g->lb_conns[idx];
		int fd = lc->fd;
		if (fd < 0)
			continue;
		if ((pfds[p].revents & (POLLERR | POLLNVAL)) != 0 ||
		    ((pfds[p].revents & POLLHUP) != 0 &&
		     (pfds[p].revents & POLLIN) == 0)) {
			loopback_disconnect_conn(g, idx);
			continue;
		}
		size_t want = sizeof(struct venus_ctrl_msg) - lc->rx_len;
		ssize_t n = recv(fd, lc->rx_buf + lc->rx_len, want, MSG_DONTWAIT);
		if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			loopback_disconnect_conn(g, idx);
			continue;
		}
		if (n < 0)
			continue;
		lc->rx_len += (size_t)n;
		if (lc->rx_len < sizeof(struct venus_ctrl_msg))
			continue;

		struct venus_ctrl_msg msg;
		memcpy(&msg, lc->rx_buf, sizeof(msg));
		lc->rx_len = 0;
		if (msg.magic != VENUS_CTRL_MAGIC) {
			loopback_disconnect_conn(g, idx);
			continue;
		}
		if (msg.type == VENUS_CTRL_ATTACH_REQ)
			loopback_handle_attach(g, idx, &msg);
	}
}


static void *
guestd_kms_worker_main(void *arg)
{
	struct guestd_state *g = (struct guestd_state *)arg;
	struct guestd_kms_worker *w = &g->kms_worker;

	for (;;) {
		pthread_mutex_lock(&w->lock);
		while (!w->busy && !w->stop)
			pthread_cond_wait(&w->work_cond, &w->lock);
		if (w->stop) {
			pthread_mutex_unlock(&w->lock);
			break;
		}
		struct venus_msg_header req = w->req;
		struct venus_cmd_kms_present_frame cmd = w->cmd;
		pthread_mutex_unlock(&w->lock);

		guestd_kms_present_frame_exec(g, &req, &cmd);

		pthread_mutex_lock(&w->lock);
		w->busy = false;
		pthread_cond_broadcast(&w->idle_cond);
		pthread_mutex_unlock(&w->lock);

		if (g->kms_wake_pipe[1] >= 0) {
			uint8_t b = 1;
			ssize_t wr = write(g->kms_wake_pipe[1], &b, 1);
			(void)wr;
		}
	}
	return NULL;
}


static void
guestd_kms_worker_start(struct guestd_state *g)
{
	struct guestd_kms_worker *w = &g->kms_worker;
	pthread_mutex_init(&w->lock, NULL);
	pthread_cond_init(&w->work_cond, NULL);
	pthread_cond_init(&w->idle_cond, NULL);
	w->stop = false;
	w->busy = false;
	if (pipe2(g->kms_wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
		g->kms_wake_pipe[0] = -1;
		g->kms_wake_pipe[1] = -1;
	}
	if (pthread_create(&w->thread, NULL, guestd_kms_worker_main, g) == 0)
		w->started = true;
}


static bool
guestd_kms_worker_is_busy(struct guestd_state *g)
{
	struct guestd_kms_worker *w = &g->kms_worker;
	if (!w->started)
		return false;
	pthread_mutex_lock(&w->lock);
	bool b = w->busy;
	pthread_mutex_unlock(&w->lock);
	return b;
}


static void
guestd_kms_worker_wait_idle(struct guestd_state *g)
{
	struct guestd_kms_worker *w = &g->kms_worker;
	if (!w->started)
		return;
	pthread_mutex_lock(&w->lock);
	while (w->busy)
		pthread_cond_wait(&w->idle_cond, &w->lock);
	pthread_mutex_unlock(&w->lock);
}


static bool
guestd_kms_worker_submit(struct guestd_state *g,
	const struct venus_msg_header *req,
	const struct venus_cmd_kms_present_frame *cmd)
{
	struct guestd_kms_worker *w = &g->kms_worker;
	if (!w->started)
		return false;
	pthread_mutex_lock(&w->lock);
	if (w->busy || w->stop) {
		pthread_mutex_unlock(&w->lock);
		return false;
	}
	w->req = *req;
	w->cmd = *cmd;
	w->busy = true;
	pthread_cond_signal(&w->work_cond);
	pthread_mutex_unlock(&w->lock);
	return true;
}


static void
guestd_kms_worker_stop(struct guestd_state *g)
{
	struct guestd_kms_worker *w = &g->kms_worker;
	if (w->started) {
		pthread_mutex_lock(&w->lock);
		w->stop = true;
		pthread_cond_broadcast(&w->work_cond);
		pthread_mutex_unlock(&w->lock);
		(void)pthread_join(w->thread, NULL);
		w->started = false;
	}
	pthread_cond_destroy(&w->work_cond);
	pthread_cond_destroy(&w->idle_cond);
	pthread_mutex_destroy(&w->lock);
	if (g->kms_wake_pipe[0] >= 0) {
		close(g->kms_wake_pipe[0]);
		g->kms_wake_pipe[0] = -1;
	}
	if (g->kms_wake_pipe[1] >= 0) {
		close(g->kms_wake_pipe[1]);
		g->kms_wake_pipe[1] = -1;
	}
}


static void
guestd_drain_kms_wake_pipe(struct guestd_state *g)
{
	if (g->kms_wake_pipe[0] < 0)
		return;
	uint8_t buf[64];
	while (read(g->kms_wake_pipe[0], buf, sizeof(buf)) > 0)
		;
}


static bool
guestd_ch0_deferred_for_vblank(struct guestd_state *g)
{
	/*
	 * While the dedicated KMS worker thread owns g->kms for an active
	 * KMS_PRESENT_FRAME, defer subsequent Channel 0 commands so the main
	 * loop stays 100% unblocked for 3D clients and never races on g->kms.
	 */
	if (guestd_kms_worker_is_busy(g))
		return true;
	if (g->kms == NULL || !kms_drm_flip_pending(g->kms))
		return false;
	if (!g->channels[0].active)
		return false;

	/* Reap completed flip without blocking first. */
	kms_drain_drm_events(g->kms, 0);
	if (!kms_drm_flip_pending(g->kms))
		return false;

	struct venus_msg_header next_hdr;
	if (venus_ring_peek_header(&g->channels[0].h2g, &next_hdr) != 0)
		return false;
	return next_hdr.opcode == VENUS_CMD_KMS_PRESENT_FRAME;
}


static bool
guestd_drain_channel(struct guestd_state *g, uint32_t ch, uint32_t max_cmds,
	uint8_t *payload, size_t payload_cap)
{
	struct guestd_channel *c = &g->channels[ch];
	if (!c->active || c->hdr == NULL || c->faulted)
		return false;

	bool did_work = false;
	uint32_t count = 0;
	struct venus_msg_header req;

	guestd_select_channel(g, ch);
	while (max_cmds == 0 || count < max_cmds) {
		if (c->faulted)
			break;
		if (ch == 0 && guestd_ch0_deferred_for_vblank(g))
			break;
		int pop_rc = venus_ring_pop(&g->h2g, &req, payload, payload_cap);
		if (pop_rc == VENUS_ERR_AGAIN)
			break;
		if (pop_rc != 0) {
			/* SEC-26: Quarantine corrupted/malformed channel to stop 100% CPU spin. */
			guestd_fault_channel_ex(g, ch, "h2g_pop", pop_rc);
			break;
		}
		handle_command(g, &req, payload);
		did_work = true;
		count++;
	}
	guestd_save_channel(g);
	return did_work;
}


static void
guestd_set_all_waiting(struct guestd_state *g, uint32_t val)
{
	for (uint32_t ch = 0; ch < VENUS_MAX_CHANNELS; ch++) {
		if (g->channels[ch].active && !g->channels[ch].faulted &&
		    g->channels[ch].hdr != NULL) {
			if (val != 0)
				venus_atomic_store_seq(&g->channels[ch].hdr->guest_waiting, 1U);
			else
				venus_atomic_store_rel(&g->channels[ch].hdr->guest_waiting, 0U);
		}
	}
}


static bool
guestd_any_channel_has_work(struct guestd_state *g)
{
	for (uint32_t ch = 0; ch < VENUS_MAX_CHANNELS; ch++) {
		if (!g->channels[ch].active || g->channels[ch].faulted ||
		    venus_ring_used(&g->channels[ch].h2g) == 0)
			continue;
		if (ch == 0 && guestd_ch0_deferred_for_vblank(g))
			continue;
		return true;
	}
	if (!g->loopback && g->ch0_hdr != NULL &&
	    g->ch0_hdr->channel_dir.magic == VENUS_CHAN_DIR_MAGIC) {
		struct venus_channel_slot *ds0 = &g->ch0_hdr->channel_dir.slots[0];
		uint32_t hs0 = venus_atomic_load_acq(&ds0->host_state);
		uint32_t hg0 = venus_atomic_load_acq(&ds0->generation);
		if (hs0 == VENUS_CHAN_STATE_ACTIVE && hg0 != 0U &&
		    g->channels[0].active && g->channels[0].generation != hg0)
			return true;
		for (uint32_t ch = 1; ch < VENUS_MAX_CHANNELS; ch++) {
			struct venus_channel_slot *ds = &g->ch0_hdr->channel_dir.slots[ch];
			uint32_t hs = venus_atomic_load_acq(&ds->host_state);
			uint32_t hg = venus_atomic_load_acq(&ds->generation);
			if (hs == VENUS_CHAN_STATE_CLOSING &&
			    (g->channels[ch].active ||
			     venus_atomic_load_acq(&ds->guest_state) != VENUS_CHAN_GUEST_DETACHED ||
			     venus_atomic_load_acq(&ds->guest_gen) != hg))
				return true;
			if (hs == VENUS_CHAN_STATE_ACTIVE &&
			    (!g->channels[ch].active || g->channels[ch].generation != hg)) {
				if (!g->channels[ch].active && g->channels[ch].failed_gen == hg)
					continue;
				return true;
			}
		}
	}
	return false;
}


static void
run_event_loop(struct guestd_state *g)
{
	uint8_t payload[VENUS_MAX_MSG_PAYLOAD];
	uint64_t last_work_ns = 0;
	uint64_t heartbeat_seq = 0;
	uint64_t last_hb_ns = 0;
	uint64_t last_s3_poll_ns = 0;
	uint64_t last_s3_err_ns = 0;
	bool h2g_irq_pending = true;

	while (!__atomic_load_n(&g_quit, __ATOMIC_ACQUIRE)) {
		bool did_work = false;
		uint64_t loop_now = monotonic_ns();
		if (heartbeat_seq == 0 ||
		    (loop_now >= last_hb_ns && loop_now - last_hb_ns >= 200000000ULL)) {
			heartbeat_seq++;
			last_hb_ns = loop_now;
			if (g->ch0_hdr != NULL)
				venus_atomic_store_rel(&g->ch0_hdr->guest_heartbeat, heartbeat_seq);
			if (g->channels[0].hdr != NULL && g->channels[0].hdr != g->ch0_hdr) {
				venus_atomic_store_rel(&g->channels[0].hdr->guest_heartbeat,
					heartbeat_seq);
			}
		}

		if (g->ch0_hdr != NULL &&
		    (venus_atomic_load_acq(&g->ch0_hdr->host_status)
		    & VENUS_STATUS_HOST_SHUTDOWN) != 0) {
			guestd_kms_worker_wait_idle(g);
			kms_blank_for_shutdown(g->kms);
			venus_atomic_store_rel(&g->ch0_hdr->guest_status,
				venus_atomic_load_rlx(&g->ch0_hdr->guest_status)
				| VENUS_STATUS_GUEST_BLANKED);
			if (!g->loopback && g->bar0 != NULL) {
				pthread_mutex_lock(&g->bar0_lock);
				g->bar0[VENUS_REG_DOORBELL_G2H / 4U] = 1U;
				pthread_mutex_unlock(&g->bar0_lock);
			}
			__atomic_store_n(&g_quit, 1, __ATOMIC_RELEASE);
			break;
		}

		if (!g->loopback && g->bar2_has_irq && g->bar2_fd >= 0 &&
		    h2g_irq_pending &&
		    (last_s3_poll_ns == 0 ||
		     (loop_now >= last_s3_poll_ns &&
		      loop_now - last_s3_poll_ns >= 100000000ULL)) &&
		    (last_s3_err_ns == 0 ||
		     (loop_now >= last_s3_err_ns &&
		      loop_now - last_s3_err_ns >= 500000000ULL))) {
			last_s3_poll_ns = loop_now;
			uint32_t bar0_status = 0;
			if (ioctl(g->bar2_fd, RENKU_VENUS_IOC_GET_STATUS,
			    &bar0_status) == 0 &&
			    venus_s3_status_requests_suspend(bar0_status)) {
				fprintf(stderr,
					"venus_guestd: host requested S3 suspend (status=0x%x)\n",
					bar0_status);
				int s3_rc = guestd_handle_host_s3_suspend(g, NULL);
				if (s3_rc != 0) {
					fprintf(stderr,
						"venus_guestd: S3 freeze failed: %s\n",
						strerror(-s3_rc));
					last_s3_err_ns = monotonic_ns();
				} else {
					last_s3_err_ns = 0;
					fprintf(stderr,
						"venus_guestd: resumed from host S3 suspend\n");
				}
				did_work = true;
			}
		}

		if (g->loopback) {
			poll_loopback_ctrl(g, 0);
		} else if (guestd_sync_pci_channels(g)) {
			did_work = true;
		}

		/* Priority 1: Always drain Channel 0 (KMS_REALTIME) completely first! */
		if (guestd_drain_channel(g, 0, 0, payload, sizeof(payload)))
			did_work = true;

		/* Priority 2: Bounded round-robin across isolated 3D client channels */
		for (uint32_t step = 0; step < VENUS_MAX_CLIENT_CHANNELS; step++) {
			uint32_t ch = 1U + ((g->rr_next_ch - 1U + step) % VENUS_MAX_CLIENT_CHANNELS);
			if (!g->channels[ch].active)
				continue;
			if (guestd_drain_channel(g, ch, GUESTD_CLIENT_BURST_LIMIT,
			    payload, sizeof(payload))) {
				did_work = true;
				/* Preempt between 3D clients if KMS queued a runnable command */
				if (venus_ring_used(&g->channels[0].h2g) > 0 &&
				    !guestd_ch0_deferred_for_vblank(g))
					(void)guestd_drain_channel(g, 0, 0, payload, sizeof(payload));
			}
		}
		g->rr_next_ch = 1U + (g->rr_next_ch % VENUS_MAX_CLIENT_CHANNELS);

		bool exact_blobs_active = false;
		bool virgl_ctx_active = false;
		if (g->virgl.active) {
			if (g->virgl.context_poll != NULL) {
				for (size_t i = 0; i < GUESTD_MAX_CONTEXTS; i++) {
					if (g->contexts[i].in_use && g->contexts[i].use_virgl) {
						virgl_ctx_active = true;
						g->virgl.context_poll(guestd_virgl_id(
							g->contexts[i].owner_ch, g->contexts[i].ctx_id));
					}
				}
			}
			g->virgl.poll();
			if (!g->exact_sync_thread_started) {
				static uint64_t last_exact_readback_ns = 0;
				uint64_t now_sync_ns = monotonic_ns();
				if (now_sync_ns - last_exact_readback_ns >= 1ULL * 1000000ULL) {
					exact_blobs_active = guestd_sync_exact_host3d_blobs(g, 0xFFFFFFFFU, 0, false);
					last_exact_readback_ns = now_sync_ns;
				} else {
					exact_blobs_active = guestd_sync_exact_host3d_blobs(g, 0xFFFFFFFFU, 0, true);
				}
			}
		}

		if (did_work) {
			last_work_ns = monotonic_ns();
			continue;
		}

		/*
		 * Brief 100 us busy-poll after pure KMS/host commands to absorb
		 * back-to-back bursts, then drop immediately into interrupt-driven
		 * MSI poll() (zero wakeups/sec when idle).
		 * Skip the busy-poll whenever the KMS worker is busy OR any
		 * VirGL/Venus context is active so on our single-vCPU micro-VM
		 * virgl_render_server, exact_sync, and the GPU driver get the CPU
		 * immediately without PAUSE-spin contention or nested SVM exits.
		 */
		if (!g->loopback && !virgl_ctx_active && !guestd_kms_worker_is_busy(g) &&
		    last_work_ns != 0 &&
		    (monotonic_ns() - last_work_ns) < 100ULL * 1000ULL) {
#if defined(__x86_64__) || defined(__i386__)
			__builtin_ia32_pause();
#endif
			continue;
		}

		/*
		 * Acknowledge any prior H2G ring IRQ before arming guest_waiting and
		 * entering poll(). Only issue the BAR0 MMIO write (VMEXIT) when an
		 * H2G IRQ was actually delivered since the last ACK.
		 */
		if (h2g_irq_pending && !g->loopback && g->bar0 != NULL) {
			pthread_mutex_lock(&g->bar0_lock);
			g->bar0[VENUS_REG_DOORBELL_H2G_ACK / 4U] = VENUS_IRQ_H2G_RING;
			pthread_mutex_unlock(&g->bar0_lock);
			h2g_irq_pending = false;
		}

		guestd_set_all_waiting(g, 1U);
		venus_atomic_fence_seq();
		if (guestd_any_channel_has_work(g)) {
			guestd_set_all_waiting(g, 0U);
			continue;
		}

		if (g->loopback) {
			poll_loopback_ctrl(g, 10);
		} else if (g->bar2_has_irq && g->bar2_fd >= 0) {
			struct pollfd pfds[4 + GUESTD_MAX_CONTEXTS];
			uint32_t vctx_ids[4 + GUESTD_MAX_CONTEXTS];
			nfds_t nfds = 1;
			pfds[0].fd = g->bar2_fd;
			pfds[0].events = POLLIN;
			pfds[0].revents = 0;
			vctx_ids[0] = 0;
			int wake_idx = -1;
			if (g->kms_wake_pipe[0] >= 0) {
				wake_idx = (int)nfds;
				pfds[nfds].fd = g->kms_wake_pipe[0];
				pfds[nfds].events = POLLIN;
				pfds[nfds].revents = 0;
				vctx_ids[nfds] = 0;
				nfds++;
			}
			int drm_idx = -1;
			bool kms_busy = guestd_kms_worker_is_busy(g);
			if (!kms_busy && g->kms != NULL && kms_drm_flip_pending(g->kms)) {
				int dfd = kms_drm_event_fd(g->kms);
				if (dfd >= 0) {
					drm_idx = (int)nfds;
					pfds[nfds].fd = dfd;
					pfds[nfds].events = POLLIN;
					pfds[nfds].revents = 0;
					vctx_ids[nfds] = 0;
					nfds++;
				}
			}
			int uevent_idx = -1;
			if (g->kms != NULL) {
				int ufd = kms_uevent_fd(g->kms);
				if (ufd >= 0) {
					uevent_idx = (int)nfds;
					pfds[nfds].fd = ufd;
					pfds[nfds].events = POLLIN;
					pfds[nfds].revents = 0;
					vctx_ids[nfds] = 0;
					nfds++;
				}
			}
			nfds_t virgl_start = nfds;
			bool virgl_needs_poll_fallback = false;
			if (g->virgl.active) {
				for (size_t i = 0; i < GUESTD_MAX_CONTEXTS && nfds < (4 + GUESTD_MAX_CONTEXTS); i++) {
					if (g->contexts[i].in_use && g->contexts[i].use_virgl) {
						if (g->contexts[i].virgl_poll_fd >= 0) {
							pfds[nfds].fd = g->contexts[i].virgl_poll_fd;
							pfds[nfds].events = POLLIN;
							pfds[nfds].revents = 0;
							vctx_ids[nfds] = guestd_virgl_id(
								g->contexts[i].owner_ch, g->contexts[i].ctx_id);
							nfds++;
						} else {
							virgl_needs_poll_fallback = true;
						}
					}
				}
			}
			bool virgl_burst = virgl_needs_poll_fallback && last_work_ns != 0 &&
				(monotonic_ns() - last_work_ns) < 20ULL * 1000000ULL;
			bool drm_flip_pending = (drm_idx >= 0 && g->kms != NULL &&
				kms_drm_flip_pending(g->kms));
			int poll_ms = exact_blobs_active ? 1
				: (virgl_burst ? 2 : (drm_flip_pending ? 20 : 250));
			int prc = poll(pfds, nfds, poll_ms);
			if (prc > 0) {
				if ((pfds[0].revents & POLLIN) != 0) {
					uint32_t seq = 0;
					ssize_t rr = read(g->bar2_fd, &seq, sizeof(seq));
					(void)rr;
					h2g_irq_pending = true;
					last_s3_poll_ns = 0;
				}
				if (wake_idx >= 0 && (pfds[wake_idx].revents & POLLIN) != 0)
					guestd_drain_kms_wake_pipe(g);
				if (drm_idx >= 0 && (pfds[drm_idx].revents & POLLIN) != 0 &&
				    !guestd_kms_worker_is_busy(g))
					kms_drain_drm_events(g->kms, 0);
				if (uevent_idx >= 0 && (pfds[uevent_idx].revents & POLLIN) != 0) {
					if (kms_drain_uevents(g->kms))
						guestd_kms_handle_hotplug(g);
				}
				for (nfds_t vi = virgl_start; vi < nfds; vi++) {
					if ((pfds[vi].revents & POLLNVAL) != 0) {
						for (size_t ci = 0; ci < GUESTD_MAX_CONTEXTS; ci++) {
							if (g->contexts[ci].in_use &&
							    g->contexts[ci].virgl_poll_fd == pfds[vi].fd)
								g->contexts[ci].virgl_poll_fd = -1;
						}
					} else if ((pfds[vi].revents & POLLIN) != 0 &&
					    g->virgl.context_poll != NULL) {
						g->virgl.context_poll(vctx_ids[vi]);
					}
				}
			}
		} else {
			if (!guestd_kms_worker_is_busy(g) && g->kms != NULL &&
			    kms_drm_flip_pending(g->kms))
				kms_drain_drm_events(g->kms, 0);
			if (g->kms != NULL && kms_drain_uevents(g->kms))
				guestd_kms_handle_hotplug(g);
			usleep(4000);
		}
		guestd_set_all_waiting(g, 0U);
	}
}


static void
guestd_harden_fds(bool close_all, int keep_fd)
{
	DIR *d = opendir("/proc/self/fd");
	if (d == NULL)
		return;
	int dir_fd = dirfd(d);
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		int fd = atoi(de->d_name);
		if (fd <= 2 || fd == dir_fd)
			continue;
		if (close_all && fd != keep_fd)
			close(fd);
		else
			(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	}
	closedir(d);
}


int
main(int argc, char **argv)
{
	/* SEC-09: Dedicated out-of-process VA-API decode worker entry point.
	 * Dispatched before any PCI/DRM/Vulkan/transport state is initialized so
	 * the child process never maps BAR0/2/4 or opens /dev/dri/card0. */
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--vaapi-zygote") == 0 && i + 1 < argc) {
			int zfd = (int)strtol(argv[++i], NULL, 10);
			bool allow_test = false;
			for (int j = 1; j < argc; j++) {
				if (strcmp(argv[j], "--vaapi-zygote-test") == 0)
					allow_test = true;
			}
			return guestd_video_zygote_main(zfd, allow_test);
		}
		if (strcmp(argv[i], "--vaapi-worker") == 0 && i + 1 < argc) {
			int wfd = (int)strtol(argv[++i], NULL, 10);
			bool wsw = false;
			const char *wlib = NULL;
			for (int j = 1; j < argc; j++) {
				if (strcmp(argv[j], "--vaapi-worker-sw") == 0)
					wsw = true;
				else if (strcmp(argv[j], "--vaapi-worker-lib") == 0 && j + 1 < argc)
					wlib = argv[++j];
			}
			return venus_vaapi_worker_main(wfd, wsw, wlib);
		}
	}

	/* Preserve optional PID-1 power-freeze socketpair fd across FD hardening. */
	int inherited_power_fd = -1;
	const char *power_fd_env = getenv("VENUS_POWER_FD");
	if (power_fd_env != NULL && power_fd_env[0] >= '0' && power_fd_env[0] <= '9') {
		char *end = NULL;
		long parsed = strtol(power_fd_env, &end, 10);
		if (end != power_fd_env && *end == '\0' && parsed >= 3 && parsed <= 1024) {
			if (fcntl((int)parsed, F_GETFD) >= 0)
				inherited_power_fd = (int)parsed;
		}
	}

	/* SEC-59: Close any stray inherited non-stdio file descriptors on startup. */
	guestd_harden_fds(true, inherited_power_fd);

	struct guestd_state g;
	const char *pci_bdf = NULL;
	const char *loopback_sock = NULL;
	uint64_t shm_size = 16ULL * 1024ULL * 1024ULL;

	memset(&g, 0, sizeof(g));
	g.bar0_fd = -1;
	g.bar2_fd = -1;
	g.bar4_fd = -1;
	g.power_fd = inherited_power_fd;
	g.uio_fd = -1;
	g.shm_fd = -1;
	g.listen_fd = -1;
	g.kms_wake_pipe[0] = -1;
	g.kms_wake_pipe[1] = -1;
	g.rr_next_ch = 1U;
	pthread_mutex_init(&g.bar0_lock, NULL);
	pthread_mutex_init(&g.vk_lock, NULL);
	for (uint32_t i = 0; i < GUESTD_MAX_BLOBS; i++)
		pthread_mutex_init(&g.blob_sync_locks[i], NULL);
	g.exact_sync_listen_fd = -1;
	for (uint32_t i = 0; i < VENUS_MAX_CHANNELS; i++) {
		g.channels[i].channel_id = i;
		g.channels[i].shm_fd = -1;
		g.channels[i].client_fd = -1;
		pthread_mutex_init(&g.channels[i].g2h_lock, NULL);
	}
	for (uint32_t i = 0; i < GUESTD_MAX_LOOPBACK_CONNS; i++)
		g.lb_conns[i].fd = -1;
	for (uint32_t i = 0; i < GUESTD_MAX_CONTEXTS; i++)
		g.contexts[i].virgl_poll_fd = -1;
	for (uint32_t i = 0; i < GUESTD_MAX_BLOBS; i++)
		g.blobs[i].export_fd = -1;
	g.prefer_lavapipe = true;

	static const struct option long_opts[] = {
		{ "pci", required_argument, NULL, 'p' },
		{ "loopback", required_argument, NULL, 'l' },
		{ "shm-mb", required_argument, NULL, 's' },
		{ "hardware-vk", no_argument, NULL, 'H' },
		{ "gpu", required_argument, NULL, 'g' },
		{ "test-kms-delay-ms", required_argument, NULL, 'D' },
		{ "test-hybrid-dgpu", no_argument, NULL, 'Y' },
		{ "allow-legacy-vk", no_argument, NULL, 'L' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "p:l:s:Hg:D:YLvh", long_opts, NULL)) != -1) {
		switch (opt) {
			case 'p':
				pci_bdf = optarg;
				break;
			case 'l':
				loopback_sock = optarg;
				g.loopback = true;
				break;
			case 's': {
				unsigned long mb = strtoul(optarg, NULL, 10);
				if (mb < 4 || mb > 512) {
					fprintf(stderr, "venus_guestd: --shm-mb must be 4..512\n");
					return 1;
				}
				shm_size = (uint64_t)mb * 1024ULL * 1024ULL;
				break;
			}
			case 'H':
				g.prefer_lavapipe = false;
				break;
			case 'g':
				g.gpu_selector = optarg;
				g.prefer_lavapipe = (strcmp(optarg, "cpu") == 0);
				break;
			case 'D': {
				unsigned long ms = strtoul(optarg, NULL, 10);
				if (ms > 200)
					ms = 200;
				g.test_kms_delay_ms = (uint32_t)ms;
				break;
			}
			case 'Y':
				g.test_hybrid_dgpu = true;
				break;
			case 'L':
				g.allow_legacy_vk = true;
				break;
			case 'v':
				g.verbose = true;
				break;
			case 'h':
			default:
				fprintf(stderr,
					"Usage: %s [--pci <bdf> | --loopback <socket>] [--shm-mb <N>] "
					"[--hardware-vk] [--gpu auto|discrete|integrated|cpu|<name>]\n",
					argv[0]);
				return (opt == 'h') ? 0 : 1;
		}
	}

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
	venus_crash_install_handlers();
#endif
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	/* Probe KMS before Vulkan so DRM is ready before GPU allocations */
	venus_crash_set_stage("kms:init");
	guestd_kms_init(&g);
	(void)guestd_init_vulkan(&g);
	venus_crash_set_stage("hybrid:init");
	guestd_init_hybrid_state(&g);
	/* SEC-59: Mark DRM/Mesa FDs CLOEXEC before forking the VA-API worker. */
	guestd_harden_fds(false, -1);
	venus_crash_set_stage("video:init");
	(void)guestd_video_init(&g);
	venus_crash_set_stage("audio:probe");
	guestd_audio_probe(&g);
	venus_crash_set_stage("virgl:init");
	(void)guestd_init_virgl(&g);
	/* SEC-59: Harden third-party driver/library FDs (Mesa, virglrenderer)
	 * BEFORE open_pci_transport/open_loopback_transport publishes
	 * VENUS_STATUS_GUEST_READY so no race window exposes non-CLOEXEC FDs. */
	guestd_harden_fds(false, -1);

	venus_crash_set_stage("transport:open");
	int rc;
	if (g.loopback)
		rc = open_loopback_transport(&g, loopback_sock, shm_size);
	else
		rc = open_pci_transport(&g, pci_bdf);

	if (rc < 0) {
		fprintf(stderr, "venus_guestd: transport init failed: %s\n",
			strerror(-rc));
		return 1;
	}

	venus_crash_set_stage("kms:worker_start");
	guestd_kms_worker_start(&g);
	/* SEC-59: Ensure third-party driver/library FDs (Mesa, virglrenderer)
	 * also carry FD_CLOEXEC before entering the steady-state event loop. */
	guestd_harden_fds(false, -1);
	/* SEC-24/SEC-09: Install post-init seccomp-bpf filter on venus_guestd
	 * after transport, DRM, Vulkan, virglrenderer, and VA-API worker setup. */
	if (!guestd_install_seccomp_filter()) {
		fprintf(stderr, "venus_guestd: %s: seccomp-bpf filter unavailable (%s)\n",
			g.loopback ? "warning" : "fatal", strerror(errno));
		if (!g.loopback)
			return 1;
	}
	venus_crash_set_stage("event_loop");
	run_event_loop(&g);
	venus_crash_set_stage("shutdown");

	guestd_stop_exact_sync_server(&g);
	guestd_kms_worker_stop(&g);
	free(g.cs_bounce);
	g.cs_bounce = NULL;
	g.cs_bounce_cap = 0;
	guestd_audio_shutdown(&g);
	guestd_video_shutdown(&g);
	guestd_kms_destroy(&g);
	for (uint32_t ch = 0; ch < VENUS_MAX_CHANNELS; ch++) {
		guestd_teardown_channel(&g, ch);
		pthread_mutex_destroy(&g.channels[ch].g2h_lock);
	}
	for (uint32_t i = 0; i < GUESTD_MAX_BLOBS; i++)
		pthread_mutex_destroy(&g.blob_sync_locks[i]);
	pthread_mutex_destroy(&g.vk_lock);
	pthread_mutex_destroy(&g.bar0_lock);
	g.rvk = NULL;
	if (g.vk_ready) {
		if (g.vk_device != NULL && g.vk.DeviceWaitIdle != NULL)
			(void)g.vk.DeviceWaitIdle(g.vk_device);
		for (uint32_t i = 0; i < 2; i++) {
			if (g.vk_slot_sync_fd[i] >= 0) {
				close(g.vk_slot_sync_fd[i]);
				g.vk_slot_sync_fd[i] = -1;
			}
			if (g.vk_reusable_fence[i] != NULL)
				g.vk.DestroyFence(g.vk_device, g.vk_reusable_fence[i], NULL);
		}
		if (g.vk_reusable_cmd[0] != NULL || g.vk_reusable_cmd[1] != NULL)
			g.vk.FreeCommandBuffers(g.vk_device, g.vk_cmd_pool, 2, g.vk_reusable_cmd);
		if (g.vk_cmd_pool != NULL)
			g.vk.DestroyCommandPool(g.vk_device, g.vk_cmd_pool, NULL);
		if (g.vk_device != NULL)
			g.vk.DestroyDevice(g.vk_device, NULL);
		if (g.vk_instance != NULL)
			g.vk.DestroyInstance(g.vk_instance, NULL);
		if (g.vk.lib != NULL)
			dlclose(g.vk.lib);
	}
	if (g.virgl.active && g.virgl.cleanup != NULL) {
		g.virgl.cleanup(&g);
		g.virgl.active = false;
	}
	if (g.virgl.lib != NULL)
		dlclose(g.virgl.lib);
	if (g.socket_path[0] != '\0')
		unlink(g.socket_path);
	for (uint32_t i = 0; i < GUESTD_MAX_LOOPBACK_CONNS; i++) {
		if (g.lb_conns[i].fd >= 0)
			close(g.lb_conns[i].fd);
	}
	if (g.listen_fd >= 0)
		close(g.listen_fd);
	if (g.ch0_base != NULL)
		munmap(g.ch0_base, (size_t)g.ch0_size);
	if (g.bar0 != NULL)
		munmap((void *)g.bar0, VENUS_BAR0_SIZE);
	if (g.shm_fd >= 0)
		close(g.shm_fd);
	if (g.bar0_fd >= 0)
		close(g.bar0_fd);
	if (g.bar2_fd >= 0)
		close(g.bar2_fd);
	if (g.bar4_fd >= 0)
		close(g.bar4_fd);
	if (g.power_fd >= 0)
		close(g.power_fd);
	return 0;
}
