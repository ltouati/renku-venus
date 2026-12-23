/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * TDD test for VK_EXT_custom_border_color fallback shim in guest/venus_sync_hook.c
 * (for Intel Haswell hasvk / Mesa Zink compatibility).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (*PFN_vkVoidFunction)(void);

#define VK_SUCCESS 0
#define VK_INCOMPLETE 5
#define VK_TRUE 1U
#define VK_FALSE 0U
#define VK_MAX_EXTENSION_NAME_SIZE 256U

#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3U
#define VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO 31U
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2 1000059000U
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2 1000059001U
#define VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT 1000287000U
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_PROPERTIES_EXT 1000287001U
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT 1000287002U

#define VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK 0U
#define VK_BORDER_COLOR_INT_TRANSPARENT_BLACK 1U
#define VK_BORDER_COLOR_FLOAT_OPAQUE_BLACK 2U
#define VK_BORDER_COLOR_INT_OPAQUE_BLACK 3U
#define VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE 4U
#define VK_BORDER_COLOR_INT_OPAQUE_WHITE 5U
#define VK_BORDER_COLOR_FLOAT_CUSTOM_EXT 1000287003U
#define VK_BORDER_COLOR_INT_CUSTOM_EXT 1000287004U

struct mock_vk_base_in {
	uint32_t sType;
	uint32_t _pad;
	const void *pNext;
};

struct mock_vk_ext_props {
	char extensionName[VK_MAX_EXTENSION_NAME_SIZE];
	uint32_t specVersion;
};

struct mock_vk_cbc_features {
	uint32_t sType;
	uint32_t _pad;
	void *pNext;
	uint32_t customBorderColors;
	uint32_t customBorderColorWithoutFormat;
};

struct mock_vk_cbc_props {
	uint32_t sType;
	uint32_t _pad;
	void *pNext;
	uint32_t maxCustomBorderColorSamplers;
	uint32_t _pad2;
};

struct mock_vk_features2 {
	uint32_t sType;
	uint32_t _pad;
	void *pNext;
	uint32_t features[55];
};

struct mock_vk_props2 {
	uint32_t sType;
	uint32_t _pad;
	void *pNext;
	uint8_t props[824];
};

struct mock_vk_device_create_info {
	uint32_t sType;
	uint32_t _pad;
	const void *pNext;
	uint32_t flags;
	uint32_t queueCreateInfoCount;
	const void *pQueueCreateInfos;
	uint32_t enabledLayerCount;
	uint32_t _pad2;
	const char *const *ppEnabledLayerNames;
	uint32_t enabledExtensionCount;
	uint32_t _pad3;
	const char *const *ppEnabledExtensionNames;
	const void *pEnabledFeatures;
};

struct mock_vk_sampler_cbc_info {
	uint32_t sType;
	uint32_t _pad;
	const void *pNext;
	union {
		float float32[4];
		int32_t int32[4];
		uint32_t uint32[4];
	} customBorderColor;
	uint32_t format;
	uint32_t _pad2;
};

struct mock_vk_sampler_create_info {
	uint32_t sType;
	uint32_t _pad;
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

/* Mock ICD state (shared between libmock_vk and test runner) */
#ifdef MOCK_ICD_ONLY
int g_mock_native_cbc = 0;
int g_mock_create_dev_saw_cbc_ext = 0;
int g_mock_create_dev_saw_cbc_feat = 0;
uint32_t g_mock_create_dev_ext_count = 0;
uint32_t g_mock_last_sampler_border = 0xFFFFFFFFU;
int g_mock_sampler_saw_cbc_pnext = 0;

static int32_t
mock_vkEnumerateDeviceExtensionProperties(void *phys, const char *pLayerName,
	uint32_t *pPropertyCount, struct mock_vk_ext_props *pProperties)
{
	(void)phys;
	if (pLayerName != NULL) {
		*pPropertyCount = 0;
		return VK_SUCCESS;
	}
	uint32_t avail = g_mock_native_cbc ? 2U : 1U;
	if (pProperties == NULL) {
		*pPropertyCount = avail;
		return VK_SUCCESS;
	}
	uint32_t n = (*pPropertyCount < avail) ? *pPropertyCount : avail;
	if (n >= 1U) {
		memset(&pProperties[0], 0, sizeof(pProperties[0]));
		snprintf(pProperties[0].extensionName, sizeof(pProperties[0].extensionName),
			"VK_KHR_swapchain");
		pProperties[0].specVersion = 70U;
	}
	if (n >= 2U && g_mock_native_cbc) {
		memset(&pProperties[1], 0, sizeof(pProperties[1]));
		snprintf(pProperties[1].extensionName, sizeof(pProperties[1].extensionName),
			"VK_EXT_custom_border_color");
		pProperties[1].specVersion = 12U;
	}
	*pPropertyCount = n;
	return (n < avail) ? VK_INCOMPLETE : VK_SUCCESS;
}

static void
mock_vkGetPhysicalDeviceFeatures2(void *phys, struct mock_vk_features2 *pFeatures)
{
	(void)phys;
	for (struct mock_vk_base_in *n = (struct mock_vk_base_in *)pFeatures->pNext;
	     n != NULL; n = (struct mock_vk_base_in *)n->pNext) {
		if (n->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT) {
			struct mock_vk_cbc_features *f = (struct mock_vk_cbc_features *)n;
			f->customBorderColors = g_mock_native_cbc ? VK_TRUE : VK_FALSE;
			f->customBorderColorWithoutFormat = g_mock_native_cbc ? VK_TRUE : VK_FALSE;
		}
	}
}

static void
mock_vkGetPhysicalDeviceProperties2(void *phys, struct mock_vk_props2 *pProps)
{
	(void)phys;
	for (struct mock_vk_base_in *n = (struct mock_vk_base_in *)pProps->pNext;
	     n != NULL; n = (struct mock_vk_base_in *)n->pNext) {
		if (n->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_PROPERTIES_EXT) {
			struct mock_vk_cbc_props *p = (struct mock_vk_cbc_props *)n;
			p->maxCustomBorderColorSamplers = g_mock_native_cbc ? 1024U : 0U;
		}
	}
}

static int32_t
mock_vkCreateDevice(void *phys, const struct mock_vk_device_create_info *ci,
	const void *alloc, void **pDevice)
{
	(void)phys;
	(void)alloc;
	g_mock_create_dev_saw_cbc_ext = 0;
	g_mock_create_dev_saw_cbc_feat = 0;
	g_mock_create_dev_ext_count = ci->enabledExtensionCount;
	for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
		if (strcmp(ci->ppEnabledExtensionNames[i], "VK_EXT_custom_border_color") == 0)
			g_mock_create_dev_saw_cbc_ext = 1;
	}
	for (const struct mock_vk_base_in *n = (const struct mock_vk_base_in *)ci->pNext;
	     n != NULL; n = (const struct mock_vk_base_in *)n->pNext) {
		if (n->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT)
			g_mock_create_dev_saw_cbc_feat = 1;
	}
	*pDevice = (void *)(uintptr_t)(g_mock_native_cbc ? 0x2000ULL : 0x1000ULL);
	return VK_SUCCESS;
}

static int32_t
mock_vkCreateSampler(void *dev, const struct mock_vk_sampler_create_info *ci,
	const void *alloc, uint64_t *pSampler)
{
	(void)dev;
	(void)alloc;
	g_mock_last_sampler_border = ci->borderColor;
	g_mock_sampler_saw_cbc_pnext = 0;
	for (const struct mock_vk_base_in *n = (const struct mock_vk_base_in *)ci->pNext;
	     n != NULL; n = (const struct mock_vk_base_in *)n->pNext) {
		if (n->sType == VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT)
			g_mock_sampler_saw_cbc_pnext = 1;
	}
	*pSampler = 0x5555ULL;
	return VK_SUCCESS;
}

static PFN_vkVoidFunction
mock_vkGetDeviceProcAddr(void *dev, const char *name)
{
	(void)dev;
	if (strcmp(name, "vkCreateSampler") == 0)
		return (PFN_vkVoidFunction)mock_vkCreateSampler;
	return NULL;
}

/* Exported mock vkGetInstanceProcAddr resolved via RTLD_NEXT by libvenus_sync_hook.so */
PFN_vkVoidFunction
vkGetInstanceProcAddr(void *inst, const char *name)
{
	(void)inst;
	if (strcmp(name, "vkGetDeviceProcAddr") == 0)
		return (PFN_vkVoidFunction)mock_vkGetDeviceProcAddr;
	if (strcmp(name, "vkEnumerateDeviceExtensionProperties") == 0)
		return (PFN_vkVoidFunction)mock_vkEnumerateDeviceExtensionProperties;
	if (strcmp(name, "vkGetPhysicalDeviceFeatures2") == 0)
		return (PFN_vkVoidFunction)mock_vkGetPhysicalDeviceFeatures2;
	if (strcmp(name, "vkGetPhysicalDeviceProperties2") == 0)
		return (PFN_vkVoidFunction)mock_vkGetPhysicalDeviceProperties2;
	if (strcmp(name, "vkCreateDevice") == 0)
		return (PFN_vkVoidFunction)mock_vkCreateDevice;
	if (strcmp(name, "vkCreateSampler") == 0)
		return (PFN_vkVoidFunction)mock_vkCreateSampler;
	return NULL;
}
#else
extern int g_mock_native_cbc;
extern int g_mock_create_dev_saw_cbc_ext;
extern int g_mock_create_dev_saw_cbc_feat;
extern uint32_t g_mock_create_dev_ext_count;
extern uint32_t g_mock_last_sampler_border;
extern int g_mock_sampler_saw_cbc_pnext;
extern PFN_vkVoidFunction vkGetInstanceProcAddr(void *inst, const char *name);

static int g_failures = 0;
#define CHECK(cond, msg, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

int
main(void)
{
	typedef PFN_vkVoidFunction (*PFN_gipa)(void *, const char *);
	typedef PFN_vkVoidFunction (*PFN_gdpa)(void *, const char *);
	PFN_gipa gipa = (PFN_gipa)dlsym(RTLD_DEFAULT, "vkGetInstanceProcAddr");
	CHECK(gipa != NULL, "dlsym(vkGetInstanceProcAddr)");
	if (gipa == NULL)
		return 1;

	typedef int32_t (*PFN_enum_ext)(void *, const char *, uint32_t *, struct mock_vk_ext_props *);
	typedef void (*PFN_feat2)(void *, struct mock_vk_features2 *);
	typedef void (*PFN_prop2)(void *, struct mock_vk_props2 *);
	typedef int32_t (*PFN_create_dev)(void *,
		const struct mock_vk_device_create_info *, const void *, void **);
	typedef int32_t (*PFN_create_sampler)(void *,
		const struct mock_vk_sampler_create_info *, const void *, uint64_t *);

	PFN_enum_ext pfn_enum = (PFN_enum_ext)gipa(NULL, "vkEnumerateDeviceExtensionProperties");
	PFN_feat2 pfn_feat2 = (PFN_feat2)gipa(NULL, "vkGetPhysicalDeviceFeatures2");
	PFN_prop2 pfn_prop2 = (PFN_prop2)gipa(NULL, "vkGetPhysicalDeviceProperties2");
	PFN_create_dev pfn_create_dev = (PFN_create_dev)gipa(NULL, "vkCreateDevice");
	PFN_gdpa pfn_gdpa = (PFN_gdpa)gipa(NULL, "vkGetDeviceProcAddr");

	/* --- Mode 1: Haswell hasvk (no native VK_EXT_custom_border_color) --- */
	g_mock_native_cbc = 0;
	void *phys_hsw = (void *)(uintptr_t)0xAAA0ULL;

	uint32_t count = 0;
	CHECK(pfn_enum(phys_hsw, NULL, &count, NULL) == VK_SUCCESS, "enum count");
	CHECK(count == 2U, "Haswell shim must advertise 2 extensions (got %u)", count);

	struct mock_vk_ext_props props[4];
	memset(props, 0, sizeof(props));
	uint32_t got = 4U;
	CHECK(pfn_enum(phys_hsw, NULL, &got, props) == VK_SUCCESS && got == 2U,
		"enum list expected 2, got %u", got);
	int found_cbc = 0;
	for (uint32_t i = 0; i < got; i++) {
		if (strcmp(props[i].extensionName, "VK_EXT_custom_border_color") == 0)
			found_cbc = 1;
	}
	CHECK(found_cbc == 1, "VK_EXT_custom_border_color not advertised for Haswell");

	struct mock_vk_cbc_features cbc_f = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT,
	};
	struct mock_vk_features2 f2 = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
		.pNext = &cbc_f,
	};
	pfn_feat2(phys_hsw, &f2);
	CHECK(cbc_f.customBorderColors == VK_TRUE &&
	      cbc_f.customBorderColorWithoutFormat == VK_TRUE,
		"features2 must set customBorderColors & WithoutFormat to VK_TRUE");

	struct mock_vk_cbc_props cbc_p = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_PROPERTIES_EXT,
	};
	struct mock_vk_props2 p2 = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
		.pNext = &cbc_p,
	};
	pfn_prop2(phys_hsw, &p2);
	CHECK(cbc_p.maxCustomBorderColorSamplers >= 4096U,
		"props2 maxCustomBorderColorSamplers expected >= 4096, got %u",
		cbc_p.maxCustomBorderColorSamplers);

	const char *exts[2] = { "VK_KHR_swapchain", "VK_EXT_custom_border_color" };
	struct mock_vk_device_create_info dci = {
		.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
		.pNext = &cbc_f,
		.enabledExtensionCount = 2,
		.ppEnabledExtensionNames = exts,
	};
	void *dev_hsw = NULL;
	CHECK(pfn_create_dev(phys_hsw, &dci, NULL, &dev_hsw) == VK_SUCCESS, "vkCreateDevice");
	CHECK(g_mock_create_dev_saw_cbc_ext == 0,
		"vkCreateDevice must strip VK_EXT_custom_border_color for Haswell");
	CHECK(g_mock_create_dev_saw_cbc_feat == 0,
		"vkCreateDevice must strip CustomBorderColorFeaturesEXT from pNext for Haswell");
	CHECK(g_mock_create_dev_ext_count == 1U,
		"vkCreateDevice must preserve other extensions (got %u)", g_mock_create_dev_ext_count);

	PFN_create_sampler pfn_sampler = (PFN_create_sampler)pfn_gdpa(dev_hsw, "vkCreateSampler");
	CHECK(pfn_sampler != NULL, "vkCreateSampler");

	/* White custom float border color -> VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE */
	struct mock_vk_sampler_cbc_info scbc = {
		.sType = VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT,
		.customBorderColor.float32 = { 1.0f, 1.0f, 1.0f, 1.0f },
	};
	struct mock_vk_sampler_create_info sci = {
		.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
		.pNext = &scbc,
		.borderColor = VK_BORDER_COLOR_FLOAT_CUSTOM_EXT,
	};
	uint64_t sampler = 0;
	CHECK(pfn_sampler(dev_hsw, &sci, NULL, &sampler) == VK_SUCCESS, "vkCreateSampler(white)");
	CHECK(g_mock_last_sampler_border == VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE,
		"expected FLOAT_OPAQUE_WHITE (%u), got %u",
		VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE, g_mock_last_sampler_border);
	CHECK(g_mock_sampler_saw_cbc_pnext == 0,
		"vkCreateSampler must strip SamplerCustomBorderColorCreateInfoEXT from pNext");

	/* Transparent black custom float border color */
	scbc.customBorderColor.float32[3] = 0.0f;
	CHECK(pfn_sampler(dev_hsw, &sci, NULL, &sampler) == VK_SUCCESS, "vkCreateSampler(trans)");
	CHECK(g_mock_last_sampler_border == VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK,
		"expected FLOAT_TRANSPARENT_BLACK (%u), got %u",
		VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK, g_mock_last_sampler_border);

	/* --- Mode 2: Native ICD (already advertises VK_EXT_custom_border_color) --- */
	g_mock_native_cbc = 1;
	void *phys_native = (void *)(uintptr_t)0xBBB0ULL;
	count = 0;
	CHECK(pfn_enum(phys_native, NULL, &count, NULL) == VK_SUCCESS && count == 2U,
		"native ICD must not duplicate extension (count=%u)", count);
	void *dev_native = NULL;
	CHECK(pfn_create_dev(phys_native, &dci, NULL, &dev_native) == VK_SUCCESS, "native create_dev");
	CHECK(g_mock_create_dev_saw_cbc_ext == 1 && g_mock_create_dev_saw_cbc_feat == 1,
		"native ICD must receive VK_EXT_custom_border_color unmodified");
	CHECK(pfn_sampler(dev_native, &sci, NULL, &sampler) == VK_SUCCESS, "native sampler");
	CHECK(g_mock_last_sampler_border == VK_BORDER_COLOR_FLOAT_CUSTOM_EXT &&
	      g_mock_sampler_saw_cbc_pnext == 1,
		"native ICD must receive FLOAT_CUSTOM_EXT unmodified");

	if (g_failures == 0) {
		printf("PASS: VK_EXT_custom_border_color shim tests passed\n");
		return 0;
	}
	fprintf(stderr, "FAILED: %d assertion(s) failed\n", g_failures);
	return 1;
}
#endif
