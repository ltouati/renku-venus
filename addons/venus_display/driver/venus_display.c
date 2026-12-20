/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Minimal Haiku graphics kernel driver for Reverse Venus (public driver API
 * only). Publishes /dev/graphics/venus_display, returns
 * "venus_display.accelerant", and owns the cloneable shared info area.
 */

#include <Drivers.h>
#include <KernelExport.h>
#include <OS.h>
#include <SupportDefs.h>
#include <driver_settings.h>
#include <graphic_driver.h>

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "venus_display_info.h"


int32 api_version = B_CUR_DRIVER_API_VERSION;

static const char* sDeviceNames[] = {
	VENUS_DISPLAY_DEVICE_PATH,
	NULL
};

struct venus_display_device {
	sem_id								lock;
	int32								open_count;
	area_id								shared_area;
	struct venus_display_shared_info*	shared_info;
};

static struct venus_display_device sDevice;


static status_t
lock_device(void)
{
	status_t err;
	do {
		err = acquire_sem(sDevice.lock);
	} while (err == B_INTERRUPTED);
	return err;
}


static void
unlock_device(void)
{
	release_sem(sDevice.lock);
}


static status_t
venus_display_open(const char* name, uint32 flags, void** _cookie)
{
	(void)flags;
	if (name == NULL || strcmp(name, VENUS_DISPLAY_DEVICE_PATH) != 0)
		return B_BAD_VALUE;

	status_t err = lock_device();
	if (err != B_OK)
		return err;

	if (sDevice.open_count >= INT32_MAX) {
		unlock_device();
		return B_BUSY;
	}

	if (sDevice.open_count == 0) {
		size_t size = (sizeof(struct venus_display_shared_info)
			+ B_PAGE_SIZE - 1) & ~(size_t)(B_PAGE_SIZE - 1);
		sDevice.shared_area = create_area("venus_display shared info",
			(void**)&sDevice.shared_info, B_ANY_KERNEL_ADDRESS, size,
			B_FULL_LOCK,
			B_KERNEL_READ_AREA | B_KERNEL_WRITE_AREA | B_CLONEABLE_AREA);
		if (sDevice.shared_area < 0) {
			err = sDevice.shared_area;
			sDevice.shared_area = -1;
			sDevice.shared_info = NULL;
			unlock_device();
			return err;
		}
		memset(sDevice.shared_info, 0,
			sizeof(struct venus_display_shared_info));
		sDevice.shared_info->dpms_mode = B_DPMS_ON;
		sDevice.shared_info->brightness = 1.0f;
	}

	sDevice.open_count++;
	*_cookie = &sDevice;

	unlock_device();
	return B_OK;
}


static status_t
venus_display_close(void* cookie)
{
	(void)cookie;
	return B_OK;
}


static status_t
venus_display_free(void* cookie)
{
	(void)cookie;
	if (lock_device() != B_OK)
		return B_OK;

	if (sDevice.open_count > 0) {
		sDevice.open_count--;
		if (sDevice.open_count == 0 && sDevice.shared_area >= 0) {
			delete_area(sDevice.shared_area);
			sDevice.shared_area = -1;
			sDevice.shared_info = NULL;
		}
	}

	unlock_device();
	return B_OK;
}


static status_t
venus_display_ioctl(void* cookie, uint32 op, void* buffer, size_t length)
{
	(void)cookie;

	if (buffer == NULL)
		return B_BAD_ADDRESS;

	switch (op) {
		case B_GET_ACCELERANT_SIGNATURE:
		{
			if (length != 0 && length < sizeof(VENUS_DISPLAY_ACCELERANT_NAME))
				return B_BUFFER_OVERFLOW;
			size_t maxLen = (length > 0 && length < B_FILE_NAME_LENGTH)
				? length : B_FILE_NAME_LENGTH;
			if (user_strlcpy((char*)buffer, VENUS_DISPLAY_ACCELERANT_NAME,
					maxLen) < B_OK) {
				return B_BAD_ADDRESS;
			}
			return B_OK;
		}

		case VENUS_DISPLAY_GET_PRIVATE_DATA:
		{
			if (length != 0 && length < sizeof(area_id))
				return B_BAD_VALUE;
			if (lock_device() != B_OK)
				return B_ERROR;
			area_id area = sDevice.shared_area;
			unlock_device();
			if (area < 0)
				return B_NO_INIT;
			return user_memcpy(buffer, &area, sizeof(area_id));
		}

		case VENUS_DISPLAY_GET_DEVICE_NAME:
		{
			if (length != 0 && length < sizeof(VENUS_DISPLAY_DEVICE_PATH))
				return B_BUFFER_OVERFLOW;
			size_t maxLen = (length > 0 && length < B_PATH_NAME_LENGTH)
				? length : B_PATH_NAME_LENGTH;
			if (user_strlcpy((char*)buffer, VENUS_DISPLAY_DEVICE_PATH,
					maxLen) < B_OK) {
				return B_BAD_ADDRESS;
			}
			return B_OK;
		}

		default:
			return B_DEV_INVALID_IOCTL;
	}
}


static status_t
venus_display_read(void* cookie, off_t pos, void* buffer, size_t* _length)
{
	(void)cookie;
	(void)pos;
	(void)buffer;
	if (_length != NULL)
		*_length = 0;
	return B_NOT_ALLOWED;
}


static status_t
venus_display_write(void* cookie, off_t pos, const void* buffer,
	size_t* _length)
{
	(void)cookie;
	(void)pos;
	(void)buffer;
	if (_length != NULL)
		*_length = 0;
	return B_NOT_ALLOWED;
}


static device_hooks sDeviceHooks = {
	venus_display_open,
	venus_display_close,
	venus_display_free,
	venus_display_ioctl,
	venus_display_read,
	venus_display_write,
	NULL,
	NULL,
	NULL,
	NULL
};


status_t
init_hardware(void)
{
	void* settings = load_driver_settings(B_SAFEMODE_DRIVER_SETTINGS);
	if (settings != NULL) {
		bool disabled = get_driver_boolean_parameter(settings,
				"safe_mode", false, false)
			|| get_driver_boolean_parameter(settings,
				"fail_safe_video_mode", false, false)
			|| get_driver_boolean_parameter(settings,
				"disable_gpu_microvm", false, false);
		unload_driver_settings(settings);
		if (disabled)
			return B_ERROR;
	}

	void* venusSettings = load_driver_settings("venus");
	if (venusSettings != NULL) {
		bool disabled = get_driver_parameter(venusSettings,
				"disable_gpu_microvm", NULL, "true") != NULL
			&& get_driver_boolean_parameter(venusSettings,
				"disable_gpu_microvm", true, true);
		unload_driver_settings(venusSettings);
		if (disabled)
			return B_ERROR;
	}
	return B_OK;
}


status_t
init_driver(void)
{
	memset(&sDevice, 0, sizeof(sDevice));
	sDevice.shared_area = -1;
	sDevice.lock = create_sem(1, "venus_display lock");
	if (sDevice.lock < 0)
		return sDevice.lock;
	return B_OK;
}


void
uninit_driver(void)
{
	if (sDevice.shared_area >= 0) {
		delete_area(sDevice.shared_area);
		sDevice.shared_area = -1;
		sDevice.shared_info = NULL;
	}
	if (sDevice.lock >= 0) {
		delete_sem(sDevice.lock);
		sDevice.lock = -1;
	}
}


const char**
publish_devices(void)
{
	return sDeviceNames;
}


device_hooks*
find_device(const char* name)
{
	if (name != NULL && strcmp(name, VENUS_DISPLAY_DEVICE_PATH) == 0)
		return &sDeviceHooks;
	return NULL;
}
