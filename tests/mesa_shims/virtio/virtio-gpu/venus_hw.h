/* SPDX-License-Identifier: MIT */
#ifndef _VENUS_HW_SHIM_H_
#define _VENUS_HW_SHIM_H_
#include <stdint.h>
struct virgl_renderer_capset_venus {
	uint32_t wire_format_version;
	uint32_t vk_xml_version;
	uint32_t vk_ext_command_serialization_spec_version;
	uint32_t vk_mesa_venus_protocol_spec_version;
	uint32_t supports_blob_id_0;
	uint32_t vk_extension_mask1[32];
};
#endif
