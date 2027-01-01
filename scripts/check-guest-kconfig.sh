#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Single source of truth for RenkuOS Reverse Venus Linux guest kernel config
# assertions. Runs on both raw vendor fragments (guest/linux_microvm_*.config)
# and merged .config files after `make olddefconfig`.
#
# Usage: check-guest-kconfig.sh <intel|amd|nvidia|virtio> <config-file>

set -eu

if [ $# -ne 2 ]; then
	echo "Usage: $0 <intel|amd|nvidia|virtio> <config-file>" >&2
	exit 2
fi

VENDOR="$1"
CFG="$2"

if [ ! -f "$CFG" ]; then
	echo "FAIL: kernel config not found: $CFG" >&2
	exit 1
fi

FAIL=0

require_eq() {
	sym="$1"
	if ! grep -qxF "$sym" "$CFG"; then
		echo "FAIL [$VENDOR]: missing required config line: $sym ($CFG)" >&2
		FAIL=1
	fi
}

require_disabled() {
	sym="$1"
	if ! grep -Eq "^(${sym}=n|# ${sym} is not set)\$" "$CFG"; then
		echo "FAIL [$VENDOR]: expected ${sym} disabled ($CFG)" >&2
		FAIL=1
	fi
}

# Common hardening, hypervisor timing, and minimalism invariants
require_eq 'CONFIG_SECCOMP_FILTER=y'
require_eq 'CONFIG_STRICT_KERNEL_RWX=y'
require_eq 'CONFIG_MODULES=y'
require_eq 'CONFIG_HYPERVISOR_GUEST=y'
require_disabled 'CONFIG_SMP'
require_disabled 'CONFIG_BLOCK'

case "$VENDOR" in
	intel)
		require_eq 'CONFIG_SUSPEND=y'
		require_eq 'CONFIG_DRM_I915=y'
		require_eq 'CONFIG_DRM_XE=m'
		require_eq 'CONFIG_DRM_XE_DISPLAY=y'
		require_eq 'CONFIG_CMDLINE_BOOL=y'
		require_eq 'CONFIG_CMDLINE="i915.modeset=1 i915.enable_fbc=1 snd_hda_intel.single_cmd=1 snd_hda_intel.snoop=0 snd_hda_intel.power_save=1 snd_hda_intel.power_save_controller=Y"'
		require_eq 'CONFIG_SND_HDA_POWER_SAVE_DEFAULT=1'
		require_eq 'CONFIG_FW_LOADER_COMPRESS=y'
		require_eq 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y'
		;;
	amd)
		require_eq 'CONFIG_DRM_AMDGPU=y'
		require_eq 'CONFIG_DRM_AMD_DC=y'
		require_eq 'CONFIG_CMDLINE_BOOL=y'
		require_eq 'CONFIG_CMDLINE="amdgpu.modeset=1"'
		require_eq 'CONFIG_FW_LOADER_COMPRESS=y'
		require_eq 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y'
		;;
	nvidia)
		require_eq 'CONFIG_DRM_NOUVEAU=y'
		require_eq 'CONFIG_CMDLINE_BOOL=y'
		require_eq 'CONFIG_CMDLINE="nouveau.config=NvGspRm=1 nouveau.atomic=1"'
		require_eq 'CONFIG_FW_LOADER_COMPRESS=y'
		require_eq 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y'
		;;
	virtio)
		require_eq 'CONFIG_DRM_VIRTIO_GPU=y'
		require_eq 'CONFIG_DRM_VIRTIO_GPU_KMS=y'
		;;
	*)
		echo "FAIL: unknown vendor '$VENDOR' (expected intel|amd|nvidia|virtio)" >&2
		exit 2
		;;
esac

exit "$FAIL"
