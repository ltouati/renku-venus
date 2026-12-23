#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# TDD verification for out-of-the-box Intel, AMD, and NVIDIA Venus support:
# 1. guest/linux_microvm_{intel,amd,nvidia}.config enable baked-in vendor
#    cmdlines and zstd-compressed firmware loading
# 2. guest/build-guest-initramfs.sh bundles per-vendor redistributable
#    firmware (i915+xe for intel, amdgpu for amd, deduplicated 535.113.01
#    GSP-RM for nvidia) with strict vendor isolation
# 3. packaging/build-haiku-hpkg.sh never ships a hardcoded microvm.conf

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PASS=0
FAIL=0

check() {
	desc="$1"
	shift
	if "$@"; then
		PASS=$((PASS + 1))
	else
		FAIL=$((FAIL + 1))
		echo "FAIL: $desc" >&2
	fi
}

# 1. Kernel config assertions across all hardware vendor profiles
INTEL_CFG="$REPO_ROOT/guest/linux_microvm_intel.config"
check "intel config has CONFIG_CMDLINE_BOOL=y" \
	grep -qx 'CONFIG_CMDLINE_BOOL=y' "$INTEL_CFG"
check "intel config has CONFIG_CMDLINE for i915 + HDA" \
	grep -qx 'CONFIG_CMDLINE="i915.modeset=1 snd_hda_intel.single_cmd=1 snd_hda_intel.snoop=0"' "$INTEL_CFG"
check "intel config has CONFIG_FW_LOADER_COMPRESS=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS=y' "$INTEL_CFG"
check "intel config has CONFIG_FW_LOADER_COMPRESS_ZSTD=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y' "$INTEL_CFG"
check "intel config has CONFIG_HYPERVISOR_GUEST=y" \
	grep -qx 'CONFIG_HYPERVISOR_GUEST=y' "$INTEL_CFG"

AMD_CFG="$REPO_ROOT/guest/linux_microvm_amd.config"
check "amd config has CONFIG_CMDLINE_BOOL=y" \
	grep -qx 'CONFIG_CMDLINE_BOOL=y' "$AMD_CFG"
check "amd config has CONFIG_CMDLINE=\"amdgpu.modeset=1\"" \
	grep -qx 'CONFIG_CMDLINE="amdgpu.modeset=1"' "$AMD_CFG"
check "amd config has CONFIG_FW_LOADER_COMPRESS=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS=y' "$AMD_CFG"
check "amd config has CONFIG_FW_LOADER_COMPRESS_ZSTD=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y' "$AMD_CFG"
check "amd config has CONFIG_HYPERVISOR_GUEST=y" \
	grep -qx 'CONFIG_HYPERVISOR_GUEST=y' "$AMD_CFG"

NV_CFG="$REPO_ROOT/guest/linux_microvm_nvidia.config"
check "nvidia config has CONFIG_CMDLINE_BOOL=y" \
	grep -qx 'CONFIG_CMDLINE_BOOL=y' "$NV_CFG"
check "nvidia config has CONFIG_CMDLINE=\"nouveau.config=NvGspRm=1 nouveau.atomic=1\"" \
	grep -qx 'CONFIG_CMDLINE="nouveau.config=NvGspRm=1 nouveau.atomic=1"' "$NV_CFG"
check "nvidia config has CONFIG_FW_LOADER_COMPRESS=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS=y' "$NV_CFG"
check "nvidia config has CONFIG_FW_LOADER_COMPRESS_ZSTD=y" \
	grep -qx 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y' "$NV_CFG"
check "nvidia config has CONFIG_HYPERVISOR_GUEST=y" \
	grep -qx 'CONFIG_HYPERVISOR_GUEST=y' "$NV_CFG"

# 2. Synthetic firmware tree tests for build-guest-initramfs.sh
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

FW="$TMP/firmware"
mkdir -p "$FW/i915" "$FW/xe" "$FW/amdgpu" \
	"$FW/nvidia/ga102/gsp" "$FW/nvidia/tu102/gsp" \
	"$FW/nvidia/tu116/gsp" "$FW/nvidia/ga100/gsp" "$FW/nvidia/ad102/gsp"

printf 'MTL-GUC' > "$FW/i915/mtl_guc_70.bin.zst"
ln -s mtl_guc_70.bin.zst "$FW/i915/mtl_guc_link.bin.zst"
printf 'LNL-GUC' > "$FW/xe/lnl_guc_70.bin.zst"
printf 'NAVI31-GFX' > "$FW/amdgpu/gc_11_0_0_me.bin.zst"
ln -s gc_11_0_0_me.bin.zst "$FW/amdgpu/gc_11_0_0_link.bin.zst"

for f in booter_load booter_unload bootloader gsp; do
	printf 'GA102-%s' "$f" > "$FW/nvidia/ga102/gsp/${f}-535.113.01.bin.zst"
	printf 'TU102-%s' "$f" > "$FW/nvidia/tu102/gsp/${f}-535.113.01.bin.zst"
done
printf 'DO-NOT-BUNDLE' > "$FW/nvidia/ga102/gsp/gsp-570.144.bin.zst"
for f in booter_load booter_unload; do
	printf 'TU116-%s' "$f" > "$FW/nvidia/tu116/gsp/${f}-535.113.01.bin.zst"
done
ln -s ../../tu102/gsp/bootloader-535.113.01.bin.zst "$FW/nvidia/tu116/gsp/bootloader-535.113.01.bin.zst"
ln -s ../../tu102/gsp/gsp-535.113.01.bin.zst "$FW/nvidia/tu116/gsp/gsp-535.113.01.bin.zst"
for f in booter_load booter_unload bootloader; do
	printf 'GA100-%s' "$f" > "$FW/nvidia/ga100/gsp/${f}-535.113.01.bin.zst"
	printf 'AD102-%s' "$f" > "$FW/nvidia/ad102/gsp/${f}-535.113.01.bin.zst"
done
ln -s ../../tu102/gsp/gsp-535.113.01.bin.zst "$FW/nvidia/ga100/gsp/gsp-535.113.01.bin.zst"
ln -s ../../ga102/gsp/gsp-535.113.01.bin.zst "$FW/nvidia/ad102/gsp/gsp-535.113.01.bin.zst"

# 2a. Intel initramfs
INTEL_CPIO="$TMP/intel-test.cpio.gz"
if VENUS_FW_ROOT="$FW" "$REPO_ROOT/guest/build-guest-initramfs.sh" \
	--vendor intel "$INTEL_CPIO" >/dev/null 2>&1; then
	EX_I="$TMP/extract_intel"
	mkdir -p "$EX_I"
	(cd "$EX_I" && gunzip -c "$INTEL_CPIO" | cpio -id --no-absolute-filenames 2>/dev/null)
	check "intel bundles i915 firmware" test -f "$EX_I/lib/firmware/i915/mtl_guc_70.bin.zst"
	check "intel preserves i915 symlinks" test -L "$EX_I/lib/firmware/i915/mtl_guc_link.bin.zst"
	check "intel bundles xe firmware" test -f "$EX_I/lib/firmware/xe/lnl_guc_70.bin.zst"
	check "intel excludes amdgpu firmware" test ! -e "$EX_I/lib/firmware/amdgpu"
	check "intel excludes nvidia firmware" test ! -e "$EX_I/lib/firmware/nvidia"
else
	FAIL=$((FAIL + 1))
	echo "FAIL: build-guest-initramfs.sh --vendor intel failed" >&2
fi

# 2b. AMD initramfs
AMD_CPIO="$TMP/amd-test.cpio.gz"
if VENUS_FW_ROOT="$FW" "$REPO_ROOT/guest/build-guest-initramfs.sh" \
	--vendor amd "$AMD_CPIO" >/dev/null 2>&1; then
	EX_A="$TMP/extract_amd"
	mkdir -p "$EX_A"
	(cd "$EX_A" && gunzip -c "$AMD_CPIO" | cpio -id --no-absolute-filenames 2>/dev/null)
	check "amd bundles amdgpu firmware" test -f "$EX_A/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"
	check "amd preserves amdgpu symlinks" test -L "$EX_A/lib/firmware/amdgpu/gc_11_0_0_link.bin.zst"
	check "amd excludes i915 firmware" test ! -e "$EX_A/lib/firmware/i915"
	check "amd excludes nvidia firmware" test ! -e "$EX_A/lib/firmware/nvidia"
else
	FAIL=$((FAIL + 1))
	echo "FAIL: build-guest-initramfs.sh --vendor amd failed" >&2
fi

# 2c. NVIDIA initramfs
NV_CPIO="$TMP/nvidia-test.cpio.gz"
if VENUS_FW_ROOT="$FW" "$REPO_ROOT/guest/build-guest-initramfs.sh" \
	--vendor nvidia "$NV_CPIO" >/dev/null 2>&1; then
	EX_N="$TMP/extract_nvidia"
	mkdir -p "$EX_N"
	(cd "$EX_N" && gunzip -c "$NV_CPIO" | cpio -id --no-absolute-filenames 2>/dev/null)
	check "nvidia bundles ga102 gsp-535.113.01" \
		test -f "$EX_N/lib/firmware/nvidia/ga102/gsp/gsp-535.113.01.bin.zst"
	check "nvidia bundles tu102 gsp-535.113.01" \
		test -f "$EX_N/lib/firmware/nvidia/tu102/gsp/gsp-535.113.01.bin.zst"
	check "nvidia ad102 gsp-535.113.01 is symlink to ga102" \
		test -L "$EX_N/lib/firmware/nvidia/ad102/gsp/gsp-535.113.01.bin.zst"
	check "nvidia ga104/gsp symlinked to ../ga102/gsp" \
		test -L "$EX_N/lib/firmware/nvidia/ga104/gsp"
	check "nvidia tu104/gsp symlinked to ../tu102/gsp" \
		test -L "$EX_N/lib/firmware/nvidia/tu104/gsp"
	check "nvidia ad104 symlinked to ad102" \
		test -L "$EX_N/lib/firmware/nvidia/ad104"
	check "nvidia excludes 570.144 bloat" \
		test ! -e "$EX_N/lib/firmware/nvidia/ga102/gsp/gsp-570.144.bin.zst"
	check "nvidia excludes i915/amdgpu firmware" \
		sh -c "test ! -e '$EX_N/lib/firmware/i915' && test ! -e '$EX_N/lib/firmware/amdgpu'"
else
	FAIL=$((FAIL + 1))
	echo "FAIL: build-guest-initramfs.sh --vendor nvidia failed" >&2
fi

# 3. No hardcoded microvm.conf in Haiku packaging
check "build-haiku-hpkg.sh does not install microvm.conf" \
	sh -c "! grep -q 'microvm\.conf' '$REPO_ROOT/packaging/build-haiku-hpkg.sh'"

echo "venus_guest_firmware_test: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
