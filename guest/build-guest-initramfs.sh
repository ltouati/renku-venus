#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Build a minimal Linux x86_64 initramfs containing venus_guestd (and optional
# Mesa Vulkan ICDs + libvirglrenderer shared libraries from the build host)
# for booting inside RenkuOS gpu_microvm.
#
# Usage:
#   build-guest-initramfs.sh [--hw-drivers] [--gpu auto|discrete|integrated|cpu] [--kmod <renku_venus.ko>] [OUT_CPIO]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HW_DRIVERS=0
GPU_MODE="auto"
KMOD_PATH=""
OUT_CPIO=""

while [ $# -gt 0 ]; do
	case "$1" in
		--hw-drivers)
			HW_DRIVERS=1
			shift
			;;
		--gpu)
			if [ $# -lt 2 ]; then
				echo "Error: --gpu requires an argument" >&2
				exit 1
			fi
			GPU_MODE="$2"
			case "$GPU_MODE" in
				*[!A-Za-z0-9._:-]*)
					echo "Error: unsafe characters in --gpu value: $GPU_MODE" >&2
					exit 1
					;;
			esac
			shift 2
			;;
		--kmod)
			if [ $# -lt 2 ]; then
				echo "Error: --kmod requires a path" >&2
				exit 1
			fi
			KMOD_PATH="$2"
			shift 2
			;;
		-h|--help)
			echo "Usage: $0 [--hw-drivers] [--gpu auto|discrete|integrated|cpu] [--kmod <renku_venus.ko>] [OUT_CPIO]"
			exit 0
			;;
		*)
			OUT_CPIO="$1"
			shift
			;;
	esac
done

OUT_CPIO="${OUT_CPIO:-$SCRIPT_DIR/venus-guest-initramfs.cpio.gz}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
chmod 0755 "$STAGE"

make -C "$SCRIPT_DIR" venus_guestd

mkdir -p "$STAGE/bin" "$STAGE/dev" "$STAGE/proc" "$STAGE/sys" "$STAGE/tmp" \
	"$STAGE/lib" "$STAGE/lib64" "$STAGE/usr/lib" "$STAGE/etc/vulkan/icd.d"

cp "$SCRIPT_DIR/venus_guestd" "$STAGE/bin/venus_guestd"
chmod 0755 "$STAGE/bin/venus_guestd"

copy_with_deps() {
	bin="$1"
	[ -e "$bin" ] || return 0
	ldd "$bin" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | while read -r lib; do
		[ -e "$lib" ] || continue
		dest="$STAGE$lib"
		mkdir -p "$(dirname "$dest")"
		cp -L "$lib" "$dest" 2>/dev/null || true
	done
}

copy_with_deps "$SCRIPT_DIR/venus_guestd"

copy_candidate() {
	candidate="$1"
	if [ -e "$candidate" ]; then
		dest="$STAGE$candidate"
		mkdir -p "$(dirname "$dest")"
		cp -L "$candidate" "$dest"
		copy_with_deps "$candidate"
	fi
}

for candidate in \
	/usr/libexec/virgl_render_server \
	/usr/lib/x86_64-linux-gnu/libvulkan.so.1 \
	/usr/lib/x86_64-linux-gnu/libvulkan_lvp.so \
	/usr/lib/x86_64-linux-gnu/libvirglrenderer.so.1 \
	/usr/lib64/libvulkan.so.1 \
	/usr/lib64/libvulkan_lvp.so \
	/usr/lib64/libvirglrenderer.so.1; do
	copy_candidate "$candidate"
done

for icd in /usr/share/vulkan/icd.d/lvp_icd*.json; do
	if [ -e "$icd" ]; then
		mkdir -p "$STAGE/usr/share/vulkan/icd.d"
		cp "$icd" "$STAGE/usr/share/vulkan/icd.d/"
	fi
done

if [ "$HW_DRIVERS" = "1" ]; then
	echo "Bundling hardware Mesa Vulkan ICDs (ANV / RADV / NVK)..."
	for candidate in \
		/usr/lib/x86_64-linux-gnu/libvulkan_intel.so \
		/usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so \
		/usr/lib/x86_64-linux-gnu/libvulkan_radeon.so \
		/usr/lib/x86_64-linux-gnu/libvulkan_nouveau.so \
		/usr/lib64/libvulkan_intel.so \
		/usr/lib64/libvulkan_radeon.so \
		/usr/lib64/libvulkan_nouveau.so; do
		copy_candidate "$candidate"
	done

	for icd in \
		/usr/share/vulkan/icd.d/intel_icd*.json \
		/usr/share/vulkan/icd.d/intel_hasvk_icd*.json \
		/usr/share/vulkan/icd.d/radeon_icd*.json \
		/usr/share/vulkan/icd.d/nouveau_icd*.json; do
		if [ -e "$icd" ]; then
			mkdir -p "$STAGE/usr/share/vulkan/icd.d"
			cp "$icd" "$STAGE/usr/share/vulkan/icd.d/"
		fi
	done
fi

if [ -n "$KMOD_PATH" ]; then
	if [ ! -f "$KMOD_PATH" ]; then
		echo "Error: --kmod '$KMOD_PATH' not found" >&2
		exit 1
	fi
	mkdir -p "$STAGE/lib/modules"
	cp "$KMOD_PATH" "$STAGE/lib/modules/renku_venus.ko"
	chmod 0644 "$STAGE/lib/modules/renku_venus.ko"
fi

# Hardened production initramfs: minimal static C /init with zero BusyBox/sh
CC="${CC:-gcc}"
"$CC" -O2 -Wall -Wextra -Werror -std=c11 \
	-fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
	-DGUEST_INIT_GPU_MODE="\"$GPU_MODE\"" \
	-static -o "$STAGE/init" "$SCRIPT_DIR/guest_init.c"
chmod 0755 "$STAGE/init"

(cd "$STAGE" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9) > "$OUT_CPIO"
echo "Built $OUT_CPIO"
