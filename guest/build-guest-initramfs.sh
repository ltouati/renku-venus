#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Build a minimal Linux x86_64 initramfs containing venus_guestd (and optional
# Mesa Vulkan ICDs + libvirglrenderer shared libraries from the build host)
# for booting inside RenkuOS gpu_microvm.
#
# Usage:
#   build-guest-initramfs.sh [--hw-drivers] [--vaapi] [--vendor intel|amd|nvidia|virtio|all] [--gpu auto|discrete|integrated|cpu] [--kmod <module.ko>]... [OUT_CPIO]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HW_DRIVERS=0
VAAPI=0
FIRMWARE_ONLY=0
HW_VENDOR=""
GPU_MODE="auto"
KMOD_PATHS=""
OUT_CPIO=""

while [ $# -gt 0 ]; do
	case "$1" in
		--hw-drivers)
			HW_DRIVERS=1
			shift
			;;
		--vaapi)
			VAAPI=1
			shift
			;;
		--firmware-only)
			FIRMWARE_ONLY=1
			shift
			;;
		--vendor)
			if [ $# -lt 2 ]; then
				echo "Error: --vendor requires an argument (intel|amd|nvidia|virtio|all)" >&2
				exit 1
			fi
			case "$2" in
				intel|amd|nvidia|virtio|all)
					HW_DRIVERS=1
					HW_VENDOR="$2"
					;;
				*)
					echo "Error: invalid --vendor '$2' (expected intel|amd|nvidia|virtio|all)" >&2
					exit 1
					;;
			esac
			shift 2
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
			KMOD_PATHS="${KMOD_PATHS}${KMOD_PATHS:+
}$2"
			shift 2
			;;
		-h|--help)
			echo "Usage: $0 [--hw-drivers] [--vaapi] [--vendor intel|amd|nvidia|virtio|all] [--gpu auto|discrete|integrated|cpu] [--kmod <module.ko>]... [OUT_CPIO]"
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

copy_firmware_dir() {
	fw_sub="$1"
	fw_src="${VENUS_FW_ROOT:-/lib/firmware}/$fw_sub"
	fw_dst="$STAGE/lib/firmware/$fw_sub"
	if [ -d "$fw_src" ]; then
		echo "Bundling ${fw_sub} firmware from ${fw_src}..."
		mkdir -p "$fw_dst"
		cp -a "$fw_src/." "$fw_dst/"
		find "$fw_dst" -type f -exec chmod 0644 {} +
	fi
}

bundle_vendor_firmware() {
	VENDOR_FW="$1"
	case "$VENDOR_FW" in
		intel|all)
			copy_firmware_dir i915
			copy_firmware_dir xe
			;;
	esac
	case "$VENDOR_FW" in
		amd|all)
			copy_firmware_dir amdgpu
			;;
	esac
	case "$VENDOR_FW" in
		nvidia|all)
			# Bundle redistributable linux-firmware NVIDIA GSP-RM blobs (535.113.01)
			# with symlink deduplication across Turing (tu10x/tu11x), Ampere (ga10x),
			# and Ada Lovelace (ad10x) so nouveau.config=NvGspRm=1 works out of the box.
			FW_ROOT="${VENUS_FW_ROOT:-/lib/firmware}"
			NV_FW_SRC="$FW_ROOT/nvidia"
			NV_FW_DST="$STAGE/lib/firmware/nvidia"
			GSP_VER="535.113.01"
			if [ -d "$NV_FW_SRC/ga102/gsp" ] || [ -d "$NV_FW_SRC/tu102/gsp" ]; then
				echo "Bundling NVIDIA GSP-RM ${GSP_VER} firmware from ${NV_FW_SRC}..."
				for fam in tu102 tu116 ga100 ga102 ad102; do
					[ -d "$NV_FW_SRC/$fam/gsp" ] || continue
					mkdir -p "$NV_FW_DST/$fam/gsp"
					for blob in "$NV_FW_SRC/$fam/gsp/"*"-${GSP_VER}.bin" \
						"$NV_FW_SRC/$fam/gsp/"*"-${GSP_VER}.bin.zst"; do
						[ -e "$blob" ] || [ -L "$blob" ] || continue
						cp -P "$blob" "$NV_FW_DST/$fam/gsp/"
						if [ ! -L "$NV_FW_DST/$fam/gsp/$(basename "$blob")" ]; then
							chmod 0644 "$NV_FW_DST/$fam/gsp/$(basename "$blob")"
						fi
					done
				done
				if [ -d "$NV_FW_DST/ga102/gsp" ]; then
					for sib in ga103 ga104 ga106 ga107; do
						mkdir -p "$NV_FW_DST/$sib"
						ln -sfn "../ga102/gsp" "$NV_FW_DST/$sib/gsp"
					done
				fi
				if [ -d "$NV_FW_DST/tu102/gsp" ]; then
					for sib in tu104 tu106; do
						mkdir -p "$NV_FW_DST/$sib"
						ln -sfn "../tu102/gsp" "$NV_FW_DST/$sib/gsp"
					done
				fi
				if [ -d "$NV_FW_DST/tu116/gsp" ]; then
					mkdir -p "$NV_FW_DST/tu117"
					ln -sfn "../tu116/gsp" "$NV_FW_DST/tu117/gsp"
				fi
				if [ -d "$NV_FW_DST/ad102/gsp" ]; then
					for sib in ad103 ad104 ad106 ad107; do
						ln -sfn "ad102" "$NV_FW_DST/$sib"
					done
				fi
			fi
			;;
	esac
}

if [ "$FIRMWARE_ONLY" = "1" ]; then
	if [ -L "$OUT_CPIO" ]; then
		echo "ERROR: refusing symlinked output '$OUT_CPIO'" >&2
		exit 1
	fi
	bundle_vendor_firmware "${HW_VENDOR:-all}"
	OUT_DIR="$(dirname "$OUT_CPIO")"
	mkdir -p "$OUT_DIR"
	TMP_CPIO="$(mktemp "$OUT_DIR/.venus-fw.XXXXXX")"
	trap 'rm -rf "$STAGE" "$TMP_CPIO"' EXIT
	(cd "$STAGE" && find . | sort | cpio -o -H newc --quiet | gzip -9) > "$TMP_CPIO"
	chmod 0644 "$TMP_CPIO"
	mv -f "$TMP_CPIO" "$OUT_CPIO"
	exit 0
fi

make -C "$SCRIPT_DIR" venus_guestd libvenus_sync_hook.so

mkdir -p "$STAGE/bin" "$STAGE/dev" "$STAGE/proc" "$STAGE/sys" "$STAGE/tmp" \
	"$STAGE/lib" "$STAGE/lib64" "$STAGE/usr/lib" "$STAGE/etc/vulkan/icd.d"

cp "$SCRIPT_DIR/venus_guestd" "$STAGE/bin/venus_guestd"
chmod 0755 "$STAGE/bin/venus_guestd"
cp "$SCRIPT_DIR/libvenus_sync_hook.so" "$STAGE/lib/libvenus_sync_hook.so"
chmod 0755 "$STAGE/lib/libvenus_sync_hook.so"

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
	/usr/lib/x86_64-linux-gnu/libdrm.so.2 \
	/usr/lib/x86_64-linux-gnu/libvulkan.so.1 \
	/usr/lib/x86_64-linux-gnu/libvulkan_lvp.so \
	/usr/lib/x86_64-linux-gnu/libvirglrenderer.so.1 \
	/usr/lib64/libdrm.so.2 \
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

copy_icd_glob() {
	for icd in "$@"; do
		if [ -e "$icd" ]; then
			mkdir -p "$STAGE/usr/share/vulkan/icd.d"
			cp "$icd" "$STAGE/usr/share/vulkan/icd.d/"
		fi
	done
}

if [ "$HW_DRIVERS" = "1" ]; then
	if [ ! -x "$STAGE/usr/libexec/virgl_render_server" ]; then
		echo "Error: /usr/libexec/virgl_render_server not found; install Venus-enabled virglrenderer (>= 1.1)" >&2
		exit 1
	fi
	VENDOR_SEL="${HW_VENDOR:-all}"
	echo "Bundling hardware Mesa Vulkan ICDs (vendor=${VENDOR_SEL})..."
	case "$VENDOR_SEL" in
		intel|all)
			for candidate in \
				/usr/lib/x86_64-linux-gnu/libvulkan_intel.so \
				/usr/lib/x86_64-linux-gnu/libvulkan_intel_hasvk.so \
				/usr/lib64/libvulkan_intel.so \
				/usr/lib64/libvulkan_intel_hasvk.so; do
				copy_candidate "$candidate"
			done
			copy_icd_glob \
				/usr/share/vulkan/icd.d/intel_icd*.json \
				/usr/share/vulkan/icd.d/intel_hasvk_icd*.json
			;;
	esac
	case "$VENDOR_SEL" in
		amd|all)
			for candidate in \
				/usr/lib/x86_64-linux-gnu/libvulkan_radeon.so \
				/usr/lib64/libvulkan_radeon.so; do
				copy_candidate "$candidate"
			done
			copy_icd_glob /usr/share/vulkan/icd.d/radeon_icd*.json
			;;
	esac
	case "$VENDOR_SEL" in
		nvidia|all)
			for candidate in \
				/usr/lib/x86_64-linux-gnu/libvulkan_nouveau.so \
				/usr/lib64/libvulkan_nouveau.so; do
				copy_candidate "$candidate"
			done
			copy_icd_glob /usr/share/vulkan/icd.d/nouveau_icd*.json
			;;
	esac
	bundle_vendor_firmware "$VENDOR_SEL"
	case "$VENDOR_SEL" in
		virtio|all)
			for candidate in \
				/usr/lib/x86_64-linux-gnu/libvulkan_virtio.so \
				/usr/lib64/libvulkan_virtio.so; do
				copy_candidate "$candidate"
			done
			copy_icd_glob /usr/share/vulkan/icd.d/virtio_icd*.json
			;;
	esac
fi

if [ "$HW_DRIVERS" = "1" ] || [ "$VAAPI" = "1" ]; then
	VAAPI_SO=""
	if pkg-config --exists libavcodec libavutil libswscale libva libva-drm 2>/dev/null; then
		make -C "$SCRIPT_DIR" libvenus_vaapi.so
		VAAPI_SO="$SCRIPT_DIR/libvenus_vaapi.so"
	elif [ -f "$SCRIPT_DIR/libvenus_vaapi.so" ]; then
		VAAPI_SO="$SCRIPT_DIR/libvenus_vaapi.so"
	elif [ -f /usr/lib/x86_64-linux-gnu/libvenus_vaapi.so ]; then
		VAAPI_SO="/usr/lib/x86_64-linux-gnu/libvenus_vaapi.so"
	elif [ "$VAAPI" = "1" ]; then
		echo "Error: --vaapi requested but libvenus_vaapi.so could not be built (install libavcodec-dev libavutil-dev libswscale-dev libva-dev)" >&2
		exit 1
	fi

	if [ -n "$VAAPI_SO" ]; then
		VENDOR_SEL="${HW_VENDOR:-all}"
		echo "Bundling VA-API helper ($VAAPI_SO) & vendor drivers (vendor=${VENDOR_SEL})..."
		mkdir -p "$STAGE/usr/lib/x86_64-linux-gnu/dri"
		cp -L "$VAAPI_SO" "$STAGE/usr/lib/x86_64-linux-gnu/libvenus_vaapi.so"
		chmod 0755 "$STAGE/usr/lib/x86_64-linux-gnu/libvenus_vaapi.so"
		copy_with_deps "$VAAPI_SO"

		VAAPI_DRIVERS=""
		case "$VENDOR_SEL" in
			intel|all)
				VAAPI_DRIVERS="$VAAPI_DRIVERS iHD_drv_video.so i965_drv_video.so"
				;;
		esac
		case "$VENDOR_SEL" in
			amd|all)
				VAAPI_DRIVERS="$VAAPI_DRIVERS radeonsi_drv_video.so"
				;;
		esac
		FOUND_VAAPI_DRV=0
		for drv in $VAAPI_DRIVERS; do
			for dir in /usr/lib/x86_64-linux-gnu/dri /usr/lib64/dri; do
				if [ -e "$dir/$drv" ]; then
					cp -L "$dir/$drv" "$STAGE/usr/lib/x86_64-linux-gnu/dri/$drv"
					copy_with_deps "$dir/$drv"
					FOUND_VAAPI_DRV=1
					break
				fi
			done
		done
		if [ "$VAAPI" = "1" ] && [ -n "$VAAPI_DRIVERS" ] && [ "$FOUND_VAAPI_DRV" -eq 0 ]; then
			echo "Error: --vaapi requested for vendor=${VENDOR_SEL} but no VA-API driver (${VAAPI_DRIVERS# }) found" >&2
			exit 1
		fi
	fi
fi

if [ -n "$KMOD_PATHS" ]; then
	mkdir -p "$STAGE/lib/modules"
	: > "$STAGE/lib/modules/load.order"
	printf '%s\n' "$KMOD_PATHS" | while IFS= read -r kmod; do
		[ -n "$kmod" ] || continue
		if [ ! -f "$kmod" ]; then
			echo "Error: --kmod '$kmod' not found" >&2
			exit 1
		fi
		kname="$(basename "$kmod")"
		case "$kname" in
			.*|*..*|*[!A-Za-z0-9._-]*)
				echo "Error: unsafe --kmod filename '$kname'" >&2
				exit 1
				;;
			*.ko) ;;
			*)
				echo "Error: --kmod filename must end with .ko (got '$kname')" >&2
				exit 1
				;;
		esac
		cp "$kmod" "$STAGE/lib/modules/$kname"
		chmod 0644 "$STAGE/lib/modules/$kname"
		if ! grep -Fxq "$kname" "$STAGE/lib/modules/load.order"; then
			printf '%s\n' "$kname" >> "$STAGE/lib/modules/load.order"
		fi
	done
	chmod 0644 "$STAGE/lib/modules/load.order"
fi

# Hardened production initramfs: minimal static C /init with zero BusyBox/sh
CC="${CC:-gcc}"
"$CC" -O2 -Wall -Wextra -Werror -std=c11 \
	-march=x86-64 -mno-avx -mno-avx2 \
	-I"$SCRIPT_DIR/../include" \
	-fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
	-DGUEST_INIT_GPU_MODE="\"$GPU_MODE\"" \
	-static -o "$STAGE/init" "$SCRIPT_DIR/guest_init.c"
chmod 0755 "$STAGE/init"

if [ -L "$OUT_CPIO" ]; then
	echo "Error: refusing to overwrite symlink '$OUT_CPIO'" >&2
	exit 1
fi
OUT_DIR="$(dirname "$OUT_CPIO")"
mkdir -p "$OUT_DIR"
TMP_CPIO="$(mktemp "$OUT_DIR/.initramfs.XXXXXX")"
trap 'rm -rf "$STAGE" "$TMP_CPIO"' EXIT
(cd "$STAGE" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9) > "$TMP_CPIO"
chmod 0644 "$TMP_CPIO"
mv -f "$TMP_CPIO" "$OUT_CPIO"
echo "Built $OUT_CPIO (uncompressed stage: $(du -sh "$STAGE" | awk '{print $1}'), compressed: $(du -h "$OUT_CPIO" | awk '{print $1}'))"
