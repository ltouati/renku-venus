#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Cross-compile all Haiku x86_64 components of renku-venus and build
# renku_venus-<version>-1-x86_64.hpkg using Haiku's package tool.

set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

HAIKU_TOP="${HAIKU_TOP:?Set HAIKU_TOP to RenkuOS/Source checkout}"
HAIKU_OUT="${HAIKU_OUT:-$HAIKU_TOP/generated.x86_64}"
CROSS="${CROSS:-$HAIKU_OUT/cross-tools-x86_64/bin/x86_64-unknown-haiku}"
VERSION="${VERSION:-0.1.0}"
if ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([~-][A-Za-z0-9._]+)?$'; then
  echo "Invalid VERSION: $VERSION" >&2
  exit 1
fi
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/haiku_hpkg}"

find_latest_pkg_dir() {
  local pattern="$1"
  local match=""
  local dirs=()
  shopt -s nullglob
  # shellcheck disable=SC2206
  dirs=( $pattern/ )
  shopt -u nullglob
  if [ "${#dirs[@]}" -eq 0 ]; then
    echo "Missing build package directory matching: $pattern" >&2
    exit 1
  fi
  match="$(printf '%s\n' "${dirs[@]%/}" | sort -V | tail -n 1)"
  [ -d "$match" ] || { echo "Not a directory: $match" >&2; exit 1; }
  printf '%s\n' "$match"
}

CC="${CROSS}-gcc"
CXX="${CROSS}-g++"
PACKAGE_TOOL="$HAIKU_OUT/objects/linux/x86_64/release/tools/package/package"
GCC_SYSLIBS="$(find_latest_pkg_dir "$HAIKU_OUT/build_packages/gcc_syslibs-13*")"
FFMPEG_PKG="$(find_latest_pkg_dir "$HAIKU_OUT/build_packages/ffmpeg6-*")"

OBJ="$OUT_DIR/obj"
STAGE="$OUT_DIR/stage"
rm -rf "$OBJ" "$STAGE"
mkdir -p "$OBJ/inc" \
  "$STAGE/bin" \
  "$STAGE/lib/app_server" \
  "$STAGE/add-ons/media" \
  "$STAGE/add-ons/media/hw_decoders" \
  "$STAGE/add-ons/accelerants" \
  "$STAGE/add-ons/kernel/drivers/bin" \
  "$STAGE/add-ons/kernel/drivers/dev/graphics" \
  "$STAGE/data/launch" \
  "$STAGE/data/vulkan/icd.d" \
  "$STAGE/develop/headers/graphics/venus"

# Common Haiku header search paths
INC_BASE=(
  -I"$REPO_ROOT/include"
  -I"$HAIKU_TOP/headers/compatibility/bsd"
  -I"$HAIKU_TOP/src/libs/nvmm"
  -I"$HAIKU_TOP/src/libs/nvmm/driver/include"
  -I"$HAIKU_TOP/headers/os"
  -I"$HAIKU_TOP/headers/os/app"
  -I"$HAIKU_TOP/headers/os/drivers"
  -I"$HAIKU_TOP/headers/os/interface"
  -I"$HAIKU_TOP/headers/os/kernel"
  -I"$HAIKU_TOP/headers/os/media"
  -I"$HAIKU_TOP/headers/os/storage"
  -I"$HAIKU_TOP/headers/os/support"
  -I"$HAIKU_TOP/headers/libs/nvmm"
  -I"$HAIKU_TOP/headers/private"
  -I"$HAIKU_TOP/headers/private/app"
  -I"$HAIKU_TOP/headers/private/graphics"
  -I"$HAIKU_TOP/headers/private/interface"
  -I"$HAIKU_TOP/headers/private/kernel"
  -I"$HAIKU_TOP/headers/private/media"
  -I"$HAIKU_TOP/headers/private/shared"
  -I"$HAIKU_TOP/headers/private/storage"
  -I"$HAIKU_TOP/headers/private/support"
  -I"$HAIKU_TOP/headers/private/system"
  -I"$HAIKU_TOP/headers/private/system/arch/x86_64"
  -isystem "$HAIKU_TOP/headers/posix"
  -isystem "$HAIKU_TOP/headers/glibc"
  -I"$HAIKU_TOP/headers"
)

# Add every public OS header dir plus app_server internals (mirrors Jam UsePrivateHeaders)
while IFS= read -r d; do INC_BASE+=(-I"$d"); done < <(find "$HAIKU_TOP/headers/os" -type d)
for d in "$HAIKU_TOP/headers/libs/agg" \
         "$HAIKU_TOP/src/servers/app/drawing/Painter/drawing_modes" \
         "$HAIKU_TOP/src/servers/app/font" \
         "$HAIKU_TOP/src/servers/app/decorator" \
         "$HAIKU_TOP/src/servers/app/stackandtile"; do
  INC_BASE+=(-I"$d")
done

# Header set without BSD compat (Media Kit / FFmpeg / app_server C++ add-ons)
INC_NOBSD=()
for a in "${INC_BASE[@]}"; do
  case "$a" in *compatibility/bsd*) ;; *) INC_NOBSD+=("$a") ;; esac
done

LIB_BASE=(
  -B"$HAIKU_OUT/objects/haiku/x86_64/release/system/glue/arch/x86_64"
  -B"$HAIKU_OUT/objects/haiku/x86_64/release/system/glue"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/system/glue/arch/x86_64"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/system/glue"
  -L"$STAGE/lib"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/system/libroot"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/kits"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/kits/media"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/libs/nvmm"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/system/libnetwork"
  -L"$HAIKU_OUT/objects/haiku/x86_64/release/libs/bsd"
  -L"$FFMPEG_PKG/lib"
  -L"$GCC_SYSLIBS/lib"
)

COMMON_CFLAGS=(-D_DEFAULT_SOURCE -O2 -Wall -Wno-unused-function -fstack-protector-strong -D_FORTIFY_SOURCE=2)
COMMON_LDFLAGS=(-Wl,-z,relro,-z,now)

echo "=== [1/8] libvenus_transport.so ==="
"$CC" "${COMMON_CFLAGS[@]}" -std=c11 -fPIC -shared \
  "${INC_BASE[@]}" \
  -Wl,-soname,libvenus_transport.so \
  "$REPO_ROOT/lib/venus/venus_client.c" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lnetwork -lroot \
  -o "$STAGE/lib/libvenus_transport.so"

echo "=== [2/8] libvulkan_renku_venus.so ==="
"$CC" "${COMMON_CFLAGS[@]}" -std=c11 -fPIC -shared \
  "${INC_BASE[@]}" \
  -Wl,-soname,libvulkan_renku_venus.so \
  "$REPO_ROOT/lib/venus_vk/venus_vk_icd.c" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvenus_transport -lroot \
  -o "$STAGE/lib/libvulkan_renku_venus.so"
cp "$REPO_ROOT/lib/venus_vk/renku_venus_icd.json" "$STAGE/data/vulkan/icd.d/"

echo "=== [3/8] gpu_microvm ==="
echo "  Building thin Rust gpu_microvm (renku-virtualization)"
HAIKU_HDR="$HAIKU_TOP/headers"
DEVEL_LIB="$HAIKU_OUT/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib"
[ -d "$DEVEL_LIB" ] || DEVEL_LIB="$HAIKU_OUT/objects/haiku/x86_64/release/system/glue/arch/x86_64"
SYS_LIB="$HAIKU_OUT/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib"
[ -d "$SYS_LIB" ] || SYS_LIB="$HAIKU_OUT/objects/haiku/x86_64/release/system/libroot"
NVMM_LIB="$HAIKU_OUT/objects/haiku/x86_64/release/libs/nvmm"
(
  cd "$REPO_ROOT/vmm/gpu_microvm_rs"
  CC_x86_64_unknown_haiku="$CC" \
  AR_x86_64_unknown_haiku="${CROSS}-ar" \
  RENKU_EXTRA_C_INCLUDES="$HAIKU_HDR/compatibility/bsd:$HAIKU_TOP/src/libs/nvmm:$HAIKU_TOP/src/libs/nvmm/driver/include:$HAIKU_HDR/libs/nvmm:$HAIKU_HDR/os:$HAIKU_HDR/os/support:$HAIKU_HDR/os/kernel:$HAIKU_HDR/os/drivers:$HAIKU_HDR/os/storage:$HAIKU_HDR/os/app:$HAIKU_HDR/private:$HAIKU_HDR/private/system:$HAIKU_HDR/private/system/arch/x86_64:$HAIKU_HDR/private/device:$HAIKU_HDR/private/kernel:$HAIKU_HDR/private/shared:$HAIKU_HDR/posix:$HAIKU_HDR/glibc:$HAIKU_HDR" \
  RUSTFLAGS="-C linker=$CC -C link-arg=-Wl,-z,relro,-z,now -C link-arg=-B$DEVEL_LIB -C link-arg=-L$DEVEL_LIB -C link-arg=-L$SYS_LIB -C link-arg=-L$GCC_SYSLIBS/lib -C link-arg=-L$NVMM_LIB -C link-arg=-L$HAIKU_OUT/objects/haiku/x86_64/release/system/libroot -C link-arg=-L$HAIKU_OUT/objects/haiku/x86_64/release/system/libnetwork -C link-arg=-L$HAIKU_OUT/objects/haiku/x86_64/release/libs/bsd -C link-arg=-lnvmm -C link-arg=-lroot -C link-arg=-lnetwork -C link-arg=-lbsd" \
  cargo +nightly build --release -Z build-std=std,panic_abort --target x86_64-unknown-haiku
)
cp "$REPO_ROOT/vmm/gpu_microvm_rs/target/x86_64-unknown-haiku/release/gpu_microvm" \
  "$STAGE/bin/gpu_microvm"
chmod 0755 "$STAGE/bin/gpu_microvm"

for scr in venus-microvm-launch venus-gpu venus-color; do
  cp "$REPO_ROOT/vmm/gpu_microvm/$scr" "$STAGE/bin/$scr"
  chmod 0755 "$STAGE/bin/$scr"
done

echo "=== [4/8] libvenus_hwinterface.so (legacy app_server dlopen backend) ==="
BUILT_HWINTERFACE=0
if grep -q "OverlayRect" "$HAIKU_TOP/src/servers/app/drawing/HWInterface.h" 2>/dev/null; then
  "$CXX" "${COMMON_CFLAGS[@]}" -std=c++17 -fPIC -shared \
    "${INC_NOBSD[@]}" \
    -I"$REPO_ROOT/addons/app_server_venus" \
    -I"$HAIKU_TOP/src/servers/app" \
    -I"$HAIKU_TOP/src/servers/app/drawing" \
    -I"$HAIKU_TOP/src/servers/app/drawing/Painter" \
    -I"$HAIKU_TOP/src/servers/app/drawing/interface/local" \
    -I"$HAIKU_TOP/headers/libs/agg" \
    -Wl,-soname,libvenus_hwinterface.so \
    "$REPO_ROOT/addons/app_server_venus/VenusBuffer.cpp" \
    "$REPO_ROOT/addons/app_server_venus/VenusHWInterface.cpp" \
    "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvenus_transport -lbe -lroot -lstdc++ \
    -o "$STAGE/lib/app_server/libvenus_hwinterface.so"
  BUILT_HWINTERFACE=1
else
  echo "  Skipping legacy libvenus_hwinterface.so (app_server uses venus_display.accelerant)"
  rmdir "$STAGE/lib/app_server" 2>/dev/null || true
fi

echo "=== [5/8] add-ons/media/hw_decoders/venus.so (ffmpeg hw decoder add-on) ==="
"$CXX" "${COMMON_CFLAGS[@]}" -std=c++17 -fPIC -shared \
  "${INC_NOBSD[@]}" \
  -I"$REPO_ROOT/addons/venus_video" \
  -I"$FFMPEG_PKG/develop/headers" \
  -I"$FFMPEG_PKG/develop/headers/libavcodec" \
  -I"$FFMPEG_PKG/develop/headers/libavutil" \
  -Wl,-soname,venus.so \
  "$REPO_ROOT/addons/venus_video/VenusVideoBridge.cpp" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -l:libavutil.so.58 -lbe -lroot -lstdc++ \
  -o "$STAGE/add-ons/media/hw_decoders/venus.so"

echo "=== [6/8] venus_audio.media_addon ==="
"$CXX" "${COMMON_CFLAGS[@]}" -std=c++17 -fPIC -shared \
  "${INC_NOBSD[@]}" \
  -I"$REPO_ROOT/addons/venus_audio" \
  -Wl,-soname,venus_audio.media_addon -Wl,--no-undefined \
  "$REPO_ROOT/addons/venus_audio/VenusAudioAddOn.cpp" \
  "$REPO_ROOT/addons/venus_audio/VenusAudioNode.cpp" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvenus_transport -lmedia -lbe -lroot -lstdc++ \
  -o "$STAGE/add-ons/media/venus_audio.media_addon"

echo "=== [7/8] venus_vkbench & venus_preview ==="
"$CXX" "${COMMON_CFLAGS[@]}" -std=c++17 -fPIE -pie \
  "${INC_NOBSD[@]}" \
  "$REPO_ROOT/tools/venus_vkbench/venus_vkbench.cpp" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvulkan_renku_venus -lvenus_transport -lbe -lroot -lstdc++ \
  -o "$STAGE/bin/venus_vkbench"

"$CXX" "${COMMON_CFLAGS[@]}" -std=c++17 -fPIE -pie \
  "${INC_NOBSD[@]}" \
  "$REPO_ROOT/tools/venus_preview/venus_preview.cpp" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvenus_transport -lbe -lroot -lstdc++ \
  -o "$STAGE/bin/venus_preview"

cp "$REPO_ROOT"/include/graphics/venus/*.h "$STAGE/develop/headers/graphics/venus/"


echo "=== [7b/8] venus_display kernel driver ==="
GCC_SYSLIBS_DEVEL="$(find_latest_pkg_dir "$HAIKU_OUT/build_packages/gcc_syslibs_devel-*")"
CRT_DIR="$(dirname "$("$CC" -print-file-name=crtbeginS.o)")"
"$CC" -c "$REPO_ROOT/addons/venus_display/driver/venus_display.c" \
  -O2 -Wall -Wextra -Werror -fno-strict-aliasing -fno-delete-null-pointer-checks \
  -ffreestanding -fno-semantic-interposition -mno-red-zone -fno-omit-frame-pointer \
  -D_KERNEL_MODE -DARCH_x86_64 \
  -I"$REPO_ROOT/addons/venus_display" \
  -I"$HAIKU_TOP/headers/private/kernel" \
  -I"$HAIKU_TOP/headers/private/system" \
  -I"$HAIKU_TOP/headers/private/system/arch/x86_64" \
  -I"$HAIKU_TOP/headers/private/shared" \
  -I"$HAIKU_TOP/headers/os" \
  -I"$HAIKU_TOP/headers/os/add-ons/graphics" \
  -I"$HAIKU_TOP/headers/os/drivers" \
  -I"$HAIKU_TOP/headers/os/device" \
  -I"$HAIKU_TOP/headers/os/interface" \
  -I"$HAIKU_TOP/headers/os/kernel" \
  -I"$HAIKU_TOP/headers/os/storage" \
  -I"$HAIKU_TOP/headers/os/support" \
  -I"$HAIKU_TOP/headers/private/kernel/arch/x86" \
  -I"$HAIKU_TOP/headers/private/libroot" \
  -I"$HAIKU_OUT/objects/haiku/x86_64/common/system/kernel" \
  -I"$HAIKU_TOP/headers/posix" \
  -I"$HAIKU_TOP/headers" \
  -o "$OBJ/venus_display.o"

"$CC" -fno-strict-aliasing -fno-delete-null-pointer-checks \
  -shared -nostdlib -Wl,--no-undefined -Wl,-soname=venus_display \
  -Bsymbolic-functions -Wl,--hash-style=sysv -z max-page-size=0x1000 \
  "$CRT_DIR/crtbeginS.o" \
  "$HAIKU_OUT/objects/haiku/x86_64/release/system/glue/haiku_version_glue.o" \
  "$OBJ/venus_display.o" \
  "$HAIKU_OUT/objects/haiku/x86_64/release/system/kernel/kernel.so" \
  "$GCC_SYSLIBS_DEVEL/develop/lib/libgcc-kernel.a" \
  "$CRT_DIR/crtendS.o" \
  -o "$STAGE/add-ons/kernel/drivers/bin/venus_display"
ln -sfn ../../bin/venus_display "$STAGE/add-ons/kernel/drivers/dev/graphics/venus_display"

echo "=== [7c/8] venus_display.accelerant (zero app_server internal deps!) ==="
"$CXX" "${COMMON_CFLAGS[@]}" -Wextra -std=c++17 -fPIC -shared \
  "${INC_NOBSD[@]}" \
  -I"$REPO_ROOT/addons/venus_display" \
  -I"$REPO_ROOT/addons/venus_display/accelerant" \
  -Wl,-soname,venus_display.accelerant -Wl,--no-undefined \
  "$REPO_ROOT/addons/venus_display/accelerant/venus_accelerant.cpp" \
  "$REPO_ROOT/addons/venus_display/accelerant/hooks.cpp" \
  "${LIB_BASE[@]}" "${COMMON_LDFLAGS[@]}" -lvenus_transport -lroot -lstdc++ \
  -o "$STAGE/add-ons/accelerants/venus_display.accelerant"

echo "=== [8/8] Verifying runtime symbols & building .hpkg ==="
verify_symbols() {
  local label="$1"; shift
  GCC_SYSLIBS_LIB="$GCC_SYSLIBS/lib" python3 - "$label" "$@" <<'PYEOF'
import glob, os, subprocess, sys
label = sys.argv[1]
target = sys.argv[2]
providers = sys.argv[3:]

def dynsyms(path, undef_only=False):
    out = subprocess.check_output(["nm", "-D", "--defined-only" if not undef_only else "--undefined-only", path], text=True)
    syms = set()
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        sym = parts[-1].split("@")[0]
        if undef_only and len(parts) >= 2 and parts[-2] == "w":
            continue
        syms.add(sym)
    return syms

need = dynsyms(target, undef_only=True)
avail = set()
for p in providers:
    avail |= dynsyms(p, undef_only=False)

for pat in [os.environ.get("GCC_SYSLIBS_LIB","")+"/libstdc++.so.6*",
            os.environ.get("GCC_SYSLIBS_LIB","")+"/libgcc_s.so.1"]:
    for p in glob.glob(pat, recursive=True):
        if os.path.isfile(p) and not p.endswith(".py"):
            try: avail |= dynsyms(p, undef_only=False)
            except Exception: pass

missing = sorted(s for s in (need - avail) if not s.startswith("__cxa_") and not s.startswith("_Unwind_"))
if missing:
    print(f"UNRESOLVED SYMBOLS in {label}:", missing)
    sys.exit(1)
print(f"SYMBOL CHECK OK: all {len(need)} required symbols in {label} resolve cleanly!")
PYEOF
}

# Verify legacy libvenus_hwinterface.so if built
if [ "$BUILT_HWINTERFACE" -eq 1 ]; then
  verify_symbols "libvenus_hwinterface.so" \
    "$STAGE/lib/app_server/libvenus_hwinterface.so" \
    "$HAIKU_OUT/objects/haiku/x86_64/release/servers/app/app_server" \
    "$STAGE/lib/libvenus_transport.so" \
    "$HAIKU_OUT/objects/haiku/x86_64/release/kits/libbe.so" \
    "$HAIKU_OUT/objects/haiku/x86_64/release/system/libroot/libroot.so" \
    "$HAIKU_OUT/objects/haiku/x86_64/release/system/libnetwork/libnetwork.so"
fi

# Verify venus_display.accelerant resolves WITHOUT app_server (zero app_server deps!)
verify_symbols "venus_display.accelerant" \
  "$STAGE/add-ons/accelerants/venus_display.accelerant" \
  "$STAGE/lib/libvenus_transport.so" \
  "$HAIKU_OUT/objects/haiku/x86_64/release/system/libroot/libroot.so"

# Verify venus_display kernel driver resolves against kernel.so only
verify_symbols "venus_display (kernel driver)" \
  "$STAGE/add-ons/kernel/drivers/bin/venus_display" \
  "$HAIKU_OUT/objects/haiku/x86_64/release/system/kernel/kernel.so"

cat > "$STAGE/data/launch/renku_venus" <<'LAUNCH_EOF'
job x-vnd.Renku-gpu_microvm {
	launch /system/bin/venus-microvm-launch
	if {
		file_exists /system/bin/venus-microvm-launch
		not safemode native_display_only
		not safemode fail_safe_video_mode
	}
	no_safemode
	vital_on_shutdown
	legacy
}
LAUNCH_EOF

cat > "$STAGE/.PackageInfo" <<PKG_EOF
name			renku_venus
version			${VERSION}-1
architecture	x86_64
summary			"RenkuOS Reverse Venus GPU virtualization stack"
description		"Hardware-accelerated Vulkan, OpenGL (Mesa Zink), VA-API video decode, KMS scanout, and HDMI/DP audio for RenkuOS via an isolated NVMM GPU microVM."
packager		"RenkuOS Contributors"
vendor			"RenkuOS"
licenses {
	"MIT"
}
copyrights {
	"2026 RenkuOS Contributors"
}
provides {
	renku_venus = ${VERSION}
	cmd:gpu_microvm = ${VERSION}
	cmd:venus_microvm_launch = ${VERSION}
	cmd:venus_gpu = ${VERSION}
	cmd:venus_color = ${VERSION}
	cmd:venus_vkbench = ${VERSION}
	cmd:venus_preview = ${VERSION}
	lib:libvenus_transport = ${VERSION}
	lib:libvulkan_renku_venus = ${VERSION}
}
requires {
	haiku >= r1~beta6

	ffmpeg6
}
PKG_EOF

HPKG="$OUT_DIR/renku_venus-${VERSION}-1-x86_64.hpkg"
rm -f "$HPKG"
"$PACKAGE_TOOL" create -C "$STAGE" "$HPKG"
ls -lh "$HPKG"
