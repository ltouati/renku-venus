#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
# All rights reserved.
#
# Standard CI & local security verification entry point for RenkuOS Reverse Venus.
#
# Runs up to three verification layers without modifying repository files:
#   - Mode C  (Host Linux ASan+UBSan+TSan + Mesa Lavapipe): always runs unless --skip-mode-c
#   - Mode B2 (Linux Guest MicroVM QEMU TCG): runs when --guest-image-dir or
#             VENUS_GUEST_IMAGE_DIR points to a directory with bzImage + initramfs.cpio.gz
#   - Mode A  (RenkuOS QEMU): runs when --renku-image and --bfs-shell are provided
#             (Mode A3 TCG and, when /dev/kvm + nested virt are present, Mode A1 VT-d + A2 AMD-Vi)
#
# Modes:
#   --mode ci      (default) Validate every SEC-XX line against security_backlog.list.
#                  Fails on build errors, sanitizer/regression failures, kernel panics,
#                  or any SEC-XX NOT in the backlog reporting REPRODUCED.
#   --mode strict  Ignore backlog and fail if ANY SEC-XX reports REPRODUCED.

set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

CI_MODE="ci"
BACKLOG_FILE="$REPO_ROOT/tests/security_backlog.list"
GUEST_IMAGE_DIR="${VENUS_GUEST_IMAGE_DIR:-}"
RENKU_IMAGE=""
BFS_SHELL=""
HAIKU_HPKG=""
RENKU_TESTS_DIR=""
RENKU_LIBS_DIR=""
RENKU_MODE="auto"   # auto | tcg | kvm | all
SKIP_MODE_C=0
WORK_DIR=""
KEEP_WORK=0

usage() {
	cat <<EOF
Usage: $0 [options]

Options:
  --mode ci|strict           Evaluation policy (default: ci)
  --backlog <path>           Backlog file (default: tests/security_backlog.list)
  --guest-image-dir <dir>    Directory with bzImage & initramfs.cpio.gz for Mode B2 TCG
                             (also read from VENUS_GUEST_IMAGE_DIR)
  --renku-image <path>       Path to RenkuOS haiku-mmc.image for Mode A QEMU runs
  --bfs-shell <path>         Path to host-built bfs_shell tool for Mode A image injection
  --haiku-hpkg <path>        Optional haiku.hpkg to overlay into disposable Mode A image
  --renku-tests-dir <dir>    Dir containing jam-built tests/{add-ons/...,libs/venus}
                             (default: <repo>/generated.x86_64/objects/haiku/x86_64/release/tests)
  --renku-mode auto|tcg|kvm|all
                             Which Mode A legs to run (default: auto = A3 TCG + A1/A2 if KVM)
  --skip-mode-c              Skip Mode C host Linux ASan+UBSan suite
  --work-dir <dir>           Use explicit scratch directory (implies --keep-work)
  --keep-work                Do not delete temporary working directory on exit
  -h, --help                 Show this help
EOF
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
		--mode)            [ $# -ge 2 ] || usage; CI_MODE="$2"; shift 2 ;;
		--backlog)         [ $# -ge 2 ] || usage; BACKLOG_FILE="$2"; shift 2 ;;
		--guest-image-dir) [ $# -ge 2 ] || usage; GUEST_IMAGE_DIR="$2"; shift 2 ;;
		--renku-image)     [ $# -ge 2 ] || usage; RENKU_IMAGE="$2"; shift 2 ;;
		--bfs-shell)       [ $# -ge 2 ] || usage; BFS_SHELL="$2"; shift 2 ;;
		--haiku-hpkg)      [ $# -ge 2 ] || usage; HAIKU_HPKG="$2"; shift 2 ;;
		--renku-tests-dir) [ $# -ge 2 ] || usage; RENKU_TESTS_DIR="$2"; shift 2 ;;
		--renku-mode)      [ $# -ge 2 ] || usage; RENKU_MODE="$2"; shift 2 ;;
		--skip-mode-c)     SKIP_MODE_C=1; shift 1 ;;
		--work-dir)        [ $# -ge 2 ] || usage; WORK_DIR="$2"; KEEP_WORK=1; shift 2 ;;
		--keep-work)       KEEP_WORK=1; shift 1 ;;
		-h|--help)         usage ;;
		*)                 echo "ERROR: unknown argument: $1" >&2; usage ;;
	esac
done

case "$CI_MODE" in
	ci|strict) ;;
	*) echo "ERROR: --mode must be 'ci' or 'strict' (got '$CI_MODE')" >&2; exit 2 ;;
esac

case "$RENKU_MODE" in
	auto|tcg|kvm|all) ;;
	*) echo "ERROR: --renku-mode must be auto|tcg|kvm|all (got '$RENKU_MODE')" >&2; exit 2 ;;
esac

[ -f "$BACKLOG_FILE" ] || { echo "ERROR: backlog file not found: $BACKLOG_FILE" >&2; exit 2; }

if [ -z "$WORK_DIR" ]; then
	WORK_DIR="$(mktemp -d /tmp/renku-venus-sec-ci.XXXXXX)"
else
	mkdir -p "$WORK_DIR"
fi

cleanup() {
	if [ "$KEEP_WORK" -eq 0 ] && [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
		rm -rf "$WORK_DIR"
	fi
}
trap cleanup EXIT

SEC_RESULTS="$WORK_DIR/sec_results.log"
: > "$SEC_RESULTS"
HARD_FAILURES=0

ms_now() { awk '{printf "%.0f\n", $1 * 1000}' /proc/uptime; }

fail_hard() {
	echo "FAIL: $*" >&2
	HARD_FAILURES=$((HARD_FAILURES + 1))
}

record_sec_lines() {
	local file="$1"
	if [ -f "$file" ]; then
		grep -E '^SEC-[0-9]{2} \| STATUS=' "$file" >> "$SEC_RESULTS" || true
	fi
}

find_lavapipe_icd() {
	local cand
	for cand in \
		/usr/share/vulkan/icd.d/lvp_icd.x86_64.json \
		/usr/share/vulkan/icd.d/lvp_icd.json; do
		if [ -f "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	return 1
}

find_ovmf_code() {
	local cand
	for cand in \
		/usr/share/OVMF/OVMF_CODE_4M.fd \
		/usr/share/OVMF/OVMF_CODE.fd \
		/usr/share/ovmf/OVMF.fd; do
		if [ -f "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	return 1
}

find_ovmf_vars() {
	local cand
	for cand in \
		/usr/share/OVMF/OVMF_VARS_4M.fd \
		/usr/share/OVMF/OVMF_VARS.fd; do
		if [ -f "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	return 1
}

has_nested_kvm() {
	[ -r /dev/kvm ] && [ -w /dev/kvm ] || return 1
	local v=""
	if [ -r /sys/module/kvm_amd/parameters/nested ]; then
		v="$(cat /sys/module/kvm_amd/parameters/nested)"
	elif [ -r /sys/module/kvm_intel/parameters/nested ]; then
		v="$(cat /sys/module/kvm_intel/parameters/nested)"
	fi
	case "$v" in
		1|Y|y) return 0 ;;
		*) return 1 ;;
	esac
}

get_bfs_offset() {
	python3 - "$1" <<'PY'
import struct, sys
with open(sys.argv[1], 'rb') as f:
    mbr = f.read(512)
for pos in range(446, 510, 16):
    if mbr[pos + 4] == 0xeb:
        print(struct.unpack_from('<I', mbr, pos + 8)[0] * 512)
        break
PY
}

# ==============================================================================
# MODE C: Host Linux ASan + UBSan + Lavapipe Software Vulkan
# ==============================================================================
run_mode_c() {
	echo "=================================================================="
	echo "MODE C: Host Linux ASan + UBSan + Lavapipe Software Vulkan"
	echo "=================================================================="

	local out="$WORK_DIR/mode_c"
	mkdir -p "$out"

	local san="-fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g"
	local warn="-Wall -Wextra -Wno-unused-function -Wno-unused-parameter"
	local inc_venus="-I$REPO_ROOT/include -I$REPO_ROOT/include/graphics -I$REPO_ROOT/vmm/gpu_microvm"

	local lvp_icd=""
	if lvp_icd="$(find_lavapipe_icd)"; then
		echo "Lavapipe ICD: $lvp_icd"
	else
		fail_hard "Mesa Lavapipe ICD (lvp_icd*.json) not found; install mesa-vulkan-drivers"
		return
	fi

	build_c() {
		local name="$1"; shift
		local t0 t1
		t0="$(ms_now)"
		if "$@" >"$out/$name.build.log" 2>&1; then
			t1="$(ms_now)"
			printf "  [BUILD] %-30s OK   (%4d ms)\n" "$name" $((t1 - t0))
		else
			t1="$(ms_now)"
			printf "  [BUILD] %-30s FAIL (%4d ms)\n" "$name" $((t1 - t0))
			cat "$out/$name.build.log" >&2
			fail_hard "Mode C build failed: $name"
			return 1
		fi
	}

	# 1. Existing NVMM & Venus pure-logic unit tests
	build_c venus_boot_probe_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_boot_probe_test.c" \
		-o "$out/venus_boot_probe_test"
	build_c venus_audio_route_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_audio_route_test.c" \
		-o "$out/venus_audio_route_test" -ldl -lpthread -lm
	build_c venus_display_logic_test \
		gcc $san -std=c11 $warn $inc_venus -I"$REPO_ROOT/addons/venus_display" \
		"$REPO_ROOT/tests/venus_display_logic_test.c" \
		-o "$out/venus_display_logic_test" -lm

	# 2. venus_guestd (ASan+UBSan, PIE+Full RELRO), test VA-API shim & E2E tests
	build_c venus_guestd_asan \
		gcc $san -fPIE -pie -Wl,-z,relro,-z,now -std=c11 -D_GNU_SOURCE $warn -I"$REPO_ROOT/include" \
		"$REPO_ROOT/guest/venus_guestd.c" \
		-o "$out/venus_guestd_asan" -ldl -lpthread -lm
	build_c libvenus_test_vaapi_shim \
		gcc $san -shared -fPIC -std=c11 -D_GNU_SOURCE $warn \
		-I"$REPO_ROOT/include" -I"$REPO_ROOT/guest" \
		"$REPO_ROOT/tests/venus_test_vaapi_shim.c" \
		-o "$out/libvenus_test_vaapi_shim.so"
	build_c libvenus_test_vaapi_shim_tsan \
		gcc -fsanitize=thread -fno-omit-frame-pointer -O1 -g -shared -fPIC -std=c11 -D_GNU_SOURCE $warn \
		-I"$REPO_ROOT/include" -I"$REPO_ROOT/guest" \
		"$REPO_ROOT/tests/venus_test_vaapi_shim.c" \
		-o "$out/libvenus_test_vaapi_shim_tsan.so"
	build_c venus_guestd_tsan \
		gcc -fsanitize=thread -fno-omit-frame-pointer -O1 -g -std=c11 -D_GNU_SOURCE $warn \
		-I"$REPO_ROOT/include" \
		"$REPO_ROOT/guest/venus_guestd.c" \
		-o "$out/venus_guestd_tsan" -ldl -lpthread -lm
	build_c venus_guestd_sec_test_tsan \
		gcc -O1 -g -std=c11 -D_GNU_SOURCE $warn -I"$REPO_ROOT/include" \
		"$REPO_ROOT/tests/venus_guestd_sec_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_guestd_sec_test_tsan" -ldl -lpthread -lm
	build_c venus_vk_icd_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_vk_icd_test.c" \
		"$REPO_ROOT/lib/venus_vk/venus_vk_icd.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_vk_icd_test" -ldl -lpthread -lm
	build_c venus_kms_m4_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_kms_m4_test.c" \
		"$REPO_ROOT/lib/venus_vk/venus_vk_icd.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_kms_m4_test" -ldl -lpthread -lm
	build_c venus_perf_concurrency_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_perf_concurrency_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_perf_concurrency_test" -ldl -lpthread -lm
	build_c venus_multictx_border_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_multictx_border_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_multictx_border_test" -lpthread -lm
	build_c venus_video_worker_respawn_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_video_worker_respawn_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_video_worker_respawn_test" -lpthread -lm
	build_c venus_ch0_recovery_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_ch0_recovery_test.c" \
		"$REPO_ROOT/vmm/gpu_microvm/venus_pci_dev.c" \
		"$REPO_ROOT/vmm/gpu_microvm/venus_capture_policy.c" \
		"$REPO_ROOT/vmm/gpu_microvm/pci_bus.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_ch0_recovery_test" -lpthread -lm
	build_c venus_vaapi_enc_policy_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_vaapi_enc_policy_test.c" \
		-o "$out/venus_vaapi_enc_policy_test"
	build_c venus_capture_policy_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus -I"$REPO_ROOT/vmm/gpu_microvm" \
		"$REPO_ROOT/tests/venus_capture_policy_test.c" \
		"$REPO_ROOT/vmm/gpu_microvm/venus_capture_policy.c" \
		-o "$out/venus_capture_policy_test"
	build_c venus_guestd_blob_import_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_guestd_blob_import_test.c" \
		-o "$out/venus_guestd_blob_import_test"
	build_c venus_guestd_vk_mem_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_guestd_vk_mem_test.c" \
		-o "$out/venus_guestd_vk_mem_test"
	build_c venus_exact_sync_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn -I"$REPO_ROOT/guest" \
		"$REPO_ROOT/tests/venus_exact_sync_test.c" \
		-o "$out/venus_exact_sync_test"
	build_c venus_guest_crash_recovery_test \
		gcc -O1 -g -fsanitize=undefined -fno-omit-frame-pointer -std=c11 -D_GNU_SOURCE \
		-Wall -Wextra -Werror -I"$REPO_ROOT/include" \
		"$REPO_ROOT/tests/venus_guest_crash_recovery_test.c" \
		-o "$out/venus_guest_crash_recovery_test" -lpthread
	build_c libvenus_sync_hook_ci \
		gcc -O2 -Wall -Wextra -Werror -std=c11 -shared -fPIC -fvisibility=hidden \
		"$REPO_ROOT/guest/venus_sync_hook.c" \
		-o "$out/libvenus_sync_hook.so" -ldl -lpthread
	build_c libmock_vk_cbc \
		gcc -O1 -g -std=c11 -D_GNU_SOURCE -DMOCK_ICD_ONLY -shared -fPIC $warn \
		"$REPO_ROOT/tests/venus_sync_hook_border_test.c" \
		-o "$out/libmock_vk_cbc.so"
	build_c venus_sync_hook_border_test \
		gcc -O1 -g -std=c11 -D_GNU_SOURCE $warn \
		"$REPO_ROOT/tests/venus_sync_hook_border_test.c" \
		-L"$out" -lmock_vk_cbc -Wl,-rpath,"$out" \
		-o "$out/venus_sync_hook_border_test" -ldl
	build_c libmock_vk_rb \
		gcc -O1 -g -std=c11 -D_GNU_SOURCE -DMOCK_ICD_ONLY -shared -fPIC $warn \
		"$REPO_ROOT/tests/venus_sync_hook_readback_test.c" \
		-o "$out/libmock_vk_rb.so"
	build_c venus_sync_hook_readback_test \
		gcc -O1 -g -std=c11 -D_GNU_SOURCE $warn \
		"$REPO_ROOT/tests/venus_sync_hook_readback_test.c" \
		-L"$out" -Wl,--no-as-needed -lmock_vk_rb -Wl,-rpath,"$out" \
		-o "$out/venus_sync_hook_readback_test" -ldl -lpthread

	# 3. Permanent defensive security validation suites
	build_c venus_vmm_host_sec_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn $inc_venus \
		"$REPO_ROOT/tests/venus_vmm_host_sec_test.c" \
		"$REPO_ROOT/vmm/gpu_microvm/venus_pci_dev.c" \
		"$REPO_ROOT/vmm/gpu_microvm/venus_capture_policy.c" \
		"$REPO_ROOT/vmm/gpu_microvm/pci_bus.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		"$REPO_ROOT/lib/venus_vk/venus_vk_icd.c" \
		-o "$out/venus_vmm_host_sec_test" -ldl -lpthread -lm
	build_c venus_mesa_sec_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn \
		-I"$REPO_ROOT/tests/mesa_shims" \
		-I"$REPO_ROOT/include" -I"$REPO_ROOT/include/graphics" \
		"$REPO_ROOT/tests/venus_mesa_sec_test.c" \
		"$REPO_ROOT/lib/venus_vk/mesa/vn_renderer_renku.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_mesa_sec_test" -lpthread -lm
	build_c venus_guestd_sec_test \
		gcc $san -std=c11 -D_GNU_SOURCE $warn -I"$REPO_ROOT/include" \
		"$REPO_ROOT/tests/venus_guestd_sec_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/venus_guestd_sec_test" -ldl -lpthread -lm

	run_c_step() {
		local name="$1" collect_sec="$2"; shift 2
		local log="$out/$name.run.log"
		local t0 t1 rc=0
		t0="$(ms_now)"
		"$@" >"$log" 2>&1 || rc=$?
		t1="$(ms_now)"
		if [ "$rc" -eq 0 ]; then
			printf "  [RUN  ] %-30s PASS (%5d ms)\n" "$name" $((t1 - t0))
		else
			printf "  [RUN  ] %-30s FAIL rc=%d (%5d ms)\n" "$name" "$rc" $((t1 - t0))
			tail -n 40 "$log" >&2
			fail_hard "Mode C test failed: $name (rc=$rc)"
		fi
		if [ "$collect_sec" -eq 1 ]; then
			record_sec_lines "$log"
		fi
	}

	local ubsan_opts="print_stacktrace=1:halt_on_error=1"
	local asan_strict="detect_leaks=1:halt_on_error=1:abort_on_error=0"
	local asan_noleak="detect_leaks=0:halt_on_error=1:abort_on_error=0"

	# Existing pure-logic & unit regression tests (strict LSan)
	for t in venus_boot_probe_test venus_audio_route_test venus_display_logic_test venus_vaapi_enc_policy_test venus_capture_policy_test; do
		run_c_step "$t" 0 env ASAN_OPTIONS="$asan_strict" UBSAN_OPTIONS="$ubsan_opts" "$out/$t"
	done

	# Existing E2E suites on forced Lavapipe (detect_leaks=0 due to host Mesa/dbus/drm driver leaks)
	run_c_step venus_vk_icd_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_vk_icd_test" --guestd "$out/venus_guestd_asan"
	run_c_step venus_kms_m4_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_kms_m4_test" --guestd "$out/venus_guestd_asan"
	run_c_step venus_perf_concurrency_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_perf_concurrency_test" --guestd "$out/venus_guestd_asan" \
		--vaapi-helper "$out/libvenus_test_vaapi_shim.so"
	run_c_step venus_multictx_border_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_multictx_border_test" "$out/venus_guestd_asan"
	run_c_step venus_video_worker_respawn_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_video_worker_respawn_test" "$out/venus_guestd_asan" \
		"$out/libvenus_test_vaapi_shim.so"
	run_c_step venus_ch0_recovery_test 0 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_ch0_recovery_test" --guestd "$out/venus_guestd_asan"
	run_c_step venus_guestd_blob_import_test 0 \
		env ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_guestd_blob_import_test"
	run_c_step venus_guestd_vk_mem_test 0 \
		env ASAN_OPTIONS="$asan_strict" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_guestd_vk_mem_test"
	run_c_step venus_exact_sync_test 0 \
		env ASAN_OPTIONS="$asan_strict" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_exact_sync_test"
	run_c_step venus_guest_crash_recovery_test 0 \
		env UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_guest_crash_recovery_test"
	if command -v cargo >/dev/null 2>&1; then
		run_c_step gpu_microvm_rs_test 0 \
			cargo test --manifest-path "$REPO_ROOT/vmm/gpu_microvm_rs/Cargo.toml"
	fi
	run_c_step venus_guest_firmware_test 0 \
		"$REPO_ROOT/tests/venus_guest_firmware_test.sh"
	run_c_step venus_launch_rotation_test 0 \
		"$REPO_ROOT/tests/venus_launch_rotation_test.sh"
	run_c_step venus_sync_hook_border_test 0 \
		env LD_PRELOAD="$out/libvenus_sync_hook.so" \
		"$out/venus_sync_hook_border_test"
	run_c_step venus_sync_hook_readback_test 0 \
		env LD_PRELOAD="$out/libvenus_sync_hook.so" \
		"$out/venus_sync_hook_readback_test"

	# Security suites (run with --audit so every SEC-XX emits a structured verdict)
	run_c_step venus_vmm_host_sec_test 1 \
		env ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_vmm_host_sec_test" --audit --mode C
	run_c_step venus_mesa_sec_test 1 \
		env ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_mesa_sec_test" --audit --mode C
	run_c_step venus_scripts_sec_test 1 \
		"$REPO_ROOT/tests/venus_scripts_sec_test.sh" --audit --mode C
	run_c_step venus_guestd_sec_test 1 \
		env VK_DRIVER_FILES="$lvp_icd" ASAN_OPTIONS="$asan_noleak" UBSAN_OPTIONS="$ubsan_opts" \
		"$out/venus_guestd_sec_test" --guestd "$out/venus_guestd_asan" \
		--vaapi-helper "$out/libvenus_test_vaapi_shim.so" --audit --mode C
	run_c_step venus_guestd_sec06_tsan 1 \
		env VK_DRIVER_FILES="$lvp_icd" TSAN_OPTIONS="halt_on_error=1" \
		"$out/venus_guestd_sec_test_tsan" --guestd "$out/venus_guestd_tsan" \
		--only SEC-06 --strict --mode C
	run_c_step venus_guestd_sec65_tsan 1 \
		env VK_DRIVER_FILES="$lvp_icd" TSAN_OPTIONS="halt_on_error=1" \
		"$out/venus_guestd_sec_test_tsan" --guestd "$out/venus_guestd_tsan" \
		--vaapi-helper "$out/libvenus_test_vaapi_shim_tsan.so" \
		--only SEC-65 --strict --mode C
}

# ==============================================================================
# MODE B2: Linux Guest MicroVM QEMU TCG (renku_venus.ko + venus_guestd)
# ==============================================================================
run_mode_b2() {
	echo "=================================================================="
	echo "MODE B2: Linux Guest MicroVM QEMU TCG ($GUEST_IMAGE_DIR)"
	echo "=================================================================="

	local bzimage="$GUEST_IMAGE_DIR/bzImage"
	local base_initrd="$GUEST_IMAGE_DIR/initramfs.cpio.gz"
	if [ ! -f "$base_initrd" ] && [ -f "$GUEST_IMAGE_DIR/prod_sec24.cpio.gz" ]; then
		base_initrd="$GUEST_IMAGE_DIR/prod_sec24.cpio.gz"
	fi
	if [ ! -f "$bzimage" ] || [ ! -f "$base_initrd" ]; then
		fail_hard "Mode B2 requires bzImage and initramfs.cpio.gz (or prod_sec24.cpio.gz) in '$GUEST_IMAGE_DIR'"
		return
	fi

	local out="$WORK_DIR/mode_b2"
	mkdir -p "$out/overlay/bin" "$out/overlay/lib"

	if ! gcc -O2 -std=c11 -Wall -Wextra -Werror \
		"$REPO_ROOT/tests/venus_guest_kmod_sec_test.c" \
		-o "$out/overlay/bin/venus_guest_kmod_sec_test" >"$out/kmod_build.log" 2>&1; then
		cat "$out/kmod_build.log" >&2
		fail_hard "Mode B2 build failed: venus_guest_kmod_sec_test"
		return
	fi
	if ! gcc -O2 -std=c11 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter -Werror \
		-I"$REPO_ROOT/include" \
		"$REPO_ROOT/tests/venus_guestd_sec_test.c" \
		"$REPO_ROOT/lib/venus/venus_client.c" \
		-o "$out/overlay/bin/venus_guestd_sec_test" -ldl -lpthread -lm >"$out/guestd_test_build.log" 2>&1; then
		cat "$out/guestd_test_build.log" >&2
		fail_hard "Mode B2 build failed: venus_guestd_sec_test"
		return
	fi
	if ! gcc -O2 -shared -fPIC -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror \
		-I"$REPO_ROOT/include" -I"$REPO_ROOT/guest" \
		"$REPO_ROOT/tests/venus_test_vaapi_shim.c" \
		-o "$out/overlay/lib/libvenus_test_vaapi_shim.so" >"$out/vaapi_shim_build.log" 2>&1; then
		cat "$out/vaapi_shim_build.log" >&2
		fail_hard "Mode B2 build failed: libvenus_test_vaapi_shim.so"
		return
	fi

	# Static C PID-1 wrapper for Leg B2-prod (SEC-24): forks a root watcher
	# then execs real production /init (guest_init -> venus_guestd) as PID 1,
	# working cleanly with 0 BusyBox / 0 /bin/sh in hardened initramfs.
	cat > "$out/sec24_boot.c" <<'EOF'
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static bool
status_matches(const char *path, bool require_ppid1)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	char buf[4096];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	if (strstr(buf, "Seccomp:\t2\n") == NULL)
		return false;
	if (require_ppid1 && strstr(buf, "PPid:\t1\n") == NULL)
		return false;
	return true;
}

static bool
guestd_and_pid1_have_seccomp2(void)
{
	if (!status_matches("/proc/1/status", false))
		return false;
	DIR *d = opendir("/proc");
	if (d == NULL)
		return false;
	bool guestd_ready = false;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] < '1' || de->d_name[0] > '9')
			continue;
		char *end = NULL;
		long pid = strtol(de->d_name, &end, 10);
		if (end == de->d_name || *end != '\0' || pid <= 0)
			continue;
		char cpath[64], comm[64];
		snprintf(cpath, sizeof(cpath), "/proc/%ld/comm", pid);
		int fd = open(cpath, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		ssize_t n = read(fd, comm, sizeof(comm) - 1);
		close(fd);
		if (n <= 0)
			continue;
		comm[n] = '\0';
		char *nl = strchr(comm, '\n');
		if (nl != NULL)
			*nl = '\0';
		if (strcmp(comm, "venus_guestd") == 0) {
			char spath[64];
			snprintf(spath, sizeof(spath), "/proc/%ld/status", pid);
			/* Match only primary venus_guestd (PID 1 or direct child of PID 1),
			 * never --vaapi-worker or --vaapi-zygote. */
			if (status_matches(spath, pid != 1)) {
				guestd_ready = true;
				break;
			}
		}
	}
	closedir(d);
	return guestd_ready;
}

int
main(void)
{
	pid_t child = fork();
	if (child == 0) {
		setenv("HOME", "/tmp", 1);
		setenv("PATH", "/bin:/usr/bin:/sbin:/usr/sbin", 1);
		setenv("LD_LIBRARY_PATH", "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/lib", 1);

		/* Wait up to 20s in TCG for PID 1 (guest_init) and primary
		 * venus_guestd to both enter seccomp mode 2. */
		for (int i = 0; i < 200; i++) {
			if (guestd_and_pid1_have_seccomp2())
				break;
			usleep(100000);
		}
		usleep(200000);

		int rc = 1;
		pid_t t = fork();
		if (t == 0) {
			char *argv[] = {
				"/bin/venus_guest_kmod_sec_test",
				"--only", "SEC-24",
				"--audit", "--mode", "B2",
				NULL
			};
			execv(argv[0], argv);
			_exit(127);
		} else if (t > 0) {
			int st = 0;
			if (waitpid(t, &st, 0) > 0 && WIFEXITED(st))
				rc = WEXITSTATUS(st);
		}
		printf("MODE_B2_SEC24_DONE rc=%d\n", rc);
		fflush(stdout);
		sync();
		reboot(LINUX_REBOOT_CMD_POWER_OFF);
		_exit(rc);
	}

	char *init_argv[] = { "/init", "--loopback", "/tmp/sec24.sock", NULL };
	execv("/init", init_argv);
	perror("execv(/init)");
	sync();
	reboot(LINUX_REBOOT_CMD_POWER_OFF);
	return 1;
}
EOF

	# Static C runner for Leg B2-kmod (SEC-27 + venus_guestd_sec_test):
	# requires zero /bin/sh or BusyBox in the hardened initramfs.
	cat > "$out/sec_b2_runner.c" <<'EOF'
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int
run_cmd(char *const argv[])
{
	pid_t p = fork();
	if (p == 0) {
		execv(argv[0], argv);
		perror(argv[0]);
		_exit(127);
	}
	if (p < 0)
		return 1;
	int st = 0;
	if (waitpid(p, &st, 0) < 0)
		return 1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

static void
write_file_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	ssize_t wr = write(fd, s, strlen(s));
	(void)wr;
	close(fd);
}

int
main(void)
{
	setenv("HOME", "/tmp", 1);
	setenv("PATH", "/bin:/usr/bin:/sbin:/usr/sbin", 1);
	setenv("LD_LIBRARY_PATH", "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/lib", 1);

	(void)mkdir("/proc", 0555);
	(void)mkdir("/sys", 0555);
	(void)mkdir("/dev", 0755);
	(void)mkdir("/tmp", 01777);
	(void)mount("proc", "/proc", "proc", 0, NULL);
	(void)mount("sysfs", "/sys", "sysfs", 0, NULL);
	(void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	(void)mount("tmpfs", "/tmp", "tmpfs", 0, NULL);

	printf("=== MODE B2 GUEST START ===\n");
	struct utsname u;
	if (uname(&u) == 0)
		printf("%s %s %s %s\n", u.sysname, u.release, u.version, u.machine);
	fflush(stdout);

	int mfd = open("/lib/modules/renku_venus.ko", O_RDONLY | O_CLOEXEC);
	if (mfd < 0 || (syscall(SYS_finit_module, mfd, "", 0) != 0 && errno != EEXIST)) {
		printf("INSMOD_FAIL errno=%d\n", errno);
		fflush(stdout);
	}
	if (mfd >= 0)
		close(mfd);

	write_file_str("/sys/bus/pci/drivers/renku_venus/new_id", "1af4 1110\n");

	char *kmod_argv[] = {
		"/bin/venus_guest_kmod_sec_test",
		"--only", "SEC-27",
		"--audit", "--mode", "B2",
		NULL
	};
	int rc_kmod = run_cmd(kmod_argv);

	char *guestd_argv[] = {
		"/bin/venus_guestd_sec_test",
		"--guestd", "/bin/venus_guestd",
		"--vaapi-helper", "/lib/libvenus_test_vaapi_shim.so",
		"--audit", "--mode", "B2",
		NULL
	};
	int rc_guestd = run_cmd(guestd_argv);

	DIR *d = opendir("/sys/bus/pci/drivers/renku_venus");
	if (d != NULL) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (strncmp(de->d_name, "0000:", 5) == 0)
				write_file_str("/sys/bus/pci/drivers/renku_venus/unbind", de->d_name);
		}
		closedir(d);
	}
	(void)syscall(SYS_delete_module, "renku_venus", 0);

	printf("MODE_B2_DONE rc=%d\n", rc_kmod + rc_guestd);
	fflush(stdout);
	sync();
	reboot(LINUX_REBOOT_CMD_POWER_OFF);
	return 0;
}
EOF

	if ! gcc -O2 -std=c11 -Wall -Wextra -Werror -static \
		"$out/sec24_boot.c" -o "$out/overlay/sec24_boot" >"$out/sec24_boot_build.log" 2>&1; then
		cat "$out/sec24_boot_build.log" >&2
		fail_hard "Mode B2 build failed: sec24_boot"
		return
	fi
	if ! gcc -O2 -std=c11 -Wall -Wextra -Werror -static \
		"$out/sec_b2_runner.c" -o "$out/overlay/sec_b2_runner" >"$out/sec_b2_runner_build.log" 2>&1; then
		cat "$out/sec_b2_runner_build.log" >&2
		fail_hard "Mode B2 build failed: sec_b2_runner"
		return
	fi

	(cd "$out/overlay" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -1) > "$out/overlay.cpio.gz"
	cat "$base_initrd" "$out/overlay.cpio.gz" > "$out/combined.cpio.gz"

	# Leg 1: Production hardened /init (guest_init -> venus_guestd) posture (SEC-24)
	local log_sec24="$out/serial_b2_sec24.log"
	local t0 t1 rc_sec24=0
	t0="$(ms_now)"
	timeout -k 5 90 qemu-system-x86_64 \
		-machine q35 -accel tcg,thread=multi -cpu max,-avx,-avx2,-fma -smp "$(nproc)" \
		-m 768 -display none -monitor none -nic none -no-reboot \
		-kernel "$bzimage" \
		-initrd "$out/combined.cpio.gz" \
		-append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 rdinit=/sec24_boot quiet panic=-1" \
		-object memory-backend-ram,id=shm0,size=16M \
		-device ivshmem-plain,memdev=shm0 \
		-serial file:"$log_sec24" </dev/null || rc_sec24=$?
	t1="$(ms_now)"
	printf "  [QEMU ] %-30s rc=%d (%5d ms)\n" "mode_b2_tcg_sec24" "$rc_sec24" $((t1 - t0))

	if [ "$rc_sec24" -ne 0 ] || ! grep -q 'MODE_B2_SEC24_DONE rc=0' "$log_sec24"; then
		tail -n 40 "$log_sec24" >&2
		fail_hard "Mode B2 TCG SEC-24 guest failed (qemu_rc=$rc_sec24)"
	elif grep -qE 'Kernel panic|BUG:|Oops:|Call Trace:' "$log_sec24"; then
		grep -nE 'Kernel panic|BUG:|Oops:|Call Trace:' "$log_sec24" | head -n 20 >&2
		fail_hard "Mode B2 TCG SEC-24 guest kernel error detected"
	elif grep -qE 'finit_module\([^)]*\) failed' "$log_sec24"; then
		grep -nE 'finit_module\([^)]*\) failed' "$log_sec24" | head -n 20 >&2
		fail_hard "Mode B2 TCG SEC-24 guest module load failed"
	elif ! grep -q 'virglrenderer Venus active' "$log_sec24"; then
		tail -n 30 "$log_sec24" >&2
		fail_hard "Mode B2 TCG SEC-24 guest did not activate virglrenderer Venus (VENUS_FEAT_VIRGL_VENUS)"
	else
		record_sec_lines "$log_sec24"
	fi

	# Leg 2: renku_venus.ko (SEC-27) + venus_guestd_sec_test (PCI/loopback/VA-API)
	local log="$out/serial_b2.log"
	local rc=0
	t0="$(ms_now)"
	timeout -k 5 90 qemu-system-x86_64 \
		-machine q35 -accel tcg,thread=multi -cpu max,-avx,-avx2,-fma -smp "$(nproc)" \
		-m 768 -display none -monitor none -nic none -no-reboot \
		-kernel "$bzimage" \
		-initrd "$out/combined.cpio.gz" \
		-append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 rdinit=/sec_b2_runner quiet panic=-1" \
		-object memory-backend-ram,id=shm0,size=16M \
		-device ivshmem-plain,memdev=shm0 \
		-serial file:"$log" </dev/null || rc=$?
	t1="$(ms_now)"
	printf "  [QEMU ] %-30s rc=%d (%5d ms)\n" "mode_b2_tcg" "$rc" $((t1 - t0))

	if [ "$rc" -ne 0 ] || ! grep -q 'MODE_B2_DONE rc=0' "$log"; then
		tail -n 40 "$log" >&2
		fail_hard "Mode B2 TCG guest failed (qemu_rc=$rc)"
		return
	fi
	if grep -qE 'Kernel panic|BUG:|Oops:|Call Trace:' "$log"; then
		grep -nE 'Kernel panic|BUG:|Oops:|Call Trace:' "$log" | head -n 20 >&2
		fail_hard "Mode B2 TCG guest kernel error detected"
		return
	fi
	record_sec_lines "$log"
}

# ==============================================================================
# MODE A: RenkuOS Full-System QEMU (A3 TCG, A1 KVM+VT-d, A2 KVM+AMD-Vi)
# ==============================================================================
run_mode_a_leg() {
	local leg_name="$1"
	local timeout_sec="$2"
	local guest_script="$3"
	shift 3

	local out="$WORK_DIR/mode_a/$leg_name"
	mkdir -p "$out"
	local img="$out/haiku.image"
	local vars="$out/OVMF_VARS.fd"
	local log="$out/serial.log"

	local ovmf_code ovmf_vars
	ovmf_code="$(find_ovmf_code)" || { fail_hard "OVMF_CODE firmware not found"; return; }
	ovmf_vars="$(find_ovmf_vars)" || { fail_hard "OVMF_VARS firmware not found"; return; }

	cp --reflink=auto "$RENKU_IMAGE" "$img"
	cp "$ovmf_vars" "$vars"
	local offset
	offset="$(get_bfs_offset "$img")"
	[ -n "$offset" ] || { fail_hard "Failed to locate BFS partition (0xeb) in $RENKU_IMAGE"; return; }

	cat > "$out/job" <<'EOF'
job x-vnd.Renku-sec-harness {
	launch /bin/sh /boot/home/run_harness.sh
	legacy
}
EOF
	cat > "$out/run_harness.sh" <<EOF
#!/bin/sh
exec > /boot/home/harness.out 2>&1
export LIBRARY_PATH="/boot/home/lib:/boot/system/lib:/boot/home/config/lib"
echo "=== HARNESS START ($leg_name) ==="
ls -la /dev/misc/nvmm 2>&1 || echo "NO /dev/misc/nvmm"
rc=0
$guest_script
echo "HARNESS_RC=\$rc"
echo "=== HARNESS END ($leg_name) ==="
sync
shutdown -r -q
EOF
	chmod +x "$out/run_harness.sh"

	local nvmm_dir="$RENKU_TESTS_DIR/add-ons/kernel/drivers/nvmm"
	local venus_dir="$RENKU_TESTS_DIR/libs/venus"

	local existing_haiku_pkg=""
	if [ -n "$HAIKU_HPKG" ] && [ -f "$HAIKU_HPKG" ]; then
		existing_haiku_pkg="$(printf 'ls /myfs/system/packages\nexit\n' \
			| "$BFS_SHELL" --start-offset "$offset" "$img" 2>/dev/null \
			| grep -oE 'haiku-r1[^[:space:]]+\.hpkg' | head -n 1 || true)"
	fi

	local bfs_log="$out/bfs_inject.log"
	{
		echo "mkdir /myfs/system/settings/launch"
		echo "mkdir /myfs/home/lib"
		echo "mkdir /myfs/home/scripts"
		if [ -n "$HAIKU_HPKG" ] && [ -f "$HAIKU_HPKG" ]; then
			if [ -n "$existing_haiku_pkg" ]; then
				echo "rm /myfs/system/packages/$existing_haiku_pkg"
				echo "cp :$HAIKU_HPKG /myfs/system/packages/$existing_haiku_pkg"
			else
				echo "cp :$HAIKU_HPKG /myfs/system/packages/haiku.hpkg"
			fi
		fi
		if [ -n "$RENKU_LIBS_DIR" ]; then
			[ -f "$RENKU_LIBS_DIR/venus/libvenus_transport.so" ] && \
				echo "cp :$RENKU_LIBS_DIR/venus/libvenus_transport.so /myfs/home/lib/libvenus_transport.so"
			[ -f "$RENKU_LIBS_DIR/venus_vk/libvulkan_renku_venus.so" ] && \
				echo "cp :$RENKU_LIBS_DIR/venus_vk/libvulkan_renku_venus.so /myfs/home/lib/libvulkan_renku_venus.so"
		fi
		echo "cp :$out/job /myfs/system/settings/launch/sec-harness"
		echo "cp :$out/run_harness.sh /myfs/home/run_harness.sh"
		for bin in libnvmm_hlt_wlock libnvmm_iommu_lifetime libnvmm_sec_test libnvmm_iommu_sec_test; do
			[ -f "$nvmm_dir/$bin" ] && echo "cp :$nvmm_dir/$bin /myfs/home/$bin"
		done
		for bin in venus_vmm_host_sec_test venus_host_cpp_sec_test \
			venus_boot_probe_test venus_transport_test; do
			[ -f "$venus_dir/$bin" ] && echo "cp :$venus_dir/$bin /myfs/home/$bin"
		done
		echo "cp :$REPO_ROOT/tests/venus_scripts_sec_test.sh /myfs/home/venus_scripts_sec_test.sh"
		for scr in venus-color venus-gpu venus-microvm-launch; do
			[ -f "$REPO_ROOT/vmm/gpu_microvm/$scr" ] && \
				echo "cp :$REPO_ROOT/vmm/gpu_microvm/$scr /myfs/home/scripts/$scr"
		done
		echo "exit"
	} | "$BFS_SHELL" --start-offset "$offset" "$img" >"$bfs_log" 2>&1

	if grep -qE 'No space left|Failed to create|Error while writing' "$bfs_log"; then
		cat "$bfs_log" >&2
		fail_hard "Mode A leg $leg_name bfs_shell injection failed"
		return
	fi

	local t0 t1 rc=0
	t0="$(ms_now)"
	timeout -k 5 "$timeout_sec" qemu-system-x86_64 "$@" \
		-m 2048 -display none -monitor none -nic none \
		-serial file:"$log" -no-reboot \
		-drive if=pflash,format=raw,readonly=on,file="$ovmf_code" \
		-drive if=pflash,format=raw,file="$vars" \
		-drive file="$img",format=raw,if=virtio </dev/null || rc=$?
	t1="$(ms_now)"
	printf "  [QEMU ] %-30s rc=%d (%5d ms)\n" "$leg_name" "$rc" $((t1 - t0))

	"$BFS_SHELL" --start-offset "$offset" "$img" >/dev/null <<EOC || true
cp /myfs/home/harness.out :$out/harness.out
exit
EOC

	if [ "$rc" -ne 0 ] || [ ! -f "$out/harness.out" ] || ! grep -q 'HARNESS_RC=0' "$out/harness.out"; then
		[ -f "$out/harness.out" ] && tail -n 40 "$out/harness.out" >&2
		tail -n 30 "$log" >&2
		fail_hard "Mode A leg $leg_name failed (qemu_rc=$rc)"
		return
	fi
	if grep -qE 'Kernel Debugging Land|^PANIC:' "$log"; then
		grep -nE 'Kernel Debugging Land|^PANIC:' "$log" | head -n 20 >&2
		fail_hard "Mode A leg $leg_name triggered RenkuOS kernel panic / KDL"
		return
	fi
	record_sec_lines "$out/harness.out"
}

run_mode_a() {
	echo "=================================================================="
	echo "MODE A: RenkuOS Full-System QEMU ($RENKU_MODE)"
	echo "=================================================================="

	[ -f "$RENKU_IMAGE" ] || { fail_hard "RenkuOS image not found: $RENKU_IMAGE"; return; }
	[ -x "$BFS_SHELL" ] || { fail_hard "bfs_shell not executable: $BFS_SHELL"; return; }

	if [ -z "$RENKU_TESTS_DIR" ]; then
		RENKU_TESTS_DIR="$REPO_ROOT/generated.x86_64/objects/haiku/x86_64/release/tests"
	fi
	if [ -z "$RENKU_LIBS_DIR" ]; then
		RENKU_LIBS_DIR="$REPO_ROOT/generated.x86_64/objects/haiku/x86_64/release/libs"
	fi
	if [ -z "$HAIKU_HPKG" ]; then
		local cand_hpkg="$REPO_ROOT/generated.x86_64/objects/haiku/x86_64/packaging/packages/haiku.hpkg"
		if [ -f "$cand_hpkg" ] && [ "$cand_hpkg" -nt "$RENKU_IMAGE" ]; then
			HAIKU_HPKG="$cand_hpkg"
			echo "Auto-overlaying newer haiku.hpkg: $HAIKU_HPKG"
		fi
	fi

	local do_tcg=0 do_kvm=0
	case "$RENKU_MODE" in
		tcg) do_tcg=1 ;;
		kvm) do_kvm=1 ;;
		all) do_tcg=1; do_kvm=1 ;;
		auto)
			do_tcg=1
			if has_nested_kvm; then
				do_kvm=1
			fi
			;;
	esac

	if [ "$do_tcg" -eq 1 ]; then
		run_mode_a_leg "mode_a3_tcg" 180 '
if [ -x /boot/home/libnvmm_iommu_sec_test ]; then /boot/home/libnvmm_iommu_sec_test --audit --mode A3 || rc=$?; fi
if [ -x /boot/home/venus_vmm_host_sec_test ]; then /boot/home/venus_vmm_host_sec_test --audit --mode A3 || rc=$?; fi
if [ -x /boot/home/venus_host_cpp_sec_test ]; then /boot/home/venus_host_cpp_sec_test --audit --mode A3 || rc=$?; fi
if [ -x /boot/home/venus_boot_probe_test ]; then /boot/home/venus_boot_probe_test || rc=$?; fi
if [ -x /boot/home/venus_transport_test ]; then /boot/home/venus_transport_test || rc=$?; fi
/bin/sh /boot/home/venus_scripts_sec_test.sh --audit --mode A3 --script-dir /boot/home/scripts || rc=$?
' -machine q35 -accel tcg,thread=multi -smp 4 -device intel-iommu
	fi

	if [ "$do_kvm" -eq 1 ]; then
		if ! has_nested_kvm; then
			fail_hard "Mode A KVM requested but /dev/kvm with nested virtualization is unavailable"
			return
		fi

		run_mode_a_leg "mode_a1_kvm_vtd" 60 '
if [ -x /boot/home/libnvmm_hlt_wlock ]; then /boot/home/libnvmm_hlt_wlock || rc=$?; fi
if [ -x /boot/home/libnvmm_iommu_lifetime ]; then /boot/home/libnvmm_iommu_lifetime --qemu-hda || rc=$?; fi
if [ -x /boot/home/libnvmm_iommu_sec_test ]; then /boot/home/libnvmm_iommu_sec_test --audit --mode A1 || rc=$?; fi
if [ -x /boot/home/libnvmm_sec_test ]; then /boot/home/libnvmm_sec_test --hda-bdf 00:08.0 --msix-bdf 00:09.0 --disp-bdf 00:0a.0 --audit --mode A1 || rc=$?; fi
if [ -x /boot/home/libnvmm_sec_test ]; then /boot/home/libnvmm_sec_test --only SEC-40 --hda-bdf 00:07.0 --audit --mode A1 || rc=$?; fi
' -machine q35,accel=kvm,kernel-irqchip=split -cpu host -smp 4 \
  -device intel-iommu,intremap=on \
  -object memory-backend-ram,id=ivshm0,size=1M \
  -device ich9-intel-hda,addr=07.0 \
  -device ich9-intel-hda,addr=08.0,multifunction=on \
  -device ivshmem-plain,memdev=ivshm0,addr=08.1 \
  -device virtio-gpu-pci,addr=09.0 \
  -device bochs-display,addr=0a.0

		run_mode_a_leg "mode_a2_kvm_amdvi" 60 '
if [ -x /boot/home/libnvmm_hlt_wlock ]; then /boot/home/libnvmm_hlt_wlock || rc=$?; fi
if [ -x /boot/home/libnvmm_iommu_lifetime ]; then /boot/home/libnvmm_iommu_lifetime --qemu-hda || rc=$?; fi
if [ -x /boot/home/libnvmm_sec_test ]; then /boot/home/libnvmm_sec_test --hda-bdf 00:08.0 --msix-bdf 00:09.0 --disp-bdf 00:0a.0 --audit --mode A2 || rc=$?; fi
if [ -x /boot/home/libnvmm_sec_test ]; then /boot/home/libnvmm_sec_test --only SEC-40 --hda-bdf 00:07.0 --audit --mode A2 || rc=$?; fi
' -machine q35,accel=kvm -cpu host -smp 4 \
  -device amd-iommu \
  -object memory-backend-ram,id=ivshm0,size=1M \
  -device ich9-intel-hda,addr=07.0 \
  -device ich9-intel-hda,addr=08.0,multifunction=on \
  -device ivshmem-plain,memdev=ivshm0,addr=08.1 \
  -device virtio-gpu-pci,addr=09.0 \
  -device bochs-display,addr=0a.0
	fi
}

# ==============================================================================
# Execute selected modes
# ==============================================================================
if [ "$SKIP_MODE_C" -eq 0 ]; then
	run_mode_c
fi
if [ -n "$GUEST_IMAGE_DIR" ]; then
	run_mode_b2
fi
if [ -n "$RENKU_IMAGE" ] || [ -n "$BFS_SHELL" ]; then
	run_mode_a
fi

# ==============================================================================
# Evaluate SEC-XX findings against security_backlog.list
# ==============================================================================
echo "=================================================================="
echo "SECURITY EVALUATION (mode=$CI_MODE, hard_failures=$HARD_FAILURES)"
echo "=================================================================="

eval_rc=0
python3 - "$CI_MODE" "$BACKLOG_FILE" "$SEC_RESULTS" <<'PY' || eval_rc=$?
import re, sys
from collections import defaultdict

mode, backlog_path, results_path = sys.argv[1], sys.argv[2], sys.argv[3]

backlog = {}
with open(backlog_path, 'r', encoding='utf-8') as f:
    for line in f:
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        backlog[parts[0]] = parts[1] if len(parts) > 1 else 'REPRODUCED'

pat = re.compile(r'^(SEC-\d{2})\s*\|\s*STATUS=([A-Z_]+)\s*\|\s*MODE=([^|]+?)\s*\|\s*DETAIL=(.*)$')
seen = defaultdict(list)
with open(results_path, 'r', encoding='utf-8') as f:
    for raw in f:
        m = pat.match(raw.strip())
        if m:
            sec_id, status, mtag, detail = m.groups()
            seen[sec_id].append((status, mtag.strip(), detail))

if not seen:
    print("ERROR: no SEC-XX results recorded!", file=sys.stderr)
    sys.exit(1)

reproduced_ids = []
hardened_ids = []
not_repro_only_ids = []
regressions = []
graduated = []

for sec_id in sorted(seen.keys()):
    statuses = [s for s, _, _ in seen[sec_id]]
    modes = sorted(set(m for _, m, _ in seen[sec_id]))
    if 'REPRODUCED' in statuses:
        reproduced_ids.append(sec_id)
        if sec_id not in backlog:
            regressions.append((sec_id, modes))
    elif 'HARDENED' in statuses:
        hardened_ids.append(sec_id)
        if sec_id in backlog:
            graduated.append((sec_id, modes))
    else:
        not_repro_only_ids.append(sec_id)

print(f"Observed SEC IDs: {len(seen)} | REPRODUCED={len(reproduced_ids)} | "
      f"HARDENED={len(hardened_ids)} | NOT_REPRODUCED_ONLY={len(not_repro_only_ids)}")
print(f"Backlog entries : {len(backlog)}")

if graduated:
    for sec_id, modes in graduated:
        print(f"NOTICE: {sec_id} is now HARDENED in {','.join(modes)} — "
              f"remove from security_backlog.list to enforce permanently!")

if mode == 'strict':
    if reproduced_ids:
        print(f"STRICT FAIL: {len(reproduced_ids)} SEC finding(s) still REPRODUCED: "
              + ", ".join(reproduced_ids), file=sys.stderr)
        sys.exit(1)
    print("STRICT PASS: 0 SEC findings reproduced.")
    sys.exit(0)

# mode == 'ci'
if regressions:
    for sec_id, modes in regressions:
        print(f"REGRESSION FAIL: {sec_id} is NOT in security_backlog.list "
              f"yet REPRODUCED in {','.join(modes)}!", file=sys.stderr)
    sys.exit(1)

print("CI PASS: 0 regressions against security_backlog.list.")
sys.exit(0)
PY

if [ "$HARD_FAILURES" -ne 0 ] || [ "$eval_rc" -ne 0 ]; then
	echo "OVERALL: FAIL (hard_failures=$HARD_FAILURES, eval_rc=$eval_rc)" >&2
	exit 1
fi
echo "OVERALL: PASS"
exit 0
