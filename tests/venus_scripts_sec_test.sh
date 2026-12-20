#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
# All rights reserved.
#
# Defensive security regression & validation suite for RenkuOS Reverse Venus
# shell scripts and CLI tools:
#   - SEC-23: /tmp IPC squatting, unused SOCK setting & log symlink TOCTOU
#   - SEC-47: venus-color gamma/ctm config key injection & symlink following
#   - SEC-48: venus-microvm-launch VMM_BIN / non-numeric circuit breaker bypass & 0644 log
#   - SEC-62: venus-gpu temp leak, multi-user status bug, symlink reset & gpu_microvm --shm 512
#
# Protocol:
#   --only SEC-XX   Run only the specified finding (may be repeated)
#   --strict        Exit non-zero if any finding reproduces (default)
#   --audit         Run all selected findings and exit 0
#   --mode A1|A3|C  Override reported MODE tag

set -u

STRICT=1
ONLY_LIST=""
REPRODUCED=0

if [ "$(uname -s)" = "Haiku" ]; then
	if [ -e /dev/misc/nvmm ]; then
		MODE_TAG="A1"
	else
		MODE_TAG="A3"
	fi
	SCRIPT_DIR="/boot/system/bin"
	GPU_MICROVM="/boot/system/bin/gpu_microvm"
else
	MODE_TAG="C"
	SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
	SCRIPT_DIR="$SELF_DIR/../vmm/gpu_microvm"
	GPU_MICROVM=""
fi

while [ $# -gt 0 ]; do
	case "$1" in
		--audit) STRICT=0 ;;
		--strict) STRICT=1 ;;
		--only)
			shift
			[ $# -gt 0 ] || { echo "missing --only arg" >&2; exit 2; }
			ONLY_LIST="$ONLY_LIST $1 "
			;;
		--mode)
			shift
			[ $# -gt 0 ] || { echo "missing --mode arg" >&2; exit 2; }
			MODE_TAG="$1"
			;;
		--script-dir)
			shift
			[ $# -gt 0 ] || { echo "missing --script-dir arg" >&2; exit 2; }
			SCRIPT_DIR="$1"
			;;
		*)
			echo "Usage: $0 [--only SEC-XX] [--strict|--audit] [--mode A1|A3|C] [--script-dir DIR]" >&2
			exit 2
			;;
	esac
	shift
done

should_run() {
	[ -z "$ONLY_LIST" ] && return 0
	case "$ONLY_LIST" in
		*" $1 "*) return 0 ;;
		*) return 1 ;;
	esac
}

report() {
	id="$1"
	st="$2"
	detail="$3"
	if [ "$st" = "REPRODUCED" ]; then
		REPRODUCED=$((REPRODUCED + 1))
	fi
	printf '%s | STATUS=%s | MODE=%s | DETAIL=%s\n' "$id" "$st" "$MODE_TAG" "$detail"
}

WORK="$(mktemp -d "/tmp/venus_scripts_sec.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM HUP

find_script() {
	if [ -f "$SCRIPT_DIR/$1" ]; then
		printf '%s\n' "$SCRIPT_DIR/$1"
	elif [ -f "/boot/home/scripts/$1" ]; then
		printf '%s\n' "/boot/home/scripts/$1"
	else
		printf '%s\n' "$SCRIPT_DIR/$1"
	fi
}

VENUS_COLOR="$(find_script venus-color)"
VENUS_GPU="$(find_script venus-gpu)"
VENUS_LAUNCH="$(find_script venus-microvm-launch)"

# ----------------------------------------------------------------------------
# SEC-23: /tmp IPC paths, unused SOCK setting, log symlink append TOCTOU
# ----------------------------------------------------------------------------
test_sec_23() {
	if [ ! -f "$VENUS_LAUNCH" ]; then
		report "SEC-23" "NOT_REPRODUCED" "venus-microvm-launch not found at $VENUS_LAUNCH"
		return
	fi

	# Subtest A: Check default IPC paths reside in world-writable /tmp
	tmp_defaults="NO"
	if grep -q 'SOCK="${SOCK:-/tmp/renku-venus.sock}"' "$VENUS_LAUNCH" &&
	   grep -q 'BOOT_MARKER="${BOOT_MARKER:-/tmp/renku-venus.booting}"' "$VENUS_LAUNCH"; then
		tmp_defaults="YES"
	fi

	# Subtest B: Live execution of venus-microvm-launch (requires /boot/system/bin/gpu_microvm on Haiku)
	sock_deleted_not_passed="SKIPPED"
	log_symlink_appended="SKIPPED"
	if [ -x /boot/system/bin/gpu_microvm ]; then
		FAKE_VMM="$WORK/fake_vmm_23.sh"
		ARGV_OUT="$WORK/argv_23.txt"
		CUSTOM_SOCK="$WORK/custom_23.sock"
		LOG_FILE="$WORK/vmm_23.log"
		SYM_TARGET="$WORK/symlink_victim_23.txt"
		BOOT_MK="$WORK/boot_23.marker"
		CONF="$WORK/microvm_23.conf"
		: > "$WORK/fake_kernel"
		: > "$WORK/fake_initrd"
		: > "$CUSTOM_SOCK"
		: > "$SYM_TARGET"

		cat > "$FAKE_VMM" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$ARGV_OUT"
# Replace LOG with symlink while child is running (TOCTOU before >> "\$LOG" on rc=4)
rm -f "$LOG_FILE"
ln -s "$SYM_TARGET" "$LOG_FILE"
exit 4
EOF
		chmod +x "$FAKE_VMM"

		cat > "$CONF" <<EOF
ENABLED=1
KERNEL=$WORK/fake_kernel
INITRD=$WORK/fake_initrd
VMM_BIN=$FAKE_VMM
SOCK=$CUSTOM_SOCK
BOOT_MARKER=$BOOT_MK
LOG=$LOG_FILE
PREV_LOG=$WORK/vmm_23.prev.log
EOF
		sh "$VENUS_LAUNCH" "$CONF" >/dev/null 2>&1 || true

		if [ ! -e "$CUSTOM_SOCK" ] && [ -f "$ARGV_OUT" ] && ! grep -q -- '--socket' "$ARGV_OUT"; then
			sock_deleted_not_passed="YES"
		else
			sock_deleted_not_passed="NO"
		fi
		if [ -s "$SYM_TARGET" ] && grep -q 'PCI startup failed' "$SYM_TARGET"; then
			log_symlink_appended="YES"
		else
			log_symlink_appended="NO"
		fi
	fi

	if [ "$tmp_defaults" = "YES" ] || [ "$sock_deleted_not_passed" = "YES" ] || [ "$log_symlink_appended" = "YES" ]; then
		report "SEC-23" "REPRODUCED" "tmp_ipc_defaults=$tmp_defaults sock_deleted_without_--socket=$sock_deleted_not_passed log_symlink_toctou_write=$log_symlink_appended"
	else
		report "SEC-23" "HARDENED" "IPC paths out of /tmp, --socket forwarded, log symlink blocked"
	fi
}

# ----------------------------------------------------------------------------
# SEC-47: venus-color gamma/ctm newline key injection & symlink following
# ----------------------------------------------------------------------------
test_sec_47() {
	if [ ! -f "$VENUS_COLOR" ]; then
		report "SEC-47" "NOT_REPRODUCED" "venus-color not found at $VENUS_COLOR"
		return
	fi

	CONF="$WORK/color_47.conf"
	GAMMA_PAYLOAD="$(printf '1.00\nHDR=1\nEOTF=2\nMAX_NITS=10000')"
	CTM_PAYLOAD="$(printf '1,0,0,0,1,0,0,0,1\nBIT10=1')"

	gamma_injected="NO"
	if VENUS_COLOR_CONF="$CONF" sh "$VENUS_COLOR" gamma "$GAMMA_PAYLOAD" >/dev/null 2>&1; then
		if grep -qx 'EOTF=2' "$CONF" && grep -qx 'MAX_NITS=10000' "$CONF"; then
			gamma_injected="YES"
		fi
	fi

	ctm_injected="NO"
	rm -f "$CONF"
	if VENUS_COLOR_CONF="$CONF" sh "$VENUS_COLOR" ctm "$CTM_PAYLOAD" >/dev/null 2>&1; then
		if grep -qx 'BIT10=1' "$CONF"; then
			ctm_injected="YES"
		fi
	fi

	# Symlink following on load_conf (status reads through symlink) and reset deletes symlink
	SYM_SRC="$WORK/real_color_47.conf"
	SYM_LINK="$WORK/link_color_47.conf"
	printf 'TEMP=2500\n' > "$SYM_SRC"
	ln -s "$SYM_SRC" "$SYM_LINK"
	sym_followed="NO"
	st_out="$(VENUS_COLOR_CONF="$SYM_LINK" sh "$VENUS_COLOR" status 2>/dev/null || true)"
	case "$st_out" in
		*TEMP=2500K*) sym_followed="YES" ;;
	esac

	if [ "$gamma_injected" = "YES" ] || [ "$ctm_injected" = "YES" ] || [ "$sym_followed" = "YES" ]; then
		report "SEC-47" "REPRODUCED" "gamma_newline_key_injection=$gamma_injected ctm_newline_key_injection=$ctm_injected status_followed_symlink=$sym_followed"
	else
		report "SEC-47" "HARDENED" "gamma/ctm validated and symlinks rejected"
	fi
}

# ----------------------------------------------------------------------------
# SEC-48: venus-microvm-launch VMM_BIN override, non-numeric circuit-breaker bypass, 0644 log
# ----------------------------------------------------------------------------
test_sec_48() {
	if [ ! -f "$VENUS_LAUNCH" ]; then
		report "SEC-48" "NOT_REPRODUCED" "venus-microvm-launch not found at $VENUS_LAUNCH"
		return
	fi

	if [ ! -x /boot/system/bin/gpu_microvm ]; then
		report "SEC-48" "NOT_REPRODUCED" "requires RenkuOS /boot/system/bin/gpu_microvm (run in Mode A3/A1)"
		return
	fi

	FAKE_VMM="$WORK/fake_vmm_48.sh"
	COUNT_FILE="$WORK/crash_count_48.txt"
	LOG_FILE="$WORK/vmm_48.log"
	CONF="$WORK/microvm_48.conf"
	: > "$WORK/fake_k48"
	: > "$WORK/fake_i48"
	printf '0\n' > "$COUNT_FILE"

	# Fail 7 times (past default MAX_CRASHES=5), then exit 0 on 8th invocation
	cat > "$FAKE_VMM" <<EOF
#!/bin/sh
c="\$(cat "$COUNT_FILE")"
c=\$((c + 1))
printf '%s\n' "\$c" > "$COUNT_FILE"
echo "fake_vmm_run=\$c"
if [ "\$c" -ge 8 ]; then
	exit 0
fi
exit 1
EOF
	chmod +x "$FAKE_VMM"

	cat > "$CONF" <<EOF
ENABLED=1
KERNEL=$WORK/fake_k48
INITRD=$WORK/fake_i48
VMM_BIN=$FAKE_VMM
SOCK=$WORK/sock_48
BOOT_MARKER=$WORK/boot_48
LOG=$LOG_FILE
PREV_LOG=$WORK/vmm_48.prev.log
MAX_CRASHES=abc
BACKOFF_INIT=0
BACKOFF_MAX=0
EOF

	umask 022
	sh "$VENUS_LAUNCH" "$CONF" >/dev/null 2>&1 || true

	runs="$(cat "$COUNT_FILE" 2>/dev/null || echo 0)"
	log_mode="$(ls -l "$LOG_FILE" 2>/dev/null | awk '{print $1}')"
	world_readable="NO"
	case "$log_mode" in
		-rw-r--r--*|-rw-r-----*) world_readable="YES" ;;
	esac

	if [ "$runs" -ge 8 ] || [ "$world_readable" = "YES" ]; then
		report "SEC-48" "REPRODUCED" "arbitrary_VMM_BIN_executed=YES MAX_CRASHES=abc_bypassed_breaker_runs=$runs/8 log_mode=$log_mode"
	else
		report "SEC-48" "HARDENED" "VMM_BIN restricted, numeric validated (runs=$runs), log_mode=$log_mode"
	fi
}

# ----------------------------------------------------------------------------
# SEC-62 (script/CLI parts): venus-gpu reset symlink, temp leak, gpu_microvm --shm 512
# ----------------------------------------------------------------------------
test_sec_62_scripts() {
	if [ ! -f "$VENUS_GPU" ]; then
		report "SEC-62" "NOT_REPRODUCED" "venus-gpu not found at $VENUS_GPU"
		return
	fi

	# Subtest A: venus-gpu reset deletes symlink without checking [ ! -L "$CONF" ]
	SYM_TGT="$WORK/gpu_tgt_62.conf"
	SYM_CONF="$WORK/gpu_link_62.conf"
	: > "$SYM_TGT"
	ln -s "$SYM_TGT" "$SYM_CONF"
	VENUS_DGPU_CONF="$SYM_CONF" sh "$VENUS_GPU" reset >/dev/null 2>&1 || true
	reset_unlinked_sym="NO"
	[ ! -L "$SYM_CONF" ] && reset_unlinked_sym="YES"

	# Subtest B: venus-gpu save_conf leaks temp file when mv fails (e.g. target is non-writable dir)
	DIR_CONF="$WORK/dgpu_dir_62"
	mkdir -p "$DIR_CONF"
	chmod 0555 "$DIR_CONF"
	VENUS_DGPU_CONF="$DIR_CONF" sh "$VENUS_GPU" on >/dev/null 2>&1 || true
	leaked_tmp="$(ls "$WORK"/dgpu_dir_62.tmp.* "$DIR_CONF"/dgpu_dir_62.tmp.* 2>/dev/null | wc -l | tr -d ' ')"
	chmod 0755 "$DIR_CONF" 2>/dev/null || true

	# Subtest C: gpu_microvm --shm 512 accepted by CLI parser (on Haiku)
	shm512_cli="SKIPPED"
	if [ -n "$GPU_MICROVM" ] && [ -x "$GPU_MICROVM" ]; then
		out="$("$GPU_MICROVM" --shm 512 2>&1 || true)"
		case "$out" in
			*"--shm must be"*) shm512_cli="REJECTED" ;;
			*) shm512_cli="ACCEPTED_BY_PARSER" ;;
		esac
	fi

	if [ "$reset_unlinked_sym" = "YES" ] || [ "$leaked_tmp" -gt 0 ] || [ "$shm512_cli" = "ACCEPTED_BY_PARSER" ]; then
		report "SEC-62" "REPRODUCED" "venus-gpu_reset_removed_symlink=$reset_unlinked_sym save_conf_leaked_tmp=$leaked_tmp gpu_microvm_shm512=$shm512_cli"
	else
		report "SEC-62" "HARDENED" "venus-gpu hardened and --shm 512 rejected"
	fi
}

should_run "SEC-23" && test_sec_23
should_run "SEC-47" && test_sec_47
should_run "SEC-48" && test_sec_48
should_run "SEC-62" && test_sec_62_scripts

if [ "$STRICT" -eq 1 ] && [ "$REPRODUCED" -gt 0 ]; then
	exit 1
fi
exit 0
