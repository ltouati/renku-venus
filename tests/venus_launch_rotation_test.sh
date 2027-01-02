#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2027 RenkuOS Contributors
#
# Regression tests for venus-microvm-launch log rotation across reboots and
# supervisor restarts (ensuring failed boot logs survive into venus-microvm.prev.log
# while preserving symlink/ownership hardening and boot-marker cleanup).

set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
LAUNCH="$REPO_ROOT/vmm/gpu_microvm/venus-microvm-launch"

FAIL=0
pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1" >&2; FAIL=$((FAIL + 1)); }

WORK="$(mktemp -d /tmp/venus-launch-rot-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

sh -n "$LAUNCH" || fail "sh -n syntax check failed"

# 1. Verify venus-microvm-launch defines rotate_prev_log, invokes it unconditionally
#    on startup (not gated behind CRASH_COUNT -gt 0), and traps EXIT to clean IPC.
if grep -Fq 'rotate_prev_log "$LOG" "$PREV_LOG"' "$LAUNCH"; then
	pass "venus-microvm-launch invokes rotate_prev_log unconditionally"
else
	fail "venus-microvm-launch does not call rotate_prev_log unconditionally"
fi

if grep -Fq 'CRASH_COUNT" -gt 0' "$LAUNCH" && grep -A2 'CRASH_COUNT" -gt 0' "$LAUNCH" | grep -Fq 'PREV_LOG'; then
	fail "log rotation is still gated behind CRASH_COUNT -gt 0"
else
	pass "log rotation is not gated behind CRASH_COUNT -gt 0"
fi

if grep -Fq 'trap cleanup_ipc EXIT' "$LAUNCH"; then
	pass "venus-microvm-launch installs EXIT trap for boot-marker/socket cleanup"
else
	fail "venus-microvm-launch missing EXIT trap for IPC cleanup"
fi

# Extract ensure_runtime_dir and rotate_prev_log from the real script.
FUNCS="$WORK/funcs.sh"
{
	sed -n '/^ensure_runtime_dir()/,/^}/p' "$LAUNCH"
	sed -n '/^rotate_prev_log()/,/^}/p' "$LAUNCH"
} > "$FUNCS"

if ! grep -Fq 'rotate_prev_log()' "$FUNCS"; then
	fail "rotate_prev_log() helper missing from venus-microvm-launch"
	exit 1
fi

run_rotate() {
	sh -c '. "$1" && rotate_prev_log "$2" "$3"' _ "$FUNCS" "$1" "$2"
}

# 2. Fresh boot (CRASH_COUNT=0): non-empty log rotates to prev.log with 0600 mode.
LOG1="$WORK/d1/venus-microvm.log"
PREV1="$WORK/d1/venus-microvm.prev.log"
mkdir -p "$WORK/d1"
printf 'boot 1 guest stall after MSI 28\n' > "$LOG1"
chmod 0644 "$LOG1"
run_rotate "$LOG1" "$PREV1"
if [ ! -e "$LOG1" ] && [ -f "$PREV1" ] && grep -Fq 'boot 1 guest stall after MSI 28' "$PREV1"; then
	mode1="$(stat -c '%a' "$PREV1")"
	if [ "$mode1" = "600" ]; then
		pass "non-empty log rotated to prev.log with 0600 permissions"
	else
		fail "rotated prev.log mode is '$mode1' (expected 600)"
	fi
else
	fail "non-empty log failed to rotate to prev.log"
fi

# 3. Empty log does NOT clobber an existing non-empty prev.log.
: > "$LOG1"
run_rotate "$LOG1" "$PREV1"
if grep -Fq 'boot 1 guest stall after MSI 28' "$PREV1"; then
	pass "empty log does not clobber existing prev.log"
else
	fail "empty log clobbered existing prev.log"
fi

# 4. Symlinked LOG is refused fail-closed.
SYM_TGT="$WORK/target_keep.txt"
printf 'secret\n' > "$SYM_TGT"
SYM_LOG="$WORK/d2/sym.log"
PREV2="$WORK/d2/prev.log"
mkdir -p "$WORK/d2"
ln -s "$SYM_TGT" "$SYM_LOG"
if run_rotate "$SYM_LOG" "$PREV2" 2>/dev/null; then
	fail "symlinked LOG was not rejected"
else
	if [ -f "$SYM_TGT" ] && [ ! -e "$PREV2" ]; then
		pass "symlinked LOG refused fail-closed"
	else
		fail "symlinked LOG mutated target or created prev.log"
	fi
fi

# 5. Symlinked PREV_LOG is refused fail-closed.
LOG3="$WORK/d3/venus.log"
PREV3="$WORK/d3/prev.log"
mkdir -p "$WORK/d3"
printf 'boot log\n' > "$LOG3"
ln -s "$SYM_TGT" "$PREV3"
if run_rotate "$LOG3" "$PREV3" 2>/dev/null; then
	fail "symlinked PREV_LOG was not rejected"
else
	if grep -Fq 'secret' "$SYM_TGT" && [ -f "$LOG3" ]; then
		pass "symlinked PREV_LOG refused fail-closed without touching target"
	else
		fail "symlinked PREV_LOG mutated target or moved log"
	fi
fi

# 6. Directory at PREV_LOG is refused fail-closed without moving LOG inside it.
LOG4="$WORK/d4/venus.log"
PREV4="$WORK/d4/prev_dir"
mkdir -p "$PREV4"
printf 'boot log 4\n' > "$LOG4"
if run_rotate "$LOG4" "$PREV4" 2>/dev/null; then
	fail "directory at PREV_LOG was not rejected"
else
	if [ -d "$PREV4" ] && [ -f "$LOG4" ] && [ ! -e "$PREV4/venus.log" ]; then
		pass "directory at PREV_LOG refused fail-closed"
	else
		fail "directory at PREV_LOG mutated directory or moved log inside"
	fi
fi

# 7. Identical LOG and PREV_LOG is refused fail-closed.
if run_rotate "$LOG4" "$LOG4" 2>/dev/null; then
	fail "identical LOG and PREV_LOG was not rejected"
else
	pass "identical LOG and PREV_LOG refused fail-closed"
fi

# 8. Symlinked parent directory is refused fail-closed.
REAL_DIR="$WORK/real_dir"
SYM_DIR="$WORK/sym_dir"
mkdir -p "$REAL_DIR"
ln -s "$REAL_DIR" "$SYM_DIR"
printf 'boot log 5\n' > "$REAL_DIR/venus.log"
if run_rotate "$SYM_DIR/venus.log" "$SYM_DIR/prev.log" 2>/dev/null; then
	fail "symlinked parent directory was not rejected"
else
	if [ ! -e "$REAL_DIR/prev.log" ]; then
		pass "symlinked parent directory refused fail-closed"
	else
		fail "symlinked parent directory created prev.log"
	fi
fi

if [ "$FAIL" -ne 0 ]; then
	echo "FAILED ($FAIL failure(s))" >&2
	exit 1
fi
echo "PASS: venus_launch_rotation_test (all checks passed)"
