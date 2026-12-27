#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Manual live-hardware Chrome/WebGL/VA-API smoke suite for RenkuOS Reverse Venus.
# NOT invoked by CI; run against a live RenkuOS machine over SSH to capture
# screenshots, CPU snapshots, and exact_sync telemetry.
#
# Usage:
#   ./scripts/venus-live-chrome-smoke.sh --host user@192.168.86.33 [--out-dir ./live-smoke-out]

set -euo pipefail

HOST=""
OUT_DIR="./live-smoke-out"
REMOTE_TMP="/tmp/venus_live_smoke"

usage() {
	cat <<'EOF'
Usage: venus-live-chrome-smoke.sh --host <user@ip> [--out-dir <dir>]

Options:
  --host <user@ip>   SSH target running RenkuOS + RSL + Reverse Venus (required)
  --out-dir <dir>    Local directory for captured screenshots & logs (default: ./live-smoke-out)
  -h, --help         Show this help
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--host)
			[ $# -ge 2 ] || { echo "error: --host requires an argument" >&2; exit 2; }
			HOST="$2"
			shift 2
			;;
		--out-dir)
			[ $# -ge 2 ] || { echo "error: --out-dir requires an argument" >&2; exit 2; }
			OUT_DIR="$2"
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "error: unknown option '$1'" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [ -z "$HOST" ]; then
	echo "error: --host is required" >&2
	usage >&2
	exit 2
fi

mkdir -p "$OUT_DIR"

cleanup_remote() {
	ssh -o BatchMode=yes "$HOST" "rsl -- pkill -f chrome >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
}
trap cleanup_remote EXIT

run_case() {
	local name="$1"
	local wait_sec="$2"
	local url="$3"
	local extra_flags="${4:-}"
	local remote_png="$REMOTE_TMP/${name}.png"

	printf "==> [%s] waiting %ss (%s)\n" "$name" "$wait_sec" "$url"
	ssh "$HOST" "
		set -e
		mkdir -p '$REMOTE_TMP'
		rsl -- pkill -f chrome >/dev/null 2>&1 || true
		sleep 2
		rsl -- rm -rf /tmp/venus_smoke_chrome_profile/Default/Sessions /tmp/venus_smoke_chrome_profile/Default/Current* /tmp/venus_smoke_chrome_profile/Default/Last* >/dev/null 2>&1 || true
		nohup rsl -- /usr/bin/google-chrome-stable \
			--user-data-dir=/tmp/venus_smoke_chrome_profile \
			--no-first-run --no-default-browser-check --disable-session-crashed-bubble \
			--window-size=1280,860 $extra_flags '$url' \
			>'$REMOTE_TMP/${name}.log' 2>&1 </dev/null &
		sleep '$wait_sec'
		/boot/system/bin/screenshot -s '$remote_png' || true
		test -s '$remote_png'
	"
	scp -q "$HOST:$remote_png" "$OUT_DIR/${name}.png"
}

echo "==> Checking deployed packages and services on $HOST"
ssh "$HOST" '
	ls -1 /boot/system/packages/ | grep -E "renku_venus|rsl-|renku_virt" || true
	echo "--- Active services ---"
	ps | grep -iE "gpu_microvm|rsld|rsl-gui" | head -n 10 || true
'

run_case "01_aquarium_500" 18 "https://webglsamples.org/aquarium/aquarium.html"
run_case "02_aquarium_5000" 15 "https://webglsamples.org/aquarium/aquarium.html?numFish=5000"
run_case "03_threejs" 22 "https://threejs.org/examples/webgl_animation_keyframes.html"
run_case "04_gmaps_3d" 16 "https://www.google.com/maps/@48.8584,2.2945,500a,35y,45h,60t/data=!3m1!1e3"
run_case "05_youtube_4k60" 18 "https://www.youtube.com/watch?v=LXb3EKWsInQ&t=15s" "--autoplay-policy=no-user-gesture-required"

echo "==> [06_multiwin] overlapping Aquarium over live YouTube (12s)"
ssh "$HOST" "
	set -e
	nohup rsl -- /usr/bin/google-chrome-stable --new-window \
		--user-data-dir=/tmp/venus_smoke_chrome_profile \
		--window-size=900,600 --window-position=400,200 \
		'https://webglsamples.org/aquarium/aquarium.html' \
		>'$REMOTE_TMP/06_multiwin.log' 2>&1 </dev/null &
	sleep 12
	/boot/system/bin/screenshot -s '$REMOTE_TMP/06_multiwin.png' || true
	test -s '$REMOTE_TMP/06_multiwin.png'
	echo '--- CPU snapshot (multi-window) ---'
	top -n 1 -i 2 | head -n 15
	rsl -- pkill -f chrome >/dev/null 2>&1 || true
"
scp -q "$HOST:$REMOTE_TMP/06_multiwin.png" "$OUT_DIR/06_multiwin.png"

echo "==> Collecting venus-microvm telemetry"
ssh "$HOST" '
	echo "--- exact_sync stats ---"
	grep -a "exact_sync stats" /var/log/venus-microvm.log | tail -n 10 || true
	echo "--- VA-API ---"
	grep -a -E "venus_vaapi|video worker" /var/log/venus-microvm.log | tail -n 10 || true
	echo "--- Recent errors/warnings ---"
	grep -a -iE "panic|fault|EBUSY|hang|crash" /var/log/venus-microvm.log | tail -n 10 || true
' | tee "$OUT_DIR/telemetry.log"

echo "==> Done. Screenshots and telemetry saved in $OUT_DIR"
ls -lh "$OUT_DIR"
