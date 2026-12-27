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
PROFILE_DIR="/tmp/venus_smoke_chrome_profile"
CDP_PORT="9222"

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

# Tiny stdlib-only Python CDP helper pushed to guest /tmp: waits for page load
# and auto-clicks Google/YouTube GDPR consent buttons if shown.
install_cdp_helper() {
	ssh "$HOST" "rsl -- sh -c 'cat > /tmp/venus_cdp_helper.py <<\"PYEOF\"
import base64, hashlib, json, os, socket, struct, sys, time, urllib.request

port = int(sys.argv[1])
timeout_s = float(sys.argv[2])
deadline = time.time() + timeout_s

def get_page_ws():
    try:
        with urllib.request.urlopen(f\"http://127.0.0.1:{port}/json/list\", timeout=2) as r:
            for t in json.loads(r.read().decode()):
                if t.get(\"type\") == \"page\" and t.get(\"webSocketDebuggerUrl\"):
                    return t[\"webSocketDebuggerUrl\"]
    except Exception:
        return None
    return None

def ws_eval(ws_url, expr):
    rest = ws_url.split(\"ws://\", 1)[1]
    hostport, path = rest.split(\"/\", 1)
    host, p = hostport.split(\":\")
    s = socket.create_connection((host, int(p)), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f\"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n\"
           f\"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\"
           f\"Sec-WebSocket-Version: 13\r\n\r\n\")
    s.sendall(req.encode())
    buf = b\"\"
    while b\"\r\n\r\n\" not in buf:
        c = s.recv(4096)
        if not c:
            break
        buf += c
    payload = json.dumps({\"id\": 1, \"method\": \"Runtime.evaluate\",
                          \"params\": {\"expression\": expr, \"returnByValue\": True}}).encode()
    mask = os.urandom(4)
    hdr = bytearray([0x81])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack(\"!H\", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack(\"!Q\", n))
    hdr.extend(mask)
    s.sendall(bytes(hdr) + bytes(payload[i] ^ mask[i & 3] for i in range(n)))
    s.settimeout(3)
    data = b\"\"
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            if b\"\\\"id\\\":1\" in data:
                break
    except Exception:
        pass
    s.close()
    return data.decode(errors=\"ignore\")

consent_js = \"\"\"(() => {
  const keys = [\"tout accepter\", \"accept all\", \"i agree\", \"j'accepte\", \"tout refuser\", \"reject all\"];
  for (const el of document.querySelectorAll(\"button, input[type=submit], [role=button]\")) {
    const t = (el.innerText || el.value || el.getAttribute(\"aria-label\") || \"\").trim().toLowerCase();
    if (keys.some(k => t === k || t.includes(k))) { el.click(); return \"clicked:\" + t; }
  }
  return \"state:\" + document.readyState;
})()\"\"\"

clicked = False
while time.time() < deadline:
    ws = get_page_ws()
    if ws:
        res = ws_eval(ws, consent_js)
        if \"clicked:\" in res:
            clicked = True
            time.sleep(3)
            continue
        if \"state:complete\" in res:
            break
    time.sleep(1)
print(\"cdp_done clicked=%s\" % clicked)
PYEOF
'"
}

run_case() {
	local name="$1"
	local load_timeout="$2"
	local settle_sec="$3"
	local url="$4"
	local extra_flags="${5:-}"
	local remote_png="$REMOTE_TMP/${name}.png"

	printf "==> [%s] load<=%ss + settle %ss (%s)\n" "$name" "$load_timeout" "$settle_sec" "$url"
	ssh "$HOST" "
		set -e
		mkdir -p '$REMOTE_TMP'
		rsl -- pkill -f chrome >/dev/null 2>&1 || true
		sleep 2
		rsl -- rm -rf '$PROFILE_DIR/Default/Sessions' '$PROFILE_DIR/Default/Current'* '$PROFILE_DIR/Default/Last'* >/dev/null 2>&1 || true
		nohup rsl -- /usr/bin/google-chrome-stable \
			--user-data-dir='$PROFILE_DIR' \
			--remote-debugging-port='$CDP_PORT' \
			--no-first-run --no-default-browser-check --disable-session-crashed-bubble \
			--window-size=1280,860 $extra_flags '$url' \
			>'$REMOTE_TMP/${name}.log' 2>&1 </dev/null &
		rsl -- python3 /tmp/venus_cdp_helper.py '$CDP_PORT' '$load_timeout' || true
		sleep '$settle_sec'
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

install_cdp_helper

run_case "01_aquarium_500"  45 12 "https://webglsamples.org/aquarium/aquarium.html"
run_case "02_aquarium_5000" 30 12 "https://webglsamples.org/aquarium/aquarium.html?numFish=5000"
run_case "03_threejs"       45 10 "https://threejs.org/examples/webgl_animation_keyframes.html"
run_case "04_gmaps_3d"      45 10 "https://www.google.com/maps/@48.8584,2.2945,500a,35y,45h,60t/data=!3m1!1e3"
run_case "05_youtube_4k60"  45 12 "https://www.youtube.com/watch?v=LXb3EKWsInQ&t=15s" "--autoplay-policy=no-user-gesture-required"

echo "==> [06_multiwin] overlapping Aquarium over live YouTube (12s)"
ssh "$HOST" "
	set -e
	nohup rsl -- /usr/bin/google-chrome-stable --new-window \
		--user-data-dir='$PROFILE_DIR' \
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
	grep -aE "exact_sync stats|exact_blob\[" /var/log/venus-microvm.log | tail -n 25 || true
	echo "--- VA-API ---"
	grep -a -E "venus_vaapi|video worker" /var/log/venus-microvm.log | tail -n 10 || true
	echo "--- Recent errors/warnings ---"
	grep -a -iE "panic|fault|EBUSY|hang|crash" /var/log/venus-microvm.log | tail -n 10 || true
' | tee "$OUT_DIR/telemetry.log"

echo "==> Done. Screenshots and telemetry saved in $OUT_DIR"
ls -lh "$OUT_DIR"
