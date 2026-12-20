#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Local pre-push gate for RenkuOS Reverse Venus (renku-venus):
# checks diff size, security-sensitive paths, commit hygiene, SPDX headers,
# Haiku/C coding style, and static security traps.

set -euo pipefail

BASE="origin/main"
HEAD="HEAD"
ALLOW_OVERSIZE=0
CHECK_HEADERS=0

usage() {
	cat <<'EOF'
Usage: pr-preflight.sh [options]
  --base <ref>       Base branch/commit (default: origin/main)
  --head <ref>       Head branch/commit to audit (default: HEAD)
  --allow-oversize   Do not fail on more than 1000 changed lines
  --check-headers    Double-include test modified/added headers with gcc/g++
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--base) BASE="$2"; shift 2 ;;
		--head) HEAD="$2"; shift 2 ;;
		--allow-oversize) ALLOW_OVERSIZE=1; shift ;;
		--check-headers) CHECK_HEADERS=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done

python3 - "$BASE" "$HEAD" "$ALLOW_OVERSIZE" "$CHECK_HEADERS" <<'PY'
import os, re, subprocess, sys, tempfile

base, head = sys.argv[1], sys.argv[2]
allow_oversize = sys.argv[3] == "1"
check_headers = sys.argv[4] == "1"

def git(*args):
    return subprocess.check_output(["git", *args], text=True, errors="replace")

fails = []
warns = []

print(f"=== renku-venus PR Preflight: {base}...{head} ===")

# 1. Diff size check
vendored_prefixes = ("3rdParty/", "3rdparty/", "vendor/")
numstat = git("diff", "--numstat", f"{base}...{head}").strip().splitlines()
add_total = del_total = 0
changed_files = []
for line in numstat:
    parts = line.split("\t")
    if len(parts) < 3:
        continue
    a, d, path = parts[0], parts[1], parts[2]
    changed_files.append(path)
    if a != "-" and d != "-" and not path.startswith(vendored_prefixes):
        add_total += int(a)
        del_total += int(d)

total_lines = add_total + del_total
print(f"[Size] {len(changed_files)} file(s), +{add_total}/-{del_total} ({total_lines} total lines)")
if total_lines > 1000:
    msg = f"Diff is {total_lines} lines (> 1,000-line guideline; consider splitting or pass --allow-oversize)"
    if allow_oversize:
        warns.append(msg)
    else:
        fails.append(msg)
elif total_lines > 400:
    warns.append(f"Diff is {total_lines} lines (> 400 routine guideline; ensure single logical change)")

# 2. Security-sensitive path detection
sensitive_prefixes = (
    "guest/kmod/",
    "include/graphics/venus/",
    ".github/workflows/",
)
sensitive_files = (
    "guest/guest_init.c",
    "guest/venus_seccomp.h",
    "guest/venus_vaapi_worker.h",
    "guest/build-guest-initramfs.sh",
    "vmm/gpu_microvm/vmm_nvmm.c",
    "vmm/gpu_microvm/venus_pci_dev.c",
    "vmm/gpu_microvm/venus-microvm-launch",
)
sensitive_hits = [
    f for f in changed_files
    if f.startswith(sensitive_prefixes)
    or f in sensitive_files
    or (f.startswith("guest/linux_microvm_") and f.endswith(".config"))
]
if sensitive_hits:
    print(f"[Security] Touches {len(sensitive_hits)} security-sensitive path(s): {', '.join(sensitive_hits[:6])}")
    warns.append("Touches security-sensitive path(s) -> run `make check-security` (strict) and Mode B2 QEMU if guest/kmod/config changed")

# 3. Commit hygiene
commits = git("rev-list", "--reverse", "--no-merges", f"{base}..{head}").strip().splitlines()
print(f"[Commits] Checking {len(commits)} commit(s)...")
ai_author_re = re.compile(r"\b(antigravity|claude|copilot|chatgpt|gemini|openai|anthropic)\b", re.I)
sob_email = r"[^\s<>()@]+@[^\s<>()@]+\.[^\s<>()@]+"
sob_re = re.compile(
    r"^Signed-off-by:\s*[^\s<>()@][^<>()@]*\s[<(]?" + sob_email + r"[>)]?\s*$",
    re.M | re.I)

for sha in commits:
    short = sha[:10]
    subject = git("show", "-s", "--format=%s", sha).strip()
    author = git("show", "-s", "--format=%an <%ae>", sha).strip()
    body = git("show", "-s", "--format=%B", sha)

    if len(subject) > 72:
        fails.append(f"Commit {short}: subject is {len(subject)} chars (> 72 limit): {subject!r}")
    if ":" not in subject:
        warns.append(f"Commit {short}: subject lacks 'subsystem: ' prefix: {subject!r}")
    if ai_author_re.search(author):
        warns.append(f"Commit {short}: author looks like a tool name; author must be the human contributor ({author})")
    if not sob_re.search(body):
        fails.append(f"Commit {short}: no valid Signed-off-by trailer (name and email)")
    has_ported = bool(re.search(r"^Ported-from:\s+\S+", body, re.M))
    has_ported_lic = bool(re.search(r"^Ported-from-license:\s+\S+", body, re.M))
    if has_ported != has_ported_lic:
        fails.append(f"Commit {short}: Ported-from and Ported-from-license trailers must appear together")

# 4. SPDX / license line on newly added code/script/config files
mit_notice_re = re.compile(r"Distributed under the terms of the MIT licen[cs]e", re.I)
added_files = git("diff", "--name-only", "--diff-filter=A", f"{base}...{head}").strip().splitlines()
code_exts = (".c", ".cpp", ".cc", ".h", ".hpp", ".S", ".s", ".sh", ".py", ".config", ".yml", ".yaml")
for path in added_files:
    if path.startswith(".agent/"):
        continue
    bn = os.path.basename(path)
    if bn in ("Jamfile", "Makefile") or path.endswith(code_exts):
        content = git("show", f"{head}:{path}")
        head_lines = "\n".join(content.splitlines()[:25])
        if "SPDX-License-Identifier:" not in content and not mit_notice_re.search(head_lines):
            fails.append(f"New file has no SPDX-License-Identifier and no MIT notice: {path}")

# 5. Style & static security pitfall scan on added C/C++ lines
diff_text = git("diff", "-U0", f"{base}...{head}", "--", "*.c", "*.cpp", "*.cc", "*.h", "*.hpp")
cur_file = None
cur_line = 0
long_lines = []
sec_hits = []

for raw in diff_text.splitlines():
    if raw.startswith("+++ b/"):
        cur_file = raw[6:]
        continue
    if raw.startswith("@@ "):
        m = re.search(r"\+(\d+)", raw)
        cur_line = int(m.group(1)) if m else 0
        continue
    if raw.startswith("+") and not raw.startswith("+++"):
        code = raw[1:]
        expanded = code.expandtabs(4)
        stripped = code.strip()
        is_comment = stripped.startswith(("//", "/*", "*/", "* ")) or stripped == "*"
        if cur_file and not is_comment and "http://" not in code and "https://" not in code:
            if len(expanded) > 100 and '"' not in code:
                long_lines.append(f"{cur_file}:{cur_line} ({len(expanded)} cols)")
        if cur_file and not is_comment:
            if "ReturnAddress().Team()" in code:
                sec_hits.append(f"{cur_file}:{cur_line}: ReturnAddress().Team() is caller-controlled (not authenticated IPC)")
            if re.search(r"\b(strcpy|strcat|sprintf)\s*\(", code):
                sec_hits.append(f"{cur_file}:{cur_line}: unbounded C string op (prefer strlcpy/strlcat/snprintf)")
        cur_line += 1

# Scan shell scripts for unsafe eval or /tmp IPC defaults
sh_diff = git("diff", "-U0", f"{base}...{head}", "--", "*.sh", "vmm/gpu_microvm/venus-*")
cur_file = None
cur_line = 0
for raw in sh_diff.splitlines():
    if raw.startswith("+++ b/"):
        cur_file = raw[6:]
        continue
    if raw.startswith("@@ "):
        m = re.search(r"\+(\d+)", raw)
        cur_line = int(m.group(1)) if m else 0
        continue
    if raw.startswith("+") and not raw.startswith("+++"):
        code = raw[1:]
        stripped = code.strip()
        if cur_file and not stripped.startswith("#"):
            if re.search(r"\beval\b", code):
                sec_hits.append(f"{cur_file}:{cur_line}: avoid 'eval' in shell scripts")
            if cur_file.startswith("vmm/gpu_microvm/venus-") and "/tmp/renku-venus" in code:
                sec_hits.append(f"{cur_file}:{cur_line}: avoid world-writable /tmp IPC paths (use /var/run/venus)")
        cur_line += 1

if long_lines:
    warns.append(f"{len(long_lines)} added C/C++ line(s) exceed 100 cols: {', '.join(long_lines[:5])}")
for hit in sec_hits[:10]:
    warns.append(f"[Security/Trap] {hit}")

# 6. Optional double-inclusion check for standalone headers
if check_headers:
    hdrs = [f for f in changed_files if f.endswith((".h", ".hpp")) and os.path.exists(f)]
    for h in hdrs:
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as tf:
            tf.write(f'#include "{os.path.abspath(h)}"\n#include "{os.path.abspath(h)}"\n')
            tpath = tf.name
        try:
            rc = subprocess.run(
                ["gcc", "-std=c11", "-fsyntax-only", "-Werror", "-Iinclude", "-Iinclude/graphics", tpath],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if rc.returncode != 0:
                warns.append(f"Header double-include check skipped/failed for {h} (may be C++-only or require Haiku headers)")
        finally:
            os.unlink(tpath)

print()
if warns:
    print(f"WARNINGS ({len(warns)}):")
    for w in warns:
        print(f"  WARN: {w}")
if fails:
    print(f"FAILURES ({len(fails)}):")
    for f in fails:
        print(f"  FAIL: {f}")
    sys.exit(1)

print("PREFLIGHT PASS: zero blocking policy/hygiene failures.")
PY
