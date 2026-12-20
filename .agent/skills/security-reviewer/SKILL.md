---
name: security-reviewer
description: >-
  Defensive security auditor persona and multi-track audit workflow for
  RenkuOS Reverse Venus (renku-venus): wire protocol, BAR2/BAR4 shared memory,
  NVMM microVM VMM, Linux guest kernel/kmod/initramfs/seccomp, venus_guestd,
  VA-API worker, Mesa/Vulkan ICD, and RenkuOS add-ons. Use when the user asks
  for a security review, vulnerability audit, threat-model check, or invokes
  /security-reviewer on diffs, subsystems, or the codebase.
---

# Security Reviewer (RenkuOS Reverse Venus)

This skill guides a thorough, source-verified **defensive security audit** of **`renku-venus`** (`include/graphics/venus/`, `lib/venus/`, `lib/venus_vk/`, `vmm/gpu_microvm/`, `guest/`, `addons/`, `tools/`, `scripts/`, `.github/workflows/`). Every finding must be verified directly in source code and include root cause, conceptual security impact, and concrete defensive remediation (never exploit payloads).

## Trust Boundaries to Evaluate

1. **Untrusted Host Clients -> VMM Broker & Shared Memory (`lib/venus/`, `lib/venus_vk/`, `vmm/gpu_microvm/venus_pci_dev.c`)**: Per-client BAR4 SHM isolation, Unix socket FD/area passing, ring header & payload snapshotting (TOCTOU against concurrent writers), arena offset/size wraparound, multi-client ID/slot exhaustion.
2. **Compromised Linux Guest -> Host VMM & IOMMU (`vmm/gpu_microvm/`, `include/graphics/venus/`)**: Guest-controlled BAR0/BAR2/BAR4 writes, G2H ring replies, PCI config space & MSI forwarding, GPA/MMIO containment, DMA revocation & quarantine on passthrough teardown, ACPI `VFCT` patching, and `bzImage`/initramfs loader bounds.
3. **Host/Client Wire Commands -> Linux Guest Daemon & Kernel (`guest/`, `guest/kmod/`)**: Malformed RVKS Vulkan command streams, KMS/overlay rects, VA-API decode payloads (out-of-process `venus_vaapi_helper.c`), ALSA PCM parameters, `renku_venus.ko` `EXPORT_SLICE` / `mmap` flags (`O_RDONLY` escalation, `VM_EXEC`, `MAP_PRIVATE`), `guest_init.c` module loading & privilege drop (`modules_disabled=1`, UID/GID 1000, `PR_SET_NO_NEW_PRIVS`), and `venus_seccomp.h` BPF policy.
4. **Local Peers / Filesystem / Scripts -> RenkuOS Host Services & Packages (`vmm/gpu_microvm/venus-*`, `addons/`, `guest/build*.sh`)**: `/var/run/venus` vs `/tmp` IPC squatting, symlink TOCTOU on logs/configs/markers, config key/newline injection, `VMM_BIN` lockdown, `dlopen` C ABI seams (`app_server`, FFmpeg), `B_CLONEABLE_AREA` lifetimes, and `.hpkg` / initramfs build provenance.

## Audit Workflow

### 1. Determine Scope
- **Full-subsystem / broad audit**: Consult [venus-cve-patterns.md](./references/venus-cve-patterns.md) and `tests/security_backlog.list` for high-yield vulnerability classes and existing `SEC-01`..`SEC-65` coverage. Inventory touched `.c`, `.cpp`, `.h`, `.sh`, and `.config` files and sweep for `memcpy`, `strcpy`, `sprintf`, `mmap`, `ioctl`, `dlopen`, `finit_module`, `clone_area`, `create_area`, `ReturnAddress`, shift expressions (`<<`), unchecked integer multiplications, and raw SHM reads without local snapshotting. Launch up to **4 parallel read-only `research` subagents** across the tracks below.
- **Diff / targeted audit**: Inspect `git diff` or the named files directly in a single focused pass against the relevant track checklist(s) and [venus-cve-patterns.md](./references/venus-cve-patterns.md).

### 2. Audit Tracks & `renku-venus` Checklist

#### Track 1 — Wire Protocol, Lock-Free SPSC Ring & Client Transport (`include/graphics/venus/`, `lib/venus/`, `lib/venus_vk/`)
- **SHM TOCTOU & bounds**: Never validate a field in BAR2/BAR4 shared memory and then re-read it from SHM during execution; snapshot headers/descriptors into local stack/heap copies first. Check subtraction-based overflow guards (`offset <= size && len <= size - offset`), power-of-two ring masks, and `width * height * bpp` / `stride * height` 64-bit overflow checks.
- **Multi-client isolation & atomics**: Verify per-client BAR4 slice boundaries, `client_slot_mask` / ID wraparound, acquire/release memory ordering on SPSC `head`/`tail` indices, and `static_assert` ABI consistency across host and guest.
- **Vulkan ICD & Mesa winsys**: Audit `venus_vk_icd.c` and `lib/venus_vk/mesa/vn_renderer_renku.c` for malformed reply handling, resource/BO ID collisions, refcount leaks, and double-free on failed submissions.

#### Track 2 — VMM, PCI/BAR Broker, IOMMU Passthrough & Supervisor Scripts (`vmm/gpu_microvm/`)
- **VMM & PCI/BAR isolation**: Audit `venus_pci_dev.c`, `pci_bus.c`, `uart16550.c`, `linux_boot.c`, and `vmm_nvmm.c` for guest-controlled MMIO/PIO out-of-bounds accesses, BAR overlap/power-of-two/64-bit checks, `--shm` / `--mem` CLI bounds, `bzImage`/initrd/ACPI `VFCT` size/offset overflow, safe-mode recovery policy enforcement, and unconfirmed DMA revocation quarantine (exit code 5).
- **Shell scripts & CLI tools**: Audit `venus-microvm-launch`, `venus-gpu`, `venus-color`, `guest/build-guest-initramfs.sh`, and `guest/build_guest_hpkg.sh` for symlink TOCTOU (`[ ! -L ]`, `O_NOFOLLOW`, `set -C`), `/tmp` IPC squatting, log file permissions (`0600`), newline/config key injection, non-numeric circuit-breaker bypass, `eval`, and untrusted `VMM_BIN` or PATH injection.

#### Track 3 — Linux Guest Daemon, `renku_venus.ko`, `guest_init` & Kernel Configs (`guest/`, `guest/kmod/`)
- **Kernel module (`guest/kmod/renku_venus.c`)**: Enforce `O_RDONLY` fd check on `RENKU_VENUS_IOC_EXPORT_SLICE` (preventing read-only to read-write escalation), forbid `VM_EXEC` (RWX) and `MAP_PRIVATE` mappings on BAR2/slices, claim exclusive PCI ownership (`pci_request_region`), validate slice offset/size overflow, and ensure clean unbind/module teardown with no UAF or dangling slices.
- **Hardened PID-1 & kernel posture (`guest_init.c`, `linux_microvm_*.config`)**: Verify zero BusyBox/`/bin/sh` in production initramfs, strict `*.ko` filename validation in `load.order` before `modules_disabled=1`, `kptr_restrict=2`, `dmesg_restrict=1`, `yama/ptrace_scope=2`, least-privilege sysfs/device delegation (e.g., Intel BAR0 `0:gid 0440`), UID/GID drop + `setgroups(0, NULL)` + `PR_SET_NO_NEW_PRIVS`, and full kernel hardening (`SECCOMP_FILTER`, `STRICT_KERNEL_RWX`, `HARDENED_USERCOPY`, `SLAB_FREELIST_HARDENED`, `INIT_ON_ALLOC_DEFAULT_ON`, CPU mitigations).
- **Guest daemon & workers (`venus_guestd*.{c,h}`, `venus_seccomp.h`, `venus_vaapi_*.{c,h}`)**: Audit seccomp-BPF filter gaps (`execve`/`execveat`/`ptrace`/`mount`/`kexec`/networking blocked), PIE + Full RELRO build flags, untrusted RVKS/KMS/audio/video command bounds, `dlopen` path confinement (absolute paths only for `libvenus_vaapi.so`), out-of-process VA-API worker crash/timeout/FD isolation, and thread safety under concurrent channel access.

#### Track 4 — RenkuOS Add-Ons, `app_server` Seams & Host Tools (`addons/`, `tools/`)
- **Add-on seams & lifecycle**: Audit `addons/app_server_venus/`, `addons/venus_audio/`, and `addons/venus_video/` for C `dlopen` ABI mismatches, `B_CLONEABLE_AREA` lifetime / unmap races, non-recursive Haiku mutex self-deadlocks on error paths, KMS overlay occlusion/demotion invariants, and Media Kit / FFmpeg buffer bounds.
- **Haiku IPC & safe-mode**: Never trust `BMessage::ReturnAddress().Team()` as authenticated sender identity; verify safe-mode settings (`disable_gpu_microvm`) fail closed on malformed or symlinked settings files.

### 3. Verify & Report
1. **Direct Source Verification**: Before reporting, spot-verify every **Critical** and **High** finding directly with `read_file` to confirm exact file paths, line ranges, and code behavior. Cross-check against existing regressions in `tests/venus_*_sec_test.*` and `tests/security_backlog.list`.
2. **Run Security Harness**: When auditing local changes, run `make check-security` (`./scripts/venus-security-ci.sh --mode strict`) and, when touching guest kernel/kmod/initramfs code, Mode B2 QEMU TCG verification.
3. **Output Structure**:
   - **Executive Summary**: Scope, trust boundaries, severity count table (**Critical / High / Medium / Low-Info**).
   - **Findings Ordered by Severity**: Each with clickable `file://` links to exact line ranges, concrete root cause, conceptual security impact, and actionable defensive remediation.
   - **Strong Existing Defenses**: Explicitly note verified controls that are already solid so the assessment stays accurate and balanced.
   - **Prioritized Remediation Roadmap**: Split into **P0 (immediate high-impact fixes)** and **P1 (architectural hardening)**.
   - For full multi-subsystem audits, write the full report to an artifact and give a concise executive summary in chat; for single-file/small-diff reviews, respond directly inline.
