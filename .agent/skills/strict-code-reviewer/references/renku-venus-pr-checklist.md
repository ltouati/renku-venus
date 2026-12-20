# `renku-venus` Pre-PR Validation Checklist & Defect Catalog

Focused checklist for **RenkuOS Reverse Venus (`renku-venus`)** covering wire/SHM protocol, NVMM microVM VMM, Linux guest kernel/kmod/initramfs/seccomp, RenkuOS add-ons, shell supervisors, and CI `.hpkg` builds.

---

## 1. PR Size, Hygiene & Security-Sensitive Path Discipline

- **Diff size guideline:** Prefer keeping PRs `< 1,000` lines (`git diff --shortstat origin/main...HEAD`); split large changes into pure protocol/logic + host tests (Part 1) and VMM/guest/add-on wiring (Part 2).
- **Security-sensitive paths:** Changes touching `guest/kmod/`, `guest/guest_init.c`, `guest/venus_seccomp.h`, `guest/linux_microvm_*.config`, `include/graphics/venus/`, `vmm/gpu_microvm/vmm_nvmm.c`, `vmm/gpu_microvm/venus_pci_dev.c`, `vmm/gpu_microvm/venus-microvm-launch`, or `.github/workflows/` require extra review scrutiny and explicit Mode C / Mode B2 verification.
- **Commit hygiene:**
  - Human `Author:` (never an AI tool name).
  - Every commit subject `<= 72` chars with `subsystem: ` prefix (e.g., `guest: `, `vmm: `, `ci: `, `addons: `, `lib: `).
  - Include `Signed-off-by:` (and `Assisted-by:` when substantially AI-assisted); pair `Ported-from:` and `Ported-from-license:` when porting code.
  - Every **new** source/script/config/Jamfile must include an `SPDX-License-Identifier:` header (`MIT` for RenkuOS code; dual/GPL-2.0 compatible for Linux kernel modules under `guest/kmod/`).
  - Keep changed C/C++ lines `<= 100` columns and match surrounding indentation/style.

---

## 2. Wire Protocol, Shared Memory & Concurrency Traps

- **Snapshot-before-validate (no SHM TOCTOU):** Never validate a field inside BAR2/BAR4 shared memory and re-read it from SHM during execution; copy headers/descriptors into local memory first.
- **64-bit / subtraction-based bounds checks:** Check `width * height * 4ULL`, `stride * height`, and `offset <= cap && len <= cap - offset` so 32-bit multiplication or addition cannot wrap.
- **Lock-free SPSC ring ordering:** Producer writes payload then `atomic_store_explicit(..., memory_order_release)` on `head`; consumer reads `head` with `memory_order_acquire`, reads payload, then updates `tail` with `memory_order_release`.
- **ABI invariants:** Preserve `static_assert` size/offset checks in `include/graphics/venus/*.h` and verify header double-inclusion (`--check-headers`).
- **Haiku non-recursive mutexes (`addons/`):** Never call a cleanup/helper that locks the same `mutex`/`BLocker` while `MutexLocker`/`BAutolock` is still held on an error path.

---

## 3. Linux Guest MicroVM, `renku_venus.ko` & Seccomp Traps

- **`guest/kmod/renku_venus.c`:**
  - Verify `O_RDONLY` cannot escalate via `RENKU_VENUS_IOC_EXPORT_SLICE` (`SEC-27`).
  - Reject `VM_EXEC` / `VM_MAYEXEC` and `MAP_PRIVATE` on BAR2/slice `mmap()`.
  - Keep exclusive `pci_request_region()` and safe unbind/release refcounting.
- **`guest/guest_init.c` & `guest/build-guest-initramfs.sh`:**
  - Zero BusyBox and zero `/bin/sh` in production initramfs (`SEC-24`).
  - Validate every module name in `/lib/modules/load.order` as a plain `*.ko` basename before `finit_module()`, and lock `/proc/sys/kernel/modules_disabled = 1` before dropping privileges.
  - Drop root (`setgroups(0, NULL)`, `setresgid`, `setresuid`, `PR_SET_NO_NEW_PRIVS`) and keep Intel BAR0 sysfs `0:gid 0440` (never owned by `GUESTD_UID`).
- **`guest/linux_microvm_{intel,amd,nvidia,virtio}.config`:**
  - Keep hardening enabled (`SECCOMP_FILTER`, `RELOCATABLE`, `RANDOMIZE_BASE`, `STACKPROTECTOR_STRONG`, `STRICT_KERNEL_RWX`, `HARDENED_USERCOPY`, `SLAB_FREELIST_HARDENED`, `INIT_ON_ALLOC_DEFAULT_ON`, `SECURITY_YAMA`, `CPU_MITIGATIONS`) and unneeded subsystems disabled (`SMP=n`, `BLOCK=n`, `USB_SUPPORT=n`, `VT=n`, `KALLSYMS=n`, `FTRACE=n`).
  - For loadable kernel modules (e.g., `xe.ko`), verify `modinfo -F depends` resolves all transitive `.ko` dependencies into `load.order` and loads with zero `finit_module` errors in QEMU Mode B2.
- **`guest/venus_seccomp.h` & `venus_vaapi_worker.h`:**
  - Keep `execve`/`execveat`/`ptrace`/`mount`/`kexec`/networking denied in seccomp-BPF, PIE + Full RELRO enabled in `guest/Makefile`, and `dlopen()` restricted to absolute paths for `libvenus_vaapi.so`.

---

## 4. VMM, Passthrough, Scripts & Add-On Traps

- **VMM (`vmm/gpu_microvm/`):**
  - Check all passthrough BDFs before attaching the first device; never retry after PCI startup failure (`rc=4`) or unconfirmed DMA revocation quarantine (`rc=5`).
  - Validate guest RAM bounds, BAR power-of-two/64-bit/non-overlap constraints, ACPI `VFCT` checksums, and `--shm` / `--mem` limits (`SEC-62`).
  - Preserve `boot_probe.h` vendor classification and fail-closed safe-mode policy (`venus_safemode.h`).
- **Supervisor & CLI scripts (`venus-microvm-launch`, `venus-gpu`, `venus-color`):**
  - Keep default IPC paths in `/var/run/venus` (never `/tmp`), reject symlinks (`[ ! -L ]`, `set -C`), enforce `0600` log creation via FD 3, reject newline/key injection, validate numeric config bounds, and lock `VMM_BIN` to `/boot/system/bin/gpu_microvm` (`SEC-23`, `SEC-47`, `SEC-48`, `SEC-62`).
- **Add-ons (`addons/`):**
  - Never use `BMessage::ReturnAddress().Team()` for sender authentication.
  - Keep C `dlopen` entry points (`renku_create_venus_hw_interface`, `renku_venus_video_*`) ABI-stable and leak-free on init failure.

---

## 5. Pre-PR Verification Commands

1. **Automated PR preflight gate:**
   ```bash
   .agent/skills/strict-code-reviewer/scripts/pr-preflight.sh \
     --base origin/main --head HEAD [--allow-oversize] [--check-headers]
   ```
2. **Build & Mode C strict security/sanitizer suite (ASan + UBSan + TSan + Lavapipe):**
   ```bash
   make all
   make check-security
   ```
3. **Mode B2 QEMU TCG guest verification (when touching `guest/`, `scripts/`, or kernel configs):**
   ```bash
   ./scripts/venus-security-ci.sh --mode strict --skip-mode-c \
     --guest-image-dir <dir-with-bzImage-and-initramfs>
   ```
4. **Shell & YAML validation (when touching scripts or `.github/workflows/`):**
   ```bash
   sh -n guest/build-guest-initramfs.sh guest/build_guest_hpkg.sh \
     vmm/gpu_microvm/venus-microvm-launch vmm/gpu_microvm/venus-gpu vmm/gpu_microvm/venus-color
   bash -n scripts/venus-security-ci.sh
   python3 -c "import yaml; yaml.safe_load(open('.github/workflows/venus-security.yml'))"
   ```
5. **Verification honesty:** Clearly distinguish checks verified on the latest commit (Mode C, Mode B2 per vendor kernel, YAML/shell lint) from checks requiring a Haiku/RenkuOS host build (`Jamfile` targets / Mode A) or physical GPU passthrough hardware.
