# RenkuOS Reverse Venus

Hardware-accelerated 3D graphics (OpenGL / Vulkan), KMS display scanout, VA-API hardware video decode/encode, zero-readback KMS capture, and HDMI/DP audio for **RenkuOS**, powered by an isolated NVMM + IOMMU Linux GPU microVM.

Instead of porting and maintaining vendor GPU drivers inside RenkuOS, **Reverse Venus** passes the physical GPU (Intel, AMD, or NVIDIA — or a virtualized VirtIO-GPU in QEMU/KVM) into a minimal, hardened Linux microVM via NVMM + Intel VT-d / AMD-Vi PCI passthrough, and bridges Vulkan/Mesa Venus, Mode-B zero-copy display scanout, VA-API decode/encode & KMS capture, and ALSA HDMI/DP audio back to RenkuOS over a zero-copy PCI shared-memory transport.

## Guest Packages — Which Package Should I Use?

Prebuilt Haiku `.hpkg` guest firmware packages are published on every [GitHub Release](../../releases) alongside `SHA256SUMS.txt`. Each vendor package installs into its own modular directory under `/boot/system/data/venus/<vendor>/`, so multiple vendor packages can coexist without conflicts.

On a single machine, **install only the package matching your GPU** to save disk space:

| Package | Target Hardware / Environment | Kernel Driver(s) | Vulkan ICD (+ fallback) |
| --- | --- | --- | --- |
| `renku_venus_guest_intel` | Intel integrated & discrete GPUs (UHD / Iris / Arc Alchemist, Battlemage, Lunar Lake+) | `i915` (built-in) + `xe.ko` (loaded by `guest_init` before `modules_disabled=1`) | Mesa **ANV** / **HasVK** + Lavapipe |
| `renku_venus_guest_amd` | AMD Radeon discrete GPUs & Ryzen APUs (GCN 1/2, Vega, RDNA 1–4) | `amdgpu` + Display Core (`DC`) + AMD HDMI HDA | Mesa **RADV** + Lavapipe |
| `renku_venus_guest_nvidia` | NVIDIA GeForce / RTX GPUs (open-source stack) | `nouveau` + NVIDIA HDMI HDA | Mesa **NVK** + Lavapipe |
| `renku_venus_guest_virtio` | Virtualized QEMU / KVM guests with a VirtIO-GPU PCI device | `virtio-gpu` (KMS) + `virtio-snd` / generic HDA | Mesa **VirtIO Venus** + Lavapipe |
| `renku_venus_guest` *(meta-package)* | Multi-machine images, portable USB installs, or testing across GPUs | Pulls in all four vendor packages (`intel`, `amd`, `nvidia`, `virtio`) | All of the above |

**Choosing quickly:**
- **Single Intel IGD (`00:02.0`), AMD, or NVIDIA GPU**: install `renku_venus_guest_intel`, `renku_venus_guest_amd`, or `renku_venus_guest_nvidia` respectively. You can verify which profile your host auto-probes with `gpu_microvm --probe`. (For Intel discrete Arc GPUs not at `00:02.0`, pass `--kernel /boot/system/data/venus/intel/bzImage --initrd /boot/system/data/venus/intel/initramfs.cpio.gz` explicitly.)
- **Hybrid laptop (iGPU + dGPU)**: `gpu_microvm --auto` selects the guest profile matching your **primary display GPU** (usually Intel or AMD iGPU), so install that primary vendor's package. Passing two different GPU vendors into the same microVM requires a combined kernel config.
- **Running RenkuOS inside QEMU / KVM**: install `renku_venus_guest_virtio` and launch `gpu_microvm` with `--kernel /boot/system/data/venus/virtio/bzImage --initrd /boot/system/data/venus/virtio/initramfs.cpio.gz` when passing a VirtIO-GPU device (or use any vendor package for Lavapipe software rendering).
- **Installing on RenkuOS**: verify the download against `SHA256SUMS.txt`, then drop the `.hpkg` into `/boot/system/packages/` (or install via `pkgman install <file.hpkg>`).

## Repository Layout

| Directory | Contents |
| --- | --- |
| `include/graphics/venus/` | Wire protocol, lock-free SPSC ring, client transport, KMS, Vulkan ICD, video overlay, hybrid dGPU policy, safe-mode, and KDL scanout headers |
| `lib/venus/` | `libvenus_transport.so` — host client transport & per-client isolated BAR4 SHM channel client |
| `lib/venus_vk/` | `libvulkan_renku_venus.so` ICD and Mesa `vn_renderer_renku.c` VirtIO-Venus winsys backend |
| `vmm/gpu_microvm/` | NVMM-backed GPU microVM VMM (`gpu_microvm`), PCI bus / BAR2+BAR4 broker, and CLI launchers (`venus-microvm-launch`, `venus-gpu`, `venus-color`) |
| `guest/` | Hardened Linux guest daemon (`venus_guestd` with seccomp-BPF & PIE/Full RELRO), minimal static PID-1 `guest_init`, out-of-process VA-API worker (`venus_vaapi_helper.c`), `renku_venus.ko` PCI driver, and initramfs / `.hpkg` builders |
| `addons/venus_audio/` | RenkuOS Media Kit add-on bridging PCM audio to guest ALSA HDMI/DP |
| `addons/venus_video/` | FFmpeg VA-API hardware video decode bridge (`VenusVideoBridge`) |
| `addons/app_server_venus/` | `app_server` `VenusHWInterface` / `VenusBuffer` Mode-B compositor scanout adapter |
| `tools/` | `venus_vkbench` (Mode-A / Mode-B Vulkan & SPIR-V compute benchmark) and `venus_preview` |
| `tests/` | Unit, E2E, concurrency, and defensive security test suites (`SEC-01`–`SEC-65`) |
| `scripts/venus-security-ci.sh` | Standalone security & sanitizer CI harness (ASan + UBSan + TSan + Mesa Lavapipe, plus optional QEMU Mode B2 / Mode A) |
| `docs/reverse_venus.md` | Full architecture and design specification |

## Building & Running Tests (Linux Host)

```bash
# Build venus_guestd, guest_init, libvenus_transport.so, and libvulkan_renku_venus.so
make all

# Run the strict ASan + UBSan + TSan security & E2E verification suite (uses Mesa Lavapipe)
make check-security
```

## RenkuOS Prerequisites

Kernel hypervisor & IOMMU passthrough infrastructure lives in [`RenkuOS/Source`](https://github.com/RenkuOS/Source):
- NVMM hypervisor + x86 VMX/SVM (`libnvmm`)
- Intel VT-d & AMD-Vi IOMMU + VFIO PCI passthrough + in-kernel vLAPIC/vIOAPIC/vPIC/vPIT

## License

MIT — see [LICENSE](LICENSE). Linux kernel module (`guest/kmod/renku_venus.c`) is dual-licensed / GPL-2.0 compatible as required by the Linux kernel module ABI.
