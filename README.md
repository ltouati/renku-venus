# RenkuOS Reverse Venus

Hardware-accelerated 3D graphics (OpenGL / Vulkan), KMS display scanout, VA-API hardware video decode/encode, zero-readback KMS capture, and HDMI/DP audio for **RenkuOS**, powered by an isolated NVMM + IOMMU Linux GPU microVM.

Instead of porting and maintaining vendor GPU drivers inside RenkuOS, **Reverse Venus** passes the physical GPU (Intel, AMD, or NVIDIA — or a virtualized VirtIO-GPU in QEMU/KVM) into a minimal, hardened Linux microVM via NVMM + Intel VT-d / AMD-Vi PCI passthrough, and bridges Vulkan/Mesa Venus, Mode-B zero-copy display scanout, VA-API decode/encode & KMS capture, and ALSA HDMI/DP audio back to RenkuOS over a zero-copy PCI shared-memory transport.

## Key Features

- **Zero-Copy Mesa Venus (Vulkan) & Zink (OpenGL 4.6)**: Out-of-process `virgl_render_server` (virglrenderer 1.2+) with zero-copy BAR2/BAR4 shmem ring/reply import (`RENKU_VENUS_IOC_EXPORT_SLICE`), synchronous server-side `ctx_attach_resource` barrier, `VENUS_CMD_BLOB_ATTACH`/`DETACH` multi-context resource sharing, and out-of-order multi-context/multi-ring fence isolation.
- **Nested VMM / RSL VirtIO-GPU Support**: Exact guest resource-ID passthrough (`VENUS_BLOB_FLAG_EXACT_RES_ID`), delegated peer-PID scanout authorization for zero-readback `zwp_linux_dmabuf_v1` underlays, 128 MiB per-client BAR4 SHM with 48 MiB command-stream headroom and a demand-paged 256 MiB host-RAM shadow pool.
- **Synchronous Vulkan Interposer & Haswell Zink Shim (`libvenus_sync_hook.so`)**: Lightweight `LD_PRELOAD` hook for `virgl_render_server` providing targeted `vkCmdCopyImageToBuffer` / `vkQueueSubmit` HOST3D upload & readback synchronization, plus a `VK_EXT_custom_border_color` fallback shim for GPUs lacking native support (e.g. Intel Haswell `hasvk`, opt-out via `RENKU_VENUS_NO_SHIM_BORDER_COLOR=1`) so Mesa Zink initializes cleanly.
- **Live-Reconnect Mode-B Display & PCI Passthrough**: Native `venus_display` driver/accelerant that auto-reconnects to a restarted `gpu_microvm` and restores display mode + eDP backlight brightness without a black screen, alongside MSI-X BAR MMIO hole splitting in `gpu_microvm`.
- **Out-of-Process VA-API Hardware Video & HDMI/DP Audio**: Slim VA-API-only FFmpeg worker (`venus_vaapi_helper.c`) for H.264/HEVC/AV1 decode, encode, and zero-readback KMS capture, plus RenkuOS Media Kit HDMI/DP ALSA audio.
- **Hardened Guest & CI**: Non-AVX baseline x86-64 guest builds, static PID-1 `guest_init` (`modules_disabled=1`, privilege drop, `PR_SET_NO_NEW_PRIVS`), PIE/Full RELRO + seccomp-BPF `venus_guestd`, and strict Mode C (ASan/UBSan/TSan) + QEMU Mode B2 CI across all four vendor images.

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
| `guest/` | Hardened Linux guest daemon (`venus_guestd` with seccomp-BPF & PIE/Full RELRO), `libvenus_sync_hook.so` Vulkan sync & Haswell `VK_EXT_custom_border_color` interposer, minimal static PID-1 `guest_init`, out-of-process VA-API worker (`venus_vaapi_helper.c`), `renku_venus.ko` PCI driver, and initramfs / `.hpkg` builders |
| `addons/venus_display/` | RenkuOS native graphics driver & accelerant with live `gpu_microvm` reconnect, mode/backlight restore, and hardware cursor |
| `addons/venus_audio/` | RenkuOS Media Kit add-on bridging PCM audio to guest ALSA HDMI/DP |
| `addons/venus_video/` | FFmpeg VA-API hardware video decode bridge (`VenusVideoBridge`) |
| `addons/app_server_venus/` | `app_server` `VenusHWInterface` / `VenusBuffer` Mode-B compositor scanout adapter |
| `packaging/` | Cross-compilation & Haiku `.hpkg` builder (`build-haiku-hpkg.sh`) for host RenkuOS components |
| `tools/` | `venus_vkbench` (Mode-A / Mode-B Vulkan & SPIR-V compute benchmark) and `venus_preview` |
| `tests/` | Unit, E2E, concurrency, and defensive security test suites (`SEC-01`–`SEC-65`) |
| `scripts/venus-security-ci.sh` | Standalone security & sanitizer CI harness (ASan + UBSan + TSan + Mesa Lavapipe, plus optional QEMU Mode B2 / Mode A) |
| `docs/reverse_venus.md` | Full architecture and design specification |

## Building & Running Tests (Linux Host)

```bash
# Build venus_guestd, guest_init, libvenus_sync_hook.so, libvenus_transport.so, and libvulkan_renku_venus.so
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
