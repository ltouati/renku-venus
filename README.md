# RenkuOS Reverse Venus

Hardware-accelerated 3D graphics (OpenGL / Vulkan), KMS display scanout, VA-API hardware video decode, and HDMI/DP audio for **RenkuOS**, powered by an isolated NVMM + IOMMU Linux GPU microVM.

Instead of porting and maintaining vendor GPU drivers inside RenkuOS, **Reverse Venus** passes the physical GPU (Intel, AMD, or NVIDIA) into a minimal, hardened Linux microVM via NVMM + Intel VT-d / AMD-Vi PCI passthrough, and bridges Vulkan/Mesa Venus, Mode-B zero-copy display scanout, VA-API decode, and ALSA HDMI/DP audio back to RenkuOS over a zero-copy PCI shared-memory transport.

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
| `tests/` | Unit, E2E, concurrency, and defensive security test suites (`SEC-01`–`SEC-63`) |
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
