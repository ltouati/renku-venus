// SPDX-License-Identifier: MIT

use anyhow::{Result, anyhow};
use std::ffi::{CString, c_int, c_void};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use vm_device::MutDeviceMmio;
use vm_device::bus::MmioAddress;
use vm_device::device_manager::IoManager;
use vmm::devices::pci::PciDevice;
use vmm::system::backend::HypervisorBackend;
use vmm::system::machine::MachineHandleGuard;
use vmm::system::vmachine::vcpu::VcpuInjector;

pub const VENUS_PCI_SLOT: u8 = 1;
pub const VENUS_BAR0_GPA: u64 = 0xFE00_0000;
pub const VENUS_BAR0_SIZE: u64 = 0x1000;
pub const VENUS_BAR2_GPA: u64 = 0xD000_0000;
pub const VENUS_CLIENT_SLOT_SIZE: u64 = 128 * 1024 * 1024;
pub const VENUS_CTRL_DEFAULT_SOCKET: &str = "/var/run/venus/renku-venus.sock";

const NVMM_PROT_RW: i32 = 0x01 | 0x02;

#[repr(C)]
struct VenusBridgeCtx {
    _private: [u8; 0],
}

type VenusMsiCb = unsafe extern "C" fn(*mut c_void, u64, u32);
type VenusIntxCb = unsafe extern "C" fn(*mut c_void, c_int, bool);
type VenusWatchdogCb = unsafe extern "C" fn(*mut c_void, bool);
type VenusSlotAllocCb = unsafe extern "C" fn(
    *mut c_void,
    u32,
    u64,
    u64,
    *mut *mut c_void,
    *mut i32,
    *mut c_int,
    *mut bool,
) -> c_int;
type VenusSlotFreeCb = unsafe extern "C" fn(
    *mut c_void,
    u32,
    u64,
    u64,
    *mut c_void,
    i32,
    c_int,
    bool,
) -> c_int;

#[repr(C)]
#[derive(Debug, Copy, Clone, Default)]
pub struct MicrovmPtBdfC {
    pub segment: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

#[repr(C)]
pub struct GpuMicrovmAutoResult {
    pub kernel_path: [u8; 512],
    pub initrd_path: [u8; 512],
    pub cmdline: [u8; 576],
    pub pt_count: u32,
    pub pt_devs: [MicrovmPtBdfC; 4],
    pub has_igd_host_id: bool,
    pub igd_host_vid: u16,
    pub igd_host_did: u16,
    pub has_igd_lpc_id: bool,
    pub igd_lpc_vid: u16,
    pub igd_lpc_did: u16,
}

impl Default for GpuMicrovmAutoResult {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct VenusKdlFbInfo {
    pub seq: u32,
    pub valid: u32,
    pub bar_index: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub depth: u32,
    pub bar_offset: u64,
}

unsafe extern "C" {
    pub fn gpu_microvm_disabled_by_safe_mode() -> bool;
    pub fn gpu_microvm_resolve_auto(
        out: *mut GpuMicrovmAutoResult,
        verbose: bool,
        log_reason: bool,
    ) -> bool;
    pub fn gpu_microvm_print_probe() -> bool;
    fn venus_bridge_create(
        bar0_gpa: u64,
        shm_gpa: u64,
        shm_size: u64,
        shm_hva: *mut c_void,
        shm_area_id: i32,
        shm_fd: c_int,
        msi_cb: Option<VenusMsiCb>,
        intx_cb: Option<VenusIntxCb>,
        opaque: *mut c_void,
    ) -> *mut VenusBridgeCtx;
    fn venus_bridge_set_slot_allocator(
        ctx: *mut VenusBridgeCtx,
        alloc_cb: Option<VenusSlotAllocCb>,
        free_cb: Option<VenusSlotFreeCb>,
        client_slot_size: u64,
    );
    fn venus_bridge_set_watchdog_cb(ctx: *mut VenusBridgeCtx, cb: Option<VenusWatchdogCb>);
    fn venus_bridge_start_ctrl_server(
        ctx: *mut VenusBridgeCtx,
        socket_path: *const libc::c_char,
    ) -> c_int;
    fn venus_bridge_stop_ctrl_server(ctx: *mut VenusBridgeCtx);
    pub fn venus_bridge_signal_write_byte(fd: c_int);
    fn venus_bridge_reload_capture_policy(ctx: *mut VenusBridgeCtx);
    fn venus_bridge_kick_guest(ctx: *mut VenusBridgeCtx);
    fn venus_bridge_set_host_suspend(ctx: *mut VenusBridgeCtx, suspend: bool);
    fn venus_bridge_guest_is_suspended(ctx: *const VenusBridgeCtx) -> bool;
    fn venus_bridge_guest_is_ready(ctx: *const VenusBridgeCtx) -> bool;
    pub fn venus_bridge_nvmm_set_s3_state(machid: u32, quiesced: bool) -> c_int;
    fn venus_bridge_mmio_read(ctx: *mut VenusBridgeCtx, offset: u32) -> u32;
    fn venus_bridge_mmio_write(ctx: *mut VenusBridgeCtx, offset: u32, val: u32);
    fn venus_bridge_pci_read(ctx: *mut VenusBridgeCtx, offset: u32, len: usize) -> u32;
    fn venus_bridge_pci_write(ctx: *mut VenusBridgeCtx, offset: u32, val: u32, len: usize);
    fn venus_bridge_dma_uncertain(ctx: *const VenusBridgeCtx) -> bool;
    fn venus_bridge_read_kdl_scanout(
        ctx: *const VenusBridgeCtx,
        last_seq: u32,
        out: *mut VenusKdlFbInfo,
    ) -> bool;
    fn venus_bridge_destroy(ctx: *mut VenusBridgeCtx);
}

/// Allocated host shared-memory backing (Haiku `area_id` or POSIX `memfd` + `mmap`).
pub struct ShmBacking {
    pub hva: *mut c_void,
    pub size: usize,
    pub area_id: i32,
    pub fd: c_int,
}

unsafe impl Send for ShmBacking {}
unsafe impl Sync for ShmBacking {}

impl ShmBacking {
    /// Allocate a page-aligned shared-memory region of `size` bytes.
    /// On RenkuOS/Haiku, allocates anonymous memory ready for `nvmm_hva_map` + `area_for(hva)`.
    /// On Linux, allocates a `memfd_create` + `MAP_SHARED` region for POSIX `SCM_RIGHTS`.
    pub fn allocate(name: &str, size: usize) -> Result<Self> {
        if size == 0 || (size & 0xFFF) != 0 {
            return Err(anyhow!("SHM size {size:#x} must be non-zero and 4 KiB aligned"));
        }
        #[cfg(target_os = "haiku")]
        {
            let _ = name;
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_ANON | libc::MAP_PRIVATE,
                    -1,
                    0,
                )
            };
            if addr == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self {
                hva: addr,
                size,
                area_id: -1,
                fd: -1,
            })
        }
        #[cfg(not(target_os = "haiku"))]
        {
            let cname = CString::new(name)?;
            let fd = unsafe {
                libc::syscall(libc::SYS_memfd_create, cname.as_ptr(), libc::MFD_CLOEXEC) as c_int
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if unsafe { libc::ftruncate(fd, size as libc::off_t) } != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if addr == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }
            Ok(Self {
                hva: addr,
                size,
                area_id: -1,
                fd,
            })
        }
    }

    /// After `nvmm_hva_map` + `nvmm_gpa_map` on RenkuOS, resolve the backing Haiku `area_id`
    /// and enforce non-cloneable `B_READ_AREA | B_WRITE_AREA` protection.
    #[cfg(target_os = "haiku")]
    pub fn bind_haiku_area(&mut self) -> Result<()> {
        unsafe extern "C" {
            fn area_for(addr: *mut c_void) -> i32;
            fn set_area_protection(area: i32, new_protection: u32) -> i32;
        }
        const B_READ_AREA: u32 = 1;
        const B_WRITE_AREA: u32 = 2;

        let aid = unsafe { area_for(self.hva) };
        if aid < 0 {
            return Err(anyhow!("area_for({:?}) failed: {aid}", self.hva));
        }
        let rc = unsafe { set_area_protection(aid, B_READ_AREA | B_WRITE_AREA) };
        if rc != 0 {
            return Err(anyhow!("set_area_protection({aid}) failed: {rc}"));
        }
        self.area_id = aid;
        Ok(())
    }

    #[cfg(not(target_os = "haiku"))]
    pub fn bind_haiku_area(&mut self) -> Result<()> {
        Ok(())
    }

    /// Mark the mapping as already released by `nvmm_hva_unmap()` on RenkuOS/Haiku,
    /// where `nvmm_hva_unmap` deletes the underlying area so `Drop` must not issue a
    /// duplicate `libc::munmap()`.
    pub fn mark_released_by_hva_unmap(&mut self) {
        #[cfg(target_os = "haiku")]
        {
            self.hva = std::ptr::null_mut();
        }
    }
}

impl Drop for ShmBacking {
    fn drop(&mut self) {
        if self.hva.is_null() {
            return;
        }
        unsafe {
            libc::munmap(self.hva, self.size);
            if self.fd >= 0 {
                libc::close(self.fd);
            }
        }
        self.hva = std::ptr::null_mut();
    }
}

struct BridgeCallbacks<B: HypervisorBackend> {
    backend: Arc<B>,
    mach: Arc<MachineHandleGuard<B>>,
    has_iommu: bool,
    watchdog_tripped: Arc<AtomicBool>,
    dma_uncertain: Arc<AtomicBool>,
    injectors: Arc<Mutex<Vec<VcpuInjector<B>>>>,
}

unsafe extern "C" fn on_msi<B: HypervisorBackend>(opaque: *mut c_void, addr: u64, data: u32) {
    let cb = unsafe { &*(opaque as *const BridgeCallbacks<B>) };
    let _ = unsafe { cb.backend.vlapic_msi(&cb.mach, addr, data) };
    if let Ok(injs) = cb.injectors.lock() {
        let dest = ((addr >> 12) & 0xFF) as usize;
        if let Some(inj) = injs.get(dest) {
            let _ = inj.kick();
        } else if let Some(bsp) = injs.first() {
            let _ = bsp.kick();
        }
    }
}

unsafe extern "C" fn on_intx<B: HypervisorBackend>(opaque: *mut c_void, irq: c_int, level: bool) {
    let cb = unsafe { &*(opaque as *const BridgeCallbacks<B>) };
    let _ = unsafe { cb.backend.vioapic_set_irq(&cb.mach, irq, level) };
    if level
        && let Ok(injs) = cb.injectors.lock()
        && let Some(bsp) = injs.first()
    {
        let _ = bsp.kick();
    }
}

unsafe extern "C" fn on_watchdog<B: HypervisorBackend>(opaque: *mut c_void, dma_uncertain: bool) {
    let cb = unsafe { &*(opaque as *const BridgeCallbacks<B>) };
    if dma_uncertain {
        cb.dma_uncertain.store(true, Ordering::Release);
    }
    cb.watchdog_tripped.store(true, Ordering::Release);
}

unsafe extern "C" fn on_slot_alloc<B: HypervisorBackend>(
    opaque: *mut c_void,
    ch_id: u32,
    slot_gpa: u64,
    slot_size: u64,
    hva_out: *mut *mut c_void,
    area_id_out: *mut i32,
    shm_fd_out: *mut c_int,
    iommu_mapped_out: *mut bool,
) -> c_int {
    let cb = unsafe { &*(opaque as *const BridgeCallbacks<B>) };
    let name = format!("venus_ch{ch_id}");
    let Ok(mut backing) = ShmBacking::allocate(&name, slot_size as usize) else {
        return -12; // ENOMEM
    };
    let hva = backing.hva as usize;
    let sz = backing.size;
    if unsafe { cb.backend.hva_map(&cb.mach, hva, sz) } != 0 {
        return -12;
    }
    if unsafe { cb.backend.gpa_map(&cb.mach, hva, slot_gpa, sz, NVMM_PROT_RW) } != 0 {
        let _ = unsafe { cb.backend.hva_unmap(&cb.mach, hva, sz) };
        backing.mark_released_by_hva_unmap();
        return -12;
    }
    if backing.bind_haiku_area().is_err() {
        let _ = unsafe { cb.backend.gpa_unmap(&cb.mach, hva, slot_gpa, sz) };
        let _ = unsafe { cb.backend.hva_unmap(&cb.mach, hva, sz) };
        backing.mark_released_by_hva_unmap();
        return -13; // EACCES
    }
    let mut iommu_mapped = false;
    if cb.has_iommu {
        if unsafe { cb.backend.iommu_map(&cb.mach, hva, slot_gpa, sz, NVMM_PROT_RW as u32) }.is_err()
        {
            let _ = unsafe { cb.backend.gpa_unmap(&cb.mach, hva, slot_gpa, sz) };
            let _ = unsafe { cb.backend.hva_unmap(&cb.mach, hva, sz) };
            backing.mark_released_by_hva_unmap();
            return -12;
        }
        iommu_mapped = true;
    }
    unsafe {
        *hva_out = backing.hva;
        *area_id_out = backing.area_id;
        *shm_fd_out = backing.fd;
        *iommu_mapped_out = iommu_mapped;
    }
    // Ownership transfers to venus_pci_dev until on_slot_free
    backing.hva = std::ptr::null_mut();
    0
}

unsafe extern "C" fn on_slot_free<B: HypervisorBackend>(
    opaque: *mut c_void,
    _ch_id: u32,
    slot_gpa: u64,
    slot_size: u64,
    hva: *mut c_void,
    area_id: i32,
    shm_fd: c_int,
    iommu_mapped: bool,
) -> c_int {
    let cb = unsafe { &*(opaque as *const BridgeCallbacks<B>) };
    let sz = slot_size as usize;
    if iommu_mapped
        && unsafe { cb.backend.iommu_unmap(&cb.mach, slot_gpa, sz) }.is_err()
    {
        // Fail closed: refuse to free host backing so DMA cannot corrupt reused pages.
        cb.dma_uncertain.store(true, Ordering::Release);
        return -16; // EBUSY
    }
    let _ = unsafe { cb.backend.gpa_unmap(&cb.mach, hva as usize, slot_gpa, sz) };
    let _ = unsafe { cb.backend.hva_unmap(&cb.mach, hva as usize, sz) };
    // On RenkuOS/Haiku, nvmm_hva_unmap() already unmaps and deletes the NVMM-backed
    // area; calling libc::munmap() afterwards would double-unmap a potentially reused VA.
    #[cfg(not(target_os = "haiku"))]
    {
        let backing = ShmBacking {
            hva,
            size: sz,
            area_id,
            fd: shm_fd,
        };
        drop(backing);
    }
    #[cfg(target_os = "haiku")]
    {
        let _ = (area_id, shm_fd);
    }
    0
}

/// Safe Rust wrapper around the Renku Venus PCI device (`venus_pci_dev.c`) that
/// implements `vmm::devices::pci::PciDevice` and `vm_device::MutDeviceMmio`.
pub struct VenusPciBridge<B: HypervisorBackend> {
    ctx: *mut VenusBridgeCtx,
    _callbacks: Box<BridgeCallbacks<B>>,
    _bar2_shm: ShmBacking,
    backend: Arc<B>,
    mach: Arc<MachineHandleGuard<B>>,
    bar2_gpa: u64,
    bar2_iommu_mapped: bool,
    bar2_vmm_mapped: bool,
    watchdog_tripped: Arc<AtomicBool>,
    dma_uncertain: Arc<AtomicBool>,
    injectors: Arc<Mutex<Vec<VcpuInjector<B>>>>,
}

unsafe impl<B: HypervisorBackend> Send for VenusPciBridge<B> {}
unsafe impl<B: HypervisorBackend> Sync for VenusPciBridge<B> {}

impl<B: HypervisorBackend + 'static> VenusPciBridge<B> {
    /// Allocate BAR2 SHM, map it into guest GPA + IOMMU, and initialize the Venus PCI device.
    ///
    /// # Safety
    /// `mach` must be a valid initialized machine handle for `backend`.
    pub unsafe fn new(
        backend: Arc<B>,
        mach: Arc<MachineHandleGuard<B>>,
        shm_size: u64,
        has_iommu: bool,
        watchdog_tripped: Arc<AtomicBool>,
        dma_uncertain: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut shm = ShmBacking::allocate("venus_bar2_shm", shm_size as usize)?;
        let hva = shm.hva as usize;
        let sz = shm.size;
        if unsafe { backend.hva_map(&mach, hva, sz) } != 0 {
            return Err(anyhow!("hva_map failed for Venus BAR2 SHM"));
        }
        if unsafe { backend.gpa_map(&mach, hva, VENUS_BAR2_GPA, sz, NVMM_PROT_RW) } != 0 {
            let _ = unsafe { backend.hva_unmap(&mach, hva, sz) };
            shm.mark_released_by_hva_unmap();
            return Err(anyhow!("gpa_map failed for Venus BAR2 SHM"));
        }
        if let Err(err) = shm.bind_haiku_area() {
            let _ = unsafe { backend.gpa_unmap(&mach, hva, VENUS_BAR2_GPA, sz) };
            let _ = unsafe { backend.hva_unmap(&mach, hva, sz) };
            shm.mark_released_by_hva_unmap();
            return Err(err);
        }
        let mut bar2_iommu_mapped = false;
        if has_iommu {
            if let Err(err) =
                unsafe { backend.iommu_map(&mach, hva, VENUS_BAR2_GPA, sz, NVMM_PROT_RW as u32) }
            {
                let _ = unsafe { backend.gpa_unmap(&mach, hva, VENUS_BAR2_GPA, sz) };
                let _ = unsafe { backend.hva_unmap(&mach, hva, sz) };
                shm.mark_released_by_hva_unmap();
                return Err(err);
            }
            bar2_iommu_mapped = true;
        }

        let injectors = Arc::new(Mutex::new(Vec::new()));
        let mut callbacks = Box::new(BridgeCallbacks {
            backend: backend.clone(),
            mach: mach.clone(),
            has_iommu,
            watchdog_tripped: watchdog_tripped.clone(),
            dma_uncertain: dma_uncertain.clone(),
            injectors: injectors.clone(),
        });
        let opaque = (&raw mut *callbacks).cast::<c_void>();

        let ctx = unsafe {
            venus_bridge_create(
                VENUS_BAR0_GPA,
                VENUS_BAR2_GPA,
                shm_size,
                shm.hva,
                shm.area_id,
                shm.fd,
                Some(on_msi::<B>),
                Some(on_intx::<B>),
                opaque,
            )
        };
        if ctx.is_null() {
            if bar2_iommu_mapped {
                let _ = unsafe { backend.iommu_unmap(&mach, VENUS_BAR2_GPA, sz) };
            }
            let _ = unsafe { backend.gpa_unmap(&mach, hva, VENUS_BAR2_GPA, sz) };
            let _ = unsafe { backend.hva_unmap(&mach, hva, sz) };
            shm.mark_released_by_hva_unmap();
            return Err(anyhow!("venus_bridge_create failed"));
        }

        unsafe {
            venus_bridge_set_slot_allocator(
                ctx,
                Some(on_slot_alloc::<B>),
                Some(on_slot_free::<B>),
                VENUS_CLIENT_SLOT_SIZE,
            );
            venus_bridge_set_watchdog_cb(ctx, Some(on_watchdog::<B>));
        }

        Ok(Self {
            ctx,
            _callbacks: callbacks,
            _bar2_shm: shm,
            backend,
            mach,
            bar2_gpa: VENUS_BAR2_GPA,
            bar2_iommu_mapped,
            bar2_vmm_mapped: true,
            watchdog_tripped,
            dma_uncertain,
            injectors,
        })
    }

    /// Register vCPU injectors so H2G MSI/INTx interrupts wake halted vCPUs with 0 us latency.
    pub fn set_vcpu_injectors(&self, vcpu_injectors: Vec<VcpuInjector<B>>) {
        if let Ok(mut guard) = self.injectors.lock() {
            *guard = vcpu_injectors;
        }
    }

    pub fn start_ctrl_server(&self, socket_path: &str) -> Result<()> {
        let cpath = CString::new(socket_path)?;
        let rc = unsafe { venus_bridge_start_ctrl_server(self.ctx, cpath.as_ptr()) };
        if rc != 0 {
            return Err(anyhow!(
                "venus_bridge_start_ctrl_server({socket_path}) failed: {rc}"
            ));
        }
        Ok(())
    }

    pub fn reload_capture_policy(&self) {
        if !self.ctx.is_null() {
            unsafe { venus_bridge_reload_capture_policy(self.ctx) };
        }
    }

    pub fn kick_guest(&self) {
        if !self.ctx.is_null() {
            unsafe { venus_bridge_kick_guest(self.ctx) };
        }
    }

    pub fn set_host_suspend(&self, suspend: bool) {
        if !self.ctx.is_null() {
            unsafe { venus_bridge_set_host_suspend(self.ctx, suspend) };
        }
    }

    #[must_use]
    pub fn guest_is_suspended(&self) -> bool {
        !self.ctx.is_null() && unsafe { venus_bridge_guest_is_suspended(self.ctx) }
    }

    #[must_use]
    pub fn guest_is_ready(&self) -> bool {
        !self.ctx.is_null() && unsafe { venus_bridge_guest_is_ready(self.ctx) }
    }

    #[must_use]
    pub fn is_dma_uncertain(&self) -> bool {
        self.dma_uncertain.load(Ordering::Acquire)
            || (!self.ctx.is_null() && unsafe { venus_bridge_dma_uncertain(self.ctx) })
    }

    #[must_use]
    pub fn is_watchdog_tripped(&self) -> bool {
        self.watchdog_tripped.load(Ordering::Acquire)
    }

    /// Poll channel-0 SHM for an updated KDL linear scanout snapshot (`seq != last_seq`).
    #[must_use]
    pub fn read_kdl_scanout(&self, last_seq: u32) -> Option<VenusKdlFbInfo> {
        let mut info = VenusKdlFbInfo::default();
        if unsafe { venus_bridge_read_kdl_scanout(self.ctx, last_seq, &raw mut info) } {
            Some(info)
        } else {
            None
        }
    }
}

impl<B: HypervisorBackend> VenusPciBridge<B> {
    /// Stop the host Unix control server so no new clients attach during GPU detach.
    pub fn stop_ctrl_server(&self) {
        if !self.ctx.is_null() {
            unsafe { venus_bridge_stop_ctrl_server(self.ctx) };
        }
    }

    /// Explicitly tear down the C bridge and unmap BAR2 from the IOMMU/VMM.
    /// Idempotent on all OS targets: safe to call before checking `is_dma_uncertain()`
    /// and again in `Drop`.
    pub fn teardown(&mut self) {
        if !self.ctx.is_null() {
            self.stop_ctrl_server();
            unsafe {
                if venus_bridge_dma_uncertain(self.ctx) {
                    self.dma_uncertain.store(true, Ordering::Release);
                }
                venus_bridge_destroy(self.ctx);
            }
            self.ctx = std::ptr::null_mut();
        }
        if self.bar2_vmm_mapped && !self._bar2_shm.hva.is_null() {
            let hva = self._bar2_shm.hva as usize;
            let sz = self._bar2_shm.size;
            if self.bar2_iommu_mapped
                && unsafe { self.backend.iommu_unmap(&self.mach, self.bar2_gpa, sz) }.is_err()
            {
                // Leak host SHM backing if IOMMU unmap failed so DMA cannot corrupt reused pages.
                self.dma_uncertain.store(true, Ordering::Release);
                self.bar2_iommu_mapped = false;
                self.bar2_vmm_mapped = false;
                self._bar2_shm.hva = std::ptr::null_mut();
                return;
            }
            self.bar2_iommu_mapped = false;
            self.bar2_vmm_mapped = false;
            let _ = unsafe { self.backend.gpa_unmap(&self.mach, hva, self.bar2_gpa, sz) };
            let _ = unsafe { self.backend.hva_unmap(&self.mach, hva, sz) };
            self._bar2_shm.mark_released_by_hva_unmap();
        }
    }
}

impl<B: HypervisorBackend> Drop for VenusPciBridge<B> {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl<B: HypervisorBackend + 'static> PciDevice for VenusPciBridge<B> {
    fn read_config(&mut self, offset: u32, len: usize) -> u32 {
        unsafe { venus_bridge_pci_read(self.ctx, offset, len) }
    }

    fn write_config(&mut self, offset: u32, val: u32, len: usize, _io_mgr: &RwLock<IoManager>) {
        unsafe { venus_bridge_pci_write(self.ctx, offset, val, len) }
    }
}

impl<B: HypervisorBackend + 'static> MutDeviceMmio for VenusPciBridge<B> {
    fn mmio_read(&mut self, _base: MmioAddress, offset: u64, data: &mut [u8]) {
        let val = unsafe { venus_bridge_mmio_read(self.ctx, offset as u32) };
        let bytes = val.to_le_bytes();
        let n = data.len().min(4);
        data[..n].copy_from_slice(&bytes[..n]);
    }

    fn mmio_write(&mut self, _base: MmioAddress, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let n = data.len().min(4);
        bytes[..n].copy_from_slice(&data[..n]);
        let val = u32::from_le_bytes(bytes);
        unsafe { venus_bridge_mmio_write(self.ctx, offset as u32, val) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use vmm::system::backend::{NvmmCpuidEntry, NvmmMachineHandle, NvmmVcpuHandle};
    use vmm::system::nvmm::sys::{NvmmCpuid, NvmmX64State};
    use vmm::types::VmExit;

    struct TestBackend {
        gpa_maps: Mutex<Vec<(u64, usize)>>,
        iommu_maps: Mutex<Vec<(u64, usize)>>,
        iommu_unmaps: Mutex<Vec<(u64, usize)>>,
        fail_iommu_unmap: AtomicBool,
    }

    impl TestBackend {
        fn new() -> Self {
            Self {
                gpa_maps: Mutex::new(Vec::new()),
                iommu_maps: Mutex::new(Vec::new()),
                iommu_unmaps: Mutex::new(Vec::new()),
                fail_iommu_unmap: AtomicBool::new(false),
            }
        }
    }

    impl HypervisorBackend for TestBackend {
        type MachineHandle = NvmmMachineHandle;
        type VcpuHandle = NvmmVcpuHandle;
        fn create_vcpu_handle(&self) -> Self::VcpuHandle {
            NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() }))
        }
        unsafe fn machine_destroy(&self, _m: &Self::MachineHandle) -> i32 { 0 }
        unsafe fn hva_map(&self, _m: &Self::MachineHandle, _h: usize, _s: usize) -> i32 { 0 }
        unsafe fn hva_attach(&self, _m: &Self::MachineHandle, _h: usize, _s: usize) -> i32 { 0 }
        unsafe fn gpa_map(&self, _m: &Self::MachineHandle, _h: usize, g: u64, s: usize, _f: i32) -> i32 {
            self.gpa_maps.lock().unwrap().push((g, s));
            0
        }
        unsafe fn vcpu_create(&self, _m: &Self::MachineHandle, _c: NvmmCpuid, _v: &mut Self::VcpuHandle) -> i32 { 0 }
        unsafe fn vcpu_destroy(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle) -> i32 { 0 }
        unsafe fn vcpu_run(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle) -> Result<VmExit> { Ok(VmExit::Shutdown) }
        unsafe fn get_vcpu_state(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _f: u64) -> Result<NvmmX64State> { Ok(NvmmX64State::default()) }
        unsafe fn set_vcpu_state(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _s: &NvmmX64State, _f: u64) -> Result<()> { Ok(()) }
        unsafe fn configure_cpuid(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32) -> Result<()> { Ok(()) }
        unsafe fn vcpu_inject(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _vec: u8) -> i32 { 0 }
        unsafe fn vcpu_dump(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle) {}
        fn get_host_cpuids(&self) -> Result<Vec<NvmmCpuidEntry>> { Ok(Vec::new()) }
        fn xcr0_mask(&self) -> u64 { 0x7 }
        unsafe fn request_interrupt_window(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle) -> Result<()> { Ok(()) }
        unsafe fn vlapic_read(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _r: u64) -> Result<u64> { Ok(0) }
        unsafe fn vlapic_write(&self, _m: &Self::MachineHandle, _v: &mut Self::VcpuHandle, _r: u64, _val: u64) -> Result<()> { Ok(()) }
        unsafe fn vioapic_read(&self, _m: &Self::MachineHandle, _r: u32) -> Result<u64> { Ok(0) }
        unsafe fn vioapic_write(&self, _m: &Self::MachineHandle, _r: u32, _val: u64) -> Result<()> { Ok(()) }
        unsafe fn vpic_read(&self, _m: &Self::MachineHandle, _p: u32) -> Result<u8> { Ok(0) }
        unsafe fn vpic_write(&self, _m: &Self::MachineHandle, _p: u32, _v: u8) -> Result<()> { Ok(()) }
        unsafe fn vioapic_set_irq(&self, _m: &Self::MachineHandle, _i: i32, _l: bool) -> Result<()> { Ok(()) }
        unsafe fn vpic_set_irq(&self, _m: &Self::MachineHandle, _i: i32, _l: bool) -> Result<()> { Ok(()) }
        unsafe fn vlapic_msi(&self, _m: &Self::MachineHandle, _a: u64, _d: u32) -> Result<()> { Ok(()) }
        unsafe fn iommu_map(&self, _m: &Self::MachineHandle, _h: usize, g: u64, s: usize, _f: u32) -> Result<()> {
            self.iommu_maps.lock().unwrap().push((g, s));
            Ok(())
        }
        unsafe fn iommu_unmap(&self, _m: &Self::MachineHandle, g: u64, s: usize) -> Result<()> {
            self.iommu_unmaps.lock().unwrap().push((g, s));
            if self.fail_iommu_unmap.load(Ordering::Relaxed) {
                return Err(anyhow!("mock iommu_unmap failure"));
            }
            Ok(())
        }
    }

    #[test]
    fn test_venus_bridge_pci_and_bar0_mmio() {
        let backend = Arc::new(TestBackend::new());
        let mach = Arc::new(MachineHandleGuard::new(
            unsafe { NvmmMachineHandle::zeroed() },
            backend.clone(),
        ));
        let wd = Arc::new(AtomicBool::new(false));
        let dma = Arc::new(AtomicBool::new(false));

        let mut bridge = unsafe {
            VenusPciBridge::new(backend.clone(), mach, 4 * 1024 * 1024, true, wd, dma)
                .expect("bridge init failed")
        };

        assert_eq!(
            backend.gpa_maps.lock().unwrap().as_slice(),
            &[(VENUS_BAR2_GPA, 4 * 1024 * 1024)]
        );
        assert_eq!(
            backend.iommu_maps.lock().unwrap().as_slice(),
            &[(VENUS_BAR2_GPA, 4 * 1024 * 1024)]
        );

        // PCI Vendor/Device ID = 0x1B36 / 0x5645 ("VE")
        let id = bridge.read_config(0x00, 4);
        assert_eq!(id & 0xFFFF, 0x1B36);
        assert_eq!((id >> 16) & 0xFFFF, 0x5645);

        // BAR0 VENUS_REG_MAGIC (0x00) = "VENU" (0x554E4556)
        let mut buf = [0u8; 4];
        bridge.mmio_read(MmioAddress(VENUS_BAR0_GPA), 0x00, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 0x554E_4556);

        // BAR0 VENUS_REG_VERSION (0x04) = 1
        bridge.mmio_read(MmioAddress(VENUS_BAR0_GPA), 0x04, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 1);

        drop(bridge);
        assert_eq!(
            backend.iommu_unmaps.lock().unwrap().as_slice(),
            &[(VENUS_BAR2_GPA, 4 * 1024 * 1024)]
        );
    }

    #[test]
    fn test_venus_bridge_iommu_unmap_failure_sets_dma_uncertain() {
        let backend = Arc::new(TestBackend::new());
        backend.fail_iommu_unmap.store(true, Ordering::Relaxed);
        let mach = Arc::new(MachineHandleGuard::new(
            unsafe { NvmmMachineHandle::zeroed() },
            backend.clone(),
        ));
        let wd = Arc::new(AtomicBool::new(false));
        let dma = Arc::new(AtomicBool::new(false));

        let bridge = unsafe {
            VenusPciBridge::new(backend, mach, 4 * 1024 * 1024, true, wd, dma.clone())
                .expect("bridge init failed")
        };
        drop(bridge);
        assert!(dma.load(Ordering::Acquire));
    }

    #[test]
    fn test_ffi_abi_struct_layouts() {
        // Must match C `struct venus_kdl_fb_info` in src/shim.c:
        // 7 x u32 (28 bytes) + 4 bytes alignment padding + u64 bar_offset (8 bytes) = 40 bytes.
        assert_eq!(std::mem::size_of::<VenusKdlFbInfo>(), 40);
        assert_eq!(std::mem::align_of::<VenusKdlFbInfo>(), 8);
        assert_eq!(std::mem::offset_of!(VenusKdlFbInfo, bar_offset), 32);

        // Must match C `struct microvm_pt_bdf` (u16 + 3 x u8 + 1 pad = 6 bytes).
        assert_eq!(std::mem::size_of::<MicrovmPtBdfC>(), 6);
        assert_eq!(std::mem::align_of::<MicrovmPtBdfC>(), 2);
    }

    #[test]
    fn test_guest_is_ready_tracks_bar0_status() {
        let backend = Arc::new(TestBackend::new());
        let mach = Arc::new(MachineHandleGuard::new(
            unsafe { NvmmMachineHandle::zeroed() },
            backend.clone(),
        ));
        let wd = Arc::new(AtomicBool::new(false));
        let dma = Arc::new(AtomicBool::new(false));

        let mut bridge = unsafe {
            VenusPciBridge::new(backend, mach, 4 * 1024 * 1024, false, wd, dma)
                .expect("bridge init failed")
        };

        assert!(!bridge.guest_is_ready());
        // Write VENUS_STATUS_GUEST_READY (1 << 1) to BAR0 VENUS_REG_STATUS (0x08).
        bridge.mmio_write(MmioAddress(VENUS_BAR0_GPA), 0x08, &2u32.to_le_bytes());
        assert!(bridge.guest_is_ready());
    }
}
