// SPDX-License-Identifier: MIT

mod cli;
mod power_ctrl;
mod venus_bridge;

use anyhow::{Context, Result, anyhow};
use cli::{
    AUTO_DEFAULT_RAM_MIB, AUTO_DEFAULT_SHM_MIB, EXIT_DMA_UNCERTAIN, EXIT_ERROR, EXIT_GUEST_CRASH,
    EXIT_OK, EXIT_PASSTHROUGH_STARTUP, EXIT_WATCHDOG, MicrovmCli, Mode,
};
use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use venus_bridge::{
    GpuMicrovmAutoResult, VENUS_BAR0_GPA, VENUS_BAR0_SIZE, VENUS_PCI_SLOT, VenusPciBridge,
    gpu_microvm_disabled_by_safe_mode, gpu_microvm_print_probe, gpu_microvm_resolve_auto,
};
use vm_device::device_manager::IoManager;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryRegion, MemoryRegionAddress};
use vmm::devices::pci::{HostBridge, PciDevice};
use vmm::devices::pci_passthrough::{PciMmioAllocator, PciPassthroughConfig, PciPassthroughDevice};
use vmm::host_pci::PciBdf;
use vmm::os::acpi::patch_vfct_bdf;
use vmm::os::linux::{ExtraPciDevice, Linux64Guest};
use vmm::system::VmmSystem;
use vmm::system::backend::{HypervisorBackend, NvmmBackend};
use vmm::system::lifecycle::VcpuPauseController;
use vmm::system::nvmm::sys::NVMM_IOMMU_NONE;
use vmm::system::nvmm::system::NVMMSystem;

static PAUSE_REQUESTED: AtomicBool = AtomicBool::new(false);
static RESUME_REQUESTED: AtomicBool = AtomicBool::new(false);
static POLICY_RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);
static HOST_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SELF_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static SIG_WAKE_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn wake_sig_thread() {
    let fd = SIG_WAKE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        unsafe {
            venus_bridge::venus_bridge_signal_write_byte(fd);
        }
    }
}

fn create_sig_wake_pipe() -> Option<(libc::c_int, libc::c_int)> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    for fd in fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
    }
    Some((fds[0], fds[1]))
}

extern "C" fn handle_power_signal(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _ucontext: *mut libc::c_void,
) {
    if sig == libc::SIGUSR1 {
        // Distinguish external power_daemon kill(pid, SIGUSR1) from internal
        // VcpuInjector::kick() pthread_kill(vcpu_tid, SIGUSR1): internal kicks
        // carry si_pid == getpid() and must only interrupt nvmm_vcpu_run() with EINTR.
        let my_pid = SELF_PID.load(Ordering::Relaxed);
        let sender_pid = if !info.is_null() {
            unsafe { (*info).si_pid() }
        } else {
            0
        };
        if sender_pid != my_pid {
            PAUSE_REQUESTED.store(true, Ordering::Release);
            wake_sig_thread();
        }
    } else if sig == libc::SIGUSR2 {
        RESUME_REQUESTED.store(true, Ordering::Release);
        wake_sig_thread();
    } else if sig == libc::SIGHUP {
        POLICY_RELOAD_REQUESTED.store(true, Ordering::Release);
        wake_sig_thread();
    } else if sig == libc::SIGTERM || sig == libc::SIGINT {
        // Record host-initiated shutdown signals (chained underneath
        // Linux64Guest::run's signal_hook handler). Ignore internal self-SIGTERM
        // from BootWatchdog so watchdog exits never look like clean host shutdowns.
        let my_pid = SELF_PID.load(Ordering::Relaxed);
        let sender_pid = if !info.is_null() {
            unsafe { (*info).si_pid() }
        } else {
            0
        };
        if sender_pid != my_pid {
            HOST_SHUTDOWN_REQUESTED.store(true, Ordering::Release);
        }
    }
}

fn install_power_sigusr1_handler() {
    SELF_PID.store(unsafe { libc::getpid() }, Ordering::Relaxed);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_power_signal as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        // Do NOT set SA_RESTART on SIGUSR1 so VcpuInjector::kick() interrupts nvmm_vcpu_run().
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGUSR1, &raw const sa, std::ptr::null_mut());
    }
}

fn install_power_signal_handlers() {
    HOST_SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    install_power_sigusr1_handler();
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_power_signal as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigaction(libc::SIGUSR2, &raw const sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &raw const sa, std::ptr::null_mut());
        // Chained underneath Linux64Guest::run()'s signal_hook handler so
        // classify_vm_exit() can distinguish real host SIGTERM/SIGINT from
        // unexpected guest exits (reset, triple fault, VmExit::Unknown, AP error).
        libc::sigaction(libc::SIGTERM, &raw const sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut());
    }
}

fn ensure_power_sigusr1_installed() {
    unsafe {
        let mut cur: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGUSR1, std::ptr::null(), &raw mut cur) == 0
            && (cur.sa_sigaction != (handle_power_signal as *const () as usize)
                || (cur.sa_flags & libc::SA_SIGINFO) == 0)
        {
            install_power_sigusr1_handler();
        }
    }
}

const MAX_ACPI_TABLE_BYTES: u64 = 1024 * 1024;

fn load_and_patch_acpi_tables(cli: &MicrovmCli) -> Result<Vec<Vec<u8>>> {
    let mut tables = Vec::with_capacity(cli.acpi_tables.len());
    for path in &cli.acpi_tables {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to open ACPI table '{}'", path.display()))?;
        let meta = f
            .metadata()
            .with_context(|| format!("failed to stat ACPI table '{}'", path.display()))?;
        if !meta.is_file() || meta.len() > MAX_ACPI_TABLE_BYTES {
            return Err(anyhow!(
                "ACPI table '{}' must be a regular file <= {} bytes",
                path.display(),
                MAX_ACPI_TABLE_BYTES
            ));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize);
        std::io::Read::read_to_end(&mut f.take(MAX_ACPI_TABLE_BYTES), &mut buf)
            .with_context(|| format!("failed to read ACPI table '{}'", path.display()))?;
        if buf.len() >= 76 && &buf[0..4] == b"VFCT" && (cli.vfct_bdf.is_some() || !cli.passthrough_devs.is_empty()) {
            let (bus, dev, func) = match cli.vfct_bdf {
                Some(b) => (b.bus, b.dev, b.func),
                None => (0, 2, 0),
            };
            patch_vfct_bdf(&mut buf, bus, dev, func)
                .with_context(|| format!("failed to patch VFCT BDF in '{}'", path.display()))?;
            log::info!(
                "gpu_microvm: patched ACPI VFCT BDF -> {:02x}:{:02x}.{}",
                bus,
                dev,
                func
            );
        }
        tables.push(buf);
    }
    Ok(tables)
}

/// Minimal Intel LPC/ISA bridge (`00:1f.0`) exposing the host PCH vendor/device IDs
/// required by Linux `i915` for Intel IGD passthrough.
struct IntelLpcBridge {
    config: [u8; 256],
}

impl IntelLpcBridge {
    fn new(vid: u16, did: u16) -> Self {
        let mut config = [0u8; 256];
        config[0x00..0x02].copy_from_slice(&vid.to_le_bytes());
        config[0x02..0x04].copy_from_slice(&did.to_le_bytes());
        config[0x04..0x06].copy_from_slice(&0x0007u16.to_le_bytes());
        config[0x08] = 0x05;
        config[0x0A] = 0x01; // ISA bridge
        config[0x0B] = 0x06; // Bridge device
        config[0x2C..0x2E].copy_from_slice(&vid.to_le_bytes());
        config[0x2E..0x30].copy_from_slice(&did.to_le_bytes());
        Self { config }
    }
}

impl PciDevice for IntelLpcBridge {
    fn read_config(&mut self, offset: u32, len: usize) -> u32 {
        let off = offset as usize;
        let mut val = 0u32;
        for i in 0..len.min(4) {
            if off + i < 256 {
                val |= u32::from(self.config[off + i]) << (i * 8);
            }
        }
        val
    }

    fn write_config(&mut self, _offset: u32, _val: u32, _len: usize, _io_mgr: &RwLock<IoManager>) {}
}

fn cstr_from_buf(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .ok()
        .and_then(|c| c.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn apply_auto_config(cli: &mut MicrovmCli) -> Result<()> {
    let mut auto_res = GpuMicrovmAutoResult::default();
    if !unsafe { gpu_microvm_resolve_auto(&raw mut auto_res, cli.verbose, true) } {
        return Err(anyhow!("auto-probe failed to resolve a supported GPU configuration"));
    }
    let kpath = cstr_from_buf(&auto_res.kernel_path);
    let ipath = cstr_from_buf(&auto_res.initrd_path);
    let cmd = cstr_from_buf(&auto_res.cmdline);
    if !kpath.is_empty() {
        cli.kernel_path = Some(PathBuf::from(kpath));
    }
    if !ipath.is_empty() {
        cli.initrd_path = Some(PathBuf::from(ipath));
    }
    if cli.cmdline.is_none() && !cmd.is_empty() {
        cli.cmdline = Some(cmd);
    }
    if cli.passthrough_devs.is_empty() {
        for b in &auto_res.pt_devs[..(auto_res.pt_count as usize).min(4)] {
            if let Ok(bdf) = PciBdf::new(b.segment, b.bus, b.dev, b.func) {
                cli.passthrough_devs.push(bdf);
            }
        }
    }
    if auto_res.has_igd_host_id && cli.igd_host_id.is_none() {
        cli.igd_host_id = Some((auto_res.igd_host_vid, auto_res.igd_host_did));
    }
    if auto_res.has_igd_lpc_id && cli.igd_lpc_id.is_none() {
        cli.igd_lpc_id = Some((auto_res.igd_lpc_vid, auto_res.igd_lpc_did));
    }
    Ok(())
}

const VENUS_CTRL_RUNTIME_DIR: &str = "/var/run/venus";
const VENUS_CTRL_PID_FILE: &str = "/var/run/venus/gpu_microvm.pid";
const VENUS_CTRL_BOOT_MARKER: &str = "/var/run/venus/renku-venus.booting";
const IGD_OPREGION_GPA: u64 = 0x000F_C000;
const IGD_OPREGION_SIZE: usize = 0x2000;
const IGD_OPREGION_SIG: &[u8; 16] = b"IntelGraphicsMem";

fn load_intel_igd_opregion(
    cli: &MicrovmCli,
    backend: &NvmmBackend,
    mach: &vmm::system::backend::NvmmMachineHandle,
    pt_handle: u32,
) -> Option<Vec<u8>> {
    let buf = if let Some(ref path) = cli.igd_opregion_path {
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let mut raw = Vec::with_capacity(IGD_OPREGION_SIZE);
        f.by_ref()
            .take(IGD_OPREGION_SIZE as u64)
            .read_to_end(&mut raw)
            .ok()?;
        raw
    } else {
        let host_asls = unsafe { backend.pci_config_read(mach, pt_handle, 0xFC, 4).ok()? };
        if host_asls < 0x10000 || host_asls > u32::MAX - IGD_OPREGION_SIZE as u32 {
            return None;
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/dev/misc/mem")
            .ok()?;
        let mut raw = vec![0u8; IGD_OPREGION_SIZE];
        let n = f.read_at(&mut raw, u64::from(host_asls)).ok()?;
        raw.truncate(n);
        raw
    };
    if buf.len() >= 256 && &buf[..16] == IGD_OPREGION_SIG {
        Some(buf[..buf.len().min(IGD_OPREGION_SIZE)].to_vec())
    } else {
        log::warn!("gpu_microvm: Intel IGD OpRegion signature invalid; skipping ASLS");
        None
    }
}

/// Exclusive `F_WRLCK`-locked PID file guard matching `power_daemon`'s liveness check.
struct PidFileGuard {
    path: PathBuf,
    fd: libc::c_int,
}

impl PidFileGuard {
    fn acquire(dir: &Path, path: &Path) -> Option<Self> {
        let _ = fs::create_dir_all(dir);
        let dir_meta = fs::symlink_metadata(dir).ok()?;
        let euid = unsafe { libc::geteuid() };
        if !dir_meta.file_type().is_dir()
            || (dir_meta.uid() != 0 && dir_meta.uid() != euid)
            || (dir_meta.mode() & 0o022) != 0
        {
            log::warn!(
                "gpu_microvm: refusing to write PID file in unsafe directory '{}'",
                dir.display()
            );
            return None;
        }
        let cpath = CString::new(path.to_str()?).ok()?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &raw mut st) } != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            unsafe { libc::close(fd) };
            return None;
        }
        let fl = libc::flock {
            l_type: libc::F_WRLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        if unsafe { libc::fcntl(fd, libc::F_SETLK, &fl) } != 0
            || unsafe { libc::ftruncate(fd, 0) } != 0
        {
            unsafe { libc::close(fd) };
            return None;
        }
        let pid_str = format!("{}\n", std::process::id());
        let written = unsafe {
            libc::write(
                fd,
                pid_str.as_ptr().cast::<libc::c_void>(),
                pid_str.len(),
            )
        };
        if written != pid_str.len() as isize {
            unsafe { libc::close(fd) };
            return None;
        }
        Some(Self {
            path: path.to_path_buf(),
            fd,
        })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        unlink_if_owned_regular(&self.path);
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

fn unlink_if_owned_regular(path: &Path) {
    let euid = unsafe { libc::geteuid() };
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && meta.uid() == euid
    {
        let _ = fs::remove_file(path);
    }
}

fn maybe_clear_boot_marker(path: &Path, guest_ready: bool, cleared: &mut bool) {
    if !*cleared && guest_ready {
        unlink_if_owned_regular(path);
        *cleared = true;
    }
}

/// Edge-triggered, pause-aware boot-readiness watchdog: accumulates active
/// (unpaused) duration and fires once if the guest fails to advertise
/// `VENUS_STATUS_GUEST_READY` within `timeout_sec` seconds of active boot time.
/// Disarms permanently once ready, and never counts host S3 pause intervals.
struct BootWatchdog {
    timeout: std::time::Duration,
    active_elapsed: std::time::Duration,
    ready: bool,
    tripped: bool,
}

impl BootWatchdog {
    fn new(timeout_sec: u32) -> Self {
        Self {
            timeout: std::time::Duration::from_secs(u64::from(timeout_sec)),
            active_elapsed: std::time::Duration::ZERO,
            ready: false,
            tripped: false,
        }
    }

    fn mark_ready(&mut self) {
        self.ready = true;
    }

    #[cfg(test)]
    fn is_ready(&self) -> bool {
        self.ready
    }

    #[cfg(test)]
    fn is_tripped(&self) -> bool {
        self.tripped
    }

    fn advance(&mut self, dt: std::time::Duration, paused: bool) -> bool {
        if self.timeout.is_zero() || self.ready || self.tripped || paused {
            return false;
        }
        self.active_elapsed = self.active_elapsed.saturating_add(dt);
        if self.active_elapsed >= self.timeout {
            self.tripped = true;
            return true;
        }
        false
    }
}

/// Returns `true` when `Linux64Guest::run`'s `signal_hook` handler has taken
/// over `SIGTERM`, preventing self-`SIGTERM` from firing before `vmm-signal-handler`
/// is armed to wake the vCPU loop cleanly.
fn sigterm_handler_installed() -> bool {
    let mut cur: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &raw mut cur) } != 0 {
        return false;
    }
    cur.sa_sigaction != libc::SIG_DFL
        && cur.sa_sigaction != libc::SIG_IGN
        && cur.sa_sigaction != (handle_power_signal as *const () as usize)
}

/// Classifies VM exit status fail-closed and decides whether `run_vm()` teardown
/// should unlink `VENUS_CTRL_BOOT_MARKER`.
///
/// Returns `(exit_code, unlink_boot_marker)`:
/// - `EXIT_DMA_UNCERTAIN` always takes highest priority and unlinks the marker.
/// - `EXIT_WATCHDOG` preserves the marker for immediate supervisor restart.
/// - `EXIT_OK` is returned **only** when `host_shutdown_requested && !run_failed`
///   (clean host `SIGTERM`/`SIGINT`).
/// - Every other exit (guest reset/reboot, kernel panic, triple fault
///   `VmExit::Shutdown`, `VmExit::Unknown`, AP vCPU error, or `run_res` `Err`)
///   fails closed to `EXIT_GUEST_CRASH` so the supervisor restarts cleanly,
///   preserving the boot marker if the guest never reached `GUEST_READY`.
fn classify_vm_exit(
    is_dma_uncertain: bool,
    is_watchdog_exit: bool,
    run_failed: bool,
    host_shutdown_requested: bool,
    guest_was_ready: bool,
) -> (i32, bool) {
    if is_dma_uncertain {
        return (EXIT_DMA_UNCERTAIN, true);
    }
    if is_watchdog_exit {
        return (EXIT_WATCHDOG, false);
    }
    if !run_failed && host_shutdown_requested {
        return (EXIT_OK, true);
    }
    (EXIT_GUEST_CRASH, guest_was_ready)
}

fn run_vm(cli: &mut MicrovmCli) -> Result<i32> {
    if cli.mode == Mode::Auto {
        apply_auto_config(cli)?;
    }
    let kernel_path = cli
        .kernel_path
        .clone()
        .ok_or_else(|| anyhow!("--kernel <bzImage> is required"))?;
    let cmdline = cli.cmdline.clone().unwrap_or_else(|| {
        "console=ttyS0,115200 no-kvmclock nopv reboot=k panic=1 pci=conf1 rdinit=/init".to_string()
    });

    let sys = NVMMSystem::new().context("failed to initialize NVMM")?;
    let mut machine = sys.create_machine().context("failed to create NVMM machine")?;
    let backend = Arc::new(NvmmBackend);
    let has_iommu = backend
        .iommu_capability()
        .map(|k| k != NVMM_IOMMU_NONE)
        .unwrap_or(false);

    if !cli.passthrough_devs.is_empty() && !has_iommu {
        log::error!("gpu_microvm: PCIe passthrough requested but host IOMMU is unavailable");
        return Ok(EXIT_PASSTHROUGH_STARTUP);
    }

    let ram_mib = if cli.mode == Mode::Auto && !cli.ram_explicit {
        AUTO_DEFAULT_RAM_MIB
    } else {
        cli.ram_mib
    };
    let shm_mib = if cli.mode == Mode::Auto && !cli.shm_explicit {
        AUTO_DEFAULT_SHM_MIB
    } else {
        cli.shm_mib
    };

    let pause_ctrl = Arc::new(VcpuPauseController::new());
    install_power_signal_handlers();

    let watchdog_tripped = Arc::new(AtomicBool::new(false));
    let dma_uncertain = Arc::new(AtomicBool::new(false));
    let guest_reset_evt = Arc::new(AtomicBool::new(false));
    let guest_was_ready = Arc::new(AtomicBool::new(false));

    // Share machine handle for Venus PCI + passthrough devices
    let mach_handle = machine.raw_handle();
    let venus = Arc::new(Mutex::new(unsafe {
        VenusPciBridge::new(
            backend.clone(),
            mach_handle.clone(),
            shm_mib * 1024 * 1024,
            has_iommu,
            watchdog_tripped.clone(),
            dma_uncertain.clone(),
        )?
    }));
    venus
        .lock()
        .expect("venus lock")
        .start_ctrl_server(&cli.socket_path)?;

    let mut guest = Linux64Guest::new(kernel_path, cmdline, ram_mib, None, cli.initrd_path.clone())
        .with_cpus(cli.num_vcpus)
        .with_pause_controller(pause_ctrl.clone())
        .with_shutdown_flag(guest_reset_evt.clone())
        .with_extra_pci_device(ExtraPciDevice {
            slot: VENUS_PCI_SLOT,
            func: 0,
            device: venus.clone(),
            mmio: Some((VENUS_BAR0_GPA, VENUS_BAR0_SIZE, venus.clone())),
        });

    for table in load_and_patch_acpi_tables(cli)? {
        guest = guest.with_extra_acpi_table(table);
    }

    // Optional Intel IGD host bridge (00:00.0) & LPC bridge (00:1f.0) identity overrides
    let mut custom_hb = cli.igd_host_id.map(|(vid, did)| {
        let mut hb = HostBridge::new();
        hb.set_identity(vid, did, 0x08, vid, did);
        hb
    });
    if let Some((vid, did)) = cli.igd_lpc_id {
        let lpc = Arc::new(Mutex::new(IntelLpcBridge::new(vid, did)));
        guest = guest.with_extra_pci_device(ExtraPciDevice {
            slot: 0x1F,
            func: 0,
            device: lpc,
            mmio: None,
        });
    }

    // Attach passthrough PCIe devices at guest slots 2, 3, 4, 5:
    // 32-bit BARs (e.g. GPU PRI BAR0) stay below 4 GiB (0xE800_0000..0xFE00_0000),
    // while 64-bit BARs (VRAM / ReBAR) sit above 4 GiB (0x2_0000_0000..0x10_0000_0000).
    let mut pt_alloc =
        PciMmioAllocator::new(0xE800_0000, 0xFE00_0000, 0x2_0000_0000, 0x10_0000_0000);
    type AttachedPt = (Arc<Mutex<PciPassthroughDevice<NvmmBackend>>>, Option<Vec<u8>>);
    let mut pt_devices: Vec<AttachedPt> = Vec::new();
    let mut primary_gpu_pt_handle: Option<u32> = None;
    for (idx, bdf) in cli.passthrough_devs.iter().enumerate() {
        let cfg = PciPassthroughConfig::new(bdf.segment, bdf.bus, bdf.dev, bdf.func);
        let mut pt = match unsafe {
            PciPassthroughDevice::attach(
                backend.clone(),
                mach_handle.clone(),
                cfg,
                &mut pt_alloc,
            )
        } {
            Ok(d) => d,
            Err(err) => {
                log::error!("gpu_microvm: failed to attach {bdf}: {err:#}");
                return Ok(EXIT_PASSTHROUGH_STARTUP);
            }
        };
        if idx == 0 {
            primary_gpu_pt_handle = Some(pt.pt_handle());
        }
        let mut igd_opregion: Option<Vec<u8>> = None;
        if idx == 0 && cli.igd_host_id.is_some() {
            let _ = pt.configure_intel_igd_ggc(custom_hb.as_mut());
            if let Some(opreg) = load_intel_igd_opregion(cli, &backend, &mach_handle, pt.pt_handle())
            {
                pt.set_config32(0xFC, IGD_OPREGION_GPA as u32);
                igd_opregion = Some(opreg);
            }
        }
        let pt_arc = Arc::new(Mutex::new(pt));
        pt_devices.push((pt_arc.clone(), igd_opregion));
        guest = guest.with_extra_pci_device(ExtraPciDevice {
            slot: 2 + idx as u8,
            func: 0,
            device: pt_arc,
            mmio: None,
        });
    }

    if let Some(hb) = custom_hb {
        guest = guest.with_extra_pci_device(ExtraPciDevice {
            slot: 0,
            func: 0,
            device: Arc::new(Mutex::new(hb)),
            mmio: None,
        });
    }

    let (guest_mem, mut vcpus) = guest.load(&mut machine)?;
    for (_, opreg) in &pt_devices {
        if let Some(buf) = opreg {
            guest_mem
                .write_slice(buf, GuestAddress(IGD_OPREGION_GPA))
                .context("failed to write Intel IGD OpRegion into guest memory")?;
            log::info!(
                "gpu_microvm: injected Intel IGD OpRegion ({} bytes -> gpa={IGD_OPREGION_GPA:#x})",
                buf.len()
            );
        }
    }
    {
        let injectors: Vec<_> = vcpus.iter().map(|v| v.injector()).collect();
        venus.lock().expect("venus lock").set_vcpu_injectors(injectors);
    }
    let _pid_guard = PidFileGuard::acquire(
        Path::new(VENUS_CTRL_RUNTIME_DIR),
        Path::new(VENUS_CTRL_PID_FILE),
    );
    if has_iommu && !cli.passthrough_devs.is_empty() {
        for region in guest_mem.iter() {
            let base = region.start_addr().raw_value();
            let size = region.len() as usize;
            let host_ptr = region
                .get_host_address(MemoryRegionAddress(0))
                .map_err(|e| anyhow!("{e:?}"))?;
            unsafe {
                backend
                    .iommu_map(&mach_handle, host_ptr as usize, base, size, 0x01 | 0x02)
                    .context("failed to map guest RAM into IOMMU")?;
            }
        }
    }

    // Spawn signal/KDL relay thread only after all fallible startup succeeds so
    // early `?` returns never leak the background thread or its Arc clones.
    let pause_bg = pause_ctrl.clone();
    let stop_bg = Arc::new(AtomicBool::new(false));
    let stop_bg_clone = stop_bg.clone();
    let watchdog_tripped_bg = watchdog_tripped.clone();
    let guest_was_ready_bg = guest_was_ready.clone();
    let watchdog_sec = cli.watchdog_sec;
    let venus_bg = venus.clone();
    let backend_bg = backend.clone();
    let mach_bg = mach_handle.clone();
    let wake_pipe = create_sig_wake_pipe();
    if let Some((_, write_fd)) = wake_pipe {
        SIG_WAKE_WRITE_FD.store(write_fd, Ordering::Release);
    }
    let wake_read_fd = wake_pipe.map(|(r, _)| r).unwrap_or(-1);

    struct LivePowerHooks {
        venus: Arc<Mutex<VenusPciBridge<NvmmBackend>>>,
        backend: Arc<NvmmBackend>,
        mach: Arc<vmm::system::machine::MachineHandleGuard<NvmmBackend>>,
        machid: u32,
        primary_gpu_pt_handle: Option<u32>,
        pause_ctrl: Arc<VcpuPauseController>,
    }

    impl power_ctrl::PowerHooks for LivePowerHooks {
        fn unregister_kdl_fb(&self) {
            if let Some(pt_handle) = self.primary_gpu_pt_handle {
                let _ = unsafe {
                    self.backend
                        .pci_set_kdl_fb(&self.mach, pt_handle, false, 0, 0, 0, 0, 0, 0)
                };
            }
        }
        fn set_host_suspend(&self, suspend: bool) {
            if let Ok(guard) = self.venus.lock() {
                guard.set_host_suspend(suspend);
            }
        }
        fn guest_is_suspended(&self) -> bool {
            self.venus
                .lock()
                .map(|g| g.guest_is_suspended())
                .unwrap_or(false)
        }
        fn kick_guest(&self) {
            if let Ok(guard) = self.venus.lock() {
                guard.kick_guest();
            }
        }
        fn pause_vcpus(&self) {
            self.pause_ctrl.pause();
        }
        fn resume_vcpus(&self) {
            self.pause_ctrl.resume();
        }
        fn set_nvmm_s3_state(&self, quiesced: bool) -> Result<(), i32> {
            let rc = unsafe { venus_bridge::venus_bridge_nvmm_set_s3_state(self.machid, quiesced) };
            if rc == 0 { Ok(()) } else { Err(rc) }
        }
    }

    let machid = unsafe { (*mach_handle.0.get()).machid };
    let power_hooks = Arc::new(LivePowerHooks {
        venus: venus.clone(),
        backend: backend.clone(),
        mach: mach_handle.clone(),
        machid,
        primary_gpu_pt_handle,
        pause_ctrl: pause_ctrl.clone(),
    });
    let power_thread = power_ctrl::start_power_server(
        Path::new(power_ctrl::VENUS_POWER_SOCKET_PATH),
        power_hooks,
        stop_bg.clone(),
    );
    let sig_thread = std::thread::Builder::new()
        .name("gpu-microvm-sig".to_string())
        .spawn(move || {
            let mut last_kdl_seq = 0u32;
            let mut kdl_registered = false;
            let mut kdl_logged = false;
            let mut boot_marker_cleared = false;
            let mut boot_watchdog = BootWatchdog::new(watchdog_sec);
            let mut last_tick = std::time::Instant::now();
            let mut shutdown_signaled = false;
            while !stop_bg_clone.load(Ordering::Acquire) {
                if PAUSE_REQUESTED.swap(false, Ordering::AcqRel) {
                    log::info!("gpu_microvm: SIGUSR1 received -> pausing vCPUs");
                    if kdl_registered && let Some(pt_handle) = primary_gpu_pt_handle {
                        let _ = unsafe {
                            backend_bg.pci_set_kdl_fb(&mach_bg, pt_handle, false, 0, 0, 0, 0, 0, 0)
                        };
                        kdl_registered = false;
                    }
                    pause_bg.pause();
                }
                if RESUME_REQUESTED.swap(false, Ordering::AcqRel) {
                    log::info!("gpu_microvm: SIGUSR2 received -> resuming vCPUs");
                    let _ = unsafe { venus_bridge::venus_bridge_nvmm_set_s3_state(machid, false) };
                    if let Ok(guard) = venus_bg.lock() {
                        guard.set_host_suspend(false);
                        guard.kick_guest();
                    }
                    pause_bg.resume();
                }
                if POLICY_RELOAD_REQUESTED.swap(false, Ordering::AcqRel) {
                    log::info!("gpu_microvm: SIGHUP received -> reloading screen-capture policy");
                    if let Ok(guard) = venus_bg.lock() {
                        guard.reload_capture_policy();
                    }
                }
                if !boot_marker_cleared
                    && let Ok(guard) = venus_bg.try_lock()
                {
                    let ready = guard.guest_is_ready();
                    drop(guard);
                    if ready {
                        guest_was_ready_bg.store(true, Ordering::Release);
                        boot_watchdog.mark_ready();
                    }
                    maybe_clear_boot_marker(
                        Path::new(VENUS_CTRL_BOOT_MARKER),
                        ready,
                        &mut boot_marker_cleared,
                    );
                }
                let now = std::time::Instant::now();
                let dt = now.saturating_duration_since(last_tick);
                last_tick = now;
                if boot_watchdog.advance(dt, pause_bg.is_paused()) {
                    // Re-check readiness under the lock to prevent a false-positive
                    // trip when try_lock() experienced transient contention.
                    let ready_now = venus_bg
                        .lock()
                        .map(|g| g.guest_is_ready())
                        .unwrap_or(false);
                    if ready_now {
                        guest_was_ready_bg.store(true, Ordering::Release);
                        boot_watchdog.mark_ready();
                        maybe_clear_boot_marker(
                            Path::new(VENUS_CTRL_BOOT_MARKER),
                            true,
                            &mut boot_marker_cleared,
                        );
                    } else {
                        eprintln!(
                            "gpu_microvm: boot watchdog tripped after {watchdog_sec}s (guest did not advertise VENUS_STATUS_GUEST_READY); stopping VM for supervisor restart"
                        );
                        watchdog_tripped_bg.store(true, Ordering::Release);
                    }
                }
                if watchdog_tripped_bg.load(Ordering::Acquire)
                    && !shutdown_signaled
                    && sigterm_handler_installed()
                {
                    shutdown_signaled = true;
                    unsafe {
                        libc::kill(libc::getpid(), libc::SIGTERM);
                    }
                }
                if !pause_bg.is_paused()
                    && let Some(pt_handle) = primary_gpu_pt_handle
                    && let Ok(guard) = venus_bg.try_lock()
                    && let Some(info) = guard.read_kdl_scanout(last_kdl_seq)
                {
                    drop(guard);
                    if info.valid != 0 {
                        if unsafe {
                            backend_bg.pci_set_kdl_fb(
                                &mach_bg,
                                pt_handle,
                                true,
                                info.bar_index,
                                info.bar_offset,
                                info.width,
                                info.height,
                                info.stride,
                                info.depth,
                            )
                        }
                        .is_ok()
                        {
                            kdl_registered = true;
                            if !kdl_logged {
                                kdl_logged = true;
                                eprintln!(
                                    "gpu_microvm: On-Screen KDL scanout synced BAR{}+{:#x} {}x{} {}bpp stride={}",
                                    info.bar_index,
                                    info.bar_offset,
                                    info.width,
                                    info.height,
                                    info.depth,
                                    info.stride
                                );
                            }
                        } else if kdl_registered {
                            let _ = unsafe {
                                backend_bg
                                    .pci_set_kdl_fb(&mach_bg, pt_handle, false, 0, 0, 0, 0, 0, 0)
                            };
                            kdl_registered = false;
                        }
                    } else if kdl_registered {
                        let _ = unsafe {
                            backend_bg.pci_set_kdl_fb(&mach_bg, pt_handle, false, 0, 0, 0, 0, 0, 0)
                        };
                        kdl_registered = false;
                    }
                    last_kdl_seq = info.seq;
                }
                let poll_ms = if (!kdl_registered || !boot_marker_cleared) && !pause_bg.is_paused()
                {
                    250
                } else {
                    2000
                };
                if wake_read_fd >= 0 {
                    let mut pfd = libc::pollfd {
                        fd: wake_read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, poll_ms) };
                    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                        let mut drain = [0u8; 32];
                        while unsafe {
                            libc::read(
                                wake_read_fd,
                                drain.as_mut_ptr().cast::<libc::c_void>(),
                                drain.len(),
                            )
                        } > 0
                        {}
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(poll_ms as u64));
                }
                ensure_power_sigusr1_installed();
            }
            if kdl_registered && let Some(pt_handle) = primary_gpu_pt_handle {
                let _ = unsafe {
                    backend_bg.pci_set_kdl_fb(&mach_bg, pt_handle, false, 0, 0, 0, 0, 0, 0)
                };
            }
        })
        .context("failed to spawn signal/KDL relay thread")?;

    let run_res = if HOST_SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        Ok(())
    } else {
        guest.run(&mut vcpus, &guest_mem, None, None, None, None, false)
    };
    drop(vcpus);

    stop_bg.store(true, Ordering::Release);
    wake_sig_thread();
    pause_ctrl.wake_all();
    if let Some(pt_thr) = power_thread {
        let _ = pt_thr.join();
    }
    let _ = sig_thread.join();
    if let Some((read_fd, write_fd)) = wake_pipe {
        SIG_WAKE_WRITE_FD.store(-1, Ordering::Release);
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
    }

    // Explicit fail-closed teardown order:
    // 1. Stop host Unix control server (no new client attaches).
    // 2. Detach & FLR-quiesce passthrough PCI devices before unmapping IOMMU pages.
    // 3. Tear down BAR4/BAR2 bridge IOMMU mappings and check DMA quarantine state.
    // 4. Unmap guest RAM from IOMMU only if not already quarantined.
    venus.lock().expect("venus lock").stop_ctrl_server();
    let mut quarantined = false;
    for (pt, _) in &pt_devices {
        if let Err(err) = pt.lock().expect("pt lock").detach() {
            log::error!("gpu_microvm: {err}");
            quarantined = true;
        }
    }
    let (bridge_uncertain, wd_tripped, ready_before_teardown) = {
        let mut guard = venus.lock().expect("venus lock");
        let ready = guard.guest_is_ready();
        guard.teardown();
        (guard.is_dma_uncertain(), guard.is_watchdog_tripped(), ready)
    };
    if bridge_uncertain {
        quarantined = true;
    }
    if !quarantined
        && has_iommu
        && !cli.passthrough_devs.is_empty()
        && let Err(err) = machine.unmap_guest_memory_iommu(&guest_mem)
    {
        log::error!("gpu_microvm: guest RAM IOMMU unmap failed: {err}");
        quarantined = true;
    }

    let is_dma_uncertain = quarantined || dma_uncertain.load(Ordering::Acquire);
    let is_watchdog_exit = wd_tripped || watchdog_tripped.load(Ordering::Acquire);
    let is_guest_reset = guest_reset_evt.load(Ordering::Acquire);
    let host_shutdown = HOST_SHUTDOWN_REQUESTED.load(Ordering::Acquire);
    let was_ready = ready_before_teardown || guest_was_ready.load(Ordering::Acquire);
    let run_failed = if let Err(ref err) = run_res {
        log::error!("gpu_microvm: guest terminated with error: {err:#}");
        true
    } else {
        false
    };
    if !is_dma_uncertain && !is_watchdog_exit && !run_failed && !host_shutdown {
        eprintln!(
            "gpu_microvm: guest exited unexpectedly (guest_reset={is_guest_reset}, guest_ready={was_ready}); stopping VM for supervisor restart"
        );
    }

    let (exit_code, unlink_marker) = classify_vm_exit(
        is_dma_uncertain,
        is_watchdog_exit,
        run_failed,
        host_shutdown,
        was_ready,
    );

    drop(_pid_guard);
    // Preserve the boot marker across an immediate pre-ready supervisor restart
    // so venus_display.accelerant keeps waiting cleanly; venus-microvm-launch
    // removes the marker on clean exit, DMA quarantine, or circuit-breaker halt.
    if unlink_marker {
        unlink_if_owned_regular(Path::new(VENUS_CTRL_BOOT_MARKER));
    }

    Ok(exit_code)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let prog = args.first().map_or("gpu_microvm", String::as_str);
    let mut cli = match MicrovmCli::parse(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("gpu_microvm: {err}");
            MicrovmCli::print_usage(prog);
            return ExitCode::from(EXIT_ERROR as u8);
        }
    };

    if cli.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    } else {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    }

    match cli.mode {
        Mode::Help => {
            MicrovmCli::print_usage(prog);
            ExitCode::from(EXIT_OK as u8)
        }
        Mode::CheckBoot => {
            if unsafe { gpu_microvm_disabled_by_safe_mode() } {
                eprintln!("gpu_microvm: disabled by safe mode or driver setting");
                ExitCode::from(EXIT_WATCHDOG as u8)
            } else {
                ExitCode::from(EXIT_OK as u8)
            }
        }
        Mode::CheckAuto => {
            if unsafe { gpu_microvm_disabled_by_safe_mode() }
                || !unsafe { gpu_microvm_resolve_auto(std::ptr::null_mut(), false, false) }
            {
                ExitCode::from(EXIT_WATCHDOG as u8)
            } else {
                ExitCode::from(EXIT_OK as u8)
            }
        }
        Mode::Probe => {
            if unsafe { gpu_microvm_print_probe() } {
                ExitCode::from(EXIT_OK as u8)
            } else {
                ExitCode::from(EXIT_ERROR as u8)
            }
        }
        Mode::Run | Mode::Auto => match run_vm(&mut cli) {
            Ok(code) => ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("gpu_microvm: fatal error: {err:#}");
                ExitCode::from(EXIT_ERROR as u8)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_pid_file_guard_acquires_lock_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("gpu-microvm-pid-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let pid_path = dir.join("gpu_microvm.pid");
        let guard = PidFileGuard::acquire(&dir, &pid_path).expect("acquire pid file");
        let contents = fs::read_to_string(&pid_path).unwrap();
        assert_eq!(contents.trim(), std::process::id().to_string());
        drop(guard);
        assert!(!pid_path.exists());

        // Symlink target must be rejected via O_NOFOLLOW
        let target = dir.join("decoy");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &pid_path).unwrap();
        assert!(PidFileGuard::acquire(&dir, &pid_path).is_none());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        // World-writable parent directory must be rejected
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let pid_path2 = dir.join("gpu_microvm2.pid");
        assert!(PidFileGuard::acquire(&dir, &pid_path2).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_and_patch_acpi_vfct_table() {
        let dir = std::env::temp_dir().join(format!("gpu-microvm-vfct-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let vfct_path = dir.join("VFCT");
        let mut raw = vec![0u8; 256];
        raw[0..4].copy_from_slice(b"VFCT");
        raw[4..8].copy_from_slice(&256u32.to_le_bytes());
        raw[8] = 1;
        raw[52..56].copy_from_slice(&0x4Cu32.to_le_bytes());
        raw[0x4C..0x50].copy_from_slice(&0x11u32.to_le_bytes()); // host bus 0x11
        fs::write(&vfct_path, &raw).unwrap();

        let mut cli = MicrovmCli::default();
        cli.acpi_tables.push(vfct_path);
        cli.vfct_bdf = Some(PciBdf::new(0, 0, 2, 0).unwrap());

        let tables = load_and_patch_acpi_tables(&cli).expect("load and patch VFCT");
        assert_eq!(tables.len(), 1);
        let patched = &tables[0];
        assert_eq!(&patched[0..4], b"VFCT");
        assert_eq!(u32::from_le_bytes(patched[0x4C..0x50].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(patched[0x50..0x54].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(patched[0x54..0x58].try_into().unwrap()), 0);
        // Valid ACPI checksum sums to 0 mod 256
        assert_eq!(patched.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sec62_bar2_shm_cap_does_not_overlap_pci_mmio_hole() {
        const {
            assert!(cli::MAX_SHM_MIB <= 256);
            assert!(venus_bridge::VENUS_BAR2_GPA + (cli::MAX_SHM_MIB << 20) <= 0xE000_0000);
        }
    }

    #[test]
    fn test_clear_boot_marker_on_guest_ready() {
        let dir = std::env::temp_dir().join(format!(
            "gpu-microvm-boot-marker-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let marker = dir.join("renku-venus.booting");
        fs::write(&marker, "").unwrap();
        let mut cleared = false;

        // While guest is not ready yet, keep boot marker intact.
        maybe_clear_boot_marker(&marker, false, &mut cleared);
        assert!(!cleared);
        assert!(marker.exists());

        // Once guest reports VENUS_STATUS_GUEST_READY, remove regular owned marker.
        maybe_clear_boot_marker(&marker, true, &mut cleared);
        assert!(cleared);
        assert!(!marker.exists());

        // Subsequent calls remain idempotent and do not unlink a newly created file.
        fs::write(&marker, "recreated").unwrap();
        maybe_clear_boot_marker(&marker, true, &mut cleared);
        assert!(marker.exists());
        let _ = fs::remove_file(&marker);

        // Symlink markers must never be unlinked.
        let target = dir.join("keep_me");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &marker).unwrap();
        let mut sym_cleared = false;
        maybe_clear_boot_marker(&marker, true, &mut sym_cleared);
        assert!(sym_cleared);
        assert!(fs::symlink_metadata(&marker).is_ok());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_boot_watchdog_disabled_when_zero() {
        let mut wd = BootWatchdog::new(0);
        assert!(!wd.advance(std::time::Duration::from_secs(3600), false));
        assert!(!wd.is_tripped());
    }

    #[test]
    fn test_boot_watchdog_trips_once_when_guest_never_ready() {
        let mut wd = BootWatchdog::new(15);
        assert!(!wd.advance(std::time::Duration::from_secs(14), false));
        assert!(wd.advance(std::time::Duration::from_secs(1), false));
        assert!(wd.is_tripped());
        // Edge-triggered: does not fire repeatedly once tripped.
        assert!(!wd.advance(std::time::Duration::from_secs(30), false));
    }

    #[test]
    fn test_boot_watchdog_disarms_once_guest_ready() {
        let mut wd = BootWatchdog::new(15);
        assert!(!wd.advance(std::time::Duration::from_secs(4), false));
        wd.mark_ready();
        assert!(wd.is_ready());
        assert!(!wd.advance(std::time::Duration::from_secs(120), false));
        assert!(!wd.is_tripped());
    }

    #[test]
    fn test_boot_watchdog_suppressed_while_paused() {
        let mut wd = BootWatchdog::new(15);
        assert!(!wd.advance(std::time::Duration::from_secs(5), false));
        // A 60-second host S3 pause must NOT consume the remaining 10s boot budget.
        assert!(!wd.advance(std::time::Duration::from_secs(60), true));
        assert!(!wd.is_tripped());
        // Resuming still leaves 10s of active boot budget.
        assert!(!wd.advance(std::time::Duration::from_secs(9), false));
        assert!(!wd.is_tripped());
        assert!(wd.advance(std::time::Duration::from_secs(1), false));
        assert!(wd.is_tripped());
    }

    #[test]
    fn test_classify_vm_exit_matrix() {
        // 1. DMA uncertain always returns EXIT_DMA_UNCERTAIN and unlinks boot marker
        assert_eq!(
            classify_vm_exit(true, false, false, true, true),
            (EXIT_DMA_UNCERTAIN, true)
        );
        assert_eq!(
            classify_vm_exit(true, true, true, false, false),
            (EXIT_DMA_UNCERTAIN, true)
        );
        // 2. Watchdog exit preserves boot marker for immediate supervisor restart
        assert_eq!(
            classify_vm_exit(false, true, false, false, false),
            (EXIT_WATCHDOG, false)
        );
        assert_eq!(
            classify_vm_exit(false, true, false, true, false),
            (EXIT_WATCHDOG, false)
        );
        // 3. Clean host SIGTERM/SIGINT (no run error) returns EXIT_OK & unlinks marker
        assert_eq!(
            classify_vm_exit(false, false, false, true, true),
            (EXIT_OK, true)
        );
        assert_eq!(
            classify_vm_exit(false, false, false, true, false),
            (EXIT_OK, true)
        );
        // 4. Guest exit without host shutdown (guest_init reboot, triple fault,
        //    VmExit::Unknown, AP error) fails closed to EXIT_GUEST_CRASH
        assert_eq!(
            classify_vm_exit(false, false, false, false, false),
            (EXIT_GUEST_CRASH, false)
        );
        assert_eq!(
            classify_vm_exit(false, false, false, false, true),
            (EXIT_GUEST_CRASH, true)
        );
        // 5. VMM run error returns EXIT_GUEST_CRASH even if host_shutdown also raced
        assert_eq!(
            classify_vm_exit(false, false, true, false, false),
            (EXIT_GUEST_CRASH, false)
        );
        assert_eq!(
            classify_vm_exit(false, false, true, true, true),
            (EXIT_GUEST_CRASH, true)
        );
    }
}
