// SPDX-License-Identifier: MIT

use anyhow::{Result, anyhow};
use std::path::PathBuf;
use vmm::devices::pci_passthrough::DMA_QUARANTINE_EXIT_CODE;
use vmm::host_pci::PciBdf;

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_WATCHDOG: i32 = 2;
pub const EXIT_GUEST_CRASH: i32 = 3;
pub const EXIT_PASSTHROUGH_STARTUP: i32 = 4;
pub const EXIT_DMA_UNCERTAIN: i32 = DMA_QUARANTINE_EXIT_CODE;

pub const DEFAULT_RAM_MIB: u64 = 512;
pub const AUTO_DEFAULT_RAM_MIB: u64 = 1536;
pub const DEFAULT_SHM_MIB: u64 = 64;
pub const AUTO_DEFAULT_SHM_MIB: u64 = 256;
pub const MAX_SHM_MIB: u64 = 256;
pub const MAX_RAM_MIB: u64 = 2048;
pub const DEFAULT_VCPUS: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Run,
    Auto,
    Probe,
    CheckBoot,
    CheckAuto,
    Help,
}

#[derive(Debug, Clone)]
pub struct MicrovmCli {
    pub mode: Mode,
    pub kernel_path: Option<PathBuf>,
    pub initrd_path: Option<PathBuf>,
    pub cmdline: Option<String>,
    pub socket_path: String,
    pub ram_mib: u64,
    pub ram_explicit: bool,
    pub shm_mib: u64,
    pub shm_explicit: bool,
    pub num_vcpus: u8,
    pub passthrough_devs: Vec<PciBdf>,
    pub acpi_tables: Vec<PathBuf>,
    pub vfct_bdf: Option<PciBdf>,
    pub igd_host_id: Option<(u16, u16)>,
    pub igd_lpc_id: Option<(u16, u16)>,
    pub igd_opregion_path: Option<PathBuf>,
    pub watchdog_sec: u32,
    pub verbose: bool,
}

impl Default for MicrovmCli {
    fn default() -> Self {
        Self {
            mode: Mode::Run,
            kernel_path: None,
            initrd_path: None,
            cmdline: None,
            socket_path: crate::venus_bridge::VENUS_CTRL_DEFAULT_SOCKET.to_string(),
            ram_mib: DEFAULT_RAM_MIB,
            ram_explicit: false,
            shm_mib: DEFAULT_SHM_MIB,
            shm_explicit: false,
            num_vcpus: DEFAULT_VCPUS,
            passthrough_devs: Vec::new(),
            acpi_tables: Vec::new(),
            vfct_bdf: None,
            igd_host_id: None,
            igd_lpc_id: None,
            igd_opregion_path: None,
            watchdog_sec: 15,
            verbose: false,
        }
    }
}

fn parse_vid_did(s: &str) -> Result<(u16, u16)> {
    let (v, d) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid VID:DID '{s}' (expected XXXX:XXXX)"))?;
    let vid = u16::from_str_radix(v, 16).map_err(|_| anyhow!("invalid vendor ID in '{s}'"))?;
    let did = u16::from_str_radix(d, 16).map_err(|_| anyhow!("invalid device ID in '{s}'"))?;
    Ok((vid, did))
}

impl MicrovmCli {
    pub fn parse<I, S>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cli = Self::default();
        let mut iter = args.into_iter().skip(1);

        while let Some(arg) = iter.next() {
            let a = arg.as_ref();
            let next_val = |it: &mut std::iter::Skip<I::IntoIter>, flag: &str| -> Result<String> {
                it.next()
                    .map(|s| s.as_ref().to_string())
                    .ok_or_else(|| anyhow!("missing value for {flag}"))
            };
            match a {
                "--check-boot" => cli.mode = Mode::CheckBoot,
                "--check-auto" => cli.mode = Mode::CheckAuto,
                "--probe" => cli.mode = Mode::Probe,
                "--auto" => cli.mode = Mode::Auto,
                "-h" | "--help" => cli.mode = Mode::Help,
                "-k" | "--kernel" => cli.kernel_path = Some(PathBuf::from(next_val(&mut iter, a)?)),
                "-i" | "--initrd" => cli.initrd_path = Some(PathBuf::from(next_val(&mut iter, a)?)),
                "-c" | "--cmdline" => cli.cmdline = Some(next_val(&mut iter, a)?),
                "-u" | "--socket" => cli.socket_path = next_val(&mut iter, a)?,
                "-m" | "--mem" => {
                    let v: u64 = next_val(&mut iter, a)?.parse()?;
                    if !(64..=MAX_RAM_MIB).contains(&v) {
                        return Err(anyhow!("--mem must be in 64..={MAX_RAM_MIB} MiB"));
                    }
                    cli.ram_mib = v;
                    cli.ram_explicit = true;
                }
                "-s" | "--shm" => {
                    let v: u64 = next_val(&mut iter, a)?.parse()?;
                    if v == 0 || !v.is_power_of_two() || v > MAX_SHM_MIB {
                        return Err(anyhow!(
                            "--shm must be a power of 2 in 1..={MAX_SHM_MIB} MiB"
                        ));
                    }
                    cli.shm_mib = v;
                    cli.shm_explicit = true;
                }
                "--cpus" => {
                    let v: u8 = next_val(&mut iter, a)?.parse()?;
                    if !(1..=8).contains(&v) {
                        return Err(anyhow!("--cpus must be in 1..=8"));
                    }
                    cli.num_vcpus = v;
                }
                "-p" | "--passthrough" => {
                    let bdf = PciBdf::parse(&next_val(&mut iter, a)?)?;
                    if cli.passthrough_devs.len() >= 4 {
                        return Err(anyhow!("at most 4 --passthrough devices are supported"));
                    }
                    cli.passthrough_devs.push(bdf);
                }
                "-a" | "--acpi-table" => {
                    let p = PathBuf::from(next_val(&mut iter, a)?);
                    if cli.acpi_tables.len() >= 4 {
                        return Err(anyhow!("at most 4 --acpi-table entries are supported"));
                    }
                    cli.acpi_tables.push(p);
                }
                "--vfct-bdf" => cli.vfct_bdf = Some(PciBdf::parse(&next_val(&mut iter, a)?)?),
                "--igd-host-id" => cli.igd_host_id = Some(parse_vid_did(&next_val(&mut iter, a)?)?),
                "--igd-lpc-id" => cli.igd_lpc_id = Some(parse_vid_did(&next_val(&mut iter, a)?)?),
                "--igd-opregion" => {
                    cli.igd_opregion_path = Some(PathBuf::from(next_val(&mut iter, a)?))
                }
                "-w" | "--watchdog-sec" => cli.watchdog_sec = next_val(&mut iter, a)?.parse()?,
                "-v" | "--verbose" => cli.verbose = true,
                other => return Err(anyhow!("unknown argument '{other}'")),
            }
        }
        Ok(cli)
    }

    pub fn print_usage(prog: &str) {
        eprintln!(
            "Usage: {prog} (--kernel <bzImage> | --auto | --probe | --check-boot | --check-auto) [options]\n\
             Options:\n\
             \x20     --auto             Auto-probe GPU, companion HDA, and guest image\n\
             \x20     --check-auto       Check safe mode, IOMMU, PCI eligibility, and guest image\n\
             \x20     --probe            Report discovery without creating a VM or claiming PCI\n\
             \x20     --check-boot       Check recovery policy without starting a VM\n\
             \x20 -k, --kernel <path>    Linux x86_64 bzImage path\n\
             \x20 -i, --initrd <path>    Initial ramdisk (cpio/cpio.gz) path\n\
             \x20 -c, --cmdline <str>    Linux kernel command line\n\
             \x20 -m, --mem <MiB>        Guest RAM in MiB (default: {DEFAULT_RAM_MIB}, auto: {AUTO_DEFAULT_RAM_MIB})\n\
             \x20 -s, --shm <MiB>        Reverse Venus BAR2 SHM in MiB, power-of-2 (default: {DEFAULT_SHM_MIB}, auto: {AUTO_DEFAULT_SHM_MIB})\n\
             \x20     --cpus <N>         Number of vCPUs (default: {DEFAULT_VCPUS}, 1..=8)\n\
             \x20 -u, --socket <path>    Host control Unix socket (default: {})\n\
             \x20 -p, --passthrough BDF  Pass through real PCIe device (bus:dev.func, repeatable)\n\
             \x20 -a, --acpi-table <p>   Forward extra ACPI SDT table (e.g. AMD VFCT, repeatable)\n\
             \x20     --vfct-bdf <BDF>   Guest PCI BDF to patch into forwarded VFCT table\n\
             \x20     --igd-host-id V:D  Override 00:00.0 host bridge PCI ID for Intel IGD\n\
             \x20     --igd-lpc-id V:D   Add 00:1f.0 ISA/LPC bridge PCI ID for Intel IGD PCH\n\
             \x20     --igd-opregion <p> Load Intel IGD ACPI OpRegion from file\n\
             \x20 -w, --watchdog-sec <N> Guest heartbeat hang timeout in seconds (default: 15, 0 = off)\n\
             \x20 -v, --verbose          Verbose exit logging\n\
             \x20 -h, --help             Show this message",
            crate::venus_bridge::VENUS_CTRL_DEFAULT_SOCKET
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_explicit_2vcpu_and_passthrough() {
        let cli = MicrovmCli::parse([
            "gpu_microvm",
            "-k",
            "/boot/bzImage",
            "-i",
            "/boot/initramfs.cpio.gz",
            "-m",
            "1536",
            "-s",
            "256",
            "--cpus",
            "2",
            "-p",
            "01:00.0",
            "-p",
            "01:00.1",
            "--igd-host-id",
            "8086:0c04",
            "--vfct-bdf",
            "00:02.0",
        ])
        .unwrap();
        assert_eq!(cli.mode, Mode::Run);
        assert_eq!(cli.ram_mib, 1536);
        assert_eq!(cli.shm_mib, 256);
        assert_eq!(cli.num_vcpus, 2);
        assert_eq!(cli.passthrough_devs.len(), 2);
        assert_eq!(cli.passthrough_devs[0], PciBdf::new(0, 1, 0, 0).unwrap());
        assert_eq!(cli.igd_host_id, Some((0x8086, 0x0C04)));
        assert_eq!(cli.vfct_bdf, Some(PciBdf::new(0, 0, 2, 0).unwrap()));
    }

    #[test]
    fn test_cli_rejects_non_power_of_two_shm() {
        assert!(MicrovmCli::parse(["gpu_microvm", "-s", "96"]).is_err());
        assert!(MicrovmCli::parse(["gpu_microvm", "-s", "512"]).is_err());
        assert!(MicrovmCli::parse(["gpu_microvm", "--cpus", "0"]).is_err());
    }

    #[test]
    fn test_cli_rejects_oversized_mem() {
        assert!(MicrovmCli::parse(["gpu_microvm", "-m", "63"]).is_err());
        assert!(MicrovmCli::parse(["gpu_microvm", "-m", "2049"]).is_err());
        assert!(MicrovmCli::parse(["gpu_microvm", "-m", "4096"]).is_err());
        assert!(MicrovmCli::parse(["gpu_microvm", "-m", "2048"]).is_ok());
    }
}
