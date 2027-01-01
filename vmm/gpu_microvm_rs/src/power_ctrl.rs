// SPDX-License-Identifier: MIT
// Copyright (c) 2027 RenkuOS Contributors
//
// Root-only Unix control socket (/var/run/venus/power.sock) coordinating
// synchronous host ACPI S3 suspend/resume with the guest i915/HDA microVM.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const VENUS_POWER_SOCKET_PATH: &str = "/var/run/venus/power.sock";
const MAX_CMD_BYTES: usize = 64;
const POLL_STEP: Duration = Duration::from_millis(10);
const RESUME_REKICK_INTERVAL: Duration = Duration::from_millis(200);
pub const DEFAULT_SUSPEND_TIMEOUT: Duration = Duration::from_millis(3000);
pub const DEFAULT_QUIESCE_TIMEOUT: Duration = Duration::from_millis(1000);
pub const DEFAULT_RESUME_TIMEOUT: Duration = Duration::from_millis(5000);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PowerCmd {
    SuspendS3,
    Resume,
    Pause,
}

pub fn parse_power_cmd(raw: &str) -> Result<PowerCmd, &'static str> {
    match raw.trim_end_matches(&['\n', '\r'][..]) {
        "SUSPEND_S3" => Ok(PowerCmd::SuspendS3),
        "RESUME" => Ok(PowerCmd::Resume),
        "PAUSE" => Ok(PowerCmd::Pause),
        _ => Err("ERR unknown_command\n"),
    }
}

pub trait PowerHooks: Send + Sync + 'static {
    fn unregister_kdl_fb(&self);
    fn set_host_suspend(&self, suspend: bool);
    fn guest_is_suspended(&self) -> bool;
    fn kick_guest(&self);
    fn pause_vcpus(&self);
    fn resume_vcpus(&self);
    fn set_nvmm_s3_state(&self, quiesced: bool) -> Result<(), i32>;
}

pub fn handle_power_cmd<H: PowerHooks + ?Sized>(
    cmd: PowerCmd,
    hooks: &H,
    suspend_timeout: Duration,
    quiesce_timeout: Duration,
    resume_timeout: Duration,
) -> &'static str {
    match cmd {
        PowerCmd::Pause => {
            hooks.unregister_kdl_fb();
            hooks.pause_vcpus();
            "OK\n"
        }
        PowerCmd::SuspendS3 => {
            hooks.unregister_kdl_fb();
            hooks.set_host_suspend(true);

            let deadline = Instant::now() + suspend_timeout;
            while !hooks.guest_is_suspended() {
                if Instant::now() >= deadline {
                    hooks.set_host_suspend(false);
                    return "ERR guest_suspend_timeout\n";
                }
                thread::sleep(POLL_STEP);
            }

            hooks.pause_vcpus();
            let q_deadline = Instant::now() + quiesce_timeout;
            loop {
                match hooks.set_nvmm_s3_state(true) {
                    Ok(()) => return "OK\n",
                    Err(code) if code == -libc::EBUSY || code == libc::EBUSY => {
                        if Instant::now() >= q_deadline {
                            hooks.resume_vcpus();
                            hooks.set_host_suspend(false);
                            return "ERR nvmm_quiesce_failed\n";
                        }
                        thread::sleep(POLL_STEP);
                    }
                    Err(_) => {
                        hooks.resume_vcpus();
                        hooks.set_host_suspend(false);
                        return "ERR nvmm_quiesce_failed\n";
                    }
                }
            }
        }
        PowerCmd::Resume => {
            if hooks.set_nvmm_s3_state(false).is_err() {
                return "ERR nvmm_unquiesce_failed\n";
            }
            hooks.set_host_suspend(false);
            hooks.resume_vcpus();
            hooks.kick_guest();

            let start = Instant::now();
            let deadline = start + resume_timeout;
            let mut next_kick = start + RESUME_REKICK_INTERVAL;
            while hooks.guest_is_suspended() {
                let now = Instant::now();
                if now >= deadline {
                    return "ERR guest_resume_timeout\n";
                }
                if now >= next_kick {
                    hooks.kick_guest();
                    next_kick = now + RESUME_REKICK_INTERVAL;
                }
                thread::sleep(POLL_STEP);
            }
            "OK\n"
        }
    }
}

fn verify_safe_parent_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    let euid = unsafe { libc::geteuid() };
    meta.file_type().is_dir()
        && (meta.uid() == 0 || meta.uid() == euid)
        && (meta.mode() & 0o022) == 0
}

fn verify_peer_authorized(stream: &UnixStream) -> bool {
    let euid = unsafe { libc::geteuid() };
    #[cfg(target_os = "haiku")]
    {
        const HAIKU_SO_PEERCRED: libc::c_int = 0x4000000b;
        #[repr(C)]
        struct HaikuUcred {
            pid: libc::pid_t,
            uid: libc::uid_t,
            gid: libc::gid_t,
        }
        let mut cred = HaikuUcred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<HaikuUcred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                HAIKU_SO_PEERCRED,
                (&raw mut cred).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 || len < std::mem::size_of::<HaikuUcred>() as libc::socklen_t {
            return false;
        }
        cred.uid == 0 || cred.uid == euid
    }
    #[cfg(not(target_os = "haiku"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 || len < std::mem::size_of::<libc::ucred>() as libc::socklen_t {
            return false;
        }
        cred.uid == 0 || cred.uid == euid
    }
}

fn serve_connection(mut stream: UnixStream, hooks: &dyn PowerHooks) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    if !verify_peer_authorized(&stream) {
        let _ = stream.write_all(b"ERR unauthorized\n");
        return;
    }

    let deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0u8; MAX_CMD_BYTES];
    let mut total = 0usize;
    loop {
        if Instant::now() >= deadline {
            let _ = stream.write_all(b"ERR read_timeout\n");
            return;
        }
        if total >= buf.len() {
            let _ = stream.write_all(b"ERR command_too_long\n");
            return;
        }
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].contains(&b'\n') {
                    break;
                }
            }
            Err(_) => {
                let _ = stream.write_all(b"ERR read_error\n");
                return;
            }
        }
    }
    let Ok(line) = std::str::from_utf8(&buf[..total]) else {
        let _ = stream.write_all(b"ERR invalid_utf8\n");
        return;
    };
    let reply = match parse_power_cmd(line) {
        Ok(cmd) => handle_power_cmd(
            cmd,
            hooks,
            DEFAULT_SUSPEND_TIMEOUT,
            DEFAULT_QUIESCE_TIMEOUT,
            DEFAULT_RESUME_TIMEOUT,
        ),
        Err(msg) => msg,
    };
    let _ = stream.write_all(reply.as_bytes());
}

pub fn start_power_server(
    socket_path: &Path,
    hooks: Arc<dyn PowerHooks>,
    stop: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let parent = socket_path.parent()?;
    let _ = fs::create_dir_all(parent);
    if !verify_safe_parent_dir(parent) {
        log::warn!(
            "gpu_microvm: refusing to bind power socket in unsafe directory '{}'",
            parent.display()
        );
        return None;
    }
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_socket() || (meta.uid() != 0 && meta.uid() != euid) {
            log::warn!(
                "gpu_microvm: refusing to replace unexpected file at '{}'",
                socket_path.display()
            );
            return None;
        }
        let _ = fs::remove_file(socket_path);
    }

    let listener = match UnixListener::bind(socket_path) {
        Ok(l) => l,
        Err(err) => {
            log::warn!(
                "gpu_microvm: failed to bind power socket '{}': {err}",
                socket_path.display()
            );
            return None;
        }
    };
    if let Err(err) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        log::warn!(
            "gpu_microvm: failed to chmod 0600 '{}': {err}",
            socket_path.display()
        );
        let _ = fs::remove_file(socket_path);
        return None;
    }
    let sock_id = fs::symlink_metadata(socket_path)
        .ok()
        .map(|m| (m.dev(), m.ino()));
    let _ = listener.set_nonblocking(true);
    let path_owned = socket_path.to_path_buf();

    thread::Builder::new()
        .name("gpu-microvm-power".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&raw mut pfd, 1, 100) };
                if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }
                match listener.accept() {
                    Ok((stream, _)) => serve_connection(stream, hooks.as_ref()),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {}
                }
            }
            if let Some((dev, ino)) = sock_id
                && let Ok(meta) = fs::symlink_metadata(&path_owned)
                && meta.dev() == dev
                && meta.ino() == ino
            {
                let _ = fs::remove_file(&path_owned);
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockHooks {
        events: Mutex<Vec<&'static str>>,
        guest_suspended: AtomicBool,
        auto_suspend_after: Mutex<Option<usize>>,
        auto_resume_after: Mutex<Option<usize>>,
        nvmm_result: Mutex<Result<(), i32>>,
        kicks: Mutex<usize>,
    }

    impl MockHooks {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                guest_suspended: AtomicBool::new(false),
                auto_suspend_after: Mutex::new(Some(1)),
                auto_resume_after: Mutex::new(Some(1)),
                nvmm_result: Mutex::new(Ok(())),
                kicks: Mutex::new(0),
            }
        }
    }

    impl PowerHooks for MockHooks {
        fn unregister_kdl_fb(&self) {
            self.events.lock().unwrap().push("kdl_off");
        }
        fn set_host_suspend(&self, suspend: bool) {
            self.events
                .lock()
                .unwrap()
                .push(if suspend { "host_suspend_on" } else { "host_suspend_off" });
        }
        fn guest_is_suspended(&self) -> bool {
            let mut sa = self.auto_suspend_after.lock().unwrap();
            if let Some(ref mut n) = *sa {
                if *n == 0 {
                    self.guest_suspended.store(true, Ordering::Release);
                    *sa = None;
                } else {
                    *n -= 1;
                }
            }
            let mut ra = self.auto_resume_after.lock().unwrap();
            if let Some(ref mut n) = *ra {
                if *n == 0 {
                    self.guest_suspended.store(false, Ordering::Release);
                    *ra = None;
                } else {
                    *n -= 1;
                }
            }
            self.guest_suspended.load(Ordering::Acquire)
        }
        fn kick_guest(&self) {
            *self.kicks.lock().unwrap() += 1;
            self.events.lock().unwrap().push("kick");
        }
        fn pause_vcpus(&self) {
            self.events.lock().unwrap().push("pause");
        }
        fn resume_vcpus(&self) {
            self.events.lock().unwrap().push("resume");
        }
        fn set_nvmm_s3_state(&self, quiesced: bool) -> Result<(), i32> {
            self.events
                .lock()
                .unwrap()
                .push(if quiesced { "nvmm_quiesce" } else { "nvmm_unquiesce" });
            *self.nvmm_result.lock().unwrap()
        }
    }

    #[test]
    fn test_parse_power_cmd() {
        assert_eq!(parse_power_cmd("SUSPEND_S3\n"), Ok(PowerCmd::SuspendS3));
        assert_eq!(parse_power_cmd("RESUME\r\n"), Ok(PowerCmd::Resume));
        assert_eq!(parse_power_cmd("PAUSE"), Ok(PowerCmd::Pause));
        assert!(parse_power_cmd("BOGUS\n").is_err());
        assert!(parse_power_cmd("").is_err());
    }

    #[test]
    fn test_suspend_s3_and_resume_happy_path() {
        let hooks = MockHooks::new();
        *hooks.auto_resume_after.lock().unwrap() = None;
        let reply = handle_power_cmd(
            PowerCmd::SuspendS3,
            &hooks,
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        assert_eq!(reply, "OK\n");
        assert_eq!(
            *hooks.events.lock().unwrap(),
            vec!["kdl_off", "host_suspend_on", "pause", "nvmm_quiesce"]
        );

        hooks.events.lock().unwrap().clear();
        *hooks.auto_suspend_after.lock().unwrap() = None;
        *hooks.auto_resume_after.lock().unwrap() = Some(1);
        let reply = handle_power_cmd(
            PowerCmd::Resume,
            &hooks,
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        assert_eq!(reply, "OK\n");
        assert_eq!(
            *hooks.events.lock().unwrap(),
            vec!["nvmm_unquiesce", "host_suspend_off", "resume", "kick"]
        );
    }

    #[test]
    fn test_suspend_s3_timeout_and_nvmm_failure_rollback() {
        let hooks = MockHooks::new();
        *hooks.auto_suspend_after.lock().unwrap() = None;
        *hooks.auto_resume_after.lock().unwrap() = None;
        let reply = handle_power_cmd(
            PowerCmd::SuspendS3,
            &hooks,
            Duration::from_millis(30),
            Duration::from_millis(30),
            Duration::from_millis(30),
        );
        assert_eq!(reply, "ERR guest_suspend_timeout\n");
        assert_eq!(
            *hooks.events.lock().unwrap(),
            vec!["kdl_off", "host_suspend_on", "host_suspend_off"]
        );

        let hooks2 = MockHooks::new();
        *hooks2.auto_resume_after.lock().unwrap() = None;
        *hooks2.nvmm_result.lock().unwrap() = Err(-libc::ENOSYS);
        let reply2 = handle_power_cmd(
            PowerCmd::SuspendS3,
            &hooks2,
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        assert_eq!(reply2, "ERR nvmm_quiesce_failed\n");
        assert_eq!(
            *hooks2.events.lock().unwrap(),
            vec![
                "kdl_off",
                "host_suspend_on",
                "pause",
                "nvmm_quiesce",
                "resume",
                "host_suspend_off"
            ]
        );

        let hooks3 = MockHooks::new();
        *hooks3.auto_suspend_after.lock().unwrap() = None;
        *hooks3.nvmm_result.lock().unwrap() = Err(-libc::EIO);
        let reply3 = handle_power_cmd(
            PowerCmd::Resume,
            &hooks3,
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        assert_eq!(reply3, "ERR nvmm_unquiesce_failed\n");
    }

    #[test]
    fn test_power_socket_server_roundtrip() {
        let dir = std::env::temp_dir()
            .join(format!("venus-power-sock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("power.sock");

        let hooks = Arc::new(MockHooks::new());
        let stop = Arc::new(AtomicBool::new(false));
        let handle = start_power_server(&sock, hooks, stop.clone()).expect("server start");

        let mut stream = UnixStream::connect(&sock).expect("connect");
        stream.write_all(b"PAUSE\n").unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert_eq!(resp, "OK\n");

        let mut stream2 = UnixStream::connect(&sock).expect("connect");
        stream2.write_all(b"INVALID\n").unwrap();
        let mut resp2 = String::new();
        stream2.read_to_string(&mut resp2).unwrap();
        assert_eq!(resp2, "ERR unknown_command\n");

        stop.store(true, Ordering::Release);
        handle.join().unwrap();
        assert!(!sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
