// SPDX-License-Identifier: MIT
//! Bounded post-handoff checks for opt-in `foss-compose-services-v1` mode.
//!
//! Never executes arbitrary commands, never enables D-Bus auto-start, and never
//! prints raw bus, unit, or loader output to the guest console.

pub(crate) mod parse;

use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    BUSCTL, BUSCTL_SHA, Check, DBUS_BROKER, DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA,
    DBUS_BROKER_SHA, INTERPRETER_CANONICAL, INTERPRETER_SHA, JOURNALD, JOURNALD_SHA, LOGIND,
    LOGIND_SHA, SERVICES_CACHE, SYSTEMCTL, SYSTEMCTL_SHA, bounded_read, bounded_read_path,
    file_digest, only_directories, verify_process_exe,
};
use parse::{
    CACHE_REQUIRED_SONAMES, DBUS_GID, DBUS_UID, has_group_dbus, has_passwd_dbus, parse_busctl_arch,
    parse_busctl_bool, parse_busctl_list_names, parse_busctl_u32, parse_proc_ppid,
    parse_proc_status_uid_gid, parse_systemd_show_batch, verify_glibc_ld_cache,
    verify_ld_list_output,
};

const BACKING: &str = "/run/frico-compose/backing";
const DBUS_SOCKET_PATH: &str = "/run/dbus/system_bus_socket";

const SHOW_LIMIT: usize = 16 * 1024;
const LIST_LIMIT: usize = 64 * 1024;
const BUS_LIMIT: usize = 32 * 1024;
const LD_LIMIT: usize = 64 * 1024;
const ERR_LIMIT: usize = 4096;
const CACHE_LIMIT: u64 = 2 * 1024 * 1024;
const PASSWD_LIMIT: u64 = 64 * 1024;
const TARGET_EXEC_LIMIT: u64 = 8 * 1024 * 1024;

const QUERY_TIME: Duration = Duration::from_secs(6);
const LOADER_TIME: Duration = Duration::from_secs(10);
const BUS_WAIT_TIME: Duration = Duration::from_secs(3);
const SERVICES_TIME: Duration = Duration::from_secs(45);
const POLL_DELAY: Duration = Duration::from_millis(10);

const SERVICE_UNITS: [&str; 6] = [
    "systemd-journald.service",
    "systemd-sysusers.service",
    "frico-compose-ldconfig.service",
    "dbus.socket",
    "dbus-broker.service",
    "systemd-logind.service",
];
const SHOW_PROPS: &str = "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,MainPID";

struct TargetLoaderSubject {
    path: &'static str,
    sha256: &'static str,
    required_sonames: &'static [&'static str],
}

const TARGET_SUBJECTS: [TargetLoaderSubject; 4] = [
    TargetLoaderSubject {
        path: "/usr/bin/monado-service",
        sha256: "01a0202a919511379178a26f76a7d90c21f705373f85c82fff90fa2fec23d8e6",
        required_sonames: &[
            "libvulkan.so.1",
            "libdrm.so.2",
            "libwayland-client.so.0",
            "libopencv_core.so.412",
            "libc.so.6",
        ],
    },
    TargetLoaderSubject {
        path: "/usr/lib/libopenxr_monado.so",
        sha256: "b24c015249dacca6d3c86cff04c7526250b7a94f893a65cb22751496d278af3e",
        required_sonames: &["libvulkan.so.1", "libc.so.6"],
    },
    TargetLoaderSubject {
        path: "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        sha256: "7087f20389855e2d1f7cefde119acef7c74ea3f0389f3a9c61a9076248029906",
        required_sonames: &[
            "libudev.so.1",
            "libusb-1.0.so.0",
            "libopencv_core.so.412",
            "libsystemd.so.0",
            "libc.so.6",
        ],
    },
    TargetLoaderSubject {
        path: "/usr/bin/hexagonrpcd",
        sha256: "2c7f6a50e940070b081618ea641fdcbc4647e2d252211b0f68d0bbb387d43dca",
        required_sonames: &["libhexagonrpc.so.0.5", "libc.so.6"],
    },
];

pub(crate) struct CmdOutput {
    pub(crate) code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

fn set_nonblock(fd: i32) -> io::Result<()> {
    // SAFETY: fd is a live pipe read end owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn drain_reader(slot: &mut Option<impl Read>, buf: &mut Vec<u8>, limit: usize) -> Result<(), ()> {
    let Some(pipe) = slot.as_mut() else {
        return Ok(());
    };
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => {
                *slot = None;
                return Ok(());
            }
            Ok(n) => {
                if buf.len().saturating_add(n) > limit {
                    return Err(());
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
}

fn collect_child(
    child: &mut Child,
    out_limit: usize,
    err_limit: usize,
    deadline: Instant,
) -> Result<CmdOutput, ()> {
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Some(p) = stdout_pipe.as_ref() {
        set_nonblock(p.as_raw_fd()).map_err(|_| ())?;
    }
    if let Some(p) = stderr_pipe.as_ref() {
        set_nonblock(p.as_raw_fd()).map_err(|_| ())?;
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;

    loop {
        drain_reader(&mut stdout_pipe, &mut stdout, out_limit)?;
        drain_reader(&mut stderr_pipe, &mut stderr, err_limit)?;
        if exit_code.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_code = Some(status.code().unwrap_or(-1)),
                Ok(None) => {}
                Err(_) => return Err(()),
            }
        }
        if let Some(code) = exit_code
            && stdout_pipe.is_none()
            && stderr_pipe.is_none()
        {
            return Ok(CmdOutput {
                code,
                stdout,
                stderr,
            });
        }
        if Instant::now() >= deadline {
            return Err(());
        }
        thread::sleep(POLL_DELAY);
    }
}

pub(crate) fn run_bounded(
    mut command: Command,
    out_limit: usize,
    err_limit: usize,
    deadline: Instant,
    fail: &'static str,
) -> Check<CmdOutput> {
    if Instant::now() >= deadline {
        return Err(fail);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if err_limit > 0 {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .process_group(0)
        .spawn()
        .map_err(|_| fail)?;
    let result = collect_child(&mut child, out_limit, err_limit, deadline);
    if result.is_err() {
        // SAFETY: child leads its own process group and has not been reaped.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let reap = Instant::now() + Duration::from_millis(200);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < reap {
            thread::sleep(POLL_DELAY);
        }
    }
    result.map_err(|_| fail)
}

fn verify_dbus_broker_child(launch_pid: u32) -> Check {
    let entries = fs::read_dir("/proc").map_err(|_| "svc_dbus_pid")?;
    let mut checked = 0usize;
    for entry in entries {
        checked += 1;
        if checked > 4096 {
            return Err("svc_dbus_pid");
        }
        let Ok(entry) = entry else {
            continue;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&pid| pid > 1 && pid != launch_pid)
        else {
            continue;
        };
        let Ok(stat_bytes) = bounded_read(&format!("/proc/{pid}/stat"), 4096) else {
            continue;
        };
        if parse_proc_ppid(&stat_bytes) != Some(launch_pid) {
            continue;
        }
        let Ok(status_bytes) = bounded_read(&format!("/proc/{pid}/status"), 8192) else {
            continue;
        };
        if parse_proc_status_uid_gid(&status_bytes) != Some((DBUS_UID, DBUS_GID)) {
            continue;
        }
        if verify_process_exe(pid, DBUS_BROKER, DBUS_BROKER_SHA, "svc_dbus_pid").is_ok() {
            return Ok(());
        }
    }
    Err("svc_dbus_pid")
}

fn busctl_call(args: &[&str], deadline: Instant, fail: &'static str) -> Check<Vec<u8>> {
    let mut cmd = Command::new(BUSCTL);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .args(["--system", "--timeout=5s", "--auto-start=no", "call"])
        .args(args);
    let out = run_bounded(
        cmd,
        BUS_LIMIT,
        0,
        deadline.min(Instant::now() + QUERY_TIME),
        fail,
    )?;
    if out.code != 0 {
        return Err(fail);
    }
    Ok(out.stdout)
}

fn verify_bus_and_properties(logind_pid: u32, deadline: Instant) -> Check {
    let wait_until = deadline.min(Instant::now() + BUS_WAIT_TIME);
    let mut names_ready = false;
    loop {
        if let Ok(raw) = busctl_call(
            &[
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "ListNames",
            ],
            deadline,
            "svc_dbus_names",
        ) && let Some(names) = parse_busctl_list_names(&raw)
            && names.contains("org.freedesktop.DBus")
            && names.contains("org.freedesktop.systemd1")
            && names.contains("org.freedesktop.login1")
        {
            names_ready = true;
            break;
        }
        if Instant::now() >= wait_until {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !names_ready {
        return Err("svc_dbus_names");
    }

    for (bus_name, expected_pid) in [
        ("org.freedesktop.systemd1", 1u32),
        ("org.freedesktop.login1", logind_pid),
    ] {
        let raw = busctl_call(
            &[
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetConnectionUnixProcessID",
                "s",
                bus_name,
            ],
            deadline,
            "svc_dbus_names",
        )?;
        if parse_busctl_u32(&raw) != Some(expected_pid) {
            return Err("svc_dbus_names");
        }
    }

    let arch_raw = busctl_call(
        &[
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            "org.freedesktop.systemd1.Manager",
            "Architecture",
        ],
        deadline,
        "svc_systemd1_arch",
    )?;
    parse_busctl_arch(&arch_raw)?;

    let idle_raw = busctl_call(
        &[
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            "org.freedesktop.login1.Manager",
            "IdleHint",
        ],
        deadline,
        "svc_login1_idle",
    )?;
    parse_busctl_bool(&idle_raw)
}

fn verify_target_loaders(deadline: Instant) -> Check {
    for subject in &TARGET_SUBJECTS {
        let parent = subject
            .path
            .strip_prefix('/')
            .and_then(|s| s.rsplit_once('/'))
            .ok_or("svc_target_loader")?
            .0;
        if !only_directories(Path::new("/"), parent)
            || file_digest(subject.path, TARGET_EXEC_LIMIT).map_err(|_| "svc_target_loader")?
                != subject.sha256
        {
            return Err("svc_target_loader");
        }
        let mut cmd = Command::new(INTERPRETER_CANONICAL);
        cmd.env_clear()
            .env("LC_ALL", "C")
            .env("LD_WARN", "yes")
            .env("LD_BIND_NOW", "yes")
            .args(["--list", subject.path]);
        let out = run_bounded(
            cmd,
            LD_LIMIT,
            ERR_LIMIT,
            deadline.min(Instant::now() + LOADER_TIME),
            "svc_target_loader",
        )?;
        if out.code != 0 {
            return Err("svc_target_loader");
        }
        verify_ld_list_output(&out.stdout, &out.stderr, subject.required_sonames)?;
    }
    Ok(())
}

pub fn verify_all() -> Check {
    let deadline = Instant::now() + SERVICES_TIME;
    for (path, sha) in [
        (SYSTEMCTL, SYSTEMCTL_SHA),
        (BUSCTL, BUSCTL_SHA),
        (INTERPRETER_CANONICAL, INTERPRETER_SHA),
    ] {
        let parent = path
            .strip_prefix('/')
            .and_then(|s| s.rsplit_once('/'))
            .ok_or("svc_tools")?
            .0;
        if !only_directories(Path::new("/"), parent)
            || file_digest(path, TARGET_EXEC_LIMIT).map_err(|_| "svc_tools")? != sha
        {
            return Err("svc_tools");
        }
    }

    let mut show_cmd = Command::new(SYSTEMCTL);
    show_cmd
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .args(["--system", "--no-pager", "show", SHOW_PROPS])
        .args(SERVICE_UNITS);
    let show_out = run_bounded(
        show_cmd,
        SHOW_LIMIT,
        0,
        deadline.min(Instant::now() + QUERY_TIME),
        "svc_systemctl",
    )?;
    if show_out.code != 0 {
        return Err("svc_systemctl");
    }
    let units =
        parse_systemd_show_batch(&show_out.stdout, SERVICE_UNITS.len()).ok_or("svc_systemctl")?;
    let [journald, sysusers, ldconfig, dbus_sock, dbus_broker, logind] = units.as_slice() else {
        return Err("svc_systemctl");
    };

    if journald.load != "loaded"
        || journald.active != "active"
        || journald.sub != "running"
        || journald.result != "success"
    {
        return Err("svc_journald");
    }
    let journald_pid = journald
        .main_pid
        .filter(|&pid| pid > 1)
        .ok_or("svc_journald_pid")?;
    verify_process_exe(journald_pid, JOURNALD, JOURNALD_SHA, "svc_journald_pid")?;

    if sysusers.load != "loaded"
        || sysusers.active != "active"
        || sysusers.sub != "exited"
        || sysusers.result != "success"
        || sysusers.exit_status != Some(0)
    {
        return Err("svc_sysusers");
    }
    let passwd = bounded_read("/etc/passwd", PASSWD_LIMIT).map_err(|_| "svc_sysusers_dbus")?;
    let group = bounded_read("/etc/group", PASSWD_LIMIT).map_err(|_| "svc_sysusers_dbus")?;
    let upper_passwd = bounded_read(&format!("{BACKING}/ram/upper/etc/passwd"), PASSWD_LIMIT)
        .map_err(|_| "svc_sysusers_dbus")?;
    let lower_passwd = bounded_read(&format!("{BACKING}/system/etc/passwd"), PASSWD_LIMIT)
        .map_err(|_| "svc_sysusers_dbus")?;
    if has_passwd_dbus(&passwd) != Some(true)
        || has_group_dbus(&group) != Some(true)
        || has_passwd_dbus(&upper_passwd) != Some(true)
        || has_passwd_dbus(&lower_passwd) != Some(false)
    {
        return Err("svc_sysusers_dbus");
    }

    if ldconfig.load != "loaded"
        || ldconfig.active != "active"
        || ldconfig.sub != "exited"
        || ldconfig.result != "success"
        || ldconfig.exit_status != Some(0)
    {
        return Err("svc_ldconfig");
    }
    if !fs::symlink_metadata("/etc/ld.so.cache").is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Err("svc_ldconfig_cache");
    }
    let cache = bounded_read_path(Path::new(SERVICES_CACHE), CACHE_LIMIT)
        .map_err(|_| "svc_ldconfig_cache")?;
    verify_glibc_ld_cache(&cache, &CACHE_REQUIRED_SONAMES)?;

    if dbus_sock.load != "loaded"
        || dbus_sock.active != "active"
        || !matches!(dbus_sock.sub.as_str(), "running" | "listening")
        || dbus_sock.result != "success"
        || !fs::symlink_metadata(DBUS_SOCKET_PATH).is_ok_and(|meta| meta.file_type().is_socket())
    {
        return Err("svc_dbus_socket");
    }
    if dbus_broker.load != "loaded"
        || dbus_broker.active != "active"
        || dbus_broker.sub != "running"
        || dbus_broker.result != "success"
    {
        return Err("svc_dbus_broker");
    }
    let broker_pid = dbus_broker
        .main_pid
        .filter(|&pid| pid > 1)
        .ok_or("svc_dbus_pid")?;
    verify_process_exe(
        broker_pid,
        DBUS_BROKER_LAUNCH,
        DBUS_BROKER_LAUNCH_SHA,
        "svc_dbus_pid",
    )?;
    verify_dbus_broker_child(broker_pid)?;

    if logind.load != "loaded"
        || logind.active != "active"
        || logind.sub != "running"
        || logind.result != "success"
    {
        return Err("svc_logind");
    }
    let logind_pid = logind
        .main_pid
        .filter(|&pid| pid > 1)
        .ok_or("svc_logind_pid")?;
    verify_process_exe(logind_pid, LOGIND, LOGIND_SHA, "svc_logind_pid")?;

    let mut failed_cmd = Command::new(SYSTEMCTL);
    failed_cmd
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .args([
            "--system",
            "--no-pager",
            "list-units",
            "--failed",
            "--no-legend",
            "--plain",
            "--full",
        ]);
    let failed_out = run_bounded(
        failed_cmd,
        LIST_LIMIT,
        0,
        deadline.min(Instant::now() + QUERY_TIME),
        "svc_failed_units",
    )?;
    if failed_out.code != 0 || !failed_out.stdout.is_empty() {
        return Err("svc_failed_units");
    }

    verify_bus_and_properties(logind_pid, deadline)?;
    verify_target_loaders(deadline)?;

    if !fs::symlink_metadata("/etc/ld.so.cache").is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Err("svc_ldconfig_cache");
    }
    Ok(())
}
