// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Post-handoff ARM64 user-audio witness verification, teardown, and console reporting.
//!
//! Runs inside `compose-boot-witness` after `services::verify_all()` and
//! `user_services::verify_all()`. Verifies pre-activation socket readiness
//! (with zero active PipeWire/WirePlumber processes), starts the unprivileged
//! `frico-user-audio.service` worker (in `audio/worker.rs`), verifies live
//! processes, cgroups, capabilities, and `pw-dump` routing before stopping
//! streams, validates client receipts and `#259` stereo pattern digests (in
//! `audio/receipts.rs`), confirms orderly teardown and zero failed units, and
//! emits bounded console evidence.

use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use super::{
    CGROUP, CLIENT, CONSUMER_NODE_NAME, FALLBACK_DROPIN_BYTES, FALLBACK_DROPIN_REL,
    FALLBACK_MODULE_SO, FALLBACK_SINK_FACTORY, FALLBACK_SINK_NAME, NEGATIVE_POLICY, OUTPUT,
    PIPEWIRE_BIN, PIPEWIRE_CGROUP, PIPEWIRE_SHA, PIPEWIRE_SOCKET_UNIT, POLICY, PREFIX,
    PRODUCER_NODE_NAME, PW_DUMP_BIN, STOCK_PINS, UNIT, WIREPLUMBER_BIN, WIREPLUMBER_CGROUP,
    WIREPLUMBER_SERVICE_UNIT, WIREPLUMBER_SHA, WORKER,
    receipts::{PositiveReceipts, verify_negative_receipts, verify_positive_receipts},
    routing::{ExpectedRouting, GraphEvidence, MAX_DUMP_BYTES, verify_pw_dump_graph},
    verify_no_hardware_devices_in,
};
use crate::{
    BUSCTL, Check, SYSTEMCTL, bounded_read, file_digest,
    services::{parse::parse_proc_status_uid_gid, run_bounded},
    user_services::parse::{caps_unprivileged, variant_u32},
    verify_process_exe,
};

const BACKING: &str = "/run/frico-compose/backing";
pub(super) const USER_UID: u32 = 1000;
pub(super) const USER_RUNTIME: &str = "/run/user/1000";
pub(super) const USER_HOME: &str = "/run/frico-user";
const USER_BUS: &str = "unix:path=/run/user/1000/bus";
const PW_SOCKET_PRIMARY: &str = "/run/user/1000/pipewire-0";
const PW_SOCKET_MANAGER: &str = "/run/user/1000/pipewire-0-manager";

const TOOL_TIME: Duration = Duration::from_secs(12);
const PRE_SOCKET_TIME: Duration = Duration::from_secs(12);
const READY_TIME: Duration = Duration::from_secs(105);
const DONE_TIME: Duration = Duration::from_secs(20);
const STOP_CGROUP_TIME: Duration = Duration::from_secs(12);
const POLL_FAST: Duration = Duration::from_millis(50);
pub(super) const RECEIPT_LIMIT: u64 = 16 * 1024;
const MAPS_LIMIT: u64 = 2 * 1024 * 1024;
pub(super) const PICO4_MIN_QUANTUM: u32 = 1024;
pub(super) const TARGET_FRAMES: usize = 4096;

const OUTPUT_FILES: [&str; 13] = [
    "c-connected",
    "c-ready",
    "c-verified",
    "p-connected",
    "p-ready",
    "consumer.out",
    "consumer.err",
    "producer.out",
    "producer.err",
    "ready",
    "stop",
    "done",
    "error",
];

#[derive(Debug, Default, PartialEq, Eq)]
struct UserUnitState {
    load: String,
    active: String,
    sub: String,
    main_pid: Option<u32>,
}

pub(super) fn out_path(name: &str) -> String {
    format!("{OUTPUT}/{name}")
}

pub(super) fn absent(path: &str) -> bool {
    fs::symlink_metadata(path).is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
}

fn absent_in_upper(abs_path: &str) -> bool {
    abs_path
        .strip_prefix('/')
        .is_some_and(|rel| absent(&format!("{BACKING}/ram/upper/{rel}")))
}

pub(super) fn write_output_file(name: &str, bytes: &[u8], mode: u32, fail: &'static str) -> Check {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(out_path(name))
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.set_permissions(Permissions::from_mode(mode))
        })
        .map_err(|_| fail)
}

fn user_systemctl(args: &[&str], fail: &'static str) -> Check<Vec<u8>> {
    let mut cmd = Command::new(SYSTEMCTL);
    cmd.uid(USER_UID)
        .gid(USER_UID)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .env("DBUS_SESSION_BUS_ADDRESS", USER_BUS)
        .args(["--user", "--no-pager"])
        .args(args);
    let out = run_bounded(cmd, 16 * 1024, 4096, Instant::now() + TOOL_TIME, fail)?;
    (out.code == 0).then_some(out.stdout).ok_or(fail)
}

fn system_systemctl(args: &[&str], fail: &'static str) -> Check<Vec<u8>> {
    let mut cmd = Command::new(SYSTEMCTL);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .args(["--system", "--no-pager"])
        .args(args);
    let out = run_bounded(cmd, 16 * 1024, 4096, Instant::now() + TOOL_TIME, fail)?;
    (out.code == 0).then_some(out.stdout).ok_or(fail)
}

fn parse_user_unit_state(bytes: &[u8]) -> Option<UserUnitState> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut state = UserUnitState::default();
    let mut has_load = false;
    let mut has_active = false;
    let mut has_sub = false;
    let mut has_pid = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, val) = line.split_once('=')?;
        match key {
            "LoadState" if !has_load => {
                has_load = true;
                state.load = val.to_owned();
            }
            "ActiveState" if !has_active => {
                has_active = true;
                state.active = val.to_owned();
            }
            "SubState" if !has_sub => {
                has_sub = true;
                state.sub = val.to_owned();
            }
            "MainPID" if !has_pid => {
                has_pid = true;
                state.main_pid = Some(val.parse::<u32>().ok()?);
            }
            _ => return None,
        }
    }
    (has_load && has_active && has_sub).then_some(state)
}

fn show_user_unit(unit: &str, fail: &'static str) -> Check<UserUnitState> {
    let stdout = user_systemctl(
        &[
            "show",
            "--property=LoadState,ActiveState,SubState,MainPID",
            unit,
        ],
        fail,
    )?;
    parse_user_unit_state(&stdout).ok_or(fail)
}

fn cgroup_pids(cgroup: &str, fail: &'static str) -> Check<Vec<u32>> {
    let data = match bounded_read(&format!("/sys/fs/cgroup{cgroup}/cgroup.procs"), 2048) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(fail),
    };
    std::str::from_utf8(&data)
        .map_err(|_| fail)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(|value| value.parse::<u32>().ok().filter(|&pid| pid > 1).ok_or(fail))
        .collect()
}

fn wait_cgroup_empty(cgroup: &str, fail: &'static str) -> Check {
    let deadline = Instant::now() + STOP_CGROUP_TIME;
    loop {
        if cgroup_pids(cgroup, fail)?.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail);
        }
        thread::sleep(POLL_FAST);
    }
}

fn verify_unprivileged_in_cgroup(pid: u32, cgroup: &str, fail: &'static str) -> Check {
    let status = bounded_read(&format!("/proc/{pid}/status"), 8192).map_err(|_| fail)?;
    let observed_cg = bounded_read(&format!("/proc/{pid}/cgroup"), 4096).map_err(|_| fail)?;
    if parse_proc_status_uid_gid(&status) != Some((USER_UID, USER_UID))
        || !caps_unprivileged(&status, false)
        || !status
            .split(|&b| b == b'\n')
            .any(|line| line == b"NoNewPrivs:\t1")
        || observed_cg != format!("0::{cgroup}\n").as_bytes()
    {
        return Err(fail);
    }
    Ok(())
}

fn verify_mapped_exec(pid: u32, path: &str, fail: &'static str) -> Check {
    let raw = bounded_read(&format!("/proc/{pid}/maps"), MAPS_LIMIT).map_err(|_| fail)?;
    let text = std::str::from_utf8(&raw).map_err(|_| fail)?;
    let found = text.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        let Some(perms) = fields.nth(1) else {
            return false;
        };
        let Some(mapped) = fields.nth(3) else {
            return false;
        };
        perms == "r-xp" && mapped == path && fields.next().is_none()
    });
    found.then_some(()).ok_or(fail)
}

fn proc_matches_any(paths: &[&str], fail: &'static str) -> Check<bool> {
    let mut targets = Vec::with_capacity(paths.len());
    for path in paths {
        let meta = fs::metadata(path).map_err(|_| fail)?;
        targets.push((meta.dev(), meta.ino()));
    }
    for entry in fs::read_dir("/proc").map_err(|_| fail)? {
        let entry = entry.map_err(|_| fail)?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(exe) = fs::metadata(format!("/proc/{name}/exe")) else {
            continue;
        };
        if targets.contains(&(exe.dev(), exe.ino())) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_audio_mount() -> Check {
    const FAIL: &str = "audio_mount";
    let path = std::ffi::CString::new(PREFIX).map_err(|_| FAIL)?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs initializes vfs on success.
    if unsafe { libc::statvfs(path.as_ptr(), vfs.as_mut_ptr()) } != 0 {
        return Err(FAIL);
    }
    // SAFETY: statvfs succeeded.
    let flags = unsafe { vfs.assume_init() }.f_flag;
    let has = |flag: libc::c_ulong| flags & flag != 0;
    if !has(libc::ST_RDONLY)
        || !has(libc::ST_NOSUID)
        || !has(libc::ST_NODEV)
        || has(libc::ST_NOEXEC)
    {
        return Err(FAIL);
    }
    Ok(())
}

fn verify_no_alsa_cards(fail: &'static str) -> Check {
    match fs::read_dir("/sys/class/sound") {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|_| fail)?;
                let allowed = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| matches!(name, "timer" | "seq"));
                if !allowed {
                    return Err(fail);
                }
            }
            Ok(())
        }
        Err(_) => Err(fail),
    }
}

fn verify_static_integrity(client_sha: &str, negative: bool) -> Check {
    const FAIL: &str = "audio_integrity";
    verify_audio_mount()?;
    verify_no_hardware_devices_in(Path::new("/dev"), "audio_hardware_device")?;
    verify_no_alsa_cards("audio_hardware_device")?;

    for (path, sha, max_size) in STOCK_PINS {
        if !absent_in_upper(path) || file_digest(path, max_size).map_err(|_| FAIL)? != sha {
            return Err(FAIL);
        }
    }

    // Fallback drop-in must exist exclusively in RAM upper and merged root,
    // never in sealed lowers or read-only inspection view.
    for layer in ["system", "target", "merged"] {
        if !absent(&format!("{BACKING}/{layer}/{FALLBACK_DROPIN_REL}")) {
            return Err(FAIL);
        }
    }
    for path in [
        format!("/{FALLBACK_DROPIN_REL}"),
        format!("{BACKING}/ram/upper/{FALLBACK_DROPIN_REL}"),
    ] {
        let meta = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
        if !meta.is_file()
            || (meta.uid(), meta.gid()) != (0, 0)
            || meta.mode() & 0o7777 != 0o444
            || meta.nlink() != 1
            || bounded_read(&path, 4096).map_err(|_| FAIL)? != FALLBACK_DROPIN_BYTES
        {
            return Err(FAIL);
        }
    }

    let client_meta = fs::symlink_metadata(CLIENT).map_err(|_| FAIL)?;
    if !client_meta.is_file()
        || (client_meta.uid(), client_meta.gid()) != (0, 0)
        || client_meta.mode() & 0o7777 != 0o555
        || client_meta.nlink() != 1
        || file_digest(CLIENT, 2 * 1024 * 1024).map_err(|_| FAIL)? != client_sha
    {
        return Err(FAIL);
    }

    if fs::read_link("/run/systemd/user/sockets.target.wants/pipewire.socket").map_err(|_| FAIL)?
        != Path::new(PIPEWIRE_SOCKET_UNIT)
    {
        return Err(FAIL);
    }
    if negative {
        if !absent("/run/systemd/user/pipewire.service.wants/wireplumber.service")
            || fs::read_link("/run/systemd/user/wireplumber.service").map_err(|_| FAIL)?
                != Path::new("/dev/null")
        {
            return Err(FAIL);
        }
    } else if fs::read_link("/run/systemd/user/pipewire.service.wants/wireplumber.service")
        .map_err(|_| FAIL)?
        != Path::new(WIREPLUMBER_SERVICE_UNIT)
    {
        return Err(FAIL);
    }
    Ok(())
}

fn verify_user_socket_present(path: &str, fail: &'static str) -> Check {
    let meta = fs::symlink_metadata(path).map_err(|_| fail)?;
    if !meta.file_type().is_socket() || (meta.uid(), meta.gid()) != (USER_UID, USER_UID) {
        return Err(fail);
    }
    Ok(())
}

fn verify_socket_stopped(path: &str, fail: &'static str) -> Check {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(meta) if meta.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(path) {
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).map_err(|_| fail)
                }
                _ => Err(fail),
            }
        }
        _ => Err(fail),
    }
}

fn verify_pre_activation(negative: bool) -> Check {
    const FAIL: &str = "audio_pre_activation";
    let deadline = Instant::now() + PRE_SOCKET_TIME;
    loop {
        let sock = show_user_unit("pipewire.socket", FAIL)?;
        if sock.load == "loaded"
            && sock.active == "active"
            && sock.sub == "listening"
            && verify_user_socket_present(PW_SOCKET_PRIMARY, FAIL).is_ok()
            && verify_user_socket_present(PW_SOCKET_MANAGER, FAIL).is_ok()
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(FAIL);
        }
        thread::sleep(POLL_FAST);
    }

    let pw = show_user_unit("pipewire.service", FAIL)?;
    if pw.load != "loaded"
        || pw.active != "inactive"
        || pw.sub != "dead"
        || pw.main_pid.unwrap_or(0) != 0
    {
        return Err(FAIL);
    }

    let wp = show_user_unit("wireplumber.service", FAIL)?;
    let expected_wp_load = if negative { "masked" } else { "loaded" };
    if wp.load != expected_wp_load
        || wp.active != "inactive"
        || wp.sub != "dead"
        || wp.main_pid.unwrap_or(0) != 0
    {
        return Err(FAIL);
    }

    if proc_matches_any(&[PIPEWIRE_BIN, WIREPLUMBER_BIN], FAIL)? {
        return Err(FAIL);
    }
    Ok(())
}

fn wait_witness_marker(name: &str, expected: &[u8], timeout: Duration) -> Check {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(err_bytes) = bounded_read(&out_path("error"), 64) {
            return match err_bytes.as_slice() {
                b"audio_worker_uid" => Err("audio_worker_uid"),
                b"audio_hardware_device" => Err("audio_hardware_device"),
                b"audio_consumer_spawn" => Err("audio_consumer_spawn"),
                b"audio_consumer_connect" => Err("audio_consumer_connect"),
                b"audio_producer_spawn" => Err("audio_producer_spawn"),
                b"audio_producer_connect" => Err("audio_producer_connect"),
                b"audio_verify_timeout" => Err("audio_verify_timeout"),
                b"audio_stream_markers" => Err("audio_stream_markers"),
                b"audio_producer_signal" => Err("audio_producer_signal"),
                b"audio_prod_exit" => Err("audio_prod_exit"),
                b"audio_cons_dropped" => Err("audio_cons_dropped"),
                b"audio_cons_sample" => Err("audio_cons_sample"),
                b"audio_cons_silence" => Err("audio_cons_silence"),
                b"audio_cons_skew" => Err("audio_cons_skew"),
                b"audio_cons_swap" => Err("audio_cons_swap"),
                b"audio_cons_dup" => Err("audio_cons_dup"),
                b"audio_cons_missing_ch" => Err("audio_cons_missing_ch"),
                b"audio_cons_start" => Err("audio_cons_start"),
                b"audio_cons_format" => Err("audio_cons_format"),
                b"audio_cons_stale" => Err("audio_cons_stale"),
                b"audio_cons_reversed" => Err("audio_cons_reversed"),
                b"audio_cons_other" => Err("audio_cons_other"),
                b"audio_negative_client_exit" => Err("audio_negative_client_exit"),
                b"audio_negative_unexpected_stream" => Err("audio_negative_unexpected_stream"),
                b"audio_hold_broken" => Err("audio_hold_broken"),
                b"audio_client_exit" => Err("audio_client_exit"),
                _ => Err("audio_worker"),
            };
        }
        if bounded_read(&out_path(name), 32).is_ok_and(|raw| raw == expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("audio_timeout");
        }
        thread::sleep(POLL_FAST);
    }
}

fn verify_live_graph_and_identities(client_sha: &str, negative: bool) -> Check<GraphEvidence> {
    let pw = show_user_unit("pipewire.service", "audio_pipewire_identity")?;
    if pw.load != "loaded" || pw.active != "active" || pw.sub != "running" {
        return Err("audio_pipewire_identity");
    }
    let pw_pid = pw
        .main_pid
        .filter(|&pid| pid > 1)
        .ok_or("audio_pipewire_identity")?;
    let pw_procs = cgroup_pids(PIPEWIRE_CGROUP, "audio_pipewire_identity")?;
    if !pw_procs.contains(&pw_pid) {
        return Err("audio_pipewire_identity");
    }
    verify_unprivileged_in_cgroup(pw_pid, PIPEWIRE_CGROUP, "audio_pipewire_identity")?;
    verify_process_exe(
        pw_pid,
        PIPEWIRE_BIN,
        PIPEWIRE_SHA,
        "audio_pipewire_identity",
    )?;
    verify_mapped_exec(pw_pid, FALLBACK_MODULE_SO, "audio_fallback_module")?;

    let wp = show_user_unit("wireplumber.service", "audio_wireplumber_identity")?;
    if negative {
        if wp.load != "masked"
            || wp.active != "inactive"
            || wp.sub != "dead"
            || wp.main_pid.unwrap_or(0) != 0
            || !cgroup_pids(WIREPLUMBER_CGROUP, "audio_wireplumber_identity")?.is_empty()
            || proc_matches_any(&[WIREPLUMBER_BIN], "audio_wireplumber_identity")?
        {
            return Err("audio_wireplumber_identity");
        }
    } else {
        if wp.load != "loaded" || wp.active != "active" || wp.sub != "running" {
            return Err("audio_wireplumber_identity");
        }
        let wp_pid = wp
            .main_pid
            .filter(|&pid| pid > 1)
            .ok_or("audio_wireplumber_identity")?;
        let wp_procs = cgroup_pids(WIREPLUMBER_CGROUP, "audio_wireplumber_identity")?;
        if !wp_procs.contains(&wp_pid) {
            return Err("audio_wireplumber_identity");
        }
        verify_unprivileged_in_cgroup(wp_pid, WIREPLUMBER_CGROUP, "audio_wireplumber_identity")?;
        verify_process_exe(
            wp_pid,
            WIREPLUMBER_BIN,
            WIREPLUMBER_SHA,
            "audio_wireplumber_identity",
        )?;
    }

    // Verify exact 3 processes in frico-user-audio.service: 1 worker + 2 clients.
    let worker_meta = fs::metadata(WORKER).map_err(|_| "audio_client_identity")?;
    let client_meta = fs::metadata(CLIENT).map_err(|_| "audio_client_identity")?;
    let app_procs = cgroup_pids(CGROUP, "audio_client_identity")?;
    if app_procs.len() != 3 {
        return Err("audio_client_identity");
    }
    let mut workers = 0usize;
    let mut clients = 0usize;
    for pid in app_procs {
        verify_unprivileged_in_cgroup(pid, CGROUP, "audio_client_identity")?;
        let exe = fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| "audio_client_identity")?;
        if (exe.dev(), exe.ino()) == (worker_meta.dev(), worker_meta.ino()) {
            workers += 1;
        } else if (exe.dev(), exe.ino()) == (client_meta.dev(), client_meta.ino()) {
            verify_process_exe(pid, CLIENT, client_sha, "audio_client_identity")?;
            clients += 1;
        } else {
            return Err("audio_client_identity");
        }
    }
    if workers != 1 || clients != 2 {
        return Err("audio_client_identity");
    }

    // Capture live pw-dump as UID/GID 1000 against /run/user/1000/pipewire-0.
    let mut dump_cmd = Command::new(PW_DUMP_BIN);
    dump_cmd
        .uid(USER_UID)
        .gid(USER_UID)
        .env_clear()
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME);
    let dump = run_bounded(
        dump_cmd,
        MAX_DUMP_BYTES,
        0,
        Instant::now() + TOOL_TIME,
        "audio_pw_dump",
    )?;
    if dump.code != 0 {
        return Err("audio_pw_dump");
    }
    let expected = ExpectedRouting {
        fallback_sink_name: FALLBACK_SINK_NAME,
        producer_node_name: PRODUCER_NODE_NAME,
        consumer_node_name: CONSUMER_NODE_NAME,
        expect_routed: !negative,
        min_quantum_floor: PICO4_MIN_QUANTUM,
    };
    let graph = verify_pw_dump_graph(&dump.stdout, &expected)?;

    if negative {
        for forbidden in ["c-ready", "c-verified", "p-ready"] {
            if !absent(&out_path(forbidden)) {
                return Err("audio_negative_unexpected_stream");
            }
        }
    }
    Ok(graph)
}

fn verify_bus_zero_failed(user_scope: bool, fail: &'static str) -> Check {
    let mut cmd = Command::new(BUSCTL);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0");
    if user_scope {
        cmd.uid(USER_UID)
            .gid(USER_UID)
            .env("XDG_RUNTIME_DIR", USER_RUNTIME)
            .env("DBUS_SESSION_BUS_ADDRESS", USER_BUS)
            .arg("--user");
    } else {
        cmd.arg("--system");
    }
    cmd.args([
        "--timeout=5s",
        "--auto-start=no",
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.DBus.Properties",
        "Get",
        "ss",
        "org.freedesktop.systemd1.Manager",
        "NFailedUnits",
    ]);
    let out = run_bounded(cmd, 4096, 0, Instant::now() + TOOL_TIME, fail)?;
    if out.code != 0 || variant_u32(&out.stdout) != Some(0) {
        return Err(fail);
    }
    Ok(())
}

fn verify_zero_failed_units() -> Check {
    const FAIL: &str = "audio_failed_units";
    let user_failed = user_systemctl(
        &["list-units", "--state=failed", "--no-legend", "--no-pager"],
        FAIL,
    )?;
    let system_failed = system_systemctl(
        &["list-units", "--state=failed", "--no-legend", "--no-pager"],
        FAIL,
    )?;
    if !user_failed.iter().all(u8::is_ascii_whitespace)
        || !system_failed.iter().all(u8::is_ascii_whitespace)
    {
        return Err(FAIL);
    }
    verify_bus_zero_failed(true, FAIL)?;
    verify_bus_zero_failed(false, FAIL)
}

fn teardown(negative: bool) -> Check {
    let mut first_err: Option<&'static str> = None;
    let mut record = |res: Check| {
        if let Err(code) = res
            && first_err.is_none()
        {
            first_err = Some(code);
        }
    };

    record(user_systemctl(&["stop", UNIT], "audio_teardown_unit").map(|_| ()));
    record(wait_cgroup_empty(CGROUP, "audio_teardown_unit"));
    if !negative {
        record(user_systemctl(&["stop", "wireplumber.service"], "audio_teardown_wp").map(|_| ()));
        record(wait_cgroup_empty(WIREPLUMBER_CGROUP, "audio_teardown_wp"));
    }
    record(user_systemctl(&["stop", "pipewire.socket"], "audio_teardown_pw").map(|_| ()));
    record(user_systemctl(&["stop", "pipewire.service"], "audio_teardown_pw").map(|_| ()));
    record(wait_cgroup_empty(PIPEWIRE_CGROUP, "audio_teardown_pw"));

    for name in OUTPUT_FILES {
        let _ = fs::remove_file(out_path(name));
    }
    if !absent(OUTPUT) {
        record(fs::remove_dir(OUTPUT).map_err(|_| "audio_teardown_dir"));
    }

    if let Some(code) = first_err {
        return Err(code);
    }

    // Verify all units inactive/dead, sockets stopped/unlinked, zero leftover
    // processes, and zero failed units on both user and system buses.
    for (unit, expected_load) in [
        ("pipewire.socket", "loaded"),
        ("pipewire.service", "loaded"),
        (
            "wireplumber.service",
            if negative { "masked" } else { "loaded" },
        ),
        (UNIT, "loaded"),
    ] {
        let state = show_user_unit(unit, "audio_teardown_state")?;
        if state.load != expected_load
            || state.active != "inactive"
            || state.sub != "dead"
            || state.main_pid.unwrap_or(0) != 0
        {
            return Err("audio_teardown_state");
        }
    }
    if !absent(PW_SOCKET_PRIMARY) || !absent(PW_SOCKET_MANAGER) {
        verify_socket_stopped(PW_SOCKET_PRIMARY, "audio_teardown_socket")?;
        verify_socket_stopped(PW_SOCKET_MANAGER, "audio_teardown_socket")?;
    }
    if !absent(PW_SOCKET_PRIMARY) || !absent(PW_SOCKET_MANAGER) {
        return Err("audio_teardown_socket");
    }
    if proc_matches_any(
        &[PIPEWIRE_BIN, WIREPLUMBER_BIN, WORKER, CLIENT],
        "audio_teardown_proc",
    )? {
        return Err("audio_teardown_proc");
    }
    verify_zero_failed_units()
}

/// Run the full post-handoff user-audio proof and emit bounded console evidence.
pub fn run(nonce: &str, context: &str, client_sha: &str, negative: bool) -> Check {
    verify_static_integrity(client_sha, negative)?;
    verify_pre_activation(negative)?;

    user_systemctl(&["start", UNIT], "audio_unit_start")?;
    let flow = (|| -> Check<(GraphEvidence, Option<PositiveReceipts>)> {
        let expected_ready = if negative {
            &b"withheld\n"[..]
        } else {
            &b"verified\n"[..]
        };
        wait_witness_marker("ready", expected_ready, READY_TIME)?;
        let graph = verify_live_graph_and_identities(client_sha, negative)?;
        // Mode 0644 so UID 1000 worker can observe stop while root owns it.
        write_output_file("stop", b"stop\n", 0o644, "audio_teardown")?;
        wait_witness_marker("done", b"stopped\n", DONE_TIME)?;
        let consumer_raw =
            bounded_read(&out_path("consumer.out"), RECEIPT_LIMIT).map_err(|_| "audio_receipt")?;
        let producer_raw =
            bounded_read(&out_path("producer.out"), RECEIPT_LIMIT).map_err(|_| "audio_receipt")?;
        let receipts = if negative {
            verify_negative_receipts(&consumer_raw, &producer_raw)?;
            None
        } else {
            Some(verify_positive_receipts(&consumer_raw, &producer_raw)?)
        };
        Ok((graph, receipts))
    })();

    let stopped = teardown(negative);
    let (graph, receipts) = flow?;
    stopped?;

    let policy = if negative { NEGATIVE_POLICY } else { POLICY };
    let mode = if negative { "no-wireplumber" } else { "routed" };
    let default_sink = if graph.default_sink_matches {
        FALLBACK_SINK_NAME
    } else {
        "none"
    };
    let mut out = io::stdout().lock();
    let emit_result = (|| -> io::Result<()> {
        writeln!(
            out,
            "FRICO_USER_AUDIO {nonce} {policy} {context} {client_sha}"
        )?;
        writeln!(out, "mode={mode}")?;
        writeln!(out, "pre_activated_socket=true")?;
        writeln!(out, "pre_pipewire_inactive=true")?;
        writeln!(out, "pre_wireplumber_inactive=true")?;
        writeln!(out, "pipewire_active=true")?;
        writeln!(out, "wireplumber_active={}", !negative)?;
        writeln!(out, "wireplumber_withheld={negative}")?;
        writeln!(out, "fallback_sink_present=true")?;
        writeln!(out, "fallback_sink_name={FALLBACK_SINK_NAME}")?;
        writeln!(out, "fallback_sink_factory={FALLBACK_SINK_FACTORY}")?;
        writeln!(out, "default_sink={default_sink}")?;
        writeln!(out, "playback_links={}", graph.playback_links)?;
        writeln!(out, "monitor_links={}", graph.monitor_links)?;
        writeln!(out, "total_links={}", graph.total_links)?;
        writeln!(out, "hardware_devices={}", graph.hardware_devices)?;
        writeln!(out, "hardware_nodes={}", graph.hardware_nodes)?;
        writeln!(out, "core_min_quantum={}", graph.core_min_quantum)?;
        if let Some(r) = receipts {
            writeln!(out, "format={}", r.format)?;
            writeln!(out, "rate={}", r.rate)?;
            writeln!(out, "channels={}", r.channels)?;
            writeln!(out, "positions={}", r.positions)?;
            writeln!(out, "observed_min_quantum={}", r.observed_min_quantum)?;
            writeln!(out, "producer_min_quantum={}", r.producer_min_quantum)?;
            writeln!(out, "start_frame={}", r.start_frame)?;
            writeln!(out, "priming_frames={}", r.priming_frames)?;
            writeln!(out, "verified_frames={}", r.verified_frames)?;
            writeln!(out, "left_samples={}", r.left_samples)?;
            writeln!(out, "right_samples={}", r.right_samples)?;
            writeln!(out, "producer_frames_sent={}", r.producer_frames_sent)?;
            writeln!(out, "consumer_streaming_seen=true")?;
            writeln!(out, "producer_streaming_seen=true")?;
            writeln!(out, "left_sha256={}", r.left_sha256)?;
            writeln!(out, "right_sha256={}", r.right_sha256)?;
            writeln!(out, "independent_digests_verified=true")?;
        } else {
            writeln!(out, "format=none")?;
            writeln!(out, "rate=0")?;
            writeln!(out, "channels=0")?;
            writeln!(out, "positions=none")?;
            writeln!(out, "observed_min_quantum=0")?;
            writeln!(out, "producer_min_quantum=0")?;
            writeln!(out, "start_frame=0")?;
            writeln!(out, "priming_frames=0")?;
            writeln!(out, "verified_frames=0")?;
            writeln!(out, "left_samples=0")?;
            writeln!(out, "right_samples=0")?;
            writeln!(out, "producer_frames_sent=0")?;
            writeln!(out, "consumer_streaming_seen=false")?;
            writeln!(out, "producer_streaming_seen=false")?;
            writeln!(out, "left_sha256=none")?;
            writeln!(out, "right_sha256=none")?;
            writeln!(out, "independent_digests_verified=false")?;
        }
        writeln!(out, "clean_teardown=true")?;
        writeln!(out, "failed_units=0")?;
        writeln!(out, "FRICO_USER_AUDIO_END")
    })();
    emit_result.map_err(|_| "audio_console")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_user_unit_state_handles_socket_service_and_masked_units() {
        let sock = b"LoadState=loaded\nActiveState=active\nSubState=listening\n";
        assert_eq!(
            parse_user_unit_state(sock),
            Some(UserUnitState {
                load: "loaded".to_owned(),
                active: "active".to_owned(),
                sub: "listening".to_owned(),
                main_pid: None,
            })
        );
        let masked = b"LoadState=masked\nActiveState=inactive\nSubState=dead\nMainPID=0\n";
        assert_eq!(
            parse_user_unit_state(masked),
            Some(UserUnitState {
                load: "masked".to_owned(),
                active: "inactive".to_owned(),
                sub: "dead".to_owned(),
                main_pid: Some(0),
            })
        );
        let duplicate =
            b"LoadState=loaded\nLoadState=masked\nActiveState=inactive\nSubState=dead\n";
        assert_eq!(parse_user_unit_state(duplicate), None);
        let unknown = b"LoadState=loaded\nActiveState=active\nSubState=running\nExtra=1\n";
        assert_eq!(parse_user_unit_state(unknown), None);
    }
}
