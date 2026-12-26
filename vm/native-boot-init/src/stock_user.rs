// SPDX-License-Identifier: MIT
//! Opt-in native ext4 witness. Only the locked account and finite probe live in RAM.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use compose_boot_init::{
    BUSCTL, Check, DBUS_BROKER, DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA, DBUS_BROKER_SHA,
    SYSTEMCTL, SYSTEMD, SYSTEMD_SHA, bounded_read, digest, inspect_fs_kind, user_policy as policy,
    user_services::*, verify_process_exe,
};

// Keep the bounded decoders identical to the compose guest without changing its contract.
#[allow(dead_code)]
#[path = "../../compose-boot-init/src/services/parse.rs"]
pub(crate) mod system;
#[allow(dead_code)]
#[path = "../../compose-boot-init/src/user_services/parse.rs"]
mod user;

const LOWER: &str = "/run/frico-native-lower";
const UPPER: &str = "/run/frico-native-state/upper";
const RUNTIME: &str = "/run/user/1000";
const CG: &str = "/user.slice/user-1000.slice/user@1000.service";
const PROBE: &str = "frico-user-probe.service";
const PROBE_UNIT: &str = "[Service]\nType=exec\nExecStart=/usr/bin/sleep 8\n\
    NoNewPrivileges=yes\nRemainAfterExit=yes\n";
const SHOW: &str = "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,MainPID";

fn absent(path: &str) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn layers(merged: &str) -> Check<String> {
    const FAIL: &str = "stock_layers";
    if inspect_fs_kind(UPPER) != Some(0x0102_1994)
        || inspect_fs_kind(LOWER) != Some(0xef53)
        || !policy::validate_policy_invariants()
    {
        return Err(FAIL);
    }
    let mut payload = Vec::with_capacity(policy::AGGREGATE_PAYLOAD_BYTES);
    for spec in policy::REGULAR_FILES {
        let rel = spec.path;
        if !absent(&format!("{UPPER}/{rel}")) {
            return Err("stock_upper_file");
        }
        for root in [LOWER, merged] {
            let path = format!("{root}/{rel}");
            let m = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
            if !m.is_file()
                || (m.uid(), m.gid(), m.nlink()) != (0, 0, 1)
                || m.mode() & 0o7777 != u32::from(spec.mode)
                || m.len() != spec.size_bytes as u64
            {
                return Err(FAIL);
            }
            let data = bounded_read(&path, m.len()).map_err(|_| FAIL)?;
            if digest(&data) != spec.sha256 {
                return Err(FAIL);
            }
            if root == LOWER {
                payload.extend(data);
            }
        }
    }
    for spec in policy::SYMLINKS {
        let rel = spec.path;
        if !absent(&format!("{UPPER}/{rel}")) {
            return Err("stock_upper_link");
        }
        for root in [LOWER, merged] {
            let path = format!("{root}/{rel}");
            let m = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
            if !m.is_symlink()
                || (m.uid(), m.gid()) != (0, 0)
                || m.mode() & 0o7777 != u32::from(spec.mode)
                || fs::read_link(path).map_err(|_| FAIL)? != Path::new(spec.linkname)
            {
                return Err(FAIL);
            }
        }
    }
    policy::verify_concatenated_payload(&payload).map_err(|_| FAIL)?;
    Ok(digest(&payload))
}

pub fn stage() -> Check {
    // Retain the actual tmpfs backing, inaccessible to the user, across switch_root.
    const FAIL: &str = "stock_stage";
    fs::create_dir("/run/frico-native-state").map_err(|_| FAIL)?;
    crate::mount(
        c"/ephemeral-state",
        c"/run/frico-native-state",
        c"",
        libc::MS_MOVE,
        c"",
    )
    .map_err(|_| FAIL)?;
    fs::set_permissions(
        "/run/frico-native-state",
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .map_err(|_| FAIL)?;
    layers("/sysroot")?;
    // Requires the exact root-only databases, no shadow and no unix_chkpwd.
    stage_account(Path::new("/sysroot"))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(USER_HOME)
        .map_err(|_| FAIL)?;
    std::os::unix::fs::chown(USER_HOME, Some(USER_UID), Some(USER_UID)).map_err(|_| FAIL)?;
    fs::create_dir("/run/systemd/user").map_err(|_| FAIL)?;
    fs::File::create_new(format!("/run/systemd/user/{PROBE}"))
        .and_then(|mut file| file.write_all(PROBE_UNIT.as_bytes()))
        .map_err(|_| FAIL)
}

fn account() -> Check {
    const FAIL: &str = "stock_account";
    for (name, line) in [("passwd", PASSWD_LINE), ("group", GROUP_LINE)] {
        let read = |root| bounded_read(&format!("{root}/etc/{name}"), 65536).map_err(|_| FAIL);
        let data = read("")?;
        if data != read(UPPER)?
            || user::has_line(&data, line) != Some(true)
            || user::count_user_lines(&data, USER_NAME) != Some(1)
            || user::count_user_lines(&read(LOWER)?, USER_NAME) != Some(0)
            || data
                .split(|&c| c == b'\n')
                .filter(|row| row.split(|&c| c == b':').nth(2) == Some(b"1000"))
                .count()
                != 1
        {
            return Err(FAIL);
        }
    }
    for root in ["", LOWER, UPPER] {
        let shadow = format!("{root}/etc/shadow");
        if !absent(&format!("{root}/usr/bin/unix_chkpwd"))
            || (!absent(&shadow)
                && user::count_user_lines(
                    &bounded_read(&shadow, 65536).map_err(|_| FAIL)?,
                    USER_NAME,
                ) != Some(0))
        {
            return Err(FAIL);
        }
    }
    for path in [USER_HOME, RUNTIME] {
        let m = fs::symlink_metadata(path).map_err(|_| FAIL)?;
        if !m.is_dir()
            || (m.uid(), m.gid(), m.mode() & 0o7777) != (1000, 1000, 0o700)
            || inspect_fs_kind(path) != Some(0x0102_1994)
        {
            return Err(FAIL);
        }
    }
    Ok(())
}

fn query(binary: &str, as_user: bool, args: &[&str], fail: &'static str) -> Check<Vec<u8>> {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if as_user {
        cmd.uid(USER_UID)
            .gid(USER_UID)
            .env("XDG_RUNTIME_DIR", RUNTIME)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .arg("--user");
    } else {
        cmd.arg("--system");
    }
    if binary == BUSCTL {
        cmd.args(["--timeout=5s", "--auto-start=no", "call"]);
    } else {
        cmd.args(["--no-pager", "--no-ask-password"]);
    }
    cmd.args(args);
    let output =
        crate::probe::exec::run_command(cmd, Instant::now() + Duration::from_secs(15), 16384)
            .map_err(|_| fail)?;
    (output.code == 0 && output.stderr.is_empty())
        .then_some(output.stdout)
        .ok_or(fail)
}

fn process(
    pid: u32,
    parent: u32,
    exe: (&str, &str),
    argv: Option<&[u8]>,
    subgroup: &str,
    fail: &'static str,
) -> Check {
    if pid <= 1 {
        return Err(fail);
    }
    verify_process_exe(pid, exe.0, exe.1, fail)?;
    let read = |name| bounded_read(&format!("/proc/{pid}/{name}"), 8192).map_err(|_| fail);
    let status = read("status")?;
    if system::parse_proc_status_uid_gid(&status) != Some((USER_UID, USER_UID))
        || !user::caps_unprivileged(&status, parent == 1)
        || system::parse_proc_ppid(&read("stat")?) != Some(parent)
        || argv.is_some_and(|expected| read("cmdline").ok().as_deref() != Some(expected))
        || read("cgroup")? != format!("0::{CG}/{subgroup}\n").as_bytes()
    {
        return Err(fail);
    }
    Ok(())
}

fn manager() -> Check<u32> {
    const FAIL: &str = "stock_manager";
    query(SYSTEMCTL, false, &["start", USER_UNIT], "stock_start")?;
    let units = query(
        SYSTEMCTL,
        false,
        &["show", SHOW, USER_UNIT, RUNTIME_DIR_UNIT],
        FAIL,
    )?;
    let props = system::parse_systemd_show_batch(&units, 2).ok_or(FAIL)?;
    for (unit, sub) in props.iter().zip(["running", "exited"]) {
        if unit.load != "loaded"
            || unit.active != "active"
            || unit.sub != sub
            || unit.result != "success"
        {
            return Err(FAIL);
        }
    }
    let pid = props[0].main_pid.ok_or(FAIL)?;
    process(
        pid,
        1,
        (SYSTEMD, SYSTEMD_SHA),
        Some(b"/usr/lib/systemd/systemd\0--user\0"),
        "init.scope",
        FAIL,
    )?;
    account()?;
    let dir = format!("/sys/fs/cgroup{CG}");
    for name in [
        "",
        "cgroup.procs",
        "cgroup.subtree_control",
        "cgroup.threads",
    ] {
        let meta = fs::symlink_metadata(format!("{dir}/{name}")).map_err(|_| "stock_cgroup")?;
        if (meta.uid(), meta.gid()) != (USER_UID, USER_UID) {
            return Err("stock_delegation");
        }
    }
    if !user::has_controllers(
        &bounded_read(&format!("{dir}/cgroup.controllers"), 4096).map_err(|_| FAIL)?,
        &["cpu", "memory", "pids"],
    ) {
        return Err("stock_controllers");
    }
    Ok(pid)
}

fn login(manager: u32) -> Check<u32> {
    const FAIL: &str = "stock_pam";
    const LOGIN: &str = "org.freedesktop.login1";
    let user_path = query(
        BUSCTL,
        false,
        &[
            LOGIN,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "GetUser",
            "u",
            "1000",
        ],
        FAIL,
    )?;
    let path = user::object_path(&user_path).ok_or(FAIL)?;
    let get = |path, iface, name| {
        query(
            BUSCTL,
            false,
            &[
                LOGIN,
                path,
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                iface,
                name,
            ],
            FAIL,
        )
    };
    let prop = |name| get(path, "org.freedesktop.login1.User", name);
    if path != "/org/freedesktop/login1/user/_1000"
        || bounded_read(&format!("/proc/{manager}/loginuid"), 64).map_err(|_| FAIL)? != b"1000"
        || user::variant_str(&prop("Service")?) != Some(USER_UNIT)
        || user::variant_str(&prop("RuntimePath")?) != Some(RUNTIME)
    {
        return Err(FAIL);
    }
    let raw = prop("Sessions")?;
    let sessions = user::variant_sessions(&raw).ok_or(FAIL)?;
    let [session] = sessions.as_slice() else {
        return Err("stock_session_count");
    };
    let session_prop = |name| get(session, "org.freedesktop.login1.Session", name);
    for (name, value) in [
        ("Class", "manager"),
        ("Service", "systemd-user"),
        ("Name", USER_NAME),
    ] {
        if user::variant_str(&session_prop(name)?) != Some(value) {
            return Err("stock_session");
        }
    }
    let leader = user::variant_u32(&session_prop("Leader")?).ok_or(FAIL)?;
    (leader == manager).then_some(leader).ok_or("stock_leader")
}

fn user_property(path: &str, iface: &str, name: &str) -> Check<u32> {
    const FAIL: &str = "stock_user_property";
    user::variant_u32(&query(
        BUSCTL,
        true,
        &[
            "org.freedesktop.systemd1",
            path,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            iface,
            name,
        ],
        FAIL,
    )?)
    .ok_or(FAIL)
}

fn failed_units() -> Check<u32> {
    let count = user_property(
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "NFailedUnits",
    )?;
    (count == 0).then_some(count).ok_or("stock_user_failed")
}

fn bus(manager: u32) -> Check<(u32, u32, u32, u32)> {
    const FAIL: &str = "stock_bus";
    const NAME: &str = "org.freedesktop.DBus";
    const SCOPE: &str = "session.slice/dbus-broker.service";
    let socket = fs::symlink_metadata("/run/user/1000/bus").map_err(|_| FAIL)?;
    let system = fs::symlink_metadata("/run/dbus/system_bus_socket").map_err(|_| FAIL)?;
    if !socket.file_type().is_socket()
        || !system.file_type().is_socket()
        || (socket.uid(), socket.gid()) != (USER_UID, USER_UID)
        || (socket.dev(), socket.ino()) == (system.dev(), system.ino())
    {
        return Err(FAIL);
    }
    let call = |as_user, method, args: &[&str]| {
        let mut fields = vec![NAME, "/org/freedesktop/DBus", NAME, method];
        fields.extend_from_slice(args);
        query(BUSCTL, as_user, &fields, FAIL)
    };
    let system_id = call(false, "GetId", &[])?;
    let user_id = call(true, "GetId", &[])?;
    let names = system::parse_busctl_list_names(&call(true, "ListNames", &[])?).ok_or(FAIL)?;
    let owner = |method| {
        system::parse_busctl_u32(&call(true, method, &["s", "org.freedesktop.systemd1"])?)
            .ok_or(FAIL)
    };
    let pid = owner("GetConnectionUnixProcessID")?;
    let uid = owner("GetConnectionUnixUser")?;
    if user::plain_str(&system_id).is_none()
        || user::plain_str(&user_id).is_none()
        || user_id == system_id
        || !names.contains(NAME)
        || !names.contains("org.freedesktop.systemd1")
        || names.contains("org.freedesktop.login1")
        || pid != manager
        || uid != USER_UID
    {
        return Err("stock_owner");
    }
    failed_units()?;
    let launch = user_property(
        "/org/freedesktop/systemd1/unit/dbus_2dbroker_2eservice",
        "org.freedesktop.systemd1.Service",
        "MainPID",
    )?;
    process(
        launch,
        manager,
        (DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA),
        Some(b"/usr/bin/dbus-broker-launch\0--scope\0user\0"),
        SCOPE,
        "stock_launcher",
    )?;
    for entry in fs::read_dir("/proc")
        .map_err(|_| FAIL)?
        .take(4096)
        .flatten()
    {
        let Ok(child) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if process(
            child,
            launch,
            (DBUS_BROKER, DBUS_BROKER_SHA),
            None,
            SCOPE,
            FAIL,
        )
        .is_ok()
        {
            return Ok((pid, uid, launch, child));
        }
    }
    Err("stock_broker")
}

fn finite_service(manager: u32) -> Check<(u32, u32)> {
    const FAIL: &str = "stock_probe";
    query(SYSTEMCTL, true, &["start", PROBE], "stock_probe_start")?;
    let show = || {
        let raw = query(SYSTEMCTL, true, &["show", SHOW, PROBE], FAIL)?;
        let mut units = system::parse_systemd_show_batch(&raw, 1).ok_or(FAIL)?;
        let unit = units.pop().ok_or(FAIL)?;
        if unit.load != "loaded" || unit.active != "active" || unit.result != "success" {
            return Err(FAIL);
        }
        Ok(unit)
    };
    let unit = show()?;
    if unit.sub != "running" {
        return Err(FAIL);
    }
    let pid = unit.main_pid.ok_or(FAIL)?;
    process(
        pid,
        manager,
        (PROBE_EXEC, PROBE_EXEC_SHA),
        Some(b"/usr/bin/sleep\x008\0"),
        "app.slice/frico-user-probe.service",
        "stock_probe_identity",
    )?;
    let deadline = Instant::now() + Duration::from_secs(16);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        let state = show()?;
        if state.sub == "running" && state.main_pid == Some(pid) {
            continue;
        }
        if state.sub != "exited" || state.main_pid != Some(0) || state.exit_status != Some(0) {
            return Err("stock_probe_exit");
        }
        let prop = |name| {
            query(
                SYSTEMCTL,
                true,
                &["show", "--value", "--property", name, PROBE],
                FAIL,
            )
        };
        if prop("ExecMainPID")? != format!("{pid}\n").as_bytes()
            || prop("ExecMainCode")? != b"1\n"
            || prop("NRestarts")? != b"0\n"
        {
            return Err("stock_probe_result");
        }
        return Ok((pid, state.exit_status.ok_or(FAIL)?));
    }
    Err("stock_probe_timeout")
}

#[cfg(feature = "wifi-authorization")]
pub fn live_session() -> Check<(u32, u32, u32)> {
    let manager = manager()?;
    login(manager)?;
    let (_, _, launcher, broker) = bus(manager)?;
    Ok((manager, launcher, broker))
}

pub fn verify(out: &mut impl Write) -> Check {
    layers("")?;
    let manager = manager()?;
    let leader = login(manager)?;
    let (owner, uid, launcher, broker) = bus(manager)?;
    let (pid, status) = finite_service(manager)?;
    let failed = failed_units()?;
    let digest = layers("")?;
    writeln!(out,"FRICO_NATIVE_USER_WITNESS={digest} {manager} {leader} {owner} {uid} {launcher} {broker} {pid} {status} {failed}").map_err(|_|"stock_report")
}
