// SPDX-License-Identifier: MIT
//! Post-handoff user-service proof. Runs inside the root witness after the core
//! services checks and proves, from independent kernel, logind, and user-bus
//! views, that the stock PAM-backed `user@1000.service` manager is a genuine
//! unprivileged `systemd --user` with delegated cgroups, its own functional user
//! D-Bus, and the fixed probe service. User-bus queries run as UID 1000 against
//! `/run/user/1000/bus`, so neither root nor the system bus can stand in.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use super::parse::{
    caps_unprivileged, count_user_lines, has_controllers, has_line, object_path, plain_str,
    variant_sessions, variant_str, variant_u32,
};
use super::{
    GROUP_LINE, PASSWD_LINE, PROBE_EXEC, PROBE_EXEC_SHA, RUNTIME_DIR_UNIT, USER_HOME, USER_NAME,
    USER_UID, USER_UNIT, verify_layers,
};
use crate::services::parse::{
    parse_busctl_list_names, parse_busctl_u32, parse_proc_ppid, parse_proc_status_uid_gid,
    parse_systemd_show_batch,
};
use crate::services::run_bounded;
use crate::{
    BUSCTL, Check, DBUS_BROKER, DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA, DBUS_BROKER_SHA,
    SYSTEMCTL, SYSTEMD, SYSTEMD_SHA, bounded_read, inspect_fs_kind, verify_process_exe,
};

const BACKING: &str = "/run/frico-compose/backing";
const USER_TIME: Duration = Duration::from_secs(100);
const QUERY_TIME: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_millis(250);
const OUT_LIMIT: usize = 16 * 1024;
const DB_LIMIT: u64 = 64 * 1024;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const SHOW_PROPS: &str = "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,MainPID";

const USER_RUNTIME: &str = "/run/user/1000";
const USER_BUS: &str = "/run/user/1000/bus";
const USER_BUS_ADDRESS: &str = "unix:path=/run/user/1000/bus";
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
const MANAGER_CGROUP: &str = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service";
const MANAGER_CGROUP_LINE: &[u8] = b"0::/user.slice/user-1000.slice/user@1000.service/init.scope\n";
const BROKER_CGROUP_LINE: &[u8] =
    b"0::/user.slice/user-1000.slice/user@1000.service/session.slice/dbus-broker.service\n";
const PROBE_CGROUP_LINE: &[u8] =
    b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-probe.service\n";
const MANAGER_CMDLINE: &[u8] = b"/usr/lib/systemd/systemd\0--user\0";
const BROKER_LAUNCH_CMDLINE: &[u8] = b"/usr/bin/dbus-broker-launch\0--scope\0user\0";
const PROBE_CMDLINE: &[u8] = b"/usr/bin/sleep\0infinity\0";
const LOGIN_USER_PATH: &str = "/org/freedesktop/login1/user/_1000";
const PROBE_PATH: &str = "/org/freedesktop/systemd1/unit/frico_2duser_2dprobe_2eservice";
const BROKER_PATH: &str = "/org/freedesktop/systemd1/unit/dbus_2dbroker_2eservice";
const DELEGATED: [&str; 3] = ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads"];

#[derive(Clone, Copy)]
enum Bus {
    System,
    User,
}

fn bus(scope: Bus, args: &[&str], deadline: Instant, fail: &'static str) -> Check<Vec<u8>> {
    let mut cmd = Command::new(BUSCTL);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0");
    match scope {
        Bus::System => {
            cmd.arg("--system");
        }
        Bus::User => {
            // Drop to the fixed account (std clears supplementary groups).
            cmd.uid(USER_UID)
                .gid(USER_UID)
                .env("DBUS_SESSION_BUS_ADDRESS", USER_BUS_ADDRESS)
                .env("XDG_RUNTIME_DIR", USER_RUNTIME)
                .arg("--user");
        }
    }
    cmd.args(["--timeout=5s", "--auto-start=no", "call"])
        .args(args);
    let out = run_bounded(
        cmd,
        OUT_LIMIT,
        0,
        deadline.min(Instant::now() + QUERY_TIME),
        fail,
    )?;
    (out.code == 0).then_some(out.stdout).ok_or(fail)
}

fn get(
    scope: Bus,
    dest: &str,
    path: &str,
    iface: &str,
    prop: &str,
    deadline: Instant,
    fail: &'static str,
) -> Check<Vec<u8>> {
    bus(
        scope,
        &[
            dest,
            path,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            iface,
            prop,
        ],
        deadline,
        fail,
    )
}

fn proc_file(pid: u32, name: &str, limit: u64, fail: &'static str) -> Check<Vec<u8>> {
    bounded_read(&format!("/proc/{pid}/{name}"), limit).map_err(|_| fail)
}

/// Shared identity of an unprivileged process: pinned executable, all four
/// UID/GID slots 1000, unprivileged capability sets, exact parent, argv, and cgroup.
fn verify_unprivileged(
    pid: u32,
    (exe, sha): (&str, &str),
    parent: u32,
    cmdline: Option<&[u8]>,
    cgroup: &[u8],
    allow_wake_alarm_effective: bool,
    fail: &'static str,
) -> Check {
    if pid <= 1 {
        return Err(fail);
    }
    verify_process_exe(pid, exe, sha, fail)?;
    let status = proc_file(pid, "status", 8192, fail)?;
    if parse_proc_status_uid_gid(&status) != Some((USER_UID, USER_UID))
        || !caps_unprivileged(&status, allow_wake_alarm_effective)
        || parse_proc_ppid(&proc_file(pid, "stat", 4096, fail)?) != Some(parent)
        || cmdline
            .is_some_and(|want| proc_file(pid, "cmdline", 4096, fail).ok().as_deref() != Some(want))
        || proc_file(pid, "cgroup", 4096, fail)? != cgroup
    {
        return Err(fail);
    }
    Ok(())
}

fn absent_path(path: &str) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn shadow_has_no_user(path: &str, fail: &'static str) -> Check {
    match bounded_read(path, DB_LIMIT) {
        Ok(raw) if count_user_lines(&raw, USER_NAME) == Some(0) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(fail),
    }
}

fn verify_account() -> Check {
    const FAIL: &str = "usr_account";
    let read = |path: &str| bounded_read(path, DB_LIMIT).map_err(|_| FAIL);
    let upper = |name: &str| read(&format!("{BACKING}/ram/upper/etc/{name}"));
    let lower = |name: &str| read(&format!("{BACKING}/system/etc/{name}"));
    let passwd = read("/etc/passwd")?;
    let upper_passwd = upper("passwd")?;
    let group = read("/etc/group")?;
    let upper_group = upper("group")?;
    if has_line(&passwd, PASSWD_LINE) != Some(true)
        || count_user_lines(&passwd, USER_NAME) != Some(1)
        || has_line(&upper_passwd, PASSWD_LINE) != Some(true)
        || count_user_lines(&upper_passwd, USER_NAME) != Some(1)
        || has_line(&group, GROUP_LINE) != Some(true)
        || count_user_lines(&group, USER_NAME) != Some(1)
        || has_line(&upper_group, GROUP_LINE) != Some(true)
        || count_user_lines(&upper_group, USER_NAME) != Some(1)
        || count_user_lines(&lower("passwd")?, USER_NAME) != Some(0)
        || count_user_lines(&lower("group")?, USER_NAME) != Some(0)
        || !absent_path(&format!("{BACKING}/system/etc/shadow"))
        || !absent_path("/usr/bin/unix_chkpwd")
        || !absent_path(&format!("{BACKING}/ram/upper/usr/bin/unix_chkpwd"))
        || !absent_path(&format!("{BACKING}/system/usr/bin/unix_chkpwd"))
        || !absent_path("/home/frico-user")
    {
        return Err(FAIL);
    }
    shadow_has_no_user("/etc/shadow", FAIL)?;
    shadow_has_no_user(&format!("{BACKING}/ram/upper/etc/shadow"), FAIL)?;
    let home = fs::symlink_metadata(USER_HOME).map_err(|_| FAIL)?;
    if !home.is_dir()
        || (home.uid(), home.gid()) != (USER_UID, USER_UID)
        || home.mode() & 0o7777 != 0o700
        || inspect_fs_kind(USER_HOME) != Some(TMPFS_MAGIC)
    {
        return Err(FAIL);
    }
    Ok(())
}

fn wait_manager(deadline: Instant) -> Check<u32> {
    loop {
        if Instant::now() >= deadline {
            return Err("usr_manager_timeout");
        }
        let mut cmd = Command::new(SYSTEMCTL);
        cmd.env_clear()
            .env("LC_ALL", "C")
            .env("SYSTEMD_COLORS", "0")
            .args([
                "--system",
                "--no-pager",
                "show",
                SHOW_PROPS,
                USER_UNIT,
                RUNTIME_DIR_UNIT,
            ]);
        let out = run_bounded(
            cmd,
            OUT_LIMIT,
            0,
            deadline.min(Instant::now() + QUERY_TIME),
            "usr_manager_state",
        )?;
        let units = (out.code == 0)
            .then(|| parse_systemd_show_batch(&out.stdout, 2))
            .flatten()
            .ok_or("usr_manager_state")?;
        let [manager, runtime] = units.as_slice() else {
            return Err("usr_manager_state");
        };
        if manager.load != "loaded" || runtime.load != "loaded" {
            return Err("usr_manager_state");
        }
        if manager.active == "failed" || runtime.active == "failed" {
            return Err("usr_manager_failed");
        }
        if (
            manager.active.as_str(),
            manager.sub.as_str(),
            manager.result.as_str(),
        ) == ("active", "running", "success")
            && (
                runtime.active.as_str(),
                runtime.sub.as_str(),
                runtime.result.as_str(),
            ) == ("active", "exited", "success")
        {
            return manager.main_pid.filter(|&pid| pid > 1).ok_or("usr_manager");
        }
        thread::sleep(POLL);
    }
}

fn verify_pam_session(manager: u32, deadline: Instant) -> Check {
    const FAIL: &str = "usr_pam_session";
    if proc_file(manager, "loginuid", 64, FAIL)? != b"1000" {
        return Err(FAIL);
    }
    let user = bus(
        Bus::System,
        &[
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "GetUser",
            "u",
            "1000",
        ],
        deadline,
        FAIL,
    )?;
    if object_path(&user) != Some(LOGIN_USER_PATH) {
        return Err(FAIL);
    }
    let user_prop = |prop| {
        get(
            Bus::System,
            "org.freedesktop.login1",
            LOGIN_USER_PATH,
            "org.freedesktop.login1.User",
            prop,
            deadline,
            FAIL,
        )
    };
    if variant_str(&user_prop("Service")?) != Some(USER_UNIT)
        || variant_str(&user_prop("RuntimePath")?) != Some(USER_RUNTIME)
    {
        return Err(FAIL);
    }
    let sessions_raw = user_prop("Sessions")?;
    let sessions = variant_sessions(&sessions_raw).ok_or(FAIL)?;
    let [session] = sessions.as_slice() else {
        return Err(FAIL);
    };
    let session_prop = |prop| {
        get(
            Bus::System,
            "org.freedesktop.login1",
            session,
            "org.freedesktop.login1.Session",
            prop,
            deadline,
            FAIL,
        )
    };
    if variant_str(&session_prop("Class")?) != Some("manager")
        || variant_str(&session_prop("Service")?) != Some("systemd-user")
        || variant_str(&session_prop("Name")?) != Some(USER_NAME)
        || variant_u32(&session_prop("Leader")?) != Some(manager)
    {
        return Err(FAIL);
    }
    let runtime = fs::symlink_metadata(USER_RUNTIME).map_err(|_| FAIL)?;
    if !runtime.is_dir()
        || (runtime.uid(), runtime.gid()) != (USER_UID, USER_UID)
        || runtime.mode() & 0o7777 != 0o700
        || inspect_fs_kind(USER_RUNTIME) != Some(TMPFS_MAGIC)
    {
        return Err(FAIL);
    }
    Ok(())
}

fn verify_delegation() -> Check {
    const FAIL: &str = "usr_cgroup_delegation";
    let owned = |path: &str| {
        fs::symlink_metadata(path)
            .is_ok_and(|meta| (meta.uid(), meta.gid()) == (USER_UID, USER_UID))
    };
    if !fs::symlink_metadata(MANAGER_CGROUP).is_ok_and(|meta| meta.is_dir())
        || !owned(MANAGER_CGROUP)
        || !DELEGATED
            .iter()
            .all(|name| owned(&format!("{MANAGER_CGROUP}/{name}")))
        || !has_controllers(
            &bounded_read(&format!("{MANAGER_CGROUP}/cgroup.controllers"), 4096)
                .map_err(|_| FAIL)?,
            &["cpu", "memory", "pids"],
        )
    {
        return Err(FAIL);
    }
    Ok(())
}

fn verify_user_broker_child(launch_pid: u32, fail: &'static str) -> Check {
    let entries = fs::read_dir("/proc").map_err(|_| fail)?;
    let mut checked = 0usize;
    for entry in entries {
        checked += 1;
        if checked > 4096 {
            return Err(fail);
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
        if verify_unprivileged(
            pid,
            (DBUS_BROKER, DBUS_BROKER_SHA),
            launch_pid,
            None,
            BROKER_CGROUP_LINE,
            false,
            fail,
        )
        .is_ok()
        {
            return Ok(());
        }
    }
    Err(fail)
}

fn verify_user_bus(manager: u32, deadline: Instant) -> Check {
    const FAIL: &str = "usr_bus";
    let socket = fs::symlink_metadata(USER_BUS).map_err(|_| FAIL)?;
    let system = fs::symlink_metadata(SYSTEM_BUS).map_err(|_| FAIL)?;
    if !socket.file_type().is_socket()
        || (socket.uid(), socket.gid()) != (USER_UID, USER_UID)
        || (socket.dev(), socket.ino()) == (system.dev(), system.ino())
    {
        return Err(FAIL);
    }
    let driver = |name: &str, args: &[&str], scope| {
        let mut call = vec![
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            name,
        ];
        call.extend_from_slice(args);
        bus(scope, &call, deadline, FAIL)
    };
    loop {
        let names = driver("ListNames", &[], Bus::User).ok();
        if names
            .as_deref()
            .and_then(parse_busctl_list_names)
            .is_some_and(|set| {
                set.contains("org.freedesktop.DBus")
                    && set.contains("org.freedesktop.systemd1")
                    && !set.contains("org.freedesktop.login1")
            })
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(FAIL);
        }
        thread::sleep(POLL);
    }
    let owner = ["s", "org.freedesktop.systemd1"];
    if parse_busctl_u32(&driver("GetConnectionUnixProcessID", &owner, Bus::User)?) != Some(manager)
        || parse_busctl_u32(&driver("GetConnectionUnixUser", &owner, Bus::User)?) != Some(USER_UID)
    {
        return Err(FAIL);
    }
    let user_id = driver("GetId", &[], Bus::User)?;
    let system_id = driver("GetId", &[], Bus::System)?;
    if plain_str(&user_id).is_none() || plain_str(&system_id).is_none() || user_id == system_id {
        return Err(FAIL);
    }
    let failed_units = get(
        Bus::User,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "NFailedUnits",
        deadline,
        FAIL,
    )?;
    if variant_u32(&failed_units) != Some(0) {
        return Err(FAIL);
    }
    let broker = get(
        Bus::User,
        "org.freedesktop.systemd1",
        BROKER_PATH,
        "org.freedesktop.systemd1.Service",
        "MainPID",
        deadline,
        FAIL,
    )?;
    let broker = variant_u32(&broker).ok_or(FAIL)?;
    verify_unprivileged(
        broker,
        (DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA),
        manager,
        Some(BROKER_LAUNCH_CMDLINE),
        BROKER_CGROUP_LINE,
        false,
        FAIL,
    )?;
    verify_user_broker_child(broker, FAIL)
}

fn verify_probe(manager: u32, deadline: Instant) -> Check {
    const FAIL: &str = "usr_service";
    let unit = |iface, prop| {
        get(
            Bus::User,
            "org.freedesktop.systemd1",
            PROBE_PATH,
            iface,
            prop,
            deadline,
            FAIL,
        )
    };
    loop {
        let state = unit("org.freedesktop.systemd1.Unit", "ActiveState")?;
        match variant_str(&state) {
            Some("active") => break,
            Some("activating" | "inactive") if Instant::now() < deadline => thread::sleep(POLL),
            _ => return Err(FAIL),
        }
    }
    if variant_str(&unit("org.freedesktop.systemd1.Unit", "SubState")?) != Some("running") {
        return Err(FAIL);
    }
    let pid = variant_u32(&unit("org.freedesktop.systemd1.Service", "MainPID")?).ok_or(FAIL)?;
    verify_unprivileged(
        pid,
        (PROBE_EXEC, PROBE_EXEC_SHA),
        manager,
        Some(PROBE_CMDLINE),
        PROBE_CGROUP_LINE,
        false,
        FAIL,
    )
}

/// Run every user-service check in fixed order; the first failure is the code.
pub fn verify_all() -> Check {
    let deadline = Instant::now() + USER_TIME;
    verify_layers(BACKING)?;
    verify_account()?;
    let manager = wait_manager(deadline)?;
    verify_unprivileged(
        manager,
        (SYSTEMD, SYSTEMD_SHA),
        1,
        Some(MANAGER_CMDLINE),
        MANAGER_CGROUP_LINE,
        true,
        "usr_manager",
    )?;
    verify_pam_session(manager, deadline)?;
    verify_delegation()?;
    verify_user_bus(manager, deadline)?;
    verify_probe(manager, deadline)
}
