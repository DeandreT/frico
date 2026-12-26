// SPDX-License-Identifier: MIT
//! Offline, read-only observations of the two installed system services.
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::probe::exec::{Capture, run_command};
use compose_boot_init::{BUSCTL, Check, SYSTEMCTL, file_digest, verify_process_exe};

#[cfg(feature = "wifi-authorization")]
mod authorization;
mod isolation;

struct Daemon {
    unit: &'static str,
    name: &'static str,
    exe: &'static str,
    sha: &'static str,
    unit_sha: &'static str,
}
const NM: Daemon = Daemon {
    unit: "NetworkManager.service",
    name: "org.freedesktop.NetworkManager",
    exe: "/usr/bin/NetworkManager",
    sha: "1b7dfcee20950b6458325a5813d20450e9353bb62c268106b170c5fd0652666e",
    unit_sha: "89f5500a98a29b561df1496e9a7824a2c6ed3284ae891e9138ce453f847ba0e9",
};
const IWD: Daemon = Daemon {
    unit: "iwd.service",
    name: "net.connman.iwd",
    exe: "/usr/lib/iwd/iwd",
    sha: "3565cebfd5b316af73608c76721ee052c9214840b8bb21283c8bc9fa1818a409",
    unit_sha: "b7ae44a01bb9504ca2490d1d62dec04ebe946ea821c91feb345c86733c5631cc",
};
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const DRIVER: &str = "org.freedesktop.DBus";
const DRIVER_PATH: &str = "/org/freedesktop/DBus";
const STARTUP: &[&str] = &["get-property", NM.name, NM_PATH, NM.name, "Startup"];
const OBJECTS: &[&str] = &[
    "--json=short",
    "call",
    IWD.name,
    "/",
    "org.freedesktop.DBus.ObjectManager",
    "GetManagedObjects",
];

fn installed(path: &str, sha: &str) -> Check {
    if !fs::symlink_metadata(format!("/run/frico-native-state/upper{path}"))
        .is_err_and(|e| e.kind() == ErrorKind::NotFound)
    {
        return Err("wifi_upper");
    }
    for root in ["/run/frico-native-lower", ""] {
        if file_digest(format!("{root}{path}"), 8 << 20)
            .ok()
            .as_deref()
            != Some(sha)
        {
            return Err("wifi_identity");
        }
    }
    Ok(())
}

fn installed_inputs() -> Check {
    for d in [&NM, &IWD] {
        installed(d.exe, d.sha)?;
        installed(&format!("/usr/lib/systemd/system/{}", d.unit), d.unit_sha)?;
    }
    for (path, sha) in [
        (
            "/usr/share/dbus-1/system.conf",
            "44c95f47ca606ab134bb8c7cfa1a0804960a608879d337b4a1b4356900f37302",
        ),
        (
            "/usr/share/dbus-1/system.d/iwd-dbus.conf",
            "6dd09fbd38a5eb8f459f93b4be3a20264ae8238eb8798245854ed3f2b8a313b9",
        ),
        (
            "/usr/share/dbus-1/system.d/org.freedesktop.NetworkManager.conf",
            "b1585b5ef00dcdb47c6fb45994c47f656ca5d78ca00d79fbe2e1a745be42bb32",
        ),
        (
            "/etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf",
            "28b6536037a39846e17761a0035339448ed77246b4ec9b0621f76662d94c9050",
        ),
        (
            "/etc/iwd/main.conf",
            "7fbbc7e4ceca60160db6e03851e1f8984b456d6c8d3d3d1d073d428d15d9bc95",
        ),
        (
            "/usr/lib/NetworkManager/1.52.1-1.1/libnm-device-plugin-wifi.so",
            "034f8bf1fc02e6a42aab409cf220b73a4abe164a405477914b40a6b1813cf39b",
        ),
    ] {
        installed(path, sha)?;
    }
    Ok(())
}

fn capture(bin: &str, args: &[&str], user: bool) -> Check<Capture> {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if user {
        cmd.uid(1000).gid(1000);
    }
    if bin == BUSCTL {
        cmd.args(["--system", "--timeout=4s", "--auto-start=no"]);
    }
    cmd.args(args);
    run_command(
        cmd,
        Instant::now() + Duration::from_secs(if bin == SYSTEMCTL { 15 } else { 6 }),
        32768,
    )
    .map_err(|_| "wifi_command")
}

fn read(bin: &str, args: &[&str], fail: &'static str) -> Check<String> {
    let reply = capture(bin, args, false)?;
    if reply.code != 0 {
        return Err(fail);
    }
    String::from_utf8(reply.stdout).map_err(|_| fail)
}

#[derive(PartialEq)]
struct Owner {
    pid: u32,
    unique: String,
}

fn owner(d: &Daemon, out: &mut impl Write) -> Check<Owner> {
    writeln!(out, "wifi diagnostic checking {}", d.unit).map_err(|_| "wifi_output")?;
    let show = read(
        SYSTEMCTL,
        &[
            "show",
            "--property=FragmentPath,DropInPaths,LoadState,ActiveState,SubState,MainPID,NRestarts,Result",
            d.unit,
        ],
        "wifi_show",
    )?;
    let field = |name: &str| show.lines().find_map(|s| s.strip_prefix(name));
    let fragment = format!("/usr/lib/systemd/system/{}", d.unit);
    if field("FragmentPath=") != Some(fragment.as_str())
        || field("DropInPaths=").is_some_and(|s| !s.is_empty())
        || field("LoadState=") != Some("loaded")
        || field("ActiveState=") != Some("active")
        || field("SubState=") != Some("running")
        || field("NRestarts=") != Some("0")
        || field("Result=") != Some("success")
    {
        return Err("wifi_unit");
    }
    let pid = field("MainPID=")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n > 1)
        .ok_or("wifi_pid")?;
    verify_process_exe(pid, d.exe, d.sha, "wifi_exe")?;
    let driver = |method, arg| {
        read(
            BUSCTL,
            &["call", DRIVER, DRIVER_PATH, DRIVER, method, "s", arg],
            "wifi_driver",
        )
    };
    let reply = driver("GetNameOwner", d.name)?;
    let unique = reply
        .strip_prefix("s \"")
        .and_then(|s| s.strip_suffix("\"\n"))
        .ok_or("wifi_unique")?;
    if !unique.starts_with(":1.") || unique[3..].parse::<u32>().is_err() {
        return Err("wifi_unique");
    }
    let bus_pid = driver("GetConnectionUnixProcessID", unique)?;
    let observed = bus_pid
        .strip_prefix("u ")
        .and_then(|v| v.strip_suffix('\n'))
        .and_then(|v| v.parse::<u32>().ok());
    writeln!(
        out,
        "wifi diagnostic {} main={pid} owner={unique} bus_pid={observed:?}",
        d.unit
    )
    .map_err(|_| "wifi_output")?;
    if bus_pid != format!("u {pid}\n") {
        return Err("wifi_owner");
    }
    Ok(Owner {
        pid,
        unique: unique.into(),
    })
}

fn backend() -> Check {
    let config = read(NM.exe, &["--print-config"], "wifi_print_config")?;
    let mut device = false;
    let mut found = false;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            device = line == "[device]";
        }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "wifi.backend"
        {
            if !device || found || value.trim() != "iwd" {
                return Err("wifi_backend");
            }
            found = true;
        }
    }
    found.then_some(()).ok_or("wifi_backend")
}

fn devices(teql: bool, out: &mut impl Write) -> Check {
    const FAIL: &str = "wifi_devices";
    let list = read(
        BUSCTL,
        &["call", NM.name, NM_PATH, NM.name, "GetDevices"],
        FAIL,
    )?;
    isolation::nm_devices(&list, teql, out, |path, name| {
        read(
            BUSCTL,
            &[
                "get-property",
                NM.name,
                path,
                "org.freedesktop.NetworkManager.Device",
                name,
            ],
            FAIL,
        )
    })
}

fn iwd_reply(raw: &[u8]) -> Check {
    const FAIL: &str = "wifi_objects";
    let reply: serde_json::Value = serde_json::from_slice(raw).map_err(|_| FAIL)?;
    if reply["type"] != "a{oa{sa{sv}}}" {
        return Err(FAIL);
    }
    let objects = reply["data"][0].as_object().ok_or(FAIL)?;
    for interfaces in objects.values() {
        let interfaces = interfaces.as_object().ok_or(FAIL)?;
        if interfaces.contains_key("net.connman.iwd.Adapter")
            || interfaces.contains_key("net.connman.iwd.Device")
        {
            return Err("wifi_adapter");
        }
    }
    Ok(())
}

fn access(args: &[&str], iwd: bool, out: &mut impl Write) -> Check<&'static str> {
    let result = capture(BUSCTL, args, true)?;
    let target = if iwd { "iwd.objects" } else { "NM.Startup" };
    writeln!(
        out,
        "wifi diagnostic uid=1000 read={target} rc={}",
        result.code
    )
    .map_err(|_| "wifi_output")?;
    if result.code == 0 {
        if iwd {
            iwd_reply(&result.stdout)?;
        } else if result.stdout != b"b false\n" {
            return Err("wifi_user_startup");
        }
        return Ok("allowed");
    }
    let error = String::from_utf8_lossy(&result.stderr).to_ascii_lowercase();
    if result.stdout.is_empty()
        && [
            "access denied",
            "permission denied",
            "accessdenied",
            "rejected send message",
            "access is denied",
        ]
        .iter()
        .any(|s| error.contains(s))
    {
        writeln!(out, "wifi diagnostic uid=1000 read={target} access_denied")
            .map_err(|_| "wifi_output")?;
        return Ok("denied");
    }
    Err("wifi_user_query")
}

fn probe(out: &mut impl Write) -> Check {
    let teql = isolation::check(Path::new("/sys"), "before", out)?;
    if !teql {
        return Err("wifi_expected_teql");
    }
    installed_inputs()?;
    backend()?;
    writeln!(out, "wifi diagnostic before: effective wifi.backend=iwd")
        .map_err(|_| "wifi_output")?;
    let result = observe(teql, out);
    let after = isolation::check(Path::new("/sys"), "after", out)?;
    if after != teql {
        return Err("wifi_inventory_changed");
    }
    installed_inputs()?;
    let (nm, iwd, nm_read, iwd_read, end_nm, end_iwd) = result?;
    writeln!(
        out,
        "FRICO_NATIVE_WIFI_WITNESS={} {} {} {} {} {} {} {} {nm_read} {iwd_read}",
        nm.pid,
        nm.unique,
        iwd.pid,
        iwd.unique,
        end_nm.pid,
        end_nm.unique,
        end_iwd.pid,
        end_iwd.unique
    )
    .map_err(|_| "wifi_output")
}

fn observe(
    teql: bool,
    out: &mut impl Write,
) -> Check<(Owner, Owner, &'static str, &'static str, Owner, Owner)> {
    read(
        SYSTEMCTL,
        &["--no-ask-password", "start", IWD.unit, NM.unit],
        "wifi_start",
    )?;
    let nm = owner(&NM, out)?;
    let iwd = owner(&IWD, out)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match read(BUSCTL, STARTUP, "wifi_startup_query")?.as_str() {
            "b false\n" => break,
            "b true\n" if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(400))
            }
            _ => return Err("wifi_startup"),
        }
    }
    writeln!(out, "wifi diagnostic NM: Startup=false").map_err(|_| "wifi_output")?;
    devices(teql, out)?;
    iwd_reply(read(BUSCTL, OBJECTS, "wifi_iwd_query")?.as_bytes())?;
    writeln!(out, "wifi diagnostic iwd: adapters=0 devices=0").map_err(|_| "wifi_output")?;
    let nm_read = access(STARTUP, false, out)?;
    let iwd_read = access(OBJECTS, true, out)?;
    #[cfg(feature = "wifi-authorization")]
    authorization::verify(&nm, out)?;
    backend()?;
    writeln!(out, "wifi diagnostic after: effective wifi.backend=iwd")
        .map_err(|_| "wifi_output")?;
    let end_nm = owner(&NM, out)?;
    let end_iwd = owner(&IWD, out)?;
    if nm != end_nm || iwd != end_iwd || nm.pid == iwd.pid || nm.unique == iwd.unique {
        return Err("wifi_changed");
    }
    Ok((nm, iwd, nm_read, iwd_read, end_nm, end_iwd))
}

pub fn verify(out: &mut impl Write) -> Check {
    let result = probe(out);
    if result.is_err() {
        for d in [&NM, &IWD] {
            for (bin, args) in [
                (
                    SYSTEMCTL,
                    &[
                        "show",
                        "--property=ActiveState,SubState,Result,MainPID,ExecMainStatus,NRestarts,FragmentPath,DropInPaths",
                        d.unit,
                    ][..],
                ),
                (
                    "/usr/bin/journalctl",
                    &["--no-pager", "-b", "-o", "cat", "-n", "12", "-u", d.unit][..],
                ),
            ] {
                if let Ok(reply) = capture(bin, args, false) {
                    for line in String::from_utf8_lossy(&reply.stdout).lines().take(12) {
                        if bin != SYSTEMCTL {
                            // Journal messages may contain identifiers. Emit categories only.
                            let lower = line.to_ascii_lowercase();
                            if let Some(category) = [
                                "failed to initialize d-bus",
                                "failed to obtain nl80211",
                                "missing in the kernel",
                                "no hmac",
                                "no cmac",
                                "permission denied",
                                "access denied",
                                "not supported",
                                "no such file",
                                "timed out",
                                "failed",
                                "error",
                            ]
                            .into_iter()
                            .find(|s| lower.contains(s))
                            {
                                let _ = writeln!(out, "wifi diagnostic {}: {category}", d.unit);
                            }
                            continue;
                        }
                        let safe: String = line
                            .chars()
                            .take(160)
                            .filter(|c| c.is_ascii_graphic() || *c == ' ')
                            .map(|c| if c == '=' { ':' } else { c })
                            .collect();
                        let _ = writeln!(out, "wifi diagnostic {}: {safe}", d.unit);
                    }
                }
            }
        }
    }
    result
}
