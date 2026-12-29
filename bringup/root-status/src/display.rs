// SPDX-License-Identifier: MIT
//! Read-only Phoenix observations. Never return journal, proc or sysfs text.
use crate::{probes, steamvr};
use serde_json::Value;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::SystemTime;

#[cfg(test)]
mod tests;

const UNITS: [&str; 3] = [
    "gamescope-session.service",
    "steamvr.service",
    "steam.service",
];

pub(super) fn read(path: &Path, limit: u64) -> Option<String> {
    let mut s = String::new();
    File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() as u64 <= limit).then_some(s)
}

fn number(n: Option<u64>) -> String {
    n.map_or_else(|| "?".into(), |v| v.to_string())
}

fn bit(v: Option<bool>) -> char {
    match v {
        Some(true) => '1',
        Some(false) => '0',
        None => '?',
    }
}

fn details(data: &str) -> String {
    UNITS
        .map(|unit| {
            let block = probes::unit_block(data, unit).unwrap_or("");
            [
                "MainPID=",
                "NRestarts=",
                "ExecMainCode=",
                "ExecMainStartTimestampMonotonic=",
                "ExecMainExitTimestampMonotonic=",
            ]
            .map(|key| {
                number(
                    block
                        .lines()
                        .find_map(|l| l.strip_prefix(key))
                        .and_then(|v| v.parse().ok()),
                )
            })
            .join("/")
        })
        .join(" ")
}

fn connector(drm: &Path) -> Option<String> {
    let path = dsi_path(drm, false)?;
    let flag = |file: &str, yes: &str, no: &str| match read(&path.join(file), 64)
        .as_deref()
        .map(str::trim)
    {
        Some(s) if s == yes => '1',
        Some(s) if s == no => '0',
        _ => '?',
    };
    let native = read(&path.join("modes"), 8192).map(|m| m.lines().any(|s| s == "4320x2160"));
    Some(format!(
        "{}{}{}",
        flag("status", "connected", "disconnected"),
        flag("enabled", "enabled", "disabled"),
        bit(native)
    ))
}

pub(super) fn dsi_path(drm: &Path, strict: bool) -> Option<std::path::PathBuf> {
    let mut selected = None;
    let mut entries = fs::read_dir(drm).ok()?;
    for entry in entries.by_ref().take(128) {
        let path = entry.ok()?.path();
        let Some((card, index)) = path.file_name()?.to_str()?.split_once("-DSI-") else {
            continue;
        };
        if !card
            .strip_prefix("card")
            .is_some_and(|n| n.parse::<u32>().is_ok())
            || index.parse::<u32>().is_err()
        {
            continue;
        }
        match fs::read_link(drm.join(card).join("device/driver")) {
            Ok(p) if p.ends_with("msm_dpu") => (),
            Err(_) if strict => return None,
            _ => continue,
        }
        if selected.is_some() {
            return None;
        }
        selected = Some(path);
    }
    if strict && entries.next().is_some() {
        return None;
    }
    selected
}

fn writable() -> Option<bool> {
    // Check with the account's supplementary groups. Never open bl_power for writing.
    let path = "/sys/class/backlight/pico4-panel/bl_power";
    fs::metadata(path).ok()?;
    let status = Command::new("/usr/bin/timeout")
        .env_clear()
        .args([
            "-k",
            "1",
            "2",
            "/usr/bin/setpriv",
            "--reuid=steamos",
            "--regid=steamos",
            "--init-groups",
            "/usr/bin/test",
            "-w",
            path,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

fn boot_seconds() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable and read only after a successful call.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    ts.tv_sec.try_into().ok()
}

fn worn_age(modified: SystemTime, now: SystemTime, uptime: Option<u64>) -> Option<u64> {
    // This marker lives in volatile /run. A wall-clock step can make its
    // apparent age exceed the entire boot, even including suspend.
    let age = now.duration_since(modified).ok()?.as_secs();
    (age <= uptime?).then_some(age)
}

fn worn(path: &Path, uid: u32) -> Option<(char, String)> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 {
        return None;
    }
    let mut data = Vec::new();
    file.take(3).read_to_end(&mut data).ok()?;
    let value = match data.as_slice() {
        b"0" | b"0\n" => '0',
        b"1" | b"1\n" => '1',
        _ => return None,
    };
    let age = meta
        .modified()
        .ok()
        .and_then(|modified| worn_age(modified, SystemTime::now(), boot_seconds()));
    Some((value, number(age)))
}

fn processes(root: &Path, uid: u32) -> Option<String> {
    let mut server = false;
    let mut compositor = false;
    let mut mapped = None;
    for (index, entry) in fs::read_dir(root).ok()?.enumerate() {
        if index >= 4096 {
            return None;
        }
        let path = entry.ok()?.path();
        if path.file_name()?.to_str()?.parse::<u32>().is_err()
            || !path.metadata().is_ok_and(|m| m.uid() == uid)
        {
            continue;
        }
        let Some(name) = read(&path.join("comm"), 64) else {
            continue;
        };
        if !matches!(name.as_str(), "vrserver\n" | "vrcompositor\n") {
            continue;
        }
        let Some(stat) = read(&path.join("stat"), 4096) else {
            continue;
        };
        if !stat
            .rsplit_once(") ")
            .is_some_and(|(_, s)| !s.starts_with(['Z', 'X']))
        {
            continue;
        }
        if name == "vrcompositor\n" {
            compositor = true;
        } else if !server {
            server = true;
            mapped = read(&path.join("maps"), 2 << 20)
                .map(|maps| maps.lines().any(|l| l.ends_with("/driver_monado.so")));
        } else {
            mapped = None;
        }
    }
    Some(format!(
        "{}{}{}",
        bit(Some(server)),
        bit(Some(compositor)),
        bit(mapped)
    ))
}

fn memory(mem: &str, vm: &str) -> String {
    let value = |text: &str, key: &str| {
        number(
            text.lines()
                .find_map(|l| l.strip_prefix(key))
                .and_then(|s| s.split_whitespace().next()?.parse().ok()),
        )
    };
    format!(
        "{} {}",
        ["MemAvailable:", "SwapTotal:", "SwapFree:"]
            .map(|key| value(mem, key))
            .join(" "),
        value(vm, "oom_kill ")
    )
}

fn snapshot_at(
    class: &Path,
    proc: &Path,
    runtime: &Path,
    uid: u32,
    access: Option<bool>,
) -> String {
    let backlight = class.join("backlight/pico4-panel");
    let power = number(
        read(&backlight.join("bl_power"), 64)
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|v| *v <= 4)
            .map(u64::from),
    );
    let station = match fs::symlink_metadata(runtime.join("pico4-station")) {
        Ok(m) => Some(m.file_type().is_socket() && m.uid() == uid && m.mode() & 0o7777 == 0o600),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        _ => None,
    };
    let (wear, age) = worn(&runtime.join("pico4-worn"), uid).unwrap_or(('?', "?".into()));
    let mem = memory(
        &read(&proc.join("meminfo"), 65536).unwrap_or_default(),
        &read(&proc.join("vmstat"), 131072).unwrap_or_default(),
    );
    format!(
        "{}{}{}{}{} {power} {age} {mem}",
        connector(&class.join("drm")).as_deref().unwrap_or("???"),
        bit(access),
        wear,
        processes(proc, uid).as_deref().unwrap_or("???"),
        bit(station)
    )
}

// Source-scoped markers only. Never copy a suffix, assertion expression or path.
fn history(data: &[u8]) -> Option<String> {
    let mut flags = ['?'; 38];
    let mut fatal = None;
    let mut vk_result = None;
    let mut fatal_time = None;
    let mut last_abort = None;
    let mut x11_abort = None;
    let mut xwayland_exit = None;
    let mut seen = false;
    for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_slice(line).ok()?;
        let Some(text) = steamvr::message(&row["MESSAGE"]) else {
            continue;
        };
        let s = text
            .replace("\x1b[0;37m", "")
            .replace("\x1b[0;31m", "")
            .replace("\x1b[0m", "");
        let transport = row["_TRANSPORT"].as_str();
        let unit = row["_SYSTEMD_USER_UNIT"].as_str();
        let ident = row["SYSLOG_IDENTIFIER"].as_str();
        let time = || row["__MONOTONIC_TIMESTAMP"].as_str()?.parse::<u64>().ok();
        if transport == Some("journal")
            && row["_COMM"] == "systemd"
            && row["USER_UNIT"] == UNITS[0]
            && s.starts_with("gamescope-session.service: ")
        {
            seen = true;
            if s.contains("Main process exited, code=dumped, status=6/ABRT") {
                flags[0] = '1';
                last_abort = time();
            }
            if s.contains("status=11/SEGV") {
                flags[1] = '1';
            }
            if s.contains("Failed with result 'oom-kill'") {
                flags[2] = '1';
            }
            if s.contains("Start request repeated too quickly") {
                flags[3] = '1';
            }
            continue;
        }
        if (unit == Some("steamvr-logs.service")
            && transport == Some("journal")
            && ident == Some("vrserver"))
            || (unit == Some("steamvr.service") && transport == Some("stdout"))
        {
            if s.contains("Failed to start the controller stream") {
                flags[21] = '1';
            }
            continue;
        }
        if unit == Some("steamvr-logs.service")
            && transport == Some("journal")
            && ident == Some("vrcompositor")
        {
            match s.strip_prefix("- ").unwrap_or(&s) {
                "No direct mode display!" => flags[18] = '1',
                "CHmdWindowVulkanWSI: Failed to create direct mode surface" => flags[19] = '1',
                _ => {}
            }
            continue;
        }
        if unit != Some(UNITS[0]) || transport != Some("stdout") {
            continue;
        }
        seen = true;
        for (index, body) in [
            (20, "X11 I/O error! This is fatal. Aborting..."),
            (22, "SteamVR runtime version mismatch!"),
            (23, "Failed to create dummy black texture."),
            (24, "Failed to commit headless output"),
            (
                25,
                "vk.QueueSubmit( cmdBuffer->queue(), 1, &submitInfo, VK_NULL_HANDLE ) failed!",
            ),
            (
                26,
                "vk.GetSemaphoreCounterValue(device(), m_scratchTimelineSemaphore, &currentSeqNo) failed!",
            ),
            (
                27,
                "vk.WaitSemaphores( device(), &waitInfo, ~0ull ) failed!",
            ),
            (
                28,
                "m_device->vk.ResetCommandBuffer(m_cmdBuffer, 0) failed!",
            ),
            (
                29,
                "m_device->vk.BeginCommandBuffer(m_cmdBuffer, &commandBufferBeginInfo) failed!",
            ),
            (30, "m_device->vk.EndCommandBuffer(m_cmdBuffer) failed!"),
        ] {
            let Some((_, suffix)) = s.split_once(body) else {
                continue;
            };
            let result = suffix
                .strip_prefix(" (VkResult: ")
                .and_then(|v| v.split_once(')'))
                .and_then(|(n, _)| n.parse::<i32>().ok());
            if index >= 25 && result.is_none() {
                continue;
            }
            flags[index] = '1';
            fatal = Some(index as u64);
            fatal_time = time();
            vk_result = if index >= 25 { result } else { None };
            if index == 20 {
                x11_abort = time();
            }
            break;
        }
        for (flag, body) in flags[31..].iter_mut().zip([
            "X11 I/O error while shutting down, exiting.",
            "WaitFrameSync failed!",
            "vulkan_composite failed",
            "vkAllocateMemory failed",
            "vkCreateImage failed",
            "vkCreateImageView failed",
            "Xwayland startup failed, not setting up xwm",
        ]) {
            if s.contains(body) {
                *flag = '1';
            }
        }
        if s.contains("Xwayland server crashed") || s.contains("Xwayland exited") {
            xwayland_exit = time();
        }
        let checks = [
            s.contains("Assertion ") && s.contains(" failed"),
            s.contains("terminate called after throwing")
                || s.contains("terminate called without an active exception"),
            s.contains("Unable to init VR runtime:"),
            s == "Failed to create backend.",
            s.contains("Missing required extension"),
            s.contains("VK_ERROR_DEVICE_LOST"),
            s.contains("VK_ERROR_OUT_OF_DEVICE_MEMORY")
                || s.contains("VK_ERROR_OUT_OF_HOST_MEMORY"),
            s.contains("VK_ERROR_INITIALIZATION_FAILED"),
            s.contains("VK_ERROR_INCOMPATIBLE_DRIVER"),
            s.contains("Failed to initialize Vulkan") || s.contains("Failed to initialize vulkan"),
            s.contains("ZINK: failed to choose pdev"),
            s.contains("Failed to start Xwayland") || s.contains("Xwayland server crashed"),
            s.contains("Failed to create Wayland display"),
            s.contains("std::bad_alloc") || s.contains("Cannot allocate memory"),
        ];
        for (flag, matched) in flags[4..].iter_mut().zip(checks) {
            if matched {
                *flag = '1';
            }
        }
    }
    Some(format!(
        "{} {} {} {} {} {} {} {}",
        if seen { "boot-tail" } else { "empty" },
        flags.iter().collect::<String>(),
        number(last_abort),
        number(x11_abort),
        number(xwayland_exit),
        number(fatal),
        number(fatal_time),
        vk_result.map_or_else(|| "?".into(), |n| n.to_string())
    ))
}

fn journal() -> Option<String> {
    history(&steamvr::journal(
        "--output-fields=_SYSTEMD_USER_UNIT,_COMM,USER_UNIT,_TRANSPORT,SYSLOG_IDENTIFIER,MESSAGE",
        &[
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=gamescope-session.service",
            "+",
            "_UID=1000",
            "_COMM=systemd",
            "USER_UNIT=gamescope-session.service",
            "+",
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr-logs.service",
            "SYSLOG_IDENTIFIER=vrcompositor",
            "SYSLOG_IDENTIFIER=vrserver",
            "+",
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr.service",
        ],
    )?)
}

fn crashes(data: &[u8]) -> Option<String> {
    let mut reports = ["?/?/?".to_string(), "?/?/?".to_string()];
    for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_slice(line).ok()?;
        if row["COREDUMP_USER_UNIT"] != UNITS[0] || row["COREDUMP_UID"] != "1000" {
            continue;
        }
        let index = match row["COREDUMP_EXE"].as_str() {
            Some("/usr/bin/gamescope") => 0,
            Some("/usr/bin/Xwayland") => 1,
            _ => continue,
        };
        let field = |key: &str| row[key].as_str()?.parse::<u64>().ok();
        let (Some(pid @ 1..=4194304), Some(sig @ 1..=64), Some(time)) = (
            field("COREDUMP_PID"),
            field("COREDUMP_SIGNAL"),
            field("__MONOTONIC_TIMESTAMP"),
        ) else {
            continue;
        };
        reports[index] = format!("{pid}/{sig}/{time}");
    }
    Some(reports.join(" "))
}

fn crash_metadata() -> Option<String> {
    // No MESSAGE, COREDUMP, stack, command line or environment fields.
    crashes(&steamvr::journal(
        "--output-fields=COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_EXE,COREDUMP_PID,COREDUMP_SIGNAL",
        &[
            "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
            "COREDUMP_UID=1000",
            "COREDUMP_USER_UNIT=gamescope-session.service",
            "COREDUMP_EXE=/usr/bin/gamescope",
            "COREDUMP_EXE=/usr/bin/Xwayland",
        ],
    )?)
}

pub(super) fn snapshot() -> String {
    let runtime = Path::new("/run/user/1000");
    let sample = snapshot_at(
        Path::new("/sys/class"),
        Path::new("/proc"),
        runtime,
        1000,
        writable(),
    );
    let user = if fs::symlink_metadata(runtime.join("systemd/private"))
        .is_ok_and(|m| m.uid() == 1000 && m.file_type().is_socket())
    {
        probes::query_units(&UNITS, true, true)
    } else {
        String::new()
    };
    let panel = ["frico-pico4-panel.service"];
    let system = probes::unit_data(&panel, false);
    let evidence =
        journal().unwrap_or_else(|| format!("unavailable {} ? ? ? ? ? ?", "?".repeat(38)));
    let crashes = crash_metadata().unwrap_or_else(|| "?/?/? ?/?/?".into());
    format!(
        "{} {} {sample} {} {evidence} {crashes}",
        probes::summarize(&user, &UNITS),
        probes::summarize(&system, &panel),
        details(&user)
    )
}
