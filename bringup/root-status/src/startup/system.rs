// SPDX-License-Identifier: MIT
use super::{logs, node, run, steamvr};
use serde_json::Value;
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn journal(lines: &str, fields: &str, filters: &[&str]) -> Option<Vec<u8>> {
    let mut args = vec![
        "/usr/bin/journalctl",
        "-b",
        "-q",
        "--no-pager",
        "-o",
        "json",
        lines,
        fields,
    ];
    args.extend(filters);
    run(&args, 512 * 1024)
}

fn stamp(row: &Value) -> Option<u64> {
    Some(row["__MONOTONIC_TIMESTAMP"].as_str()?.parse::<u64>().ok()? / 1000)
}

pub(super) fn cores(data: &[u8]) -> Option<String> {
    let mut classes: [Vec<String>; 5] = Default::default();
    for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_slice(line).ok()?;
        if row["COREDUMP_UID"] != "1000" {
            continue;
        }
        let Some(name) = row["COREDUMP_EXE"]
            .as_str()
            .and_then(|v| v.rsplit_once('/'))
            .map(|v| v.1)
            .filter(|v| {
                matches!(
                    *v,
                    "vrstartup"
                        | "vrserver"
                        | "vrcompositor"
                        | "steam"
                        | "steamclient"
                        | "steamwebhelper"
                )
            })
            .or_else(|| row["COREDUMP_COMM"].as_str())
        else {
            continue;
        };
        let index = match (row["COREDUMP_USER_UNIT"].as_str(), name) {
            (Some("steamvr.service"), "vrstartup") => 0,
            (Some("steamvr.service"), "vrserver") => 1,
            (Some("steamvr.service"), "vrcompositor") => 2,
            (Some("steam.service"), "steam" | "steamclient") => 3,
            (Some("steam.service"), "steamwebhelper") => 4,
            _ => continue,
        };
        let num = |key: &str| row[key].as_str()?.parse::<u32>().ok();
        if let (Some(pid @ 1..=4194304), Some(sig @ 1..=64), Some(t)) =
            (num("COREDUMP_PID"), num("COREDUMP_SIGNAL"), stamp(&row))
        {
            classes[index].push(format!("{pid}-{sig}-{t}"));
        }
    }
    Some(
        classes
            .map(|v| match v.as_slice() {
                [] => "?".into(),
                [one] => one.clone(),
                items => format!("{}/{}", items[0], items.last().unwrap()),
            })
            .join(" "),
    )
}

fn crashes() -> Option<String> {
    // No MESSAGE or core payload. Keep crash retrieval independent of service noise.
    cores(&journal(
        "--lines=256",
        "--output-fields=COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_EXE,COREDUMP_COMM,COREDUMP_PID,COREDUMP_SIGNAL",
        &[
            "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
            "COREDUMP_UID=1000",
            "COREDUMP_USER_UNIT=steamvr.service",
            "COREDUMP_USER_UNIT=steam.service",
        ],
    )?)
}

pub(super) fn events(data: &[u8], last: bool) -> Option<String> {
    let mut list = Vec::new();
    for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_slice(line).ok()?;
        let Some(s) = steamvr::message(&row["MESSAGE"]) else {
            continue;
        };
        let (source, id) = match (
            row["_SYSTEMD_USER_UNIT"].as_str(),
            row["_TRANSPORT"].as_str(),
            row["SYSLOG_IDENTIFIER"].as_str(),
        ) {
            (Some("steam.service"), Some("stdout"), _) => ("steam", 0),
            (Some("steamvr.service"), Some("stdout"), _) => ("vrstartup", 1),
            (Some("steamvr-logs.service"), Some("journal"), Some("vrstartup")) => ("vrstartup", 2),
            (Some("steamvr-logs.service"), Some("journal"), Some("vrserver")) => ("vrserver", 3),
            (Some("steamvr-logs.service"), Some("journal"), Some("vrcompositor")) => {
                ("vrcompositor", 4)
            }
            _ => continue,
        };
        // SteamVR stdout shares its VR marker parser with forwarded vrstartup,
        // but only the two service streams invoke the Steam health check.
        let code = match (id, s.as_str()) {
            // Both services can queue repair. Only Steam runs prepare.
            (0 | 1, "Frico: Steam repair requested") => Some(5),
            (0, "Frico: unpacking Steam repair") => Some(6),
            // Reject lookalikes before the stock "Unpacking Steam" substring.
            (0, text) if text.starts_with("Frico: Unpacking Steam") => None,
            (0 | 1, _) => logs::steam_health(&s).or_else(|| logs::marker(source, &s)),
            _ => logs::marker(source, &s),
        };
        if let (Some(code), Some(t)) = (code, stamp(&row)) {
            if list.last().is_some_and(|&(i, c, _)| i == id && c == code) {
                if last {
                    list.pop();
                } else {
                    continue;
                }
            }
            list.push((id, code, t));
        }
    }
    if list.is_empty() {
        return Some("0".into());
    }
    if last {
        list.drain(..list.len().saturating_sub(3));
    }
    Some(
        list.iter()
            .take(3)
            .map(|(id, code, t)| format!("{id}-{code}-{t}"))
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn service(last: bool) -> Option<String> {
    events(
        &journal(
            if last { "--lines=192" } else { "--lines=+192" },
            "--output-fields=_SYSTEMD_USER_UNIT,_TRANSPORT,SYSLOG_IDENTIFIER,MESSAGE",
            &[
                "_UID=1000",
                "_SYSTEMD_USER_UNIT=steam.service",
                "_SYSTEMD_USER_UNIT=steamvr.service",
                "_SYSTEMD_USER_UNIT=steamvr-logs.service",
            ],
        )?,
        last,
    )
}

fn space(path: &CStr) -> String {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is NUL terminated and statfs initializes info on success.
    let info = unsafe {
        if libc::statfs(path.as_ptr(), info.as_mut_ptr()) != 0 {
            return "?".into();
        }
        info.assume_init()
    };
    let kind = match info.f_type as u32 {
        0x01021994 => 1,
        0x9123683e => 2,
        0x794c7630 => 3,
        0xef53 => 4,
        _ => 0,
    };
    let kib = info.f_bavail.saturating_mul(info.f_bsize as u64) / 1024;
    let free = if info.f_files == 0 {
        "?".into()
    } else {
        info.f_ffree.to_string()
    };
    format!("{kind}/{kib}/{free}")
}

fn read(path: &Path, limit: u64) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= limit).then_some(text)
}

fn holds(dir: &Path, prefix: &str) -> Option<bool> {
    let dev = node(prefix)?.metadata().ok()?.rdev();
    for (i, entry) in fs::read_dir(dir).ok()?.enumerate() {
        if i >= 512 {
            return None;
        }
        if entry.ok()?.path().metadata().is_ok_and(|m| m.rdev() == dev) {
            return Some(true);
        }
    }
    Some(false)
}

pub(super) fn live(root: &Path, uid: u32) -> Option<String> {
    let mut x = Vec::new();
    let mut flags = [None; 3];
    let mut gamescope_seen = false;
    for (i, entry) in fs::read_dir(root).ok()?.enumerate() {
        if i >= 4096 {
            return None;
        }
        let p = entry.ok()?.path();
        let Ok(pid) = p.file_name()?.to_str()?.parse::<u32>() else {
            continue;
        };
        if !p.metadata().is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Some(stat) = read(&p.join("stat"), 4096) else {
            continue;
        };
        let Some((comm, tail)) = stat.split_once(" (").and_then(|(_, s)| s.rsplit_once(") "))
        else {
            continue;
        };
        if tail.starts_with(['Z', 'X']) {
            continue;
        }
        // wlserver_run renames the Gamescope process leader.
        let name = match comm {
            "gamescope-wl" | "gamescope" => "gamescope",
            "vrcompositor" | "Xwayland" => comm,
            _ => continue,
        };
        let Ok(exe) = fs::read_link(p.join("exe")) else {
            continue;
        };
        if exe.file_name().and_then(|s| s.to_str()) != Some(name) {
            continue;
        }
        match name {
            "Xwayland" if x.len() < 2 => {
                let ticks = tail.split_whitespace().nth(19)?.parse::<u64>().ok()?;
                // SAFETY: sysconf takes a constant selector.
                let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
                x.push((ticks.checked_mul(1000)?.checked_div(hz)?, pid));
            }
            "gamescope" if exe == Path::new("/usr/bin/gamescope") => {
                // V1 cannot attribute the mapping to one of several leaders.
                if gamescope_seen {
                    flags[0] = None;
                    continue;
                }
                gamescope_seen = true;
                flags[0] = read(&p.join("maps"), 2 << 20)
                    .filter(|maps| !maps.is_empty())
                    .map(|maps| {
                        maps.lines()
                            .any(|l| l.ends_with(" /opt/steamvr/bin/linuxarm64/vrclient.so"))
                    });
            }
            "vrcompositor" => {
                flags[1] = holds(&p.join("fd"), "card");
                flags[2] = holds(&p.join("fd"), "renderD");
            }
            _ => {}
        }
    }
    x.sort_unstable();
    let mut out = flags
        .map(|f| match f {
            None => "?",
            Some(true) => "1",
            Some(false) => "0",
        })
        .join("");
    for (ms, pid) in x {
        out.push_str(&format!("/{pid}-{ms}"));
    }
    Some(out)
}

pub(super) fn sample() -> String {
    let now = read(Path::new("/proc/uptime"), 128)
        .and_then(|s| {
            s.split_whitespace()
                .next()?
                .replace('.', "")
                .parse::<u64>()
                .ok()
        })
        .map_or_else(|| "?".into(), |v| (v * 10).to_string());
    let live = live(Path::new("/proc"), 1000).unwrap_or_else(|| "?".into());
    let mounts = [c"/dev/shm", c"/home", c"/tmp", c"/var"]
        .map(space)
        .join(" ");
    let cores = crashes().unwrap_or_else(|| "- - - - -".into());
    let journal = [false, true]
        .map(|last| service(last).unwrap_or_else(|| "?".into()))
        .join(" ");
    format!("{now} {live} {mounts} {cores} {journal}")
}
