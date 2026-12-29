// SPDX-License-Identifier: MIT
//! Observe existing logins. Never open PAM, run a login helper or start a unit.
use crate::probes::{summarize, unit_data};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::{Command, Stdio};

fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.strip_prefix(name))
}

fn logind(args: &[&str]) -> Option<String> {
    let output = Command::new("/usr/bin/timeout")
        .args(["-k", "1", "2", "/usr/bin/loginctl", "--no-pager", "--all"])
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
}

fn sessions(seat: &str, query: impl FnOnce(&[&str]) -> Option<String>) -> Option<String> {
    let ids: Vec<_> = field(seat, "Sessions=")?.split_whitespace().collect();
    if ids.is_empty() {
        return Some("000".into());
    }
    if ids.len() > 32
        || !ids
            .iter()
            .all(|id| id.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return None;
    }
    let data = query(&ids)?;
    let mut login = false;
    let mut graphical = false;
    let mut active = false;
    for id in ids {
        let row = data.split("\n\n").find(|s| field(s, "Id=") == Some(id))?;
        if field(row, "Seat=")? != "seat0"
            || field(row, "Remote=")? != "no"
            || field(row, "User=")? != "1000"
            || field(row, "Name=")? != "steamos"
            || !matches!(field(row, "Class=")?, "user" | "user-early")
            || !matches!(field(row, "Service=")?, "sddm" | "sddm-autologin")
            || field(row, "State=")? == "closing"
        {
            continue;
        }
        login = true;
        if matches!(field(row, "Type=")?, "wayland" | "x11") {
            graphical = true;
            active |= field(row, "Active=")? == "yes";
        }
    }
    Some(format!(
        "{}{}{}",
        login as u8, graphical as u8, active as u8
    ))
}

fn seat_flags() -> String {
    let Some(seat) = logind(&["show-seat", "seat0", "-p", "CanGraphical", "-p", "Sessions"]) else {
        return "????".into();
    };
    let capable = match field(&seat, "CanGraphical=") {
        Some("yes") => '1',
        Some("no") => '0',
        _ => '?',
    };
    let flags = sessions(&seat, |ids| {
        let mut args = vec![
            "show-session",
            "-p",
            "Id",
            "-p",
            "User",
            "-p",
            "Name",
            "-p",
            "Seat",
            "-p",
            "Class",
            "-p",
            "Type",
            "-p",
            "Remote",
            "-p",
            "Service",
            "-p",
            "Active",
            "-p",
            "State",
        ];
        args.extend_from_slice(ids);
        logind(&args)
    })
    .unwrap_or_else(|| "???".into());
    format!("{capable}{flags}")
}

pub(super) fn installed_main(
    proc: &std::path::Path,
    installed: &std::path::Path,
    uid: u32,
) -> Option<bool> {
    let exe = fs::metadata(proc.join("exe")).ok()?;
    let installed = fs::metadata(installed).ok()?;
    Some(
        fs::metadata(proc).ok()?.uid() == uid
            && (exe.dev(), exe.ino()) == (installed.dev(), installed.ino()),
    )
}

pub(super) fn notify_state(text: &str) -> char {
    match (
        field(text, "Type="),
        field(text, "ActiveState="),
        field(text, "SubState="),
    ) {
        (Some("notify" | "notify-reload"), Some("active"), Some("running")) => '1',
        (Some("notify" | "notify-reload"), Some("inactive" | "activating" | "failed"), _) => '0',
        _ => '?',
    }
}

fn gamescope(text: &str) -> String {
    let notify = notify_state(text);
    let executable = field(text, "MainPID=")
        .and_then(|v| v.parse::<u32>().ok())
        .and_then(|pid| {
            if pid == 0 {
                return Some('0');
            }
            let proc = format!("/proc/{pid}");
            installed_main(proc.as_ref(), "/usr/bin/gamescope".as_ref(), 1000)
                .map(|ok| if ok { '1' } else { '0' })
        })
        .unwrap_or('?');
    format!("{notify}{executable}")
}

pub fn snapshot() -> String {
    let names = [
        "sddm.service",
        "user@1000.service",
        "systemd-logind.service",
    ];
    let system = unit_data(&names, false);
    let states = summarize(&system, &names);
    let mut records = states.split_whitespace();
    let manager = records
        .nth(1)
        .is_some_and(|s| s.starts_with("active/running/"));
    let seat = if records
        .next()
        .is_some_and(|s| s.starts_with("active/running/"))
    {
        seat_flags()
    } else {
        "????".into()
    };
    let unit = ["gamescope-session.service"];
    let user = if manager
        && fs::symlink_metadata("/run/user/1000/systemd/private")
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == 1000)
    {
        unit_data(&unit, true)
    } else {
        String::new()
    };
    format!(
        "{states} {} {seat}{}",
        summarize(&user, &unit),
        gamescope(&user)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_requires_local_sddm_user_and_graphical_type() {
        let row = "Id=2\nSeat=seat0\nRemote=no\nUser=1000\nName=steamos\nClass=user\nService=sddm-autologin\nState=active\nActive=yes\nType=wayland";
        let check = |data: &str| sessions("Sessions=2", |_| Some(data.into())).unwrap();
        assert_eq!(check(row), "111");
        assert_eq!(check(&row.replace("Active=yes", "Active=no")), "110");
        assert_eq!(check(&row.replace("wayland", "tty")), "100");
        for (from, to) in [
            ("sddm-autologin", "runuser"),
            ("Remote=no", "Remote=yes"),
            ("Class=user", "Class=greeter"),
            ("1000", "1001"),
            ("active", "closing"),
        ] {
            assert_eq!(check(&row.replace(from, to)), "000");
        }
        assert_eq!(sessions("Sessions=", |_| panic!()).as_deref(), Some("000"));
        assert_eq!(sessions("Sessions=1 2", |_| Some(row.into())), None);
        assert_eq!(sessions("Sessions=--help", |_| panic!()), None);
        assert_eq!(
            sessions("Sessions=1 2", |_| Some(format!(
                "Id=1\nSeat=seat0\nRemote=no\nUser=990\n\n{row}"
            )))
            .as_deref(),
            Some("111")
        );
    }

    #[test]
    fn readiness_requires_notify_and_running() {
        let unit = "Type=notify\nActiveState=active\nSubState=running";
        assert_eq!(gamescope(unit), "1?");
        assert_eq!(gamescope(&unit.replace("notify", "simple")), "??");
        assert_eq!(
            gamescope("Type=notify\nActiveState=activating\nSubState=start\nMainPID=0"),
            "00"
        );
        assert_eq!(gamescope(""), "??");
    }
}
