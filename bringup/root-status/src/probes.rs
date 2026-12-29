// SPDX-License-Identifier: MIT
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

const SPEAKER: &str = "alsa_output.platform-sound.PICO4__Speaker__sink";
const MIC: &str = "alsa_input.platform-sound.HiFi__Mic__source";

// Only these fixed labels may leave the OS. Missing units have no service result.
fn service(text: &str) -> String {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or("")
    };
    if field("LoadState=") == "not-found" {
        return "missing/unknown/unknown/?".into();
    }
    let active = match field("ActiveState=") {
        v @ ("active" | "inactive" | "failed" | "activating" | "deactivating" | "reloading"
        | "refreshing" | "maintenance") => v,
        _ => "unknown",
    };
    let sub = match field("SubState=") {
        v @ ("running"
        | "plugged"
        | "tentative"
        | "exited"
        | "dead"
        | "failed"
        | "condition"
        | "start-pre"
        | "start"
        | "start-post"
        | "reload"
        | "stop"
        | "stop-post"
        | "auto-restart"
        | "auto-restart-queued"
        | "stop-sigterm"
        | "stop-sigkill"
        | "final-sigterm"
        | "final-sigkill"
        | "cleaning") => v,
        _ => "unknown",
    };
    let result = match field("Result=") {
        v @ ("success" | "resources" | "protocol" | "timeout" | "exit-code" | "signal"
        | "core-dump" | "watchdog" | "start-limit-hit" | "oom-kill" | "exec-condition"
        | "assert" | "condition") => v,
        _ => "unknown",
    };
    let exit = field("ExecMainStatus=")
        .parse::<u8>()
        .ok()
        .filter(|_| matches!(field("ExecMainCode="), "1" | "2" | "3"))
        .map(|v| v.to_string())
        .unwrap_or_else(|| "?".into());
    format!("{active}/{sub}/{result}/{exit}")
}

fn endpoints(text: &str) -> String {
    let mut audio = false;
    let mut section = "";
    let mut seen = [false; 2];
    let mut found = [false; 5];
    for line in text.lines() {
        let row = line
            .trim_start_matches([' ', '│', '├', '─', '└', '╰', '\t'])
            .trim_end();
        if row == "Audio" {
            audio = true;
            continue;
        }
        if !audio {
            continue;
        }
        if matches!(row, "Video" | "Settings") {
            break;
        }
        if row.ends_with(':') {
            section = row;
            seen[0] |= row == "Sinks:";
            seen[1] |= row == "Sources:";
            continue;
        }
        let default = row.starts_with('*');
        let Some((id, rest)) = row.trim_start_matches('*').trim_start().split_once(". ") else {
            continue;
        };
        if id.parse::<u32>().is_err() {
            continue;
        }
        match (section, rest.split_whitespace().next()) {
            ("Sinks:", Some(SPEAKER)) => {
                found[0] = true;
                found[1] |= default;
            }
            ("Sources:", Some(MIC)) => {
                found[2] = true;
                found[3] |= default;
            }
            ("Sinks:", Some("auto_null")) => found[4] = true,
            _ => {}
        }
    }
    let mut bits = String::from("1");
    for (index, present) in found.into_iter().enumerate() {
        bits.push(if !seen[usize::from(matches!(index, 2 | 3))] {
            '?'
        } else if present {
            '1'
        } else {
            '0'
        });
    }
    bits
}

pub(super) fn user_command() -> Option<Command> {
    let users = fs::read_to_string("/etc/passwd").ok()?;
    let gid = users.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == "steamos" && fields.nth(1)? == "1000").then_some(())?;
        fields.next()?.parse::<u32>().ok()
    })?;
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.env_clear()
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .env("HOME", "/home/steamos")
        .env("LC_ALL", "C")
        .gid(gid)
        .uid(1000)
        .stderr(Stdio::null());
    Some(cmd)
}

fn wpctl() -> Option<String> {
    let output = user_command()?
        .args(["-k", "1", "4", "/usr/bin/wpctl", "status", "-n"])
        .output()
        .ok()?;
    if !output.status.success() {
        return Some(
            if matches!(output.status.code(), Some(126 | 127)) {
                "??????"
            } else {
                "0?????"
            }
            .into(),
        );
    }
    Some(endpoints(&String::from_utf8_lossy(&output.stdout)))
}

pub(crate) fn unit_data(names: &[&str], user: bool) -> String {
    query_units(names, user, false)
}

pub(super) fn query_units(names: &[&str], user: bool, details: bool) -> String {
    unit_output(names, user, details, false)
}

pub(super) fn unit_output(names: &[&str], user: bool, details: bool, checked: bool) -> String {
    let mut command = if user {
        user_command()
    } else {
        Some(Command::new("/usr/bin/timeout"))
    };
    let output = command.as_mut().and_then(|cmd| {
        if checked {
            cmd.arg("--foreground");
        }
        cmd.args(["-k", "1", "3", "/usr/bin/systemctl"]);
        if user {
            cmd.arg("--user");
            if details || names == ["gamescope-session.service"] {
                // The login probe must never fall back to an activatable session bus.
                cmd.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/systemd/private");
            }
        }
        cmd.arg("show");
        if checked {
            cmd.arg("--property=Names,LoadState,ActiveState,SubState,Type,MainPID,NRestarts,ExecMainStartTimestampMonotonic");
        } else if details {
            cmd.arg("--property=Names,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,MainPID,NRestarts,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic");
        } else {
            cmd.arg("--property=Names,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,Type,MainPID");
        }
        cmd
        .args(names)
        .stderr(Stdio::null())
        .output()
        .ok()
    });
    output
        .filter(|o| {
            !checked || (o.status.success() && o.stdout.len() <= 4096 && o.stdout.ends_with(b"\n"))
        })
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn units(names: &[&str], user: bool) -> String {
    summarize(&unit_data(names, user), names)
}

pub(crate) fn summarize(text: &str, names: &[&str]) -> String {
    names
        .iter()
        .map(|name| {
            unit_block(text, name)
                .map(service)
                .unwrap_or_else(|| "unknown/unknown/unknown/?".into())
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn unit_block<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.split("\n\n").find(|block| {
        block.lines().any(|line| {
            line.strip_prefix("Names=")
                .is_some_and(|list| list.split_whitespace().any(|alias| alias == name))
        })
    })
}

pub fn audio() -> String {
    let status = units(
        &[
            "frico-pico4-adsp.service",
            "frico-pico4-audiopd.service",
            "frico-pico4-audio.service",
        ],
        false,
    );
    format!("{status} {}", wpctl().unwrap_or_else(|| "??????".into()))
}

pub(crate) fn drm(class: &Path, dev: &Path) -> String {
    let Ok(entries) = fs::read_dir(class) else {
        return "??".into();
    };
    let mut render = '0';
    let mut panel = '0';
    for entry in entries {
        let Ok(entry) = entry else { return "??".into() };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let path = entry.path();
        if name.starts_with("renderD") && render != '1' {
            let Ok(node) = fs::metadata(dev.join(name.as_ref())) else {
                render = '?';
                continue;
            };
            let Ok(driver) = fs::read_link(path.join("device/driver")) else {
                render = '?';
                continue;
            };
            let Ok(number) = fs::read_to_string(path.join("dev")) else {
                render = '?';
                continue;
            };
            if node.file_type().is_char_device()
                && libc::major(node.rdev()) == 226
                && number.trim() == format!("226:{}", libc::minor(node.rdev()))
                && driver.ends_with("msm_dpu")
            {
                render = '1';
            }
        } else if name.starts_with("card") && name.contains("-DSI-") && panel != '1' {
            match fs::read_to_string(path.join("status"))
                .as_deref()
                .map(str::trim)
            {
                Ok("connected") => match fs::read_to_string(path.join("modes")) {
                    Ok(modes) if modes.lines().any(|m| m == "4320x2160") => panel = '1',
                    Ok(_) => {}
                    Err(_) => panel = '?',
                },
                Ok("disconnected") => {}
                _ => panel = '?',
            }
        }
    }
    format!("{render}{panel}")
}

pub fn services() -> String {
    let system = units(
        &[
            "display-manager.service",
            "pico4-imu-ready.service",
            "pico4-fan.service",
            "pico4-battery-guard.service",
            "frico-pico4-persist.service",
            "sys-subsystem-net-devices-wlan0.device",
            "set-wifi-mac-address.service",
            "NetworkManager.service",
            "wpa_supplicant.service",
            "systemd-resolved.service",
            "sys-subsystem-bluetooth-devices-hci0.device",
            "set-bluetooth-mac-address.service",
            "bluetooth.service",
            "iwd.service",
        ],
        false,
    );
    let user = units(
        &[
            "gamescope-session.service",
            "steamvr.service",
            "steam.service",
        ],
        true,
    );
    format!(
        "{system} {user} {}",
        drm(Path::new("/sys/class/drm"), Path::new("/dev/dri"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_report_named_units_and_known_states() {
        let raw = "Names=other.service display-manager.service\nActiveState=failed\nSubState=failed\nResult=exit-code\n\nNames=b.service\nLoadState=not-found\n\nNames=c.service\nActiveState=active\nSubState=private\nResult=secret";
        assert_eq!(
            summarize(
                raw,
                &[
                    "b.service",
                    "display-manager.service",
                    "unseen",
                    "c.service"
                ]
            ),
            "missing/unknown/unknown/? failed/failed/exit-code/? unknown/unknown/unknown/? active/unknown/unknown/?"
        );
    }

    #[test]
    fn audio_nodes_require_exact_names_sections_and_default_marker() {
        let raw = format!(
            "Audio\n ├─ Sinks:\n │  *   43. {SPEAKER} [vol: 0.30]\n │      48. auto_null\n ├─ Sources:\n │      51. {MIC}\n │  *   52. {MIC}.monitor\nVideo\nSettings\n * 22. {MIC}"
        );
        assert_eq!(endpoints(&raw), "111101");
        assert_eq!(
            endpoints("Audio\n ├─ Sinks:\n * 4. auto_null.monitor\n"),
            "100??0"
        );
        assert_eq!(endpoints("private"), "1?????");
    }
}
