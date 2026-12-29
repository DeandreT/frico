// SPDX-License-Identifier: MIT
//! Independent current-boot windows. Never consume a STARTUP event slot.
use super::steamvr;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, pipe};
use std::process::{Command, Stdio};

#[cfg(all(feature = "tracking-detail", not(feature = "display-test")))]
pub(crate) mod detail;
#[cfg(all(feature = "tracking2", not(feature = "display-test")))]
pub(crate) mod interval;

#[cfg(test)]
mod tests;

const LIMIT: usize = 256 * 1024;
const MAX_MS: u64 = 9_999_999_999_999;
type Spans = BTreeMap<&'static str, (u64, u64)>;

// Overpressure pico4-monado 25.1.0-41. Each {} matches a decimal field.
// Validate the entire body without retaining any of its formatted values.
const DRIVER: &[(&str, &str, &str)] = &[
    (
        "INFO",
        "IMU streaming at 1000 Hz requested, QTimer offset {} ns",
        "imu-request",
    ),
    ("INFO", "Wear sensor: worn (raw {})", "sensor-worn"),
    ("INFO", "Wear sensor: off the head (raw {})", "sensor-off"),
    (
        "ERROR",
        "IMU stream lost (the sensor service went away): head pose untracked until it is back",
        "imu-lost",
    ),
    (
        "ERROR",
        "IMU stream lost (no samples for a second): head pose untracked until it is back",
        "imu-lost",
    ),
    (
        "INFO",
        "IMU stream back after {} s (attempt {}), QTimer offset {} ns",
        "imu-back",
    ),
    (
        "INFO",
        "SLAM tracking (Basalt) with 4 cameras at 25.0 Hz",
        "tracker-start",
    ),
    (
        "INFO",
        concat!(
            "frame set 1: frame - newest IMU {} ms, latency {} ms, exposure {} lines gain {}, ",
            "digital gain {}; exposure middles within {} ms; skipped {} LED, {} other, ",
            "{} undecodable frames; {} incomplete and {} inconsistent sets dropped"
        ),
        "first-set",
    ),
    (
        "WARN",
        "frame set dropped: camera {} exposed {} lines at gain {}, camera 0 {} lines at gain {} ({} so far)",
        "set-rejected",
    ),
    (
        "WARN",
        "frame set dropped: camera {} frame {} is at offset {} from camera 0, not {} ({} so far)",
        "set-rejected",
    ),
    (
        "INFO",
        "6DoF: fusing SLAM poses with the IMU, the first {} ms after its images",
        "fusion-start",
    ),
    (
        "WARN",
        "6DoF: following SLAM after a gap, {} m and {} deg off",
        "fusion-gap",
    ),
    (
        "WARN",
        "6DoF: SLAM ran away ({} m/s, its velocity {} m/s off the IMU's): holding the position",
        "position-hold",
    ),
    ("WARN", "6DoF: resetting the SLAM tracker", "tracker-reset"),
    (
        "WARN",
        "6DoF: resetting the SLAM tracker as a test (PICO4_SLAM_RESET_AFTER_S)",
        "test-reset",
    ),
];

fn matches_body(text: &str, level: Option<&str>, pattern: &str) -> bool {
    emitted(text, level, driver_emitter(pattern), pattern)
}

fn driver_emitter(pattern: &str) -> &'static str {
    match pattern {
        p if p.starts_with("IMU streaming") => "pico4_hmd_create",
        p if p.starts_with("IMU stream") => "recover_imu",
        p if p.starts_with("Wear") => "handle_sample",
        p if p.starts_with("SLAM tracking") => "pico4_slam_create",
        p if p.starts_with("frame set 1:") => "push_group",
        p if p.starts_with("frame set dropped") => "handle_frame",
        _ => "track_slam_pose",
    }
}

fn emitted(text: &str, level: Option<&str>, emitter: &str, pattern: &str) -> bool {
    let mut parts = pattern.split("{}");
    let Some((prefix, mut rest)) = text.split_once(parts.next().unwrap()) else {
        return false;
    };
    if prefix.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
        return false;
    }
    if let Some(expected) = level
        && (prefix
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| {
                matches!(word, "TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR") && word != expected
            })
            || prefix
                .split('[')
                .skip(1)
                .filter_map(|s| s.split_once(']'))
                .any(|(tag, _)| tag.contains('_') && tag != emitter))
    {
        return false;
    }
    for literal in parts {
        // The four-camera stall report ends directly in the last gain.
        let (number, tail) = if literal.is_empty() {
            if !rest.bytes().all(|b| b.is_ascii_digit()) || rest.parse::<u32>().is_err() {
                return false;
            }
            (rest, "")
        } else if let Some(pair) = rest.split_once(literal) {
            pair
        } else {
            return false;
        };
        let digits = number.strip_prefix('-').unwrap_or(number);
        if digits.len() > 24
            || digits.split('.').count() > 2
            || !digits
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        {
            return false;
        }
        rest = tail;
    }
    rest.is_empty()
}

fn marker(row: &Value, text: &str) -> Option<&'static str> {
    if row["_UID"] != "1000" || text.contains("FIXTURE") {
        return None;
    }
    let text = text.trim_end();
    match (
        row["_SYSTEMD_USER_UNIT"].as_str()?,
        row["_TRANSPORT"].as_str()?,
    ) {
        ("steamvr.service", "stdout") => DRIVER
            .iter()
            .find_map(|&(level, body, name)| matches_body(text, Some(level), body).then_some(name)),
        ("steamvr-logs.service", "journal") if row["SYSLOG_IDENTIFIER"] == "vrserver" => [
            ("Starting HMD pose update thread", "pose-thread"),
            ("Headset worn", "adapter-worn"),
            ("Headset taken off", "adapter-off"),
        ]
        .into_iter()
        .find_map(|(body, name)| matches_body(text, None, body).then_some(name)),
        _ => None,
    }
}

fn window(data: &[u8]) -> Option<(&'static str, Spans)> {
    if data.len() > LIMIT || (!data.is_empty() && !data.ends_with(b"\n")) {
        return None;
    }
    let mut spans = Spans::new();
    let mut lines = 0;
    for line in data.split_inclusive(|b| *b == b'\n') {
        lines += 1;
        if lines > 128 {
            return None;
        }
        let row: Value = serde_json::from_slice(line).ok()?;
        let text = steamvr::message(&row["MESSAGE"])?;
        for field in ["_UID", "_SYSTEMD_USER_UNIT", "_TRANSPORT"] {
            if row[field].as_str()?.len() > 128 {
                return None;
            }
        }
        if row["_SYSTEMD_USER_UNIT"] == "steamvr-logs.service"
            && row["SYSLOG_IDENTIFIER"].as_str()?.len() > 128
        {
            return None;
        }
        let stamp = row["__MONOTONIC_TIMESTAMP"].as_str()?;
        if stamp.len() > 16 || !stamp.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ms = stamp.parse::<u64>().ok()? / 1000;
        if ms > MAX_MS {
            return None;
        }
        if let Some(name) = marker(&row, &text) {
            let span = spans.entry(name).or_insert((ms, ms));
            span.0 = span.0.min(ms);
            span.1 = span.1.max(ms);
        }
    }
    Some((if lines == 128 { "limited" } else { "ok" }, spans))
}

const FILTER: &str = "--grep=IMU stream|Wear sensor:|SLAM tracking|frame set |6DoF:|HMD pose update thread|Headset worn|Headset taken off";

fn query(lines: &str, filter: &str) -> Option<Vec<u8>> {
    journal(lines, filter, false, false)
}

fn journal(lines: &str, filter: &str, detail: bool, stock: bool) -> Option<Vec<u8>> {
    // journalctl --grep returns 1 with no output for a valid empty search.
    // Bound diagnostics in the same pipe; any diagnostic invalidates JSON.
    let (reader, writer) = pipe().ok()?;
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "-k",
            "0.2",
            "1.5",
            "/usr/bin/journalctl",
            "-b",
            "-q",
            "--no-pager",
            "-o",
            "json",
            lines,
            if detail {
                "--output-fields=_UID,_SYSTEMD_USER_UNIT,_SYSTEMD_UNIT,_TRANSPORT,_STREAM_ID,SYSLOG_IDENTIFIER,MESSAGE"
            } else {
                "--output-fields=_UID,_SYSTEMD_USER_UNIT,_TRANSPORT,SYSLOG_IDENTIFIER,MESSAGE"
            },
            "--case-sensitive=yes",
            filter,
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr.service",
            "_TRANSPORT=stdout",
        ])
        .args(if stock {
            ["+", "_UID=0", "_SYSTEMD_UNIT=pico4-slamd.service", "_TRANSPORT=stdout", "SYSLOG_IDENTIFIER=pico4-slamd"]
        } else {[
            "+",
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr-logs.service",
            "_TRANSPORT=journal",
            "SYSLOG_IDENTIFIER=vrserver",
        ]})
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(writer.try_clone().ok()?)
        .stderr(writer)
        .spawn()
        .ok()?;
    let mut data = Vec::new();
    let read = reader.take(LIMIT as u64 + 1).read_to_end(&mut data);
    let status = child.wait().ok()?;
    (read.is_ok()
        && data.len() <= LIMIT
        && (status.success() || (status.code() == Some(1) && data.is_empty())))
    .then_some(data)
}

fn project(head: Option<&[u8]>, tail: Option<&[u8]>, now: u64) -> String {
    let mut spans = Spans::new();
    let coverage = [head, tail].map(|data| {
        let Some((scope, items)) = data.and_then(window) else {
            return "unavailable";
        };
        if items.values().any(|&(_, last)| last > now) {
            return "unavailable";
        }
        for (name, (first, last)) in items {
            let span = spans.entry(name).or_insert((first, last));
            span.0 = span.0.min(first);
            span.1 = span.1.max(last);
        }
        scope
    });
    if now > MAX_MS || coverage == ["unavailable"; 2] {
        return "unavailable".into();
    }
    let mut out = format!("{now} {} {}", coverage[0], coverage[1]);
    for (name, (first, last)) in spans {
        out.push_str(&format!(" {name}/{first}/{last}"));
    }
    out
}

fn clock_ms() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime initializes the supplied timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
}

pub(crate) fn snapshot() -> String {
    let head = query("--lines=+128", FILTER);
    let tail = query("--lines=128", FILTER);
    let Some(now) = clock_ms() else {
        return "unavailable".into();
    };
    project(head.as_deref(), tail.as_deref(), now)
}
