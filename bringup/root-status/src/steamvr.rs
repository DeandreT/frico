// SPDX-License-Identifier: MIT
//! Independent observations across a boot tail. Neither unit identifies a shared attempt.
use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};

const LIMIT: u64 = 1024 * 1024;

pub(super) fn journal(fields: &str, filters: &[&str]) -> Option<Vec<u8>> {
    let mut child = Command::new("/usr/bin/timeout")
        .env_clear()
        .env("LC_ALL", "C")
        .args([
            "-k",
            "1",
            "4",
            "/usr/bin/journalctl",
            "--boot",
            "--quiet",
            "--no-pager",
            "--lines=512",
            "--output=json",
            fields,
        ])
        .args(filters)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes);
    let status = child.wait().ok()?;
    (status.success() && read.is_ok() && bytes.len() as u64 <= LIMIT).then_some(bytes)
}

// journalctl may encode terminal colours as a byte array. Reject repeated fields,
// null (elided) values, embedded records and malformed UTF-8.
pub(super) fn message(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Array(a) if a.len() <= 4096 => {
            let bytes = a
                .iter()
                .map(|n| u8::try_from(n.as_u64()?).ok())
                .collect::<Option<Vec<_>>>()?;
            String::from_utf8(bytes).ok()?
        }
        _ => return None,
    };
    (text.len() <= 4096 && !text.contains(['\n', '\r', '\0'])).then_some(text)
}

pub(super) fn surface(s: &str) -> bool {
    s.strip_prefix("Direct mode surface: 0x")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .is_some_and(|v| v != 0)
}

pub(super) fn swapchain(s: &str) -> bool {
    s.strip_prefix("HMD swapchain mode:")
        .and_then(|v| v.split_once(" count:"))
        .is_some_and(|(mode, count)| {
            mode.parse::<u32>().is_ok() && count.parse::<u32>().is_ok_and(|v| v > 0)
        })
}

fn summarize(data: &[u8]) -> Option<String> {
    let mut flags = ['?'; 7];
    for line in data.split(|&b| b == b'\n').filter(|s| !s.is_empty()) {
        let row: Value = serde_json::from_slice(line).ok()?;
        let Some(text) = message(&row["MESSAGE"]) else {
            continue;
        };
        let s = text.as_str();
        let unit = row["_SYSTEMD_USER_UNIT"].as_str();
        let transport = row["_TRANSPORT"].as_str();
        let ident = row["SYSLOG_IDENTIFIER"].as_str();
        let index = match (unit, transport, ident) {
            (Some("steamvr.service"), Some("stdout"), _)
                if s.contains("FATAL ERROR: Expecting only to run on either SM8650 or SM8250 but got platform ") => 0,
            (Some("steamvr-logs.service"), Some("journal"), Some("vrcompositor")) => match s.strip_prefix("- ").unwrap_or(s) {
                "Direct mode: enabled" => 1,
                v if surface(v) => 2,
                v if swapchain(v) => 3,
                "No direct mode display!" | "CHmdWindowVulkanWSI: Failed to create direct mode surface" => 4,
                _ => continue,
            },
            (Some("steamvr-logs.service"), Some("journal"), Some("vrstartup")) => match s.strip_prefix("- ").unwrap_or(s) {
                "VR_Init error, exiting: Hmd Not Found (108)" => 5,
                "VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response (307)" => 6,
                _ => continue,
            },
            _ => continue,
        };
        flags[index] = '1';
    }
    Some(format!("boot-tail {}", flags.iter().collect::<String>()))
}

pub(super) fn snapshot() -> String {
    journal(
        "--output-fields=_SYSTEMD_USER_UNIT,_TRANSPORT,SYSLOG_IDENTIFIER,MESSAGE",
        &[
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr.service",
            "_SYSTEMD_USER_UNIT=steamvr-logs.service",
        ],
    )
    .and_then(|data| summarize(&data))
    .unwrap_or_else(|| "unavailable ???????".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(ident: &str, text: Value) -> String {
        json!({"_SYSTEMD_USER_UNIT":"steamvr-logs.service", "_TRANSPORT":"journal",
               "SYSLOG_IDENTIFIER":ident, "MESSAGE":text})
        .to_string()
    }

    #[test]
    fn independent_reports_can_conflict() {
        let fatal = "\x1b[31m❌ FATAL ERROR: Expecting only to run on either SM8650 or SM8250 but got platform private";
        let records = [
            record("vrcompositor", json!("- Direct mode surface: 0x123")),
            record("vrcompositor", json!("- Direct mode: enabled")),
            record("vrcompositor", json!("HMD swapchain mode:2 count:2")),
            record("vrcompositor", json!("- No direct mode display!")),
            record("vrstartup", json!("- VR_Init error, exiting: Hmd Not Found (108)")),
            record("vrstartup", json!("- VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response (307)")),
            json!({"_SYSTEMD_USER_UNIT":"steamvr.service", "_TRANSPORT":"stdout", "MESSAGE":fatal.as_bytes()}).to_string(),
        ];
        for (i, row) in records.iter().enumerate() {
            let mut flags = ['?'; 7];
            flags[[2, 1, 3, 4, 5, 6, 0][i]] = '1';
            assert_eq!(
                summarize(row.as_bytes()).unwrap(),
                format!("boot-tail {}", flags.iter().collect::<String>())
            );
        }
        assert_eq!(
            summarize(records.join("\n").as_bytes()).unwrap(),
            "boot-tail 1111111"
        );
    }

    #[test]
    fn absence_and_lookalikes_are_unknown() {
        for row in [
            String::new(),
            record("vrserver", json!("- Direct mode: enabled")),
            record("vrcompositor", json!("- Direct mode features: present")),
            record("vrcompositor", json!("- Direct mode surface: (nil)")),
            record("vrcompositor", json!("- Direct mode surface: 0x0")),
            record("vrcompositor", json!("HMD swapchain mode:2 count:0")),
            record("vrcompositor", json!(["Direct mode: enabled"])),
            record("vrcompositor", json!("private\nDirect mode: enabled")),
            record("vrcompositor", json!("Direct mode: enabled")).replace("steamvr-logs", "other"),
            record("vrstartup", json!("private 307")),
            record("vrstartup", Value::Null),
        ] {
            assert_eq!(summarize(row.as_bytes()).unwrap(), "boot-tail ???????");
        }
        assert!(summarize(b"{").is_none());
    }
}
