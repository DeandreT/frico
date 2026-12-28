// SPDX-License-Identifier: MIT
//! Fixed, current-boot LS026B3SA evidence. No journal strings cross the port.
use crate::{display, startup};
use std::{collections::BTreeMap, path::Path};

const DEVICE: &str = "+mipi-dsi:ae94000.dsi.0";
const PREFIX: &str = "panel-pico4-ls026b3sa ae94000.dsi.0: ";
const SELECT: &[&str] = &[
    "--quiet",
    "--no-pager",
    "--lines=128",
    "--output=export",
    "--output-fields=_TRANSPORT,SYSLOG_FACILITY,PRIORITY,_KERNEL_SUBSYSTEM,_KERNEL_DEVICE,_SOURCE_MONOTONIC_TIMESTAMP,_SOURCE_BOOTTIME_TIMESTAMP,MESSAGE",
    "_TRANSPORT=kernel",
    "SYSLOG_FACILITY=0",
    "PRIORITY=6",
    "_KERNEL_SUBSYSTEM=mipi-dsi",
    "_KERNEL_DEVICE=+mipi-dsi:ae94000.dsi.0",
];

fn query(boot: &str) -> Option<Vec<u8>> {
    let filter = format!("_BOOT_ID={boot}");
    let mut args = vec![
        "/usr/bin/timeout",
        "-k",
        "0.2",
        "1.5",
        "/usr/bin/journalctl",
    ];
    args.extend_from_slice(SELECT);
    args.push(&filter);
    startup::run(&args, 128 * 1024)
}

fn byte(s: &str) -> Option<u8> {
    let hex = s.strip_prefix("0x")?;
    (hex.len() == 2
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| u8::from_str_radix(hex, 16).ok())?
}

// Slot order: prepare 0/1, wake 0/1. A failed read still witnesses the
// callback. Never interpret the driver's zero-initialized bytes on error.
fn event(message: &str) -> Option<(usize, &'static str)> {
    let parts: Vec<_> = message.strip_prefix(PREFIX)?.split(' ').collect();
    let (wake, link, mode, rc) = match parts.as_slice() {
        ["panel", link, "power", "mode", mode, rc] => (false, link, mode, rc),
        [
            "wake:",
            "panel",
            link,
            "errors",
            errors,
            "mode",
            mode,
            "signal",
            signal,
            "diag",
            diag,
            "dsc",
            dsc,
            rc,
        ] => {
            for v in [errors, signal, diag, dsc] {
                byte(v)?;
            }
            (true, link, mode, rc)
        }
        _ => return None,
    };
    let slot = 2 * usize::from(wake)
        + match *link {
            "0" => 0,
            "1" => 1,
            _ => return None,
        };
    byte(mode)?;
    let raw = rc.strip_prefix('(')?.strip_suffix(')')?;
    let ret = raw.parse::<i32>().ok()?;
    if ret.to_string() != raw || !(-4095..=i32::from(wake)).contains(&ret) {
        return None;
    }
    // Wake reports only the last read length; it cannot certify every byte.
    Some((
        slot,
        if ret < 0 {
            "error"
        } else if wake && ret == 0 {
            "short"
        } else {
            "read"
        },
    ))
}

fn stamp(s: &str) -> Option<u64> {
    let n = s.parse::<u64>().ok()?;
    (n != 0 && n.to_string() == s).then_some(n)
}

fn history(data: &[u8], boot: &str, before: u64) -> Option<String> {
    let mut slots = ["?".to_owned(), "?".into(), "?".into(), "?".into()];
    if data.is_empty() {
        return Some("empty ? ? ? ?".into());
    }
    // journal export encodes binary values as a bare key, LE length and bytes.
    // Abort on that header, never try to resynchronize inside a binary field.
    let text = std::str::from_utf8(data).ok()?.strip_suffix("\n\n")?;
    let mut coverage = "tail";
    let mut previous = (0, 0);
    for (index, record) in text.split("\n\n").enumerate() {
        if index >= 128 || record.len() > 4096 {
            return None;
        }
        if index == 127 {
            coverage = "limited";
        }
        let mut fields = BTreeMap::new();
        for line in record.split('\n') {
            let (key, value) = line.split_once('=')?;
            if fields.insert(key, value).is_some() {
                return None;
            }
        }
        for (key, want) in [
            ("_BOOT_ID", boot),
            ("_TRANSPORT", "kernel"),
            ("SYSLOG_FACILITY", "0"),
            ("PRIORITY", "6"),
            ("_KERNEL_SUBSYSTEM", "mipi-dsi"),
            ("_KERNEL_DEVICE", DEVICE),
        ] {
            if *fields.get(key)? != want {
                return None;
            }
        }
        let message = *fields.get("MESSAGE")?;
        if message == format!("{PREFIX}DSC configuration matches the panels' parameter set") {
            continue;
        }
        let (slot, result) = event(message)?;
        let source = stamp(fields.get("_SOURCE_MONOTONIC_TIMESTAMP")?)?;
        let receipt = stamp(fields.get("__MONOTONIC_TIMESTAMP")?)?;
        if fields
            .get("_SOURCE_BOOTTIME_TIMESTAMP")
            .is_some_and(|v| *v != fields["_SOURCE_MONOTONIC_TIMESTAMP"])
            || source < previous.0
            || receipt < previous.1
            || source > receipt
            || receipt > before
        {
            return None;
        }
        previous = (source, receipt);
        slots[slot] = format!("{source}/{receipt}/{result}");
    }
    Some(format!("{coverage} {}", slots.join(" ")))
}

fn now(clock: libc::clockid_t) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writable timespec; inspect only on success.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000)
}

pub(super) fn snapshot() -> String {
    let boot = display::read(Path::new("/proc/sys/kernel/random/boot_id"), 64)
        .map(|s| s.trim().replace('-', ""))
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let data = boot.as_deref().and_then(query);
    sample(
        Path::new("/sys/class/drm"),
        boot.as_deref(),
        data.as_deref(),
        || now(libc::CLOCK_MONOTONIC),
    )
}

fn sample(
    drm: &Path,
    boot: Option<&str>,
    data: Option<&[u8]>,
    mut clock: impl FnMut() -> Option<u64>,
) -> String {
    let path = display::dsi_path(drm, true);
    let start = clock();
    let enabled = match path
        .and_then(|p| display::read(&p.join("enabled"), 64))
        .as_deref()
    {
        Some("enabled\n") => "1",
        Some("disabled\n") => "0",
        _ => "?",
    };
    let Some((a, b)) = start.zip(clock()).filter(|(a, b)| *a > 0 && a <= b) else {
        return format!("? ? {enabled} unavailable ? ? ? ?");
    };
    let evidence = data
        .and_then(|d| history(d, boot?, a))
        .unwrap_or_else(|| "unavailable ? ? ? ?".into());
    format!("{a} {b} {enabled} {evidence}")
}

#[cfg(test)]
mod tests;
