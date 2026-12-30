// SPDX-License-Identifier: MIT
//! Terminal crash metadata only. Multiple candidates never select a winner.
use serde_core::de::Deserializer;

const CAP: usize = 8;
pub(crate) const BYTES: usize = 64 * 1024;
const FILTERS: [&str; 7] = [
    "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
    "_TRANSPORT=journal",
    "COREDUMP_USER_UNIT=steamvr.service",
    "COREDUMP_UID=1000",
    "COREDUMP_SIGNAL=24",
    "COREDUMP_COMM=vrcompositor",
    "COREDUMP_EXE=/opt/steamvr/bin/linuxarm64/vrcompositor",
];

pub(crate) fn query() -> Vec<&'static str> {
    let mut args = vec![
        "/usr/bin/timeout",
        "-k",
        "1",
        "4",
        "/usr/bin/prlimit",
        "--as=268435456",
        "--",
        "/usr/bin/journalctl",
        "--boot",
        "--quiet",
        "--no-pager",
        "--lines=8",
        "--output=json",
        "--output-fields=MESSAGE_ID,_TRANSPORT,_SYSTEMD_UNIT,_EXE,COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PROC_LIMITS",
    ];
    args.extend(FILTERS);
    args
}

fn decimal(s: &str) -> Option<u64> {
    let n = s.parse::<u64>().ok()?;
    (n.to_string() == s).then_some(n)
}

fn value(s: &str) -> Option<String> {
    if s == "unlimited" {
        return Some("unlimited".into());
    }
    // Phoenix prints RLIM_INFINITY as a word. Soft may advance past hard.
    decimal(s).filter(|n| *n != u64::MAX).map(|n| n.to_string())
}

fn limits(text: &str, name: &str, unit: &str) -> String {
    let mut rows = text
        .lines()
        .filter(|line| line.trim_start().starts_with(name));
    let Some(line) = rows.next() else {
        return "absent".into();
    };
    if rows.next().is_some() {
        return "ambiguous".into();
    }
    // fs/proc/base.c: %-25s %-20s %-20s %-10s
    let mut fields = line
        .strip_prefix(name)
        .unwrap_or_default()
        .split_ascii_whitespace();
    if let (Some(soft), Some(hard)) = (fields.next().and_then(value), fields.next().and_then(value))
        && line == format!("{name:<25} {soft:<20} {hard:<20} {unit:<10}")
    {
        return format!("{soft}/{hard}");
    }
    "unusable".into()
}

fn pairs(field: Option<&Option<String>>) -> (String, String) {
    match field {
        None => ("absent".into(), "absent".into()),
        Some(Some(text))
            if text.len() <= 2048
                && text.ends_with('\n')
                && text.bytes().all(|b| b == b'\n' || (32..=126).contains(&b))
                && text.lines().next()
                    == Some(
                        "Limit                     Soft Limit           Hard Limit           Units     ",
                    ) =>
        {
            (
                limits(text, "Max cpu time", "seconds"),
                limits(text, "Max realtime timeout", "us"),
            )
        }
        _ => ("unusable".into(), "unusable".into()),
    }
}

fn sender(unit: &str) -> bool {
    let Some(instance) = unit
        .strip_prefix("systemd-coredump@")
        .and_then(|s| s.strip_suffix(".service"))
    else {
        return false;
    };
    let mut parts = instance.split('-');
    matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(index),Some(pid),Some(uid),None) if decimal(index).is_some()
        && matches!(decimal(pid),Some(1..=4194304)) && decimal(uid).is_some())
}

pub(crate) struct Summary {
    pub candidates: usize,
    pub verified: usize,
    pub detail: Option<(String, String, String)>,
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.candidates, self.verified)?;
        if let Some((time, cpu, rt)) = &self.detail {
            write!(f, " {time} {cpu} {rt}")?;
        }
        Ok(())
    }
}

pub(crate) fn summarize_boot(data: &[u8], boot: Option<&str>) -> Option<Summary> {
    if data.len() > BYTES || (!data.is_empty() && !data.ends_with(b"\n")) {
        return None;
    }
    let mut candidates = 0;
    let mut verified = 0;
    let mut detail = None;
    for line in std::str::from_utf8(data).ok()?.lines() {
        candidates += 1;
        if candidates > CAP || line.len() > 8192 || !line.starts_with('{') {
            return None;
        }
        let mut json = serde_json::Deserializer::from_str(line);
        let Ok(row) = json.deserialize_map(crate::evidence::Row) else {
            // Binary or repeated fields cannot establish provenance.
            serde_json::from_str::<serde_core::de::IgnoredAny>(line).ok()?;
            continue;
        };
        json.end().ok()?;
        let get = |key: &str| row.get(key).and_then(Option::as_deref);
        if boot.is_some() && get("_BOOT_ID") != boot {
            return None;
        }
        if !FILTERS.iter().all(|filter| {
            let (k, v) = filter.split_once('=').unwrap();
            get(k) == Some(v)
        }) || !get("_SYSTEMD_UNIT").is_some_and(sender)
            || get("_EXE") != Some("/usr/lib/systemd/systemd-coredump")
        {
            continue;
        }
        verified += 1;
        let time = get("__MONOTONIC_TIMESTAMP")
            .and_then(decimal)
            .map_or_else(|| "unknown".into(), |us| us.to_string());
        let (cpu, rt) = pairs(row.get("COREDUMP_PROC_LIMITS"));
        detail = Some((time, cpu, rt));
    }
    if candidates != 1 {
        detail = None;
    }
    Some(Summary {
        candidates,
        verified,
        detail,
    })
}

#[cfg(test)]
fn summarize(data: &[u8]) -> Option<String> {
    summarize_boot(data, None).map(|summary| summary.to_string())
}

#[cfg(test)]
#[path = "xcpu/tests.rs"]
pub(super) mod tests;
