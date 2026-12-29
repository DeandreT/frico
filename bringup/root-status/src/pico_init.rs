// SPDX-License-Identifier: MIT
//! Historical controls attempt only. No process, invocation or stream IDs on wire.
use serde_core::de::Deserializer;
use std::{collections::BTreeSet, path::Path};

#[cfg(test)]
pub(crate) mod tests;

const UNIT: &str = "frico-pico-controls.service";
const PREFIX: &str = "PICO_INIT_V1";
const AMBIGUOUS: &str = "ambiguous";
const BAD: &str = "malformed";
type Result<T> = std::result::Result<T, &'static str>;

fn id(s: &str) -> bool {
    s.len() == 32
        && s != "00000000000000000000000000000000"
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(super) fn snapshot() -> String {
    let Some(boot) = crate::display::read(Path::new("/proc/sys/kernel/random/boot_id"), 64)
        .map(|s| s.trim().replace('-', ""))
        .filter(|s| id(s))
    else {
        return "unavailable".into();
    };
    // No message grep: a split predecessor or newer uninstrumented attempt matters.
    let data = crate::startup::run(
        &[
            "/usr/bin/timeout",
            "-k",
            "1",
            "4",
            "/usr/bin/journalctl",
            "--quiet",
            "--no-pager",
            "--lines=64",
            "--output=json",
            "--output-fields=_UID,_SYSTEMD_USER_UNIT,_SYSTEMD_INVOCATION_ID,_TRANSPORT,_STREAM_ID,_LINE_BREAK,_EXE,MESSAGE",
            &format!("_BOOT_ID={boot}"),
            "_UID=1000",
            &format!("_SYSTEMD_USER_UNIT={UNIT}"),
            "_TRANSPORT=stdout",
        ],
        128 * 1024,
    );
    data.map_or_else(
        || "unavailable".into(),
        |bytes| summarize(&bytes, &boot).unwrap_or_else(String::from),
    )
}

fn summarize(data: &[u8], boot: &str) -> Result<String> {
    let mut seen = BTreeSet::new();
    let mut channels = BTreeSet::new();
    let mut invocation = String::new();
    let mut stream = None;
    let mut events = Vec::new();
    let mut previous = 0;
    let mut rows = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        rows += 1;
        if rows > 64 || !line.ends_with(b"\n") {
            return Err(BAD);
        }
        let mut json = serde_json::Deserializer::from_slice(line);
        let row = json.deserialize_map(crate::aborts::Row).map_err(|_| BAD)?;
        json.end().map_err(|_| BAD)?;
        let get = |key: &str| row.get(key).and_then(Option::as_deref).ok_or(AMBIGUOUS);
        if get("_BOOT_ID")? != boot
            || get("_UID")? != "1000"
            || get("_SYSTEMD_USER_UNIT")? != UNIT
            || get("_TRANSPORT")? != "stdout"
            || row.contains_key("_LINE_BREAK")
        {
            return Err(AMBIGUOUS);
        }
        let stamp = get("__MONOTONIC_TIMESTAMP")?;
        let us = stamp.parse::<u64>().map_err(|_| BAD)?;
        if us == 0 || us.to_string() != stamp || us < previous {
            return Err(AMBIGUOUS);
        }
        previous = us;
        let current = get("_SYSTEMD_INVOCATION_ID")?;
        let channel = get("_STREAM_ID")?;
        if !id(current) || !id(channel) {
            return Err(AMBIGUOUS);
        }
        if current != invocation {
            if !seen.insert(current.to_owned()) {
                return Err(AMBIGUOUS);
            }
            invocation = current.to_owned();
            stream = None;
            events.clear();
        }
        let text = get("MESSAGE")?;
        if text.contains(['\r', '\n', '\0']) {
            return Err(BAD);
        }
        if !text.contains(PREFIX) {
            continue;
        }
        let exe = get("_EXE")?;
        if exe != "/usr/bin/python3"
            && !exe
                .strip_prefix("/usr/bin/python3.")
                .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(AMBIGUOUS);
        }
        if stream.as_deref().is_some_and(|s| s != channel) {
            return Err(AMBIGUOUS);
        }
        if stream.is_none() {
            if !channels.insert(channel.to_owned()) {
                return Err(AMBIGUOUS);
            }
            stream = Some(channel.to_owned());
        }
        if events.len() >= 8 || text.len() > 128 {
            return Err(BAD);
        }
        events.push(text.strip_prefix("PICO_INIT_V1 ").ok_or(BAD)?.to_owned());
    }
    // At the cap the first visible line might itself continue a split record.
    if rows == 64 && seen.len() == 1 {
        return Err(AMBIGUOUS);
    }
    if events.is_empty() {
        return Ok("missing".into());
    }
    project(&events)
}

fn number(text: &str) -> Result<u32> {
    let n = text.parse::<u32>().map_err(|_| BAD)?;
    if n.to_string() != text {
        return Err(BAD);
    }
    Ok(n)
}

fn list(value: &str) -> Result<String> {
    let (kind, rest) = value.split_once(" bytes=").ok_or(BAD)?;
    let (bytes, tokens) = rest.split_once(" tokens=").ok_or(BAD)?;
    let n = number(bytes)?;
    let count = number(tokens)?;
    // Shortest name VK_A_B plus delimiter/NUL. One final space is allowed.
    let valid = match kind {
        "absent" => n == 0,
        "oversize" => n > 4096,
        "empty" => n == 1,
        "bad-length" => (1..=4096).contains(&n),
        "bad-token" => (2..=4096).contains(&n),
        "valid" => n <= 4096 && count > 0 && count <= n / 7 && n <= 256 * count + 1,
        _ => false,
    };
    if !valid || (kind != "valid" && count != 0) {
        return Err(BAD);
    }
    Ok(format!("{kind}/{n}/{count}"))
}

// A terminal marker can follow an early exception. It never fills missing stages.
fn project(events: &[String]) -> Result<String> {
    let (first, rest) = events.split_first().ok_or(BAD)?;
    if first != "begin" {
        return Err(AMBIGUOUS);
    }
    let mut fields = vec!["?".to_owned(); 8];
    let mut next = "compositor";
    let mut complete = false;
    for event in rest {
        if event == "begin" {
            return Err(AMBIGUOUS);
        }
        let (key, value) = event.split_once('=').ok_or(BAD)?;
        next = match (next, key, value) {
            ("done", _, _) => return Err(BAD),
            ("compositor", "end", "init-failed") => {
                fields[7] = value.into();
                complete = true;
                "done"
            }
            (stage, "end", "open-failed" | "opened") => {
                if value == "opened"
                    && (stage == "failed" || (stage == "output" && fields[4] != "ok"))
                {
                    return Err(BAD);
                }
                fields[7] = value.into();
                complete = matches!(stage, "opened" | "failed");
                "done"
            }
            ("compositor", "compositor", "ready" | "unavailable" | "missing-method") => {
                fields[0] = value.into();
                if value == "ready" {
                    "instance-list"
                } else {
                    "failed"
                }
            }
            ("instance-list", "observation", "unavailable") => {
                fields[6] = "unavailable".into();
                "fallback"
            }
            ("instance-list", "loader", "failed") => {
                fields[6] = "loader-failed".into();
                "failed"
            }
            ("device-list", "enumeration", "failed") => {
                fields[6] = "enumeration-failed".into();
                "failed"
            }
            ("device-list", "selection", "absent") => {
                fields[6] = "selection-absent".into();
                "failed"
            }
            ("device-list", "graphics", "absent") => {
                fields[6] = "graphics-absent".into();
                "failed"
            }
            ("instance-list", "instance-list", _) | ("device-list", "device-list", _) => {
                let instance = key == "instance-list";
                let text = list(value)?;
                let stop = text.starts_with("absent/") || text.starts_with("oversize/");
                fields[if instance { 1 } else { 3 }] = text;
                if stop {
                    "failed"
                } else if instance {
                    "instance"
                } else {
                    "device"
                }
            }
            ("instance", "instance", "ok" | "failed" | "unsupported") => {
                fields[2] = value.into();
                if value == "ok" {
                    "device-list"
                } else {
                    "failed"
                }
            }
            ("device", "device", "ok" | "failed" | "unsupported") => {
                fields[4] = value.into();
                "output"
            }
            ("output", "output", _) => {
                let (state, count) = value.split_once(" adapters=").ok_or(BAD)?;
                let n = number(count)?;
                if n == 0
                    || !matches!(
                        state,
                        "selected" | "other" | "unmatched" | "unknown" | "unavailable"
                    )
                    || (state == "other" && n < 2)
                    || (state != "unavailable"
                        && !(fields[1].starts_with("valid/") || fields[1].starts_with("empty/")))
                {
                    return Err(BAD);
                }
                fields[5] = format!("{state}/{n}");
                if fields[4] == "ok" {
                    "opened"
                } else {
                    "failed"
                }
            }
            _ => return Err(BAD),
        };
    }
    let coverage = if complete { "complete" } else { "partial" };
    Ok(format!("{coverage} {}", fields.join(" ")))
}
