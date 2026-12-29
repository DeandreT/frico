// SPDX-License-Identifier: MIT
//! Fixed classes only. The responder's device tree need not be a launch's view.
use crate::steamvr::{journal, message};
use serde_json::Value;
use std::{collections::BTreeSet, fs::File, io::Read};

const STEM: &str = "FATAL ERROR: Expecting only to run on either SM8650 or SM8250 but got platform";
const ENDING: &str = ". Maybe a new device to be added to the supported list?";

fn class(s: &str) -> &'static str {
    match s {
        "pico,phoenix" => "phoenix",
        "PICO 4 (phoenix)" => "pico4",
        "qcom,sm8250" => "sm8250",
        "qcom,sm8650" => "sm8650",
        "qcom,kona-mtp" => "kona-mtp",
        "qcom,kona" => "kona",
        "valve,deckard" => "deckard",
        "linux,dummy-virt" => "virt",
        "SM8250" => "bare8250",
        "SM8650" => "bare8650",
        "" => "empty",
        _ if s.chars().any(char::is_control) => "malformed",
        _ => "other",
    }
}

fn property(file: Option<impl Read>, compatible: bool) -> String {
    let Some(file) = file else {
        return "unavailable".into();
    };
    let mut data = Vec::new();
    match file.take(4097).read_to_end(&mut data) {
        Err(_) => return "unavailable".into(),
        Ok(0) => return "empty".into(),
        Ok(n) if n > 4096 => return "malformed".into(),
        _ => (),
    }
    let Some(s) = std::str::from_utf8(&data)
        .ok()
        .and_then(|s| s.strip_suffix('\0'))
    else {
        return "malformed".into();
    };
    let parts: Vec<_> = s.split('\0').map(class).collect();
    if parts.len() > if compatible { 8 } else { 1 }
        || parts.len() > 1 && parts.contains(&"empty")
        || parts.contains(&"malformed")
    {
        return "malformed".into();
    }
    parts.join("/")
}

// Strip only complete SGR sequences, never general terminal escapes.
fn fatal(text: &str) -> Option<&'static str> {
    let mut chunks = text.split('\x1b');
    let mut plain = chunks.next()?.to_owned();
    for chunk in chunks {
        let (params, rest) = chunk.strip_prefix('[')?.split_once('m')?;
        if !params.bytes().all(|b| b.is_ascii_digit() || b == b';') {
            return None;
        }
        plain.push_str(rest);
    }
    let line = plain.strip_prefix("❌ ").unwrap_or(&plain);
    // journald can strip the separator when no payload is visible.
    let rest = line.strip_prefix(STEM)?;
    if rest.is_empty() {
        return Some("empty");
    }
    let suffix = rest.strip_prefix(' ')?;
    // Only the complete literal on this row delimits the formatted model.
    let model = suffix.strip_suffix(ENDING).unwrap_or(suffix);
    Some(if model.contains(STEM) || model.contains(ENDING) {
        "malformed"
    } else {
        class(model)
    })
}

// Inherited stdout may retain the stream opener's executable.
fn journal_exe(row: &Value) -> &'static str {
    match row["_EXE"].as_str() {
        Some("/opt/steamvr/bin/linuxarm64/vrserver") => "vrserver",
        Some("/opt/steamvr/bin/linuxarm64/vrcompositor") => "vrcompositor",
        Some("/opt/steamvr/bin/linuxarm64/vrstartup") => "vrstartup",
        _ => "unknown",
    }
}

fn summarize(data: &[u8]) -> Option<String> {
    let mut rows = 0;
    let mut skipped = 0;
    let mut events = Vec::new();
    let mut classes = BTreeSet::new();
    if !data.is_empty() && !data.ends_with(b"\n") {
        return None;
    }
    for line in data.split_inclusive(|&b| b == b'\n') {
        rows += 1;
        if rows > 512 {
            return None;
        }
        let row: Value = serde_json::from_slice(line).ok()?;
        if row["_UID"] != "1000"
            || row["_SYSTEMD_USER_UNIT"] != "steamvr.service"
            || row["_TRANSPORT"] != "stdout"
            || row.get("_LINE_BREAK").is_some()
        {
            skipped += 1;
            continue;
        }
        let Some(text) = message(&row["MESSAGE"]) else {
            skipped += 1;
            continue;
        };
        let Some(kind) = fatal(&text) else {
            if text.contains("FATAL ERROR:") {
                skipped += 1;
            }
            continue;
        };
        let Some(us) = row["__MONOTONIC_TIMESTAMP"].as_str().and_then(|v| {
            v.parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == v)
        }) else {
            skipped += 1;
            continue;
        };
        classes.insert(kind);
        events.push((us, format!("{us}/{kind}/{}", journal_exe(&row))));
    }
    events.sort_by_key(|e| e.0);
    let coverage = if rows == 512 { "limited" } else { "tail" };
    let mut result = format!("{coverage} {rows} {skipped} {}", events.len());
    if let (Some(first), Some(last)) = (events.first(), events.last()) {
        result.push_str(&format!(
            " {} {} {}",
            classes.into_iter().collect::<Vec<_>>().join("/"),
            first.1,
            last.1
        ));
    } else {
        result.push_str(" ? ? ?");
    }
    Some(result)
}

pub(super) fn snapshot() -> String {
    let mut fields = Vec::new();
    for base in ["/proc/device-tree", "/sys/firmware/devicetree/base"] {
        for name in ["compatible", "model"] {
            fields.push(property(
                File::open(format!("{base}/{name}")).ok(),
                name == "compatible",
            ));
        }
    }
    let tail = journal(
        "--output-fields=_UID,_SYSTEMD_USER_UNIT,_TRANSPORT,_EXE,_LINE_BREAK,MESSAGE",
        &[
            "_UID=1000",
            "_SYSTEMD_USER_UNIT=steamvr.service",
            "_TRANSPORT=stdout",
        ],
    )
    .and_then(|data| summarize(&data))
    .unwrap_or_else(|| "unavailable ? ? ? ? ? ?".into());
    fields.push(tail);
    fields.join(" ")
}

#[cfg(test)]
mod tests;
