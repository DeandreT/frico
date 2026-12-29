// SPDX-License-Identifier: MIT
//! One bounded query. Never return journal text, identities or locations.
use serde_core::de::{Deserializer, MapAccess, Visitor};
use std::{collections::BTreeMap, fmt};

const LIMIT: usize = 8 * 1024 * 1024;
const FOOTER: &str = "\nELF object binary architecture: AARCH64\n";
const FILTERS: [&str; 7] = [
    "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
    "_TRANSPORT=journal",
    "COREDUMP_USER_UNIT=steamvr.service",
    "COREDUMP_UID=1000",
    "COREDUMP_SIGNAL=6",
    "COREDUMP_COMM=vrcompositor",
    "COREDUMP_EXE=/opt/steamvr/bin/linuxarm64/vrcompositor",
];

fn query() -> Vec<&'static str> {
    // --all prevents journalctl's 4096-byte JSON elision. Bound the producer too.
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
        "--lines=16",
        "--output=json",
        "--all",
        "--output-fields=MESSAGE_ID,_TRANSPORT,_SYSTEMD_UNIT,COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PID,COREDUMP_TRUNCATED,MESSAGE",
    ];
    args.extend(FILTERS);
    args
}

pub(super) fn snapshot() -> String {
    crate::startup::run(&query(), LIMIT as u64)
        .and_then(|bytes| summarize(&bytes))
        .unwrap_or_else(|| "unavailable".into())
}

// Reject repeated JSON keys and journalctl's arrays (binary or repeated fields)
// without constructing a potentially enormous Value for every byte.
pub(super) struct Row;
impl<'de> Visitor<'de> for Row {
    type Value = BTreeMap<&'de str, Option<String>>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("flat journal record")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some((key, value)) = map.next_entry()? {
            if fields.len() >= 24 || fields.insert(key, value).is_some() {
                return Err(serde_core::de::Error::custom("invalid journal fields"));
            }
        }
        Ok(fields)
    }
}

#[derive(Debug, PartialEq)]
enum Evidence {
    Missing,
    Truncated,
    Unusable,
    Ambiguous,
    Chain,
    Named,
    Perception,
}
use Evidence::*;

fn pid(text: &str) -> bool {
    !text.starts_with('0')
        && text.bytes().all(|b| b.is_ascii_digit())
        && matches!(text.parse::<u32>(), Ok(1..=4194304))
}

fn record(line: &[u8]) -> Option<Evidence> {
    let mut json = serde_json::Deserializer::from_slice(line);
    let Ok(row) = json.deserialize_map(Row) else {
        // An ambiguous field in a matched row cannot contribute a caller.
        serde_json::from_slice::<serde_core::de::IgnoredAny>(line).ok()?;
        return Some(Ambiguous);
    };
    json.end().ok()?;
    let get = |k: &str| row.get(k).and_then(Option::as_deref);
    for filter in FILTERS {
        let (key, value) = filter.split_once('=')?;
        if get(key) != Some(value) {
            return None;
        }
    }
    let Some(id) = get("COREDUMP_PID").filter(|s| pid(s)) else {
        return Some(Ambiguous);
    };
    if !get("_SYSTEMD_UNIT")
        .is_some_and(|s| s.starts_with("systemd-coredump@") && s.ends_with(".service"))
    {
        return Some(Ambiguous);
    }
    if row.contains_key("COREDUMP_TRUNCATED") {
        return Some(if get("COREDUMP_TRUNCATED") == Some("1") {
            Truncated
        } else {
            Ambiguous
        });
    }
    let Some(message) = get("MESSAGE") else {
        return Some(if row.contains_key("MESSAGE") {
            Truncated
        } else {
            Missing
        });
    };
    let header = format!("Process {id} (vrcompositor) of user 1000 ");
    let Some(body) = message.strip_prefix(&header) else {
        return Some(Ambiguous);
    };
    if matches!(
        body,
        "dumped core." | "terminated abnormally without generating a coredump."
    ) {
        return Some(Missing);
    }
    let Some(trace) = body.strip_prefix("dumped core.\n\n") else {
        return Some(Unusable);
    };
    if trace.len() >= 1024 * 1024 || !trace.ends_with(FOOTER) {
        return Some(Truncated);
    }
    Some(trace_evidence(trace.strip_suffix(FOOTER)?).unwrap_or(Unusable))
}

fn frame(line: &str, index: usize) -> Option<(&str, &str)> {
    // systemd 257.7 elf-util.c: #%-2u, fixed-width PC, symbol and module+offset.
    let hex = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let (pc, rest) = line
        .strip_prefix(&format!("#{index:<2} 0x"))?
        .split_once(' ')?;
    let (symbol, location) = rest.strip_suffix(')')?.split_once(" (")?;
    let (module, offset) = location.rsplit_once(" + 0x")?;
    (pc.len() == 16
        && hex(pc)
        && (1..=16).contains(&offset.len())
        && hex(offset)
        && !symbol.is_empty()
        && !module.is_empty()
        && !module.contains(['(', ')']))
    .then_some((symbol, module))
}

fn trace_evidence(trace: &str) -> Option<Evidence> {
    let mut lines = trace.split('\n').peekable();
    while lines.next_if(|s| s.starts_with("Module ")).is_some() {}
    let mut first = Vec::new();
    let mut tids = Vec::new();
    loop {
        let tid = lines
            .next()?
            .strip_prefix("Stack trace of thread ")?
            .strip_suffix(':')?;
        if !pid(tid) || tids.contains(&tid) || tids.len() == 64 {
            return None;
        }
        tids.push(tid);
        let mut n = 0;
        while let Some(line) = lines.next_if(|s| !s.is_empty()) {
            if n == 64 {
                return None;
            }
            let f = frame(line, n)?;
            if tids.len() == 1 {
                first.push(f);
            }
            n += 1;
        }
        if n == 0 {
            return None;
        }
        if lines.next().is_none() {
            break;
        }
    }
    if first.len() == 64 {
        return Some(Truncated);
    }
    let libc = |m: &str| matches!(m, "libc.so.6" | "/usr/lib/libc.so.6");
    let mut frames = first.iter().copied().peekable();
    // Local debug and public aliases on the pinned Frame libc.
    let mut kill = false;
    for aliases in [
        &["__pthread_kill_implementation"][..],
        &["__pthread_kill_internal"],
        &["__pthread_kill", "__GI___pthread_kill", "pthread_kill"],
    ] {
        kill |= frames
            .next_if(|(s, m)| libc(m) && aliases.contains(s))
            .is_some();
    }
    if !kill {
        return None;
    }
    frames.next_if(|(s, m)| libc(m) && matches!(*s, "raise" | "__GI_raise" | "gsignal"))?;
    frames.next_if(|(s, m)| libc(m) && matches!(*s, "abort" | "__GI_abort"))?;
    if frames
        .clone()
        .any(|(s, _)| matches!(s, "abort" | "__GI_abort"))
    {
        return Some(Ambiguous);
    }
    let Some((caller, module)) = frames.next() else {
        return Some(Chain);
    };
    if matches!(caller, "oc_fatal_error" | "oc_assert_failure")
        && matches!(
            module,
            "libArcturusPerception.so"
                | "/opt/steamvr/drivers/cv/bin/linuxarm64/libArcturusPerception.so"
        )
    {
        return Some(Perception);
    }
    if module == "n/a"
        || !caller.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !caller
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Some(Chain);
    }
    Some(Named)
}

fn summarize(data: &[u8]) -> Option<String> {
    if data.len() > LIMIT || (!data.is_empty() && !data.ends_with(b"\n")) {
        return None;
    }
    let mut counts = [0u8; 8];
    for line in data.split_inclusive(|b| *b == b'\n') {
        if counts[0] == 16 {
            return None;
        }
        counts[0] += 1;
        let evidence = record(line)?;
        counts[match evidence {
            Missing => 1,
            Truncated => 2,
            Unusable => 3,
            Ambiguous | Chain => 4,
            Named | Perception => 5,
        }] += 1;
        counts[6] += u8::from(matches!(evidence, Chain | Named | Perception));
        counts[7] += u8::from(evidence == Perception);
    }
    Some(counts.map(|n| n.to_string()).join(" "))
}

#[cfg(test)]
pub(super) mod tests;
