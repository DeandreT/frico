// SPDX-License-Identifier: MIT
//! Python package-lock policy. Unlike firmware SHA256SUMS, only archive basenames
//! are accepted; comments and duplicate entries with equal pins are allowed.

use std::collections::HashMap;

use serde::Serialize;

use crate::digest::{Sha256Digest, is_python_whitespace};

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum LockfileError {
    LockfileNotUtf8 { offset: usize },
    MalformedLockfileLine { line: usize },
    NonBasenameLockfileEntry { line: usize },
    ConflictingLockfileEntry { name: String },
    EmptyLockfile,
}

#[derive(Serialize)]
pub(crate) struct LockfilePins {
    pins: Vec<(String, Sha256Digest)>,
}

/// Parse exactly the bytes supplied by the already-verified snapshot.
pub(crate) fn parse(bytes: &[u8]) -> Result<LockfilePins, LockfileError> {
    let text = std::str::from_utf8(bytes).map_err(|error| LockfileError::LockfileNotUtf8 {
        offset: error.valid_up_to(),
    })?;
    // Python splitlines recognizes additional Unicode boundaries and treats CRLF
    // as one separator. Retain logical line numbers for the caller's refusals.
    let mut lines = text
        .split_inclusive([
            '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
        ])
        .peekable();
    let mut line = 0;
    let mut seen = HashMap::new();
    let mut pins = Vec::new();
    while let Some(raw) = lines.next() {
        line += 1;
        if raw.ends_with('\r') && lines.peek() == Some(&"\n") {
            lines.next();
        }
        let row = raw.trim_matches(is_python_whitespace);
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let (name, pin) = entry(row).ok_or(LockfileError::MalformedLockfileLine { line })?;
        let name = name.strip_prefix("./").unwrap_or(name);
        if matches!(name, "" | "." | "..") || name.contains(['/', '\\', '\0']) {
            return Err(LockfileError::NonBasenameLockfileEntry { line });
        }
        match seen.insert(name, pin) {
            None => pins.push((name.to_owned(), pin)),
            Some(previous) if previous.ct_eq(&pin) => {}
            Some(_) => {
                return Err(LockfileError::ConflictingLockfileEntry {
                    name: name.to_owned(),
                });
            }
        }
    }
    if pins.is_empty() {
        return Err(LockfileError::EmptyLockfile);
    }
    Ok(LockfilePins { pins })
}

fn entry(line: &str) -> Option<(&str, Sha256Digest)> {
    let (digest, tail) = (line.get(..64)?, line.get(64..)?);
    if !tail.starts_with(is_python_whitespace) {
        return None;
    }
    let pin = Sha256Digest::parse_hex(digest).ok()?;
    let tail = tail.trim_start_matches(is_python_whitespace);
    // The optional binary marker cannot consume the only character of a name.
    let name = if tail == "*" {
        tail
    } else {
        tail.strip_prefix('*').unwrap_or(tail)
    };
    Some((name.trim_matches(is_python_whitespace), pin))
}
