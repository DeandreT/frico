// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Validate the quoted KeyValues subset, recording only one insertion offset.

use super::{BTreeMap, FricoError, HashSet, MAX_BYTES, MAX_DEPTH, number};
use std::fmt::Write;

const INVALID: FricoError = FricoError::new(
    "INVALID_STAGED_VDF",
    "Expected unambiguous quoted config blocks within the staging limits.",
);
const PATH: [&str; 5] = [
    "InstallConfigStore",
    "Software",
    "Valve",
    "Steam",
    "CompatToolMapping",
];

struct Parser<'a> {
    rest: &'a str,
    remaining: BTreeMap<u32, bool>,
    mapped: HashSet<u32>,
    insertion: Option<(usize, bool)>,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        loop {
            self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
            if !self.rest.starts_with("//") {
                break;
            }
            self.rest = self.rest.trim_start_matches(|c| c != '\r' && c != '\n');
        }
    }

    fn quoted(&mut self) -> Result<&'a str, FricoError> {
        let start = self.rest.strip_prefix('"').ok_or(INVALID)?;
        let mut bytes = start.bytes().enumerate();
        while let Some((at, byte)) = bytes.next() {
            match byte {
                b'"' => {
                    self.rest = &start[at + 1..];
                    return Ok(&start[..at]);
                }
                b'\\' => match bytes.next() {
                    Some((_, b'\\' | b'"' | b'n' | b'r' | b't')) => (),
                    _ => return Err(INVALID),
                },
                b'\r' | b'\n' => return Err(INVALID),
                _ => (),
            }
        }
        Err(INVALID)
    }

    // Depth 1 is InstallConfigStore. Repeated unrelated settings are opaque.
    fn block(&mut self, depth: usize, on_path: bool) -> Result<(), FricoError> {
        if depth > MAX_DEPTH {
            return Err(INVALID);
        }
        self.rest = self.rest.strip_prefix('{').ok_or(INVALID)?;
        let mut found = false;
        loop {
            self.skip();
            if let Some(after) = self.rest.strip_prefix('}') {
                if on_path {
                    match depth {
                        1..=3 if !found => return Err(INVALID),
                        4 if !found => self.insertion = Some((self.rest.len(), true)),
                        5 => self.insertion = Some((self.rest.len(), false)),
                        _ => (),
                    }
                }
                self.rest = after;
                return Ok(());
            }
            let key = self.quoted()?;
            self.skip();
            let follows = on_path && depth < PATH.len() && key.eq_ignore_ascii_case(PATH[depth]);
            if follows {
                if found || !self.rest.starts_with('{') {
                    return Err(INVALID);
                }
                found = true;
            } else if on_path && depth == PATH.len() {
                // Never infer absence from an unconventional/aliased app key.
                let id = number(key).ok_or(INVALID)?;
                if !self.mapped.insert(id) {
                    return Err(INVALID);
                }
                self.remaining.remove(&id);
            }
            if self.rest.starts_with('{') {
                self.block(depth + 1, follows)?;
            } else {
                self.quoted()?;
            }
        }
    }
}

pub(super) fn insert(
    text: &str,
    candidates: BTreeMap<u32, bool>,
) -> Result<(String, usize), FricoError> {
    let mut parser = Parser {
        rest: text.strip_prefix('\u{feff}').unwrap_or(text),
        remaining: candidates,
        mapped: HashSet::new(),
        insertion: None,
    };
    parser.skip();
    if !parser.quoted()?.eq_ignore_ascii_case(PATH[0]) {
        return Err(INVALID);
    }
    parser.skip();
    parser.block(1, true)?;
    parser.skip();
    if !parser.rest.is_empty() {
        return Err(INVALID);
    }
    let (tail, create) = parser.insertion.ok_or(INVALID)?;
    let count = parser.remaining.len();
    if count == 0 {
        return Ok((text.to_owned(), 0));
    }
    let at = text.len() - tail;
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = String::from(&text[..at]);
    out.push_str(nl);
    if create {
        write!(out, "\t\t\t\t\"CompatToolMapping\"{nl}\t\t\t\t{{{nl}").unwrap();
    }
    for id in parser.remaining.keys() {
        write!(out, "\t\t\t\t\t\"{id}\" {{ \"name\" \"proton-stable\" \"config\" \"\" \"priority\" \"250\" }}{nl}").unwrap();
    }
    if create {
        write!(out, "\t\t\t\t}}{nl}").unwrap();
    }
    out.push_str(&text[at..]);
    if out.len() > MAX_BYTES {
        return Err(INVALID);
    }
    Ok((out, count))
}
