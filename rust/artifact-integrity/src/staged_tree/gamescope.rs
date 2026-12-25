// SPDX-License-Identifier: MIT
//! Materialized Gamescope layer and composed-base observations.

use std::collections::BTreeMap;
use std::os::fd::BorrowedFd;

use rustix::fs::{FileType, Stat, fstat, readlinkat_raw};
use serde::Serialize;
use serde_json::Value;

use super::{MAX_LINK_BYTES, TreeError, materialized, same_stat, verify_file};
use crate::confined::{BoundedReadError, RegularOpenError, file_type, lstat_at, python_name_order};
use crate::digest::Sha256Digest;
use crate::tree_digest::{DigestNode, digest_gamescope};

const MAX_WALK_ENTRIES: usize = 60_000;
pub(crate) const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
// Only unlisted paths and changed/unlisted link text are duplicated in the response.
const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Dir,
    File,
    Symlink,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Dir => "dir",
            Self::File => "file",
            Self::Symlink => "symlink",
        }
    }
}

struct Expected<'a> {
    index: usize,
    record: &'a Value,
}

struct Node {
    info: Stat,
    kind: Kind,
    target: Vec<u8>,
}

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum ScanIssue {
    Limit,
    Special {
        path_hex: String,
    },
    UnsafeLink {
        path_hex: String,
        target_hex: String,
    },
    EscapingLink {
        path_hex: String,
        target_hex: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum ReadIssue {
    TooLarge { size: u64 },
    Open { errno: i32 },
    Read { errno: i32 },
}

#[derive(Serialize)]
struct Row {
    index: Option<usize>,
    path_hex: Option<String>,
    kind: Kind,
    mode: u32,
    size_bytes: u64,
    link_hex: Option<String>,
    kind_mismatch: bool,
    mode_mismatch: bool,
    unsafe_mode: bool,
    data_mismatch: bool,
    read_issue: Option<ReadIssue>,
}

#[derive(Serialize)]
pub(crate) struct Verdict {
    root_mode: u32,
    rows: Vec<Row>,
    missing: Vec<usize>,
    scan_issue: Option<ScanIssue>,
    tree_sha256: Option<Sha256Digest>,
}

/// The Gamescope schemas allow './', leading/trailing slashes and interior
/// dots/separators. Keep the caller's first record for each normalized path.
fn normalized(raw: &str) -> Option<String> {
    if raw.contains(['\0', '\\']) {
        return None;
    }
    let mut rest = raw;
    while let Some(next) = rest.strip_prefix("./") {
        rest = next;
    }
    let parts: Vec<_> = rest
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    (!parts.is_empty() && !parts.contains(&"..")).then(|| parts.join("/"))
}

fn check_link(path: &[u8], target: &[u8]) -> Option<ScanIssue> {
    if target.is_empty() || target.contains(&b'\\') || target.contains(&0) {
        return Some(ScanIssue::UnsafeLink {
            path_hex: hex::encode(path),
            target_hex: hex::encode(target),
        });
    }
    let mut depth = if target.starts_with(b"/") {
        0
    } else {
        path.iter().filter(|&&byte| byte == b'/').count()
    };
    for part in target.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => (),
            b".." if depth == 0 => {
                return Some(ScanIssue::EscapingLink {
                    path_hex: hex::encode(path),
                    target_hex: hex::encode(target),
                });
            }
            b".." => depth -= 1,
            _ => depth += 1,
        }
    }
    None
}

fn record_size_matches(record: &Value, size: u64) -> bool {
    // Match the legacy Python numeric equality for declared sizes. The observed
    // size is bounded well below the exact integer limit of a JSON float.
    match record.get("size_bytes") {
        Some(Value::Bool(value)) => u64::from(*value) == size,
        Some(Value::Number(value)) if value.is_f64() => value.as_f64() == Some(size as f64),
        Some(Value::Number(value)) => value.as_u64() == Some(size),
        _ => false,
    }
}

pub(crate) fn verify(
    root: BorrowedFd<'_>,
    records: &[Value],
    max_file_bytes: u64,
    composed: bool,
) -> Result<Verdict, TreeError> {
    let mut expected = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        if let Some(path) = record
            .get("path")
            .and_then(Value::as_str)
            .and_then(normalized)
        {
            expected
                .entry(path.into_bytes())
                .or_insert(Expected { index, record });
        }
    }
    let root_mode = fstat(root).map_err(TreeError::Io)?.st_mode & 0o7777;
    let mut shape = BTreeMap::new();
    let mut scan_issue = None;
    let mut diagnostics = MAX_DIAGNOSTIC_BYTES;
    let walk = materialized::walk(root, MAX_WALK_ENTRIES, |dir, name, path, info| {
        let (kind, target) = match file_type(info) {
            FileType::Directory => (Kind::Dir, Vec::new()),
            FileType::RegularFile => (Kind::File, Vec::new()),
            FileType::Symlink => {
                let mut target = [0; MAX_LINK_BYTES + 1];
                let n = readlinkat_raw(dir, name, &mut target[..]).map_err(TreeError::Io)?;
                same_stat(info, &lstat_at(dir, name).map_err(TreeError::Io)?)?;
                if n > MAX_LINK_BYTES {
                    return Err(TreeError::EntryLimit);
                }
                let target = &target[..n];
                if let Some(issue) = check_link(path, target) {
                    scan_issue = Some(issue);
                    return Err(TreeError::EntryKind);
                }
                (Kind::Symlink, target.to_vec())
            }
            _ => {
                scan_issue = Some(ScanIssue::Special {
                    path_hex: hex::encode(path),
                });
                return Err(TreeError::EntryKind);
            }
        };
        let listed = expected.get(path);
        let known_link = listed
            .and_then(|entry| entry.record.get("linkname"))
            .and_then(Value::as_str)
            .is_some_and(|link| link.as_bytes() == target);
        let path_bytes = if listed.is_none() { path.len() } else { 0 };
        let link_bytes = if known_link { 0 } else { target.len() };
        diagnostics = diagnostics
            .checked_sub(path_bytes + link_bytes)
            .ok_or(TreeError::ByteLimit)?;
        shape.insert(
            path.to_vec(),
            Node {
                info: *info,
                kind,
                target,
            },
        );
        Ok(())
    });
    let directories = match walk {
        Ok(directories) => Some(directories),
        Err(TreeError::EntryLimit) => {
            scan_issue = Some(ScanIssue::Limit);
            None
        }
        Err(TreeError::EntryKind) if scan_issue.is_some() => None,
        Err(error) => return Err(error),
    };
    // The legacy structural scan discards a partial shape on unsafe nodes.
    if directories.is_none() {
        shape.clear();
    }

    let mut rows = Vec::with_capacity(shape.len());
    let mut canonical = Vec::new();
    let mut utf8 = true;
    for (path, node) in &shape {
        let entry = expected.get(path);
        let record = entry.map(|entry| entry.record);
        let mode = if node.kind == Kind::Symlink {
            0o777
        } else {
            node.info.st_mode & 0o7777
        };
        let size = if node.kind == Kind::File {
            u64::try_from(node.info.st_size).map_err(|_| TreeError::Changed)?
        } else {
            0
        };
        let known_link = node.kind == Kind::Symlink
            && record
                .and_then(|rec| rec.get("linkname"))
                .and_then(Value::as_str)
                .is_some_and(|link| link.as_bytes() == node.target);
        let kind_mismatch = record
            .is_some_and(|rec| rec.get("kind").and_then(Value::as_str) != Some(node.kind.name()));
        let matched_kind = record.is_some() && !kind_mismatch;
        let mut row = Row {
            index: entry.map(|entry| entry.index),
            path_hex: None,
            kind: node.kind,
            mode,
            size_bytes: size,
            link_hex: None,
            kind_mismatch,
            mode_mismatch: matched_kind
                && node.kind != Kind::Symlink
                && record.is_some_and(|rec| {
                    rec.get("mode").and_then(Value::as_str) != Some(format!("{mode:04o}").as_str())
                }),
            unsafe_mode: matched_kind && mode & 0o6000 != 0,
            data_mismatch: matched_kind && node.kind == Kind::Symlink && !known_link,
            read_issue: None,
        };
        if entry.is_none() {
            row.path_hex = Some(hex::encode(path));
        }
        if node.kind == Kind::Symlink && !known_link {
            row.link_hex = Some(hex::encode(&node.target));
        }
        if let Some(entry) = entry.filter(|_| matched_kind) {
            let path = std::str::from_utf8(path).map_err(|_| TreeError::Changed)?;
            let digest_node = match node.kind {
                Kind::Dir => Some(DigestNode::Directory),
                Kind::Symlink => match std::str::from_utf8(&node.target) {
                    Ok(link) => Some(DigestNode::Symlink(link)),
                    Err(_) => {
                        utf8 = false;
                        None
                    }
                },
                Kind::File if size > max_file_bytes => {
                    row.read_issue = Some(ReadIssue::TooLarge { size });
                    None
                }
                Kind::File => match verify_file(
                    root,
                    directories.as_ref().ok_or(TreeError::Changed)?,
                    entry.index,
                    path,
                    &node.info,
                    max_file_bytes,
                ) {
                    Ok((sha256, size)) => {
                        row.data_mismatch = !record_size_matches(entry.record, size)
                            || entry.record.get("sha256").and_then(Value::as_str)
                                != Some(sha256.to_hex().as_str());
                        Some(DigestNode::File { size, sha256 })
                    }
                    Err(TreeError::OpenFile {
                        error: RegularOpenError::Os(errno),
                        ..
                    }) => {
                        row.read_issue = Some(ReadIssue::Open {
                            errno: errno.raw_os_error(),
                        });
                        None
                    }
                    Err(TreeError::ReadFile {
                        error: BoundedReadError::Read(errno) | BoundedReadError::Inspect(errno),
                        ..
                    }) => {
                        row.read_issue = Some(ReadIssue::Read {
                            errno: errno.raw_os_error(),
                        });
                        None
                    }
                    Err(error) => return Err(error),
                },
            };
            if let Some(digest_node) = digest_node {
                canonical.push((path, mode as u16, digest_node));
            }
        }
        rows.push(row);
    }
    if let Some(directories) = directories {
        materialized::recheck(root, &directories)?;
    }
    let mut missing = expected
        .iter()
        .filter(|(path, _)| !shape.contains_key(*path))
        .collect::<Vec<_>>();
    missing.sort_unstable_by(|(left, _), (right, _)| python_name_order(left, right));
    Ok(Verdict {
        root_mode,
        rows,
        missing: missing.into_iter().map(|(_, entry)| entry.index).collect(),
        scan_issue,
        tree_sha256: if utf8 {
            digest_gamescope(composed, canonical)
        } else {
            None
        },
    })
}
