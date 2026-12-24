// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Fail-closed verification of a `manifest.json` overlay tree (`staged_files` schema).
//!
//! Policy, check order and limits match the established `frico_system.integrity` contract so the
//! Python callers keep their behavior: the first failure is returned, listed files are verified in
//! manifest order, then file/directory conflicts, then a sorted no-follow audit of the whole tree
//! that refuses any symlink, special node, unlisted file or unlisted directory.
//!
//! Unlike a path-based walk, every lookup here is relative to descriptors opened once, and the
//! manifest bytes that are hashed are the same bytes that are parsed.

use std::collections::{BTreeSet, HashSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::FileType;
use rustix::io::Errno;
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::confined::{
    BoundedReadError, RegularOpenError, file_type, hash_regular_bounded, list_dir_sorted, lstat_at,
    lstat_path, open_dir_at, open_dir_path, open_regular_at, os_name, read_regular_bounded,
};
use crate::digest::Sha256Digest;
use crate::relpath::{OVERLAY_MANIFEST_NAME, OverlayRelPath, OverlayRelPathError};

/// Byte limit for the overlay manifest and, by established policy, for each listed file.
pub const MAX_OVERLAY_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Which file a file-level failure refers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileRef {
    /// The overlay's own `manifest.json`.
    Manifest,
    /// A `staged_files` entry.
    Listed { rel: String },
}

/// Raw relative path bytes found by the tree audit (may be non-UTF-8). Serializes as hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkPath(pub Vec<u8>);

impl Serialize for WalkPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(&self.0))
    }
}

fn errno(err: Errno) -> i32 {
    err.raw_os_error()
}

/// The first reason an overlay failed verification.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OverlayError {
    OverlayDirSymlink,
    OverlayDirMissing,
    ManifestMissing,
    InvalidManifestPin {
        value: String,
    },
    FileOpenFailed {
        file: FileRef,
        errno: i32,
    },
    FileNotRegular {
        file: FileRef,
    },
    FileTooLarge {
        file: FileRef,
        size: u64,
        limit: u64,
    },
    FileGrewPastLimit {
        file: FileRef,
        limit: u64,
    },
    FileReadFailed {
        file: FileRef,
        errno: i32,
    },
    ManifestDigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    ManifestNotUtf8 {
        valid_up_to: usize,
    },
    ManifestNotJson {
        line: usize,
        column: usize,
        detail: String,
    },
    ManifestShape,
    ManifestEmpty,
    MalformedItem {
        index: usize,
    },
    RelPathInvalid {
        value: Value,
    },
    RelPathUnsafeChar {
        value: String,
    },
    RelPathNonCanonical {
        value: String,
    },
    RelPathUnsafeSegment {
        value: String,
    },
    RelPathReserved,
    DuplicateEntry {
        rel: String,
    },
    DigestMissing {
        rel: String,
    },
    DigestInvalid {
        rel: String,
        value: String,
    },
    SizeInvalid {
        rel: String,
        value: Value,
    },
    TraversesSymlink {
        prefix: String,
    },
    FileDigestMismatch {
        rel: String,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    SizeMismatch {
        rel: String,
        expected: u64,
        actual: u64,
    },
    PathConflict {
        rel: String,
    },
    ScanFailed {
        dir: WalkPath,
        errno: i32,
    },
    EntryStatFailed {
        path: WalkPath,
        errno: i32,
    },
    UnlistedSymlink {
        path: WalkPath,
    },
    UnlistedDirectory {
        path: WalkPath,
    },
    UnlistedFile {
        path: WalkPath,
    },
    SpecialEntry {
        path: WalkPath,
    },
}

/// A verified overlay.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OverlayReport {
    pub manifest_sha256: Sha256Digest,
    /// Listed files, sorted.
    pub verified_files: Vec<String>,
    /// Parent directories implied by listed files, sorted.
    pub implied_dirs: Vec<String>,
    /// The manifest's `skeleton_kind` value, `null` when absent.
    pub skeleton_kind: Value,
}

fn open_error(file: &FileRef, err: RegularOpenError) -> OverlayError {
    match err {
        RegularOpenError::Os(e) => OverlayError::FileOpenFailed {
            file: file.clone(),
            errno: errno(e),
        },
        RegularOpenError::NotRegular => OverlayError::FileNotRegular { file: file.clone() },
    }
}

fn read_error(file: &FileRef, err: BoundedReadError) -> OverlayError {
    let file = file.clone();
    let limit = MAX_OVERLAY_FILE_BYTES;
    match err {
        BoundedReadError::Inspect(e) | BoundedReadError::Read(e) => OverlayError::FileReadFailed {
            file,
            errno: errno(e),
        },
        BoundedReadError::NotRegular => OverlayError::FileNotRegular { file },
        BoundedReadError::TooLarge { size } => OverlayError::FileTooLarge { file, size, limit },
        BoundedReadError::InvalidSize => OverlayError::FileTooLarge {
            file,
            size: u64::MAX,
            limit,
        },
        BoundedReadError::GrewPastLimit
        | BoundedReadError::CountOverflow
        | BoundedReadError::Capacity => OverlayError::FileGrewPastLimit { file, limit },
    }
}

/// Verify `overlay_dir` against its `manifest.json`, optionally pinned by `expected_manifest_sha256`
/// (caller-pin policy: surrounding whitespace and upper case are accepted).
pub fn verify_overlay_manifest(
    overlay_dir: &Path,
    expected_manifest_sha256: Option<&str>,
) -> Result<OverlayReport, OverlayError> {
    // A trailing separator or `/.` must not turn the final symlink into an
    // ancestor for the no-follow lookup. Keep `..` with its filesystem meaning.
    let overlay_dir: PathBuf = overlay_dir.components().collect();
    match lstat_path(&overlay_dir).map(|st| file_type(&st)) {
        Ok(FileType::Symlink) => return Err(OverlayError::OverlayDirSymlink),
        Ok(FileType::Directory) => {}
        _ => return Err(OverlayError::OverlayDirMissing),
    }
    let root = open_dir_path(&overlay_dir).map_err(|_| OverlayError::OverlayDirMissing)?;
    let manifest_name = os_name(OVERLAY_MANIFEST_NAME.as_bytes());
    if lstat_at(root.as_fd(), manifest_name).is_err() {
        return Err(OverlayError::ManifestMissing);
    }
    let pin = expected_manifest_sha256
        .map(|value| {
            Sha256Digest::parse_pin(value).map_err(|_| OverlayError::InvalidManifestPin {
                value: value.to_owned(),
            })
        })
        .transpose()?;

    let manifest_ref = FileRef::Manifest;
    let fd =
        open_regular_at(root.as_fd(), manifest_name).map_err(|e| open_error(&manifest_ref, e))?;
    let raw = read_regular_bounded(fd.as_fd(), MAX_OVERLAY_FILE_BYTES)
        .map_err(|e| read_error(&manifest_ref, e))?;
    drop(fd);
    let manifest_sha256 = Sha256Digest::of(&raw);
    if let Some(expected) = pin
        && !expected.ct_eq(&manifest_sha256)
    {
        return Err(OverlayError::ManifestDigestMismatch {
            expected,
            actual: manifest_sha256,
        });
    }

    let text = std::str::from_utf8(&raw).map_err(|e| OverlayError::ManifestNotUtf8 {
        valid_up_to: e.valid_up_to(),
    })?;
    let doc: Value = serde_json::from_str(text).map_err(|e| OverlayError::ManifestNotJson {
        line: e.line(),
        column: e.column(),
        detail: e.to_string(),
    })?;
    let Some(items) = doc.get("staged_files").and_then(Value::as_array) else {
        return Err(OverlayError::ManifestShape);
    };
    if items.is_empty() {
        return Err(OverlayError::ManifestEmpty);
    }

    let mut listed: BTreeSet<String> = BTreeSet::new();
    let mut implied: BTreeSet<String> = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        let rel = verify_listed_item(root.as_fd(), index, item, &listed, &mut implied)?;
        listed.insert(rel);
    }
    if let Some(rel) = listed.intersection(&implied).next() {
        return Err(OverlayError::PathConflict { rel: rel.clone() });
    }

    audit_tree(root, &listed, &implied)?;

    Ok(OverlayReport {
        manifest_sha256,
        verified_files: listed.into_iter().collect(),
        implied_dirs: implied.into_iter().collect(),
        skeleton_kind: doc.get("skeleton_kind").cloned().unwrap_or(Value::Null),
    })
}

fn parse_rel(value: Option<&Value>) -> Result<OverlayRelPath, OverlayError> {
    let text = match value {
        Some(Value::String(s)) if !s.is_empty() => s,
        other => {
            return Err(OverlayError::RelPathInvalid {
                value: other.cloned().unwrap_or(Value::Null),
            });
        }
    };
    OverlayRelPath::parse(text).map_err(|err| {
        let value = text.clone();
        match err {
            OverlayRelPathError::Empty => OverlayError::RelPathInvalid {
                value: Value::String(value),
            },
            OverlayRelPathError::UnsafeChar => OverlayError::RelPathUnsafeChar { value },
            OverlayRelPathError::NonCanonical => OverlayError::RelPathNonCanonical { value },
            OverlayRelPathError::UnsafeSegment => OverlayError::RelPathUnsafeSegment { value },
            OverlayRelPathError::Reserved => OverlayError::RelPathReserved,
        }
    })
}

fn verify_listed_item(
    root: BorrowedFd<'_>,
    index: usize,
    item: &Value,
    listed: &BTreeSet<String>,
    implied: &mut BTreeSet<String>,
) -> Result<String, OverlayError> {
    let Some(obj) = item.as_object() else {
        return Err(OverlayError::MalformedItem { index });
    };
    let rel = parse_rel(obj.get("relative_path"))?;
    let rel_str = rel.as_str().to_owned();
    if listed.contains(&rel_str) {
        return Err(OverlayError::DuplicateEntry { rel: rel_str });
    }
    let Some(Value::String(raw_sha)) = obj.get("sha256") else {
        return Err(OverlayError::DigestMissing { rel: rel_str });
    };
    let expected = Sha256Digest::parse_pin(raw_sha).map_err(|_| OverlayError::DigestInvalid {
        rel: rel_str.clone(),
        value: raw_sha.clone(),
    })?;
    let expected_size = match obj.get("size_bytes") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) if n.as_u64().is_some() => n.as_u64(),
        Some(other) => {
            return Err(OverlayError::SizeInvalid {
                rel: rel_str,
                value: other.clone(),
            });
        }
    };

    let segments: Vec<&str> = rel.segments().collect();
    let (leaf, parents) = segments.split_last().ok_or(OverlayError::RelPathInvalid {
        value: Value::String(rel_str.clone()),
    })?;
    let file = FileRef::Listed {
        rel: rel_str.clone(),
    };
    let mut cur: Option<OwnedFd> = None;
    for (depth, part) in parents.iter().enumerate() {
        let prefix = segments[..=depth].join("/");
        let parent = cur.as_ref().map_or(root, AsFd::as_fd);
        let next =
            open_dir_at(parent, os_name(part.as_bytes())).map_err(|err| {
                match lstat_at(parent, os_name(part.as_bytes())).map(|st| file_type(&st)) {
                    Ok(FileType::Symlink) => OverlayError::TraversesSymlink {
                        prefix: prefix.clone(),
                    },
                    _ => OverlayError::FileOpenFailed {
                        file: file.clone(),
                        errno: errno(err),
                    },
                }
            })?;
        implied.insert(prefix);
        cur = Some(next);
    }
    let parent = cur.as_ref().map_or(root, AsFd::as_fd);
    let fd = open_regular_at(parent, os_name(leaf.as_bytes())).map_err(|e| open_error(&file, e))?;
    let (actual, actual_size) = hash_regular_bounded(fd.as_fd(), MAX_OVERLAY_FILE_BYTES)
        .map_err(|e| read_error(&file, e))?;
    if !expected.ct_eq(&actual) {
        return Err(OverlayError::FileDigestMismatch {
            rel: rel_str,
            expected,
            actual,
        });
    }
    if let Some(expected) = expected_size
        && expected != actual_size
    {
        return Err(OverlayError::SizeMismatch {
            rel: rel_str,
            expected,
            actual: actual_size,
        });
    }
    Ok(rel_str)
}

struct Frame {
    fd: OwnedFd,
    rel: Vec<u8>,
    names: std::vec::IntoIter<Vec<u8>>,
}

fn child_rel(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent.is_empty() {
        name.to_vec()
    } else {
        [parent, b"/", name].concat()
    }
}

/// Depth-first, name-sorted audit; descends into a directory as soon as it is seen.
fn audit_tree(
    root: OwnedFd,
    listed: &BTreeSet<String>,
    implied: &BTreeSet<String>,
) -> Result<(), OverlayError> {
    let implied: HashSet<&[u8]> = implied.iter().map(|s| s.as_bytes()).collect();
    let mut allowed: HashSet<&[u8]> = listed.iter().map(|s| s.as_bytes()).collect();
    allowed.insert(OVERLAY_MANIFEST_NAME.as_bytes());

    let names = list_dir_sorted(root.as_fd()).map_err(|e| OverlayError::ScanFailed {
        dir: WalkPath(Vec::new()),
        errno: errno(e),
    })?;
    let mut stack = vec![Frame {
        fd: root,
        rel: Vec::new(),
        names: names.into_iter(),
    }];
    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.names.next() else {
            stack.pop();
            continue;
        };
        let rel = child_rel(&frame.rel, &name);
        let st = lstat_at(frame.fd.as_fd(), os_name(&name)).map_err(|e| {
            OverlayError::EntryStatFailed {
                path: WalkPath(rel.clone()),
                errno: errno(e),
            }
        })?;
        match file_type(&st) {
            FileType::Symlink => {
                return Err(OverlayError::UnlistedSymlink {
                    path: WalkPath(rel),
                });
            }
            FileType::Directory => {
                if !implied.contains(rel.as_slice()) {
                    return Err(OverlayError::UnlistedDirectory {
                        path: WalkPath(rel),
                    });
                }
                let scan_failed = |e: Errno| OverlayError::ScanFailed {
                    dir: WalkPath(rel.clone()),
                    errno: errno(e),
                };
                let fd = open_dir_at(frame.fd.as_fd(), os_name(&name)).map_err(scan_failed)?;
                let names = list_dir_sorted(fd.as_fd()).map_err(scan_failed)?;
                stack.push(Frame {
                    fd,
                    rel,
                    names: names.into_iter(),
                });
            }
            FileType::RegularFile => {
                if !allowed.contains(rel.as_slice()) {
                    return Err(OverlayError::UnlistedFile {
                        path: WalkPath(rel),
                    });
                }
            }
            _ => {
                return Err(OverlayError::SpecialEntry {
                    path: WalkPath(rel),
                });
            }
        }
    }
    Ok(())
}
