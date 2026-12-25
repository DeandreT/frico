// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Descriptor-confined shape and content checks for previously staged artifacts.
//!
//! A caller supplies the directory capability and the expected records. Matching them establishes
//! consistency; only a caller with independent provenance can use that match as a trust decision.
//! This layer knows neither target package roles nor policies for DSP/standalone payload identities.

pub(crate) mod clean_base;
pub(crate) mod gamescope;
mod materialized;

use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{Dir, FileType, Stat, fstat, readlinkat_raw};
use rustix::io::Errno;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::confined::{
    BoundedReadError, RegularOpenError, file_type, hash_regular_from_start, lstat_at, open_dir_at,
    open_regular_at, os_name, python_name_order,
};
use crate::digest::Sha256Digest;

const MAX_TARGET_ENTRIES: usize = 32_768;
pub const MAX_NATIVE_FILES: usize = 64;
const MAX_DEPTH: usize = 64;
const MAX_PATH_BYTES: usize = 4096;
const MAX_LINK_BYTES: usize = 4096;
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Directory and symlink semantics differ for the existing target and native surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreePolicy {
    /// `overlay/` and its directories are 0755; exact listed leaves, with virtual-root symlinks.
    TargetOverlay,
    /// A private flat native directory, allowing only explicitly listed regular files.
    NativeReports,
}

impl TreePolicy {
    fn entry_limit(self) -> usize {
        match self {
            Self::TargetOverlay => MAX_TARGET_ENTRIES,
            Self::NativeReports => MAX_NATIVE_FILES,
        }
    }
}

/// Expected metadata already validated by the caller's manifest/schema layer.
#[derive(Clone, Copy, Debug)]
pub enum ExpectedNode<'a> {
    File {
        mode: Option<u16>,
        sha256: Sha256Digest,
        size: u64,
    },
    Symlink {
        target: &'a str,
    },
}

/// A canonical, slash-separated path and its expected metadata.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedEntry<'a> {
    pub path: &'a str,
    pub node: ExpectedNode<'a>,
}

/// The first structural or I/O failure. Indexes refer only to entries supplied by the caller.
/// No inspected pathname, link text, or file content is included.
#[derive(Debug, PartialEq, Eq)]
pub enum TreeError {
    InvalidEntry {
        index: usize,
    },
    DuplicateEntry {
        index: usize,
    },
    EntryLimit,
    DepthLimit,
    InvalidFileLimit,
    ByteLimit,
    RootMode,
    DirectoryMode,
    UnexpectedEntry,
    MissingEntry {
        index: usize,
    },
    EntryKind,
    TargetKind {
        index: usize,
    },
    EntryMode {
        index: usize,
    },
    LinkTarget {
        index: usize,
    },
    Changed,
    Io(Errno),
    OpenFile {
        index: usize,
        error: RegularOpenError,
    },
    ReadFile {
        index: usize,
        error: BoundedReadError,
    },
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TreeError {}

/// Conclusions about the tree, in terms of caller-supplied record indexes only.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct TreeReport {
    pub checked_files: usize,
    pub checked_symlinks: usize,
    pub checked_dirs: usize,
    pub mismatched_files: Vec<usize>,
    /// Identifies canonical target manifest records; independent trust is not implied.
    pub canonical_tree_sha256: Option<Sha256Digest>,
    #[serde(skip)]
    pub(crate) target_files: Vec<TargetFile>,
}

/// Bind a subsequent caller-local content inspection to the file Rust hashed.
pub(crate) type FileStamp = [i128; 8];

pub(crate) fn file_stamp(stat: &Stat) -> FileStamp {
    [
        stat.st_dev.into(),
        stat.st_ino.into(),
        stat.st_mode.into(),
        stat.st_size.into(),
        stat.st_mtime.into(),
        stat.st_mtime_nsec.into(),
        stat.st_ctime.into(),
        stat.st_ctime_nsec.into(),
    ]
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TargetFile {
    index: usize,
    stamp: FileStamp,
    /// Emit the observed digest only for a mismatched listed file.
    wrong_sha256: Option<Sha256Digest>,
}

impl TreeReport {
    #[must_use]
    pub fn matches(&self) -> bool {
        self.mismatched_files.is_empty()
    }
}

/// Check the exact staged set and verify file digest and size from bounded reads of pinned inodes.
///
/// The whole shape is checked before opening any leaf for reading. A second descriptor-confined
/// pass reads only listed regular files, observes namespace replacements, and rejects partial
/// reads or an inode that changes during a read. This is not a filesystem snapshot: callers
/// must keep the stage private and quiescent, and must verify any later use of the returned facts.
pub fn verify_staged_tree(
    root: BorrowedFd<'_>,
    policy: TreePolicy,
    expected: &[ExpectedEntry<'_>],
    max_file_bytes: u64,
) -> Result<TreeReport, TreeError> {
    verify_staged_tree_with_file_limit(root, policy, expected, max_file_bytes, None)
}

pub(crate) fn verify_staged_tree_with_file_limit(
    root: BorrowedFd<'_>,
    policy: TreePolicy,
    expected: &[ExpectedEntry<'_>],
    max_file_bytes: u64,
    file_limit: Option<(usize, u64)>,
) -> Result<TreeReport, TreeError> {
    if max_file_bytes == 0 || max_file_bytes > MAX_FILE_BYTES {
        return Err(TreeError::InvalidFileLimit);
    }
    let by_name = index_entries(policy, expected)?;
    let root_stat = fstat(root).map_err(TreeError::Io)?;
    let root_mode = root_stat.st_mode & 0o7777;
    if file_type(&root_stat) != FileType::Directory
        || match policy {
            TreePolicy::NativeReports => root_mode & 0o077 != 0,
            TreePolicy::TargetOverlay => root_mode != 0o755,
        }
    {
        return Err(TreeError::RootMode);
    }
    let mut walk = Walk {
        policy,
        by_name,
        expected,
        dirs: BTreeMap::from([(Vec::new(), root_stat)]),
        seen: vec![None; expected.len()],
        remaining: policy.entry_limit(),
    };
    walk.scan(root, b"", 0)?;
    if let Some(index) = walk.seen.iter().position(Option::is_none) {
        return Err(TreeError::MissingEntry { index });
    }
    let mut report = TreeReport {
        checked_files: 0,
        checked_symlinks: 0,
        checked_dirs: walk.dirs.len(),
        mismatched_files: Vec::new(),
        canonical_tree_sha256: (policy == TreePolicy::TargetOverlay)
            .then(|| canonical_tree_digest(expected)),
        target_files: Vec::new(),
    };
    let mut remaining_bytes = MAX_TOTAL_FILE_BYTES;
    for (index, entry) in expected.iter().enumerate() {
        let seen = walk.seen[index]
            .as_ref()
            .ok_or(TreeError::MissingEntry { index })?;
        match entry.node {
            ExpectedNode::File { mode, sha256, size } => {
                if mode.is_some_and(|mode| u32::from(mode) != seen.st_mode & 0o7777) {
                    return Err(TreeError::EntryMode { index });
                }
                let actual_size = u64::try_from(seen.st_size).map_err(|_| TreeError::Changed)?;
                if actual_size > remaining_bytes {
                    return Err(TreeError::ByteLimit);
                }
                let cap = remaining_bytes.min(max_file_bytes);
                let cap = match file_limit {
                    Some((limited_index, limit)) if limited_index == index => cap.min(limit),
                    _ => cap,
                };
                let (actual_sha256, n) =
                    verify_file(root, &walk.dirs, index, entry.path, seen, cap)?;
                remaining_bytes -= n;
                report.checked_files += 1;
                let wrong_sha = !actual_sha256.ct_eq(&sha256);
                if wrong_sha || n != size {
                    report.mismatched_files.push(index);
                }
                if policy == TreePolicy::TargetOverlay {
                    report.target_files.push(TargetFile {
                        index,
                        stamp: file_stamp(seen),
                        wrong_sha256: wrong_sha.then_some(actual_sha256),
                    });
                }
            }
            ExpectedNode::Symlink { .. } => report.checked_symlinks += 1,
        }
    }
    // Check directory entries again so a replacement after its first read does not silently
    // stand for the previously observed tree. Re-open with no-follow and compare metadata.
    for path in walk.dirs.keys() {
        check_directory_path(root, &walk.dirs, path)?;
    }
    Ok(report)
}

fn index_entries<'a>(
    policy: TreePolicy,
    entries: &[ExpectedEntry<'a>],
) -> Result<BTreeMap<&'a [u8], usize>, TreeError> {
    if entries.len() > policy.entry_limit() {
        return Err(TreeError::EntryLimit);
    }
    let mut index = BTreeMap::new();
    for (i, entry) in entries.iter().enumerate() {
        let path = entry.path;
        if path.is_empty()
            || path.len() > MAX_PATH_BYTES
            || path.contains('\0')
            || path
                .split('/')
                .any(|part| matches!(part, "" | "." | "..") || part.len() > 255)
            || match (policy, entry.node) {
                (TreePolicy::NativeReports, ExpectedNode::File { mode: None, .. }) => {
                    path.contains('/')
                }
                (TreePolicy::NativeReports, _) => true,
                (TreePolicy::TargetOverlay, ExpectedNode::File { mode, .. }) => {
                    !matches!(mode, Some(0o644 | 0o755))
                }
                (TreePolicy::TargetOverlay, ExpectedNode::Symlink { target }) => {
                    !valid_virtual_target(path, target)
                }
            }
        {
            return Err(TreeError::InvalidEntry { index: i });
        }
        if index.insert(path.as_bytes(), i).is_some() {
            return Err(TreeError::DuplicateEntry { index: i });
        }
    }
    Ok(index)
}

fn valid_virtual_target(link: &str, target: &str) -> bool {
    if target.is_empty() || target.len() > MAX_LINK_BYTES || target.contains(['\0', '\n', '\r']) {
        return false;
    }
    let mut depth = if target.starts_with('/') {
        0
    } else {
        link.bytes().filter(|&byte| byte == b'/').count()
    };
    for part in target.split('/') {
        match part {
            "" | "." => (),
            ".." if depth == 0 => return false,
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    true
}

fn canonical_tree_digest(entries: &[ExpectedEntry<'_>]) -> Sha256Digest {
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_unstable_by_key(|entry| entry.path);
    let mut hash = Sha256::new();
    for entry in sorted {
        hash.update(entry.path.as_bytes());
        match entry.node {
            ExpectedNode::File { mode, sha256, .. } => {
                // Target entry validation requires exactly 0644 or 0755.
                hash.update(if mode == Some(0o644) {
                    b"\tfile\t0644\t"
                } else {
                    b"\tfile\t0755\t"
                });
                hash.update(sha256.to_hex().as_bytes());
            }
            ExpectedNode::Symlink { target } => {
                hash.update(b"\tsymlink\t0777\t");
                hash.update(target.as_bytes());
            }
        }
        hash.update(b"\n");
    }
    Sha256Digest::from_bytes(hash.finalize().into())
}

struct Walk<'a> {
    policy: TreePolicy,
    by_name: BTreeMap<&'a [u8], usize>,
    expected: &'a [ExpectedEntry<'a>],
    dirs: BTreeMap<Vec<u8>, Stat>,
    seen: Vec<Option<Stat>>,
    remaining: usize,
}

impl Walk<'_> {
    fn scan(&mut self, dir: BorrowedFd<'_>, prefix: &[u8], depth: usize) -> Result<(), TreeError> {
        if depth >= MAX_DEPTH {
            return Err(TreeError::DepthLimit);
        }
        for name in bounded_names(dir, &mut self.remaining)? {
            let mut rel = prefix.to_vec();
            if !rel.is_empty() {
                rel.push(b'/');
            }
            rel.extend_from_slice(&name);
            let name = os_name(&name);
            let meta = lstat_at(dir, name).map_err(TreeError::Io)?;
            let kind = file_type(&meta);
            if kind == FileType::Directory && self.policy == TreePolicy::TargetOverlay {
                if let Some(&index) = self.by_name.get(rel.as_slice()) {
                    return Err(TreeError::TargetKind { index });
                }
                if meta.st_mode & 0o7777 != 0o755 {
                    return Err(TreeError::DirectoryMode);
                }
                let child = open_dir_at(dir, name).map_err(TreeError::Io)?;
                same_stat(&meta, &fstat(&child).map_err(TreeError::Io)?)?;
                self.dirs.insert(rel.clone(), meta);
                self.scan(child.as_fd(), &rel, depth + 1)?;
                same_stat(&meta, &lstat_at(dir, name).map_err(TreeError::Io)?)?;
                continue;
            }
            let index = *self
                .by_name
                .get(rel.as_slice())
                .ok_or(TreeError::UnexpectedEntry)?;
            match (self.expected[index].node, kind) {
                (ExpectedNode::File { .. }, FileType::RegularFile) => (),
                (ExpectedNode::Symlink { target }, FileType::Symlink) => {
                    if meta.st_mode & 0o7777 != 0o777 {
                        return Err(TreeError::EntryMode { index });
                    }
                    let mut buf = [0; MAX_LINK_BYTES + 1];
                    let len = readlinkat_raw(dir, name, &mut buf[..]).map_err(TreeError::Io)?;
                    if &buf[..len] != target.as_bytes() {
                        return Err(TreeError::LinkTarget { index });
                    }
                    same_stat(&meta, &lstat_at(dir, name).map_err(TreeError::Io)?)?;
                }
                _ if self.policy == TreePolicy::TargetOverlay => {
                    return Err(TreeError::TargetKind { index });
                }
                _ => return Err(TreeError::EntryKind),
            }
            self.seen[index] = Some(meta);
        }
        Ok(())
    }
}

fn bounded_names(dir: BorrowedFd<'_>, remaining: &mut usize) -> Result<Vec<Vec<u8>>, TreeError> {
    let mut names = Vec::new();
    for item in Dir::read_from(dir).map_err(TreeError::Io)? {
        let entry = item.map_err(TreeError::Io)?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        *remaining = remaining.checked_sub(1).ok_or(TreeError::EntryLimit)?;
        names.push(name.to_vec());
    }
    names.sort_unstable_by(|a, b| python_name_order(a, b));
    Ok(names)
}

pub(crate) fn same_stat(before: &Stat, after: &Stat) -> Result<(), TreeError> {
    if file_stamp(before) == file_stamp(after) {
        Ok(())
    } else {
        Err(TreeError::Changed)
    }
}

fn check_directory_path(
    root: BorrowedFd<'_>,
    dirs: &BTreeMap<Vec<u8>, Stat>,
    path: &[u8],
) -> Result<Option<rustix::fd::OwnedFd>, TreeError> {
    let mut current = None;
    let mut prefix = Vec::new();
    for part in path
        .split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty())
    {
        let parent = current.as_ref().map_or(root, AsFd::as_fd);
        let child = open_dir_at(parent, os_name(part)).map_err(TreeError::Io)?;
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(part);
        same_stat(
            dirs.get(&prefix).ok_or(TreeError::Changed)?,
            &fstat(&child).map_err(TreeError::Io)?,
        )?;
        current = Some(child);
    }
    if current.is_none() {
        same_stat(
            dirs.get(b"".as_slice()).ok_or(TreeError::Changed)?,
            &fstat(root).map_err(TreeError::Io)?,
        )?;
    }
    Ok(current)
}

fn verify_file(
    root: BorrowedFd<'_>,
    dirs: &BTreeMap<Vec<u8>, Stat>,
    index: usize,
    path: &str,
    observed: &Stat,
    limit: u64,
) -> Result<(Sha256Digest, u64), TreeError> {
    let (parents, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = check_directory_path(root, dirs, parents.as_bytes())?;
    let dir = parent.as_ref().map_or(root, AsFd::as_fd);
    hash_listed_file(dir, os_name(name.as_bytes()), index, observed, limit)
}

fn hash_listed_file(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    index: usize,
    observed: &Stat,
    limit: u64,
) -> Result<(Sha256Digest, u64), TreeError> {
    let file = open_regular_at(dir, name).map_err(|error| TreeError::OpenFile { index, error })?;
    same_stat(observed, &fstat(&file).map_err(TreeError::Io)?)?;
    let (sha256, total) = hash_regular_from_start(file.as_fd(), limit)
        .map_err(|error| TreeError::ReadFile { index, error })?;
    same_stat(observed, &fstat(&file).map_err(TreeError::Io)?)?;
    same_stat(observed, &lstat_at(dir, name).map_err(TreeError::Io)?)?;
    if Some(total) != u64::try_from(observed.st_size).ok() {
        return Err(TreeError::Changed);
    }
    Ok((sha256, total))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use crate::confined::open_dir_path;

    use super::*;

    #[test]
    fn replaced_leaf_is_not_accepted_even_if_its_bytes_match() {
        let dir = tempdir().unwrap();
        let root = open_dir_path(dir.path()).unwrap();
        fs::write(dir.path().join("z"), b"same bytes").unwrap();
        let before = lstat_at(root.as_fd(), os_name(b"z")).unwrap();
        fs::rename(dir.path().join("z"), dir.path().join("old")).unwrap();
        fs::write(dir.path().join("z"), b"same bytes").unwrap();
        let dirs = BTreeMap::from([(Vec::new(), fstat(&root).unwrap())]);
        assert_eq!(
            verify_file(root.as_fd(), &dirs, 0, "z", &before, 1024),
            Err(TreeError::Changed),
        );
    }
}
