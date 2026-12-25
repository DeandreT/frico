// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Staged-tree requests for flat native reports and manifest-pinned target overlays.

mod clean_base;
pub(crate) use clean_base::verify_clean_base;
mod gamescope;
pub(crate) use gamescope::verify_gamescope;

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use rustix::fs::fstat;
use serde::{Deserialize, Serialize};

use crate::confined::{
    lstat_at, open_dir_at, open_dir_path, open_regular_at, read_regular_from_start,
};
use crate::digest::Sha256Digest;
use crate::staged_tree::{
    ExpectedEntry, ExpectedNode, FileStamp, MAX_FILE_BYTES, MAX_NATIVE_FILES, TargetFile,
    TreeError, TreePolicy, file_stamp, same_stat, verify_staged_tree,
    verify_staged_tree_with_file_limit,
};

const MAX_TARGET_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_MANIFEST_PIN_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum TreeRequest {
    NativeReports {
        root_hex: String,
        files: Vec<ReportRequest>,
        max_file_bytes: u64,
    },
    TargetOverlay {
        root_hex: String,
        manifest_sha256: String,
        expected_tree_sha256: Option<String>,
        file_limit: Option<(usize, u64)>,
    },
    CleanBase {
        root_hex: String,
        manifest_sha256: String,
    },
    GamescopeMaterialized {
        root_hex: String,
        manifest_sha256: String,
        variant: gamescope::Variant,
        max_file_bytes: u64,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReportRequest {
    name: String,
    sha256: String,
    size_bytes: u64,
}

#[derive(Serialize)]
pub(crate) struct ReportVerdict {
    checked_files: usize,
    mismatched_files: Vec<usize>,
}

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Refusal {
    InvalidTreeInput,
    StagedTreeRefused,
    TargetManifest,
    TargetDirectoryMode,
    TargetUnexpectedEntry,
    TargetInvalidEntry { index: usize },
    TargetMissingEntry { index: usize },
    TargetEntryKind { index: usize },
    TargetEntryMode { index: usize },
    TargetLink { index: usize },
    TargetRead { index: usize },
    TargetLimit,
    CleanBaseRoot,
    CleanBaseManifest,
    CleanBaseChanged,
    CleanBaseLimit,
    GamescopeRoot,
    GamescopeManifest,
    GamescopeChanged,
    GamescopeLimit,
}

impl From<TreeError> for Refusal {
    fn from(error: TreeError) -> Self {
        match error {
            TreeError::RootMode | TreeError::DirectoryMode => Self::TargetDirectoryMode,
            TreeError::UnexpectedEntry => Self::TargetUnexpectedEntry,
            TreeError::InvalidEntry { index } | TreeError::DuplicateEntry { index } => {
                Self::TargetInvalidEntry { index }
            }
            TreeError::MissingEntry { index } => Self::TargetMissingEntry { index },
            TreeError::TargetKind { index } => Self::TargetEntryKind { index },
            TreeError::EntryMode { index } => Self::TargetEntryMode { index },
            TreeError::LinkTarget { index } => Self::TargetLink { index },
            TreeError::OpenFile { index, .. } | TreeError::ReadFile { index, .. } => {
                Self::TargetRead { index }
            }
            TreeError::EntryLimit | TreeError::ByteLimit | TreeError::DepthLimit => {
                Self::TargetLimit
            }
            _ => Self::StagedTreeRefused,
        }
    }
}

fn open_explicit_root(raw: &[u8]) -> Result<OwnedFd, Refusal> {
    const MAX_ROOT_BYTES: usize = 4096;
    if raw.len() > MAX_ROOT_BYTES || raw.contains(&0) {
        return Err(Refusal::InvalidTreeInput);
    }
    let mut components = Path::new(OsStr::from_bytes(raw)).components();
    if components.next() != Some(Component::RootDir) {
        return Err(Refusal::InvalidTreeInput);
    }
    let mut dir = open_dir_path(Path::new("/")).map_err(|_| Refusal::StagedTreeRefused)?;
    let mut depth = 0;
    for part in components {
        let Component::Normal(name) = part else {
            return Err(Refusal::InvalidTreeInput);
        };
        depth += 1;
        if depth > 64 {
            return Err(Refusal::InvalidTreeInput);
        }
        dir = open_dir_at(dir.as_fd(), name).map_err(|_| Refusal::StagedTreeRefused)?;
    }
    if depth == 0 {
        return Err(Refusal::InvalidTreeInput);
    }
    Ok(dir)
}

pub(crate) fn verify_reports(
    root_hex: &str,
    files: &[ReportRequest],
    max_file_bytes: u64,
) -> Result<ReportVerdict, Refusal> {
    if files.is_empty() || files.len() > MAX_NATIVE_FILES {
        return Err(Refusal::InvalidTreeInput);
    }
    let root_bytes = hex::decode(root_hex).map_err(|_| Refusal::InvalidTreeInput)?;
    let expected = files
        .iter()
        .map(|file| {
            let sha256 =
                Sha256Digest::parse_strict(&file.sha256).map_err(|_| Refusal::InvalidTreeInput)?;
            Ok(ExpectedEntry {
                path: &file.name,
                node: ExpectedNode::File {
                    mode: None,
                    sha256,
                    size: file.size_bytes,
                },
            })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let root = open_explicit_root(&root_bytes)?;
    let identity = fstat(&root).map_err(|_| Refusal::StagedTreeRefused)?;
    let report = verify_staged_tree(
        root.as_fd(),
        TreePolicy::NativeReports,
        &expected,
        max_file_bytes,
    )
    .map_err(|_| Refusal::StagedTreeRefused)?;
    let bound = open_explicit_root(&root_bytes)?;
    let bound = fstat(bound).map_err(|_| Refusal::StagedTreeRefused)?;
    same_stat(&identity, &bound).map_err(|_| Refusal::StagedTreeRefused)?;
    Ok(ReportVerdict {
        checked_files: report.checked_files,
        mismatched_files: report.mismatched_files,
    })
}

#[derive(Deserialize)]
struct TargetManifest {
    staged_files: Vec<TargetEntry>,
}

#[derive(Deserialize)]
struct TargetEntry {
    relative_path: String,
    mode: String,
    size_bytes: u64,
    #[serde(flatten)]
    node: TargetNode,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TargetNode {
    File { sha256: String },
    Symlink { linkname: String },
}

impl TargetEntry {
    fn expected(&self) -> Result<ExpectedEntry<'_>, Refusal> {
        let node = match (&self.node, self.mode.as_str()) {
            (TargetNode::File { sha256 }, mode @ ("0644" | "0755")) => ExpectedNode::File {
                mode: Some(if mode == "0644" { 0o644 } else { 0o755 }),
                sha256: Sha256Digest::parse_strict(sha256).map_err(|_| Refusal::TargetManifest)?,
                size: self.size_bytes,
            },
            (TargetNode::Symlink { linkname }, "0777")
                if self.size_bytes == linkname.len() as u64 =>
            {
                ExpectedNode::Symlink { target: linkname }
            }
            _ => return Err(Refusal::TargetManifest),
        };
        Ok(ExpectedEntry {
            path: &self.relative_path,
            node,
        })
    }
}

#[derive(Serialize)]
pub(crate) struct TargetVerdict {
    canonical_tree_sha256: Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree_pin_matched: Option<bool>,
    checked_dirs: usize,
    checked_symlinks: usize,
    overlay_stamp: FileStamp,
    files: Vec<TargetFile>,
}

#[derive(Serialize)]
pub(crate) struct ManifestPinVerdict {
    manifest_sha256: Sha256Digest,
    pin_matched: bool,
}

/// Check the caller's pin against its bounded buffer without opening a path.
pub(crate) fn check_manifest_pin(bytes: &[u8], expected: &str) -> Option<ManifestPinVerdict> {
    if bytes.len() > MAX_MANIFEST_PIN_FRAME_BYTES {
        return None;
    }
    let expected = Sha256Digest::parse_strict(expected).ok()?;
    let manifest_sha256 = Sha256Digest::of(bytes);
    Some(ManifestPinVerdict {
        manifest_sha256,
        pin_matched: manifest_sha256.ct_eq(&expected),
    })
}

/// Python owns the manifest schema. Read only the records from the exact bytes it parsed,
/// avoiding a large stdin request or a permission to inherit the caller's descriptors.
pub(crate) fn verify_target(
    root_hex: &str,
    manifest_sha256: &str,
    expected_tree_sha256: Option<&str>,
    file_limit: Option<(usize, u64)>,
) -> Result<TargetVerdict, Refusal> {
    let pin = Sha256Digest::parse_strict(manifest_sha256).map_err(|_| Refusal::InvalidTreeInput)?;
    let tree_pin = expected_tree_sha256
        .map(Sha256Digest::parse_strict)
        .transpose()
        .map_err(|_| Refusal::InvalidTreeInput)?;
    let raw = hex::decode(root_hex).map_err(|_| Refusal::InvalidTreeInput)?;
    let stage = open_explicit_root(&raw)?;
    let stage_stat = fstat(&stage).map_err(|_| Refusal::StagedTreeRefused)?;
    if stage_stat.st_mode & 0o077 != 0 {
        return Err(Refusal::StagedTreeRefused);
    }
    let name = OsStr::new("manifest.json");
    let manifest = open_regular_at(stage.as_fd(), name).map_err(|_| Refusal::TargetManifest)?;
    let manifest_stat = fstat(&manifest).map_err(|_| Refusal::TargetManifest)?;
    let bytes = read_regular_from_start(manifest.as_fd(), MAX_TARGET_MANIFEST_BYTES as u64)
        .map_err(|_| Refusal::TargetManifest)?;
    if !Sha256Digest::of(&bytes).ct_eq(&pin) {
        return Err(Refusal::TargetManifest);
    }
    let manifest: TargetManifest =
        serde_json::from_slice(&bytes).map_err(|_| Refusal::TargetManifest)?;
    let expected = manifest
        .staged_files
        .iter()
        .map(TargetEntry::expected)
        .collect::<Result<Vec<_>, _>>()?;
    if expected.is_empty() {
        return Err(Refusal::TargetManifest);
    }
    if let Some((index, limit)) = file_limit
        && (limit == 0
            || limit > MAX_FILE_BYTES
            || !matches!(
                expected.get(index).map(|entry| entry.node),
                Some(ExpectedNode::File { .. })
            ))
    {
        return Err(Refusal::InvalidTreeInput);
    }
    let overlay_name = OsStr::new("overlay");
    let overlay =
        open_dir_at(stage.as_fd(), overlay_name).map_err(|_| Refusal::StagedTreeRefused)?;
    let overlay_stat = fstat(&overlay).map_err(|_| Refusal::StagedTreeRefused)?;
    let report = verify_staged_tree_with_file_limit(
        overlay.as_fd(),
        TreePolicy::TargetOverlay,
        &expected,
        MAX_FILE_BYTES,
        file_limit,
    )?;
    let bound = open_explicit_root(&raw)?;
    same_stat(
        &stage_stat,
        &fstat(&bound).map_err(|_| Refusal::StagedTreeRefused)?,
    )?;
    same_stat(
        &overlay_stat,
        &lstat_at(bound.as_fd(), overlay_name).map_err(|_| Refusal::StagedTreeRefused)?,
    )?;
    same_stat(
        &manifest_stat,
        &lstat_at(bound.as_fd(), name).map_err(|_| Refusal::TargetManifest)?,
    )?;
    let canonical_tree_sha256 = report
        .canonical_tree_sha256
        .ok_or(Refusal::StagedTreeRefused)?;
    Ok(TargetVerdict {
        canonical_tree_sha256,
        tree_pin_matched: tree_pin.map(|pin| canonical_tree_sha256.ct_eq(&pin)),
        checked_dirs: report.checked_dirs,
        checked_symlinks: report.checked_symlinks,
        overlay_stamp: file_stamp(&overlay_stat),
        files: report.target_files,
    })
}
