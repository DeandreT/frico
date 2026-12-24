// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Restricted stdin operation for explicit native report directories.

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use rustix::fs::fstat;
use serde::{Deserialize, Serialize};

use crate::confined::{open_dir_at, open_dir_path};
use crate::digest::Sha256Digest;
use crate::staged_tree::{
    ExpectedEntry, ExpectedNode, MAX_NATIVE_FILES, TreePolicy, same_stat, verify_staged_tree,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Policy {
    NativeReports,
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

pub(crate) fn verify(
    root_hex: &str,
    policy: Policy,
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
        .collect::<Result<Vec<_>, _>>()?;
    let root = open_explicit_root(&root_bytes)?;
    let identity = fstat(&root).map_err(|_| Refusal::StagedTreeRefused)?;
    let policy = match policy {
        Policy::NativeReports => TreePolicy::NativeReports,
    };
    let report = verify_staged_tree(root.as_fd(), policy, &expected, max_file_bytes)
        .map_err(|_| Refusal::StagedTreeRefused)?;
    let bound = open_explicit_root(&root_bytes)?;
    let bound = fstat(bound).map_err(|_| Refusal::StagedTreeRefused)?;
    same_stat(&identity, &bound).map_err(|_| Refusal::StagedTreeRefused)?;
    Ok(ReportVerdict {
        checked_files: report.checked_files,
        mismatched_files: report.mismatched_files,
    })
}
