// SPDX-License-Identifier: MIT

use std::collections::HashSet;
use std::os::fd::AsFd;
use std::path::{Component, Path};

use rustix::fs::fstat;
use serde::{Deserialize, Serialize};

use crate::common::{
    FricoError, hash_open_regular_fd, open_confined_dir_with_safe_ancestors,
    open_confined_regular_ro, parse_bounded_json_fd,
};

const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 15;
const PARTITION_ROLES: &[&str] = &[
    "abl_a", "abl_b", "boot_a", "boot_b", "devinfo", "dtbo_a", "dtbo_b", "modemst1", "modemst2",
    "persist", "vbmeta_a", "vbmeta_b",
];
const REFERENCE_ROLES: &[&str] = &["gpt_layout", "stock_archive"];
const ADDITIONAL_SCOPED_PARTITION_ROLES: &[&str] = &[
    "abl",
    "boot",
    "dtbo",
    "vbmeta",
    "recovery",
    "recovery_a",
    "recovery_b",
];

#[derive(Deserialize)]
#[serde(tag = "schema_version", deny_unknown_fields)]
enum Manifest {
    #[serde(rename = "frico.recovery.manifest.v1")]
    Checklist { files: Vec<Entry> },
    #[serde(rename = "frico.recovery.manifest.v2")]
    Scoped {
        requested_partition_roles: Vec<String>,
        files: Vec<Entry>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    role: String,
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RecoveryEvidence {
    Checklist(RecoveryChecklistEvidence),
    Scoped(ScopedRecoveryEvidence),
}

impl RecoveryEvidence {
    pub(super) fn matched_file_count(&self) -> usize {
        match self {
            Self::Checklist(evidence) => evidence.matched_file_count,
            Self::Scoped(evidence) => evidence.matched_file_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryChecklistEvidence {
    pub scope: &'static str,
    pub matched_file_count: usize,
    pub matched_byte_count: u64,
    pub stock_archive_reference_matched: bool,
    pub gpt_layout_reference_matched: bool,
    pub unslotted_abl_reference_matched: bool,
    pub matched_partition_role_count: usize,
    pub missing_partition_roles: Vec<&'static str>,
    pub checklist_complete: bool,
    pub stock_provenance_verified: bool,
    pub restore_capability_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopedRecoveryEvidence {
    pub scope: &'static str,
    pub matched_file_count: usize,
    pub matched_byte_count: u64,
    pub stock_archive_reference_matched: bool,
    pub gpt_layout_reference_matched: bool,
    pub requested_partition_roles: Vec<&'static str>,
    pub matched_partition_roles: Vec<&'static str>,
    pub missing_partition_roles: Vec<&'static str>,
    pub scope_complete: bool,
    pub stock_provenance_verified: bool,
    pub restore_capability_verified: bool,
}

fn invalid() -> FricoError {
    FricoError::new(
        "INVALID_RECOVERY_MANIFEST",
        "Recovery manifest has an invalid schema or entry.",
    )
}

fn unsafe_path() -> FricoError {
    FricoError::new(
        "UNSAFE_RECOVERY_PATH",
        "A recovery input is missing, unsafe, or not private to the current owner.",
    )
}

fn mismatch() -> FricoError {
    FricoError::new(
        "RECOVERY_REFERENCE_MISMATCH",
        "A recovery file failed its size or SHA-256 check.",
    )
}

fn valid_path(path: &str) -> bool {
    fn lower_alnum(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    path.len() <= 192
        && path.split('/').count() <= 4
        && path.split('/').all(|segment| {
            let bytes = segment.as_bytes();
            bytes.len() <= 64
                && bytes.first().copied().is_some_and(lower_alnum)
                && bytes
                    .iter()
                    .all(|&byte| lower_alnum(byte) || matches!(byte, b'.' | b'_' | b'-'))
        })
}

fn validate_requested_roles(input: Vec<String>) -> Result<Vec<&'static str>, FricoError> {
    if !(1..=MAX_FILES).contains(&input.len()) {
        return Err(invalid());
    }
    let mut requested = Vec::with_capacity(input.len());
    let mut seen = HashSet::new();
    for role in &input {
        let canonical = PARTITION_ROLES
            .iter()
            .chain(ADDITIONAL_SCOPED_PARTITION_ROLES)
            .copied()
            .find(|&label| label == role)
            .ok_or_else(invalid)?;
        if !seen.insert(canonical) {
            return Err(invalid());
        }
        requested.push(canonical);
    }
    if requested.iter().any(|role| {
        role.strip_suffix("_a")
            .or_else(|| role.strip_suffix("_b"))
            .is_some_and(|unsuffixed| seen.contains(unsuffixed))
    }) {
        return Err(invalid());
    }
    Ok(requested)
}

pub(super) fn verify_manifest(path: &Path) -> Result<RecoveryEvidence, FricoError> {
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(unsafe_path());
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(unsafe_path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root = open_confined_dir_with_safe_ancestors(parent).map_err(|_| unsafe_path())?;
    let (manifest, manifest_size) =
        open_confined_regular_ro(root.as_fd(), name, true, true).map_err(|_| unsafe_path())?;
    if manifest_size == 0 || manifest_size > MAX_MANIFEST_BYTES {
        return Err(invalid());
    }
    let metadata = fstat(&manifest).map_err(|_| unsafe_path())?;
    let mut seen = HashSet::from([(metadata.st_dev, metadata.st_ino)]);
    let document: Manifest = parse_bounded_json_fd(
        manifest.as_fd(),
        MAX_MANIFEST_BYTES,
        "INVALID_RECOVERY_MANIFEST",
    )
    .map_err(|_| invalid())?;
    let (files, requested) = match document {
        Manifest::Checklist { files } => (files, None),
        Manifest::Scoped {
            requested_partition_roles,
            files,
        } => (
            files,
            Some(validate_requested_roles(requested_partition_roles)?),
        ),
    };
    if files.len() > MAX_FILES || (requested.is_none() && files.is_empty()) {
        return Err(invalid());
    }

    let mut roles = HashSet::new();
    let mut paths = HashSet::new();
    let mut total_bytes = 0_u64;
    for entry in &files {
        let role = entry.role.as_str();
        let partition_role_allowed = match &requested {
            Some(requested) => requested.contains(&role),
            None => PARTITION_ROLES.contains(&role) || role == "abl",
        };
        total_bytes = total_bytes.checked_add(entry.size).ok_or_else(invalid)?;
        if !(partition_role_allowed || REFERENCE_ROLES.contains(&role))
            || !roles.insert(role)
            || !valid_path(&entry.path)
            || !paths.insert(entry.path.as_str())
            || entry.size == 0
            || total_bytes > MAX_TOTAL_BYTES
            || entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid());
        }
    }
    for entry in &files {
        let (file, size) = open_confined_regular_ro(root.as_fd(), &entry.path, true, true)
            .map_err(|_| unsafe_path())?;
        let metadata = fstat(&file).map_err(|_| unsafe_path())?;
        if !seen.insert((metadata.st_dev, metadata.st_ino)) {
            return Err(unsafe_path());
        }
        if size != entry.size {
            return Err(mismatch());
        }
        let digest =
            hash_open_regular_fd(file.as_fd(), Some(entry.size)).map_err(|_| mismatch())?;
        if digest.bytes != entry.size || digest.sha256 != entry.sha256 {
            return Err(mismatch());
        }
    }

    let stock_archive_reference_matched = roles.contains("stock_archive");
    let gpt_layout_reference_matched = roles.contains("gpt_layout");
    if let Some(requested) = requested {
        let (matched_partition_roles, missing_partition_roles): (Vec<_>, Vec<_>) = requested
            .iter()
            .copied()
            .partition(|role| roles.contains(role));
        return Ok(RecoveryEvidence::Scoped(ScopedRecoveryEvidence {
            scope: "requested_partition_roles",
            matched_file_count: files.len(),
            matched_byte_count: total_bytes,
            stock_archive_reference_matched,
            gpt_layout_reference_matched,
            requested_partition_roles: requested,
            matched_partition_roles,
            scope_complete: missing_partition_roles.is_empty(),
            missing_partition_roles,
            stock_provenance_verified: false,
            restore_capability_verified: false,
        }));
    }

    let missing_partition_roles: Vec<_> = PARTITION_ROLES
        .iter()
        .copied()
        .filter(|role| !roles.contains(role))
        .collect();
    Ok(RecoveryEvidence::Checklist(RecoveryChecklistEvidence {
        scope: "listed_reference_bytes_only",
        matched_file_count: files.len(),
        matched_byte_count: total_bytes,
        stock_archive_reference_matched,
        gpt_layout_reference_matched,
        unslotted_abl_reference_matched: roles.contains("abl"),
        matched_partition_role_count: PARTITION_ROLES.len() - missing_partition_roles.len(),
        checklist_complete: stock_archive_reference_matched
            && gpt_layout_reference_matched
            && missing_partition_roles.is_empty(),
        missing_partition_roles,
        stock_provenance_verified: false,
        restore_capability_verified: false,
    }))
}
