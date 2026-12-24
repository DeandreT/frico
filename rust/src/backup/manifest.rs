// SPDX-License-Identifier: MIT
//! Confined reading and validation of backup and snapshot manifests.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;

use crate::common::{
    FricoError, MAX_BACKUP_FILES, MAX_MANIFEST_BYTES, MAX_PATH_DEPTH, parse_bounded_json_fd,
    validate_posix_relpath,
};

use super::{
    BackupFormat, RecordedSourceDigests, SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION, V1_MANIFEST_FILENAME, V1_MANIFEST_SCHEMA_VERSION,
    fstat_checked, is_private_owner,
};

const V1_MANIFEST_CSTR: &CStr = c"backup-manifest.json";
const SNAPSHOT_MANIFEST_CSTR: &CStr = c"snapshot-manifest.json";
const PAYLOAD_DIRNAME: &str = "files";
const REMOTE_STORAGE_ROOT: &str = "/storage/emulated/0";

const SNAPSHOT_SOURCE_DIGEST_MATCHED: &str = "matched";
const SNAPSHOT_SOURCE_DIGEST_CHANGED: &str = "changed_on_device_after_pull";

const ALLOWED_SHARED_FOLDERS: &[&str] = &[
    "DCIM",
    "Pictures",
    "Movies",
    "Recordings",
    "Documents",
    "Download",
    "download",
    "Music",
];

const MAX_RELPATH_CHARS: usize = 1_024;
const MAX_SEGMENT_UTF8_BYTES: usize = 255;

#[derive(Debug)]
pub(super) struct ValidatedEntry {
    pub(super) relpath: String,
    pub(super) size: u64,
    pub(super) sha256: String,
}

#[derive(Debug)]
pub(super) struct LoadedManifest {
    pub(super) entries: Vec<ValidatedEntry>,
    pub(super) total_bytes: u64,
    pub(super) permission_issues: usize,
    pub(super) recorded_source_digests: Option<RecordedSourceDigests>,
}

#[derive(Debug, Deserialize)]
struct RawV1Manifest {
    schema_version: String,
    payload_root: String,
    file_count: usize,
    total_bytes: u64,
    coverage: RawV1Coverage,
    files: Vec<RawV1FileEntry>,
}

#[derive(Debug, Deserialize)]
struct RawV1Coverage {
    full_os_backup: bool,
    implies_install_readiness: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV1FileEntry {
    relpath: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct RawSnapshotManifest {
    schema_version: String,
    payload_root: String,
    source_root: String,
    full_os_or_internal_data_backup: bool,
    is_frico_allowlist_backup: bool,
    implies_install_readiness: bool,
    file_count: usize,
    total_bytes: u64,
    files: Vec<RawSnapshotFileEntry>,
}

#[derive(Debug, Deserialize)]
struct RawSnapshotFileEntry {
    relpath: String,
    size: u64,
    sha256: String,
    source_digest_status: String,
    source_sha256_verified: bool,
    #[serde(default, deserialize_with = "deserialize_present_bool")]
    transient_size_changed: Option<bool>,
}

fn deserialize_present_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

pub(super) fn detect_backup_format(top_names: &[CString]) -> Result<BackupFormat, FricoError> {
    let has_v1 = top_names
        .iter()
        .any(|name| name.as_bytes() == V1_MANIFEST_FILENAME.as_bytes());
    let has_snapshot = top_names
        .iter()
        .any(|name| name.as_bytes() == SNAPSHOT_MANIFEST_FILENAME.as_bytes());

    match (has_v1, has_snapshot) {
        (true, true) => Err(FricoError::new(
            "BACKUP_MANIFEST_AMBIGUOUS",
            "Archive directory contains both backup-manifest.json and snapshot-manifest.json.",
        )),
        (false, false) => Err(FricoError::new(
            "BACKUP_MANIFEST_MISSING",
            "Archive directory contains neither backup-manifest.json nor snapshot-manifest.json.",
        )),
        (true, false) => Ok(BackupFormat::FricoAllowlistBackupV1),
        (false, true) => Ok(BackupFormat::OwnerSharedSnapshotV1),
    }
}

pub(super) fn classify_extra_top_entries(
    root_fd: BorrowedFd<'_>,
    top_names: &[CString],
    format: BackupFormat,
) -> (usize, usize) {
    let expected_manifest = match format {
        BackupFormat::FricoAllowlistBackupV1 => V1_MANIFEST_FILENAME.as_bytes(),
        BackupFormat::OwnerSharedSnapshotV1 => SNAPSHOT_MANIFEST_FILENAME.as_bytes(),
    };
    let mut unexpected_count = 0usize;
    let mut unsafe_entry_count = 0usize;

    for name in top_names {
        let bytes = name.as_bytes();
        if bytes == expected_manifest || bytes == PAYLOAD_DIRNAME.as_bytes() {
            continue;
        }
        if std::str::from_utf8(bytes).is_err() {
            unsafe_entry_count += 1;
            continue;
        }
        match fs::statat(root_fd, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => match FileType::from_raw_mode(st.st_mode) {
                FileType::RegularFile | FileType::Directory => unexpected_count += 1,
                _ => unsafe_entry_count += 1,
            },
            Err(_) => unsafe_entry_count += 1,
        }
    }

    (unexpected_count, unsafe_entry_count)
}

fn open_manifest_regular_fd(
    root_fd: BorrowedFd<'_>,
    format: BackupFormat,
    euid: u32,
) -> Result<(OwnedFd, usize), FricoError> {
    let (manifest_cstr, tamper_code, invalid_code, unreadable_code) = match format {
        BackupFormat::FricoAllowlistBackupV1 => (
            V1_MANIFEST_CSTR,
            "BACKUP_TAMPER_DETECTED",
            "BACKUP_MANIFEST_INVALID",
            "BACKUP_MANIFEST_UNREADABLE",
        ),
        BackupFormat::OwnerSharedSnapshotV1 => (
            SNAPSHOT_MANIFEST_CSTR,
            "SNAPSHOT_TAMPER_DETECTED",
            "SNAPSHOT_MANIFEST_INVALID",
            "SNAPSHOT_MANIFEST_UNREADABLE",
        ),
    };

    let fd = fs::openat(
        root_fd,
        manifest_cstr,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if matches!(err, Errno::LOOP | Errno::NXIO | Errno::NODEV | Errno::ISDIR) {
            FricoError::new(
                tamper_code,
                "Archive manifest is a symlink, directory, or non-regular special file.",
            )
        } else if fs::statat(root_fd, manifest_cstr, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) != FileType::RegularFile)
        {
            FricoError::new(
                tamper_code,
                "Archive manifest is a symlink or non-regular special file.",
            )
        } else {
            FricoError::new(unreadable_code, "Unable to open private archive manifest.")
        }
    })?;

    let st = fstat_checked(
        fd.as_fd(),
        unreadable_code,
        "Unable to inspect private archive manifest metadata.",
    )?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_nlink != 1 {
        return Err(FricoError::new(
            tamper_code,
            "Archive manifest is not a single-link regular file.",
        ));
    }

    let size = u64::try_from(st.st_size)
        .map_err(|_| FricoError::new(invalid_code, "Archive manifest reported a negative size."))?;
    if size == 0 || size > MAX_MANIFEST_BYTES {
        return Err(FricoError::new(
            invalid_code,
            "Archive manifest size is empty or exceeds the bounded manifest limit.",
        ));
    }

    let perm_issues = usize::from(!is_private_owner(&st, euid));
    Ok((fd, perm_issues))
}

pub(super) fn load_and_validate_manifest(
    root_fd: BorrowedFd<'_>,
    format: BackupFormat,
    euid: u32,
) -> Result<LoadedManifest, FricoError> {
    let (fd, permission_issues) = open_manifest_regular_fd(root_fd, format, euid)?;
    match format {
        BackupFormat::FricoAllowlistBackupV1 => {
            let raw: RawV1Manifest =
                parse_bounded_json_fd(fd.as_fd(), MAX_MANIFEST_BYTES, "BACKUP_MANIFEST_INVALID")?;
            validate_v1_manifest(raw, permission_issues)
        }
        BackupFormat::OwnerSharedSnapshotV1 => {
            let raw: RawSnapshotManifest =
                parse_bounded_json_fd(fd.as_fd(), MAX_MANIFEST_BYTES, "SNAPSHOT_MANIFEST_INVALID")?;
            validate_snapshot_manifest(raw, permission_issues)
        }
    }
}

fn validate_v1_manifest(
    raw: RawV1Manifest,
    permission_issues: usize,
) -> Result<LoadedManifest, FricoError> {
    if raw.schema_version != V1_MANIFEST_SCHEMA_VERSION {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest schema_version is unsupported.",
        ));
    }
    if raw.payload_root != PAYLOAD_DIRNAME {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest payload_root must equal 'files'.",
        ));
    }
    if raw.coverage.full_os_backup || raw.coverage.implies_install_readiness {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest coverage flags must declare full_os_backup=false and implies_install_readiness=false.",
        ));
    }
    if raw.files.is_empty() {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_EMPTY",
            "Backup manifest has no file entries; refusing empty backup.",
        ));
    }
    if raw.files.len() > MAX_BACKUP_FILES {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest entry count exceeds bounded safety limit.",
        ));
    }

    let mut entries = Vec::with_capacity(raw.files.len());
    let mut seen = HashSet::with_capacity(raw.files.len());
    let mut dir_prefixes = HashSet::new();
    let mut summed_bytes = 0u64;

    for item in raw.files {
        let parts = validate_backup_relpath(
            &item.relpath,
            BackupFormat::FricoAllowlistBackupV1,
            "BACKUP_MANIFEST_INVALID",
        )?;
        if !is_lowercase_sha256(&item.sha256) {
            return Err(FricoError::new(
                "BACKUP_MANIFEST_INVALID",
                "Backup manifest contains a malformed SHA-256 digest.",
            ));
        }
        if !seen.insert(item.relpath.clone()) {
            return Err(FricoError::new(
                "BACKUP_MANIFEST_INVALID",
                "Backup manifest contains duplicate relative file paths.",
            ));
        }
        record_dir_prefixes(&parts, &mut dir_prefixes);
        summed_bytes = summed_bytes.checked_add(item.size).ok_or_else(|| {
            FricoError::new(
                "BACKUP_MANIFEST_INVALID",
                "Backup manifest byte total overflowed 64-bit integer bounds.",
            )
        })?;
        entries.push(ValidatedEntry {
            relpath: item.relpath,
            size: item.size,
            sha256: item.sha256,
        });
    }

    if seen.iter().any(|path| dir_prefixes.contains(path)) {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest contains conflicting file and directory prefix paths.",
        ));
    }
    if raw.file_count != entries.len() || raw.total_bytes != summed_bytes {
        return Err(FricoError::new(
            "BACKUP_MANIFEST_INVALID",
            "Backup manifest summary totals do not match its file entries.",
        ));
    }

    Ok(LoadedManifest {
        entries,
        total_bytes: summed_bytes,
        permission_issues,
        recorded_source_digests: None,
    })
}

fn validate_snapshot_manifest(
    raw: RawSnapshotManifest,
    permission_issues: usize,
) -> Result<LoadedManifest, FricoError> {
    if raw.schema_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest schema_version is unsupported.",
        ));
    }
    if raw.payload_root != PAYLOAD_DIRNAME {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest payload_root must equal 'files'.",
        ));
    }
    if raw.source_root != REMOTE_STORAGE_ROOT {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest source_root must equal '/storage/emulated/0'.",
        ));
    }
    if raw.full_os_or_internal_data_backup
        || raw.is_frico_allowlist_backup
        || raw.implies_install_readiness
    {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest boundary flags must all be false.",
        ));
    }
    if raw.files.is_empty() {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_EMPTY",
            "Snapshot manifest has no file entries; refusing empty snapshot.",
        ));
    }
    if raw.files.len() > MAX_BACKUP_FILES {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest entry count exceeds bounded safety limit.",
        ));
    }

    let mut entries = Vec::with_capacity(raw.files.len());
    let mut seen = HashSet::with_capacity(raw.files.len());
    let mut dir_prefixes = HashSet::new();
    let mut summed_bytes = 0u64;
    let mut matched_count = 0usize;
    let mut changed_after_pull_count = 0usize;
    let mut transient_size_changed_count = 0usize;

    for item in raw.files {
        let parts = validate_backup_relpath(
            &item.relpath,
            BackupFormat::OwnerSharedSnapshotV1,
            "SNAPSHOT_MANIFEST_INVALID",
        )?;
        if !is_lowercase_sha256(&item.sha256) {
            return Err(FricoError::new(
                "SNAPSHOT_MANIFEST_INVALID",
                "Snapshot manifest contains a malformed SHA-256 digest.",
            ));
        }

        match (
            item.source_digest_status.as_str(),
            item.source_sha256_verified,
        ) {
            (SNAPSHOT_SOURCE_DIGEST_MATCHED, true) => matched_count += 1,
            (SNAPSHOT_SOURCE_DIGEST_CHANGED, false) => changed_after_pull_count += 1,
            _ => {
                return Err(FricoError::new(
                    "SNAPSHOT_MANIFEST_INVALID",
                    "Snapshot manifest contains an unsupported or contradictory source digest status.",
                ));
            }
        }
        if item.transient_size_changed == Some(true) {
            transient_size_changed_count += 1;
        }

        if !seen.insert(item.relpath.clone()) {
            return Err(FricoError::new(
                "SNAPSHOT_MANIFEST_INVALID",
                "Snapshot manifest contains duplicate relative file paths.",
            ));
        }
        record_dir_prefixes(&parts, &mut dir_prefixes);
        summed_bytes = summed_bytes.checked_add(item.size).ok_or_else(|| {
            FricoError::new(
                "SNAPSHOT_MANIFEST_INVALID",
                "Snapshot manifest byte total overflowed 64-bit integer bounds.",
            )
        })?;
        entries.push(ValidatedEntry {
            relpath: item.relpath,
            size: item.size,
            sha256: item.sha256,
        });
    }

    if seen.iter().any(|path| dir_prefixes.contains(path)) {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest contains conflicting file and directory prefix paths.",
        ));
    }
    if raw.file_count != entries.len() || raw.total_bytes != summed_bytes {
        return Err(FricoError::new(
            "SNAPSHOT_MANIFEST_INVALID",
            "Snapshot manifest summary totals do not match its file entries.",
        ));
    }

    Ok(LoadedManifest {
        entries,
        total_bytes: summed_bytes,
        permission_issues,
        recorded_source_digests: Some(RecordedSourceDigests {
            rechecked_against_device: false,
            matched_count,
            changed_on_device_after_pull_count: changed_after_pull_count,
            transient_size_changed_count,
            all_source_digests_matched: changed_after_pull_count == 0,
        }),
    })
}

fn validate_backup_relpath(
    relpath: &str,
    format: BackupFormat,
    code: &'static str,
) -> Result<Vec<String>, FricoError> {
    let min_depth = match format {
        BackupFormat::FricoAllowlistBackupV1 => 2,
        BackupFormat::OwnerSharedSnapshotV1 => 1,
    };

    if relpath.is_empty()
        || relpath.starts_with('/')
        || relpath.ends_with('/')
        || relpath.contains('\\')
        || relpath.chars().count() > MAX_RELPATH_CHARS
    {
        return Err(FricoError::new(
            code,
            "Manifest contains an invalid or overlong relative path.",
        ));
    }

    if relpath
        .chars()
        .any(|ch| ch < '\x20' || ch == '\x7f' || is_bidi_format_char(ch))
    {
        return Err(FricoError::new(
            code,
            "Manifest relative path contains disallowed control or bidi characters.",
        ));
    }

    let parts = validate_posix_relpath(relpath, min_depth, code)?;
    if parts.len() < min_depth || parts.len() > MAX_PATH_DEPTH {
        return Err(FricoError::new(
            code,
            "Manifest relative path depth is outside allowed bounds.",
        ));
    }

    for part in &parts {
        if part.is_empty() || part == "." || part == ".." || part.len() > MAX_SEGMENT_UTF8_BYTES {
            return Err(FricoError::new(
                code,
                "Manifest relative path contains an unsafe or overlong segment.",
            ));
        }
    }

    if parts.join("/") != relpath {
        return Err(FricoError::new(
            code,
            "Manifest relative path is not in normalized POSIX form.",
        ));
    }

    if format == BackupFormat::FricoAllowlistBackupV1
        && !ALLOWED_SHARED_FOLDERS.contains(&parts[0].as_str())
    {
        return Err(FricoError::new(
            code,
            "Allowlist backup manifest path falls outside the fixed shared-folder allowlist.",
        ));
    }

    Ok(parts)
}

fn is_bidi_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn record_dir_prefixes(parts: &[String], dir_prefixes: &mut HashSet<String>) {
    for depth in 1..parts.len() {
        dir_prefixes.insert(parts[..depth].join("/"));
    }
}
