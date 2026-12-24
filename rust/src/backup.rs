// SPDX-License-Identifier: MIT
//! Offline, strictly read-only verification for Frico private backups and
//! owner shared-storage snapshots.
//!
//! Scope boundaries:
//! - Autodetects and verifies BOTH existing Python formats offline:
//!   - Standard Frico allowlist backup (`backup-manifest.json`, schema
//!     `frico.backup.manifest.v1`)
//!   - Broad owner shared-storage snapshot (`snapshot-manifest.json`, schema
//!     `frico.owner_shared_snapshot.v1`)
//! - Optionally verifies an already-exported ordinary host restore tree
//!   (`--restored <DIR>`) matching `frico backup export` / `export-snapshot`
//!   layout, refusing overlap or inode aliasing with the source archive.
//! - Strictly read-only: NEVER writes files, exports data, invokes ADB,
//!   touches USB/hardware, or implies installation readiness.
//! - Privacy-safe by construction: reports emit only fixed schema tokens,
//!   closed enums, and aggregate counters—never host paths, relative paths,
//!   filenames, digests, serials, or opaque manifest metadata.

use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::{CStr, CString};
use std::fmt::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use clap::Args;
use rustix::fs::{self, AtFlags, Dev, FileType, Mode, OFlags, RawDir, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};

use crate::common::{
    FricoError, MAX_BACKUP_FILES, MAX_MANIFEST_BYTES, MAX_PATH_DEPTH, TextRender,
    hash_open_regular_fd, open_confined_dir, parse_bounded_json_fd, validate_posix_relpath,
};

/// Schema identifier for the Rust backup verification report.
pub const BACKUP_VERIFY_REPORT_SCHEMA_VERSION: &str = "frico.rs.backup.verify.v1";

/// Standard Frico allowlist backup manifest filename and schema.
pub const V1_MANIFEST_FILENAME: &str = "backup-manifest.json";
pub const V1_MANIFEST_SCHEMA_VERSION: &str = "frico.backup.manifest.v1";

/// Owner shared-storage snapshot manifest filename and schema.
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot-manifest.json";
pub const SNAPSHOT_MANIFEST_SCHEMA_VERSION: &str = "frico.owner_shared_snapshot.v1";

const V1_MANIFEST_CSTR: &CStr = c"backup-manifest.json";
const SNAPSHOT_MANIFEST_CSTR: &CStr = c"snapshot-manifest.json";
const PAYLOAD_DIRNAME: &str = "files";
const PAYLOAD_DIR_CSTR: &CStr = c"files";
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

const FORBIDDEN_EXACT_DIRS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/run/media",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/var/tmp",
];

const FORBIDDEN_SUBTREE_PREFIXES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/sbin", "/sys", "/usr",
    "/var",
];

const MAX_RELPATH_CHARS: usize = 1_024;
const MAX_SEGMENT_UTF8_BYTES: usize = 255;
const MAX_TOP_LEVEL_ENTRIES: usize = 4_096;
const MAX_TRAVERSAL_ENTRIES: usize = MAX_BACKUP_FILES * 2 + 4_096;
const INITIAL_DIR_BUF_BYTES: usize = 8_192;
const MAX_DIR_BUF_BYTES: usize = 256 * 1024;

type NodeId = (Dev, u64);

/// Arguments for `backup verify <DIR> [--restored <DIR>]`.
#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    /// Private backup or shared-storage snapshot directory to verify offline.
    pub dir: PathBuf,

    /// Optional already-exported private host restore tree to verify independently.
    #[arg(long)]
    pub restored: Option<PathBuf>,
}

/// Detected archive format based on the top-level manifest file and schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupFormat {
    FricoAllowlistBackupV1,
    OwnerSharedSnapshotV1,
}

impl BackupFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::FricoAllowlistBackupV1 => "frico_allowlist_backup_v1",
            Self::OwnerSharedSnapshotV1 => "owner_shared_snapshot_v1",
        }
    }

    fn manifest_schema_version(self) -> &'static str {
        match self {
            Self::FricoAllowlistBackupV1 => V1_MANIFEST_SCHEMA_VERSION,
            Self::OwnerSharedSnapshotV1 => SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        }
    }
}

/// Overall verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    PermissionsNotPrivate,
    IntegrityMismatch,
}

impl VerificationStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::PermissionsNotPrivate => "permissions_not_private",
            Self::IntegrityMismatch => "integrity_mismatch",
        }
    }
}

/// Aggregate integrity and privacy check counters for one verified directory tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IntegrityChecks {
    pub missing_count: usize,
    pub unexpected_count: usize,
    pub size_mismatch_count: usize,
    pub hash_mismatch_count: usize,
    pub unsafe_entry_count: usize,
    pub permission_issue_count: usize,
}

impl IntegrityChecks {
    fn has_integrity_failure(&self) -> bool {
        self.missing_count > 0
            || self.unexpected_count > 0
            || self.size_mismatch_count > 0
            || self.hash_mismatch_count > 0
            || self.unsafe_entry_count > 0
    }

    fn is_clean(&self) -> bool {
        !self.has_integrity_failure() && self.permission_issue_count == 0
    }
}

/// Verification result for a single tree (the archive payload or an exported restore tree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeVerification {
    pub verified: bool,
    pub verified_files: usize,
    pub verified_bytes: u64,
    pub checks: IntegrityChecks,
}

/// Capture-time source digest summary recorded inside a shared-storage snapshot manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedSourceDigests {
    pub rechecked_against_device: bool,
    pub matched_count: usize,
    pub changed_on_device_after_pull_count: usize,
    pub transient_size_changed_count: usize,
    pub all_source_digests_matched: bool,
}

/// Explicit coverage limits; verification NEVER implies OS rollback or install readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupCoverage {
    pub scope: &'static str,
    pub is_frico_allowlist_backup: bool,
    pub full_os_backup: bool,
    pub private_internal_app_save_backup: bool,
    pub supports_stock_os_rollback: bool,
    pub implies_install_readiness: bool,
    pub restore_method: &'static str,
}

/// Explicit privacy and offline-only execution guarantees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivacyGuarantees {
    pub serial_emitted: bool,
    pub raw_paths_emitted: bool,
    pub private_filenames_emitted: bool,
    pub opaque_metadata_emitted: bool,
    pub device_write_attempted: bool,
    pub adb_invoked: bool,
}

/// Privacy-safe aggregate report returned by `backup verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupReport {
    pub schema_version: &'static str,
    pub backup_format: BackupFormat,
    pub manifest_schema_version: &'static str,
    pub status: VerificationStatus,
    pub verified: bool,
    pub file_count: usize,
    pub total_bytes: u64,
    pub archive: TreeVerification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored: Option<TreeVerification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_source_digests: Option<RecordedSourceDigests>,
    pub coverage: BackupCoverage,
    pub warnings: Vec<String>,
    pub privacy_guarantees: PrivacyGuarantees,
}

impl TextRender for BackupReport {
    fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Backup Verification: {}", self.status.as_str());
        let _ = writeln!(
            out,
            "Format: {} ({})",
            self.backup_format.as_str(),
            self.manifest_schema_version
        );
        let _ = writeln!(
            out,
            "Manifest Totals: {} files, {} bytes",
            self.file_count, self.total_bytes
        );
        let _ = writeln!(
            out,
            "Archive: {} ({} files, {} bytes; missing={}, unexpected={}, size_mismatch={}, hash_mismatch={}, unsafe={}, permission_issues={})",
            if self.archive.verified {
                "verified"
            } else {
                "unverified"
            },
            self.archive.verified_files,
            self.archive.verified_bytes,
            self.archive.checks.missing_count,
            self.archive.checks.unexpected_count,
            self.archive.checks.size_mismatch_count,
            self.archive.checks.hash_mismatch_count,
            self.archive.checks.unsafe_entry_count,
            self.archive.checks.permission_issue_count,
        );
        if let Some(restored) = &self.restored {
            let _ = writeln!(
                out,
                "Restored Tree: {} ({} files, {} bytes; missing={}, unexpected={}, size_mismatch={}, hash_mismatch={}, unsafe={}, permission_issues={})",
                if restored.verified {
                    "verified"
                } else {
                    "unverified"
                },
                restored.verified_files,
                restored.verified_bytes,
                restored.checks.missing_count,
                restored.checks.unexpected_count,
                restored.checks.size_mismatch_count,
                restored.checks.hash_mismatch_count,
                restored.checks.unsafe_entry_count,
                restored.checks.permission_issue_count,
            );
        }
        if let Some(digests) = &self.recorded_source_digests {
            let _ = writeln!(
                out,
                "Recorded Source Digests (offline, not rechecked): matched={}, changed_after_pull={}, transient_size_changed={}",
                digests.matched_count,
                digests.changed_on_device_after_pull_count,
                digests.transient_size_changed_count,
            );
        }
        let _ = writeln!(
            out,
            "Limits: scope={}; allowlist_backup={}; full_os_backup={}; supports_stock_os_rollback={}; implies_install_readiness={}",
            self.coverage.scope,
            self.coverage.is_frico_allowlist_backup,
            self.coverage.full_os_backup,
            self.coverage.supports_stock_os_rollback,
            self.coverage.implies_install_readiness,
        );
        for warning in &self.warnings {
            let _ = writeln!(out, "Warning: {warning}");
        }
        out
    }

    fn exit_code(&self) -> u8 {
        if self.verified { 0 } else { 2 }
    }
}

/// Strictly read-only offline verification of a Frico backup or shared-storage
/// snapshot directory, optionally comparing an already-exported host restore tree.
pub fn verify(args: &VerifyArgs) -> Result<BackupReport, FricoError> {
    let abs_dir = validate_backup_host_path(&args.dir, false)?;
    let abs_restored = match &args.restored {
        Some(restored) => {
            let validated = validate_backup_host_path(restored, true)?;
            assert_non_overlapping(&abs_dir, &validated)?;
            Some(validated)
        }
        None => None,
    };

    let root_fd = open_confined_dir(&abs_dir)?;
    let root_stat = fstat_checked(
        root_fd.as_fd(),
        "BACKUP_UNREADABLE",
        "Unable to inspect backup directory metadata.",
    )?;
    if FileType::from_raw_mode(root_stat.st_mode) != FileType::Directory {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Target backup path is not a directory.",
        ));
    }
    let root_node_id = node_id(&root_stat);

    let restored_opened = match &abs_restored {
        Some(path) => {
            let fd = open_confined_dir(path)?;
            let st = fstat_checked(
                fd.as_fd(),
                "RESTORED_UNREADABLE",
                "Unable to inspect restored directory metadata.",
            )?;
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                return Err(FricoError::new(
                    "UNSAFE_PATH",
                    "Restored target path is not a directory.",
                ));
            }
            let r_node_id = node_id(&st);
            if r_node_id == root_node_id {
                return Err(FricoError::new(
                    "RESTORED_ALIAS_REFUSED",
                    "Restored directory aliases the backup archive directory.",
                ));
            }
            Some((fd, r_node_id))
        }
        None => None,
    };

    let euid = geteuid().as_raw();
    let mut root_permission_issues = usize::from(!is_private_owner(&root_stat, euid));

    let (top_names, top_truncated) = read_dir_names(root_fd.as_fd(), MAX_TOP_LEVEL_ENTRIES)?;
    if top_truncated {
        return Err(FricoError::new(
            "BACKUP_TAMPER_DETECTED",
            "Archive directory exceeds bounded top-level entry limit.",
        ));
    }

    let format = detect_backup_format(&top_names)?;
    let (top_unexpected, top_unsafe) =
        classify_extra_top_entries(root_fd.as_fd(), &top_names, format);

    let loaded_manifest = load_and_validate_manifest(root_fd.as_fd(), format, euid)?;
    root_permission_issues =
        root_permission_issues.saturating_add(loaded_manifest.permission_issues);

    let expected =
        ExpectedInventory::from_entries(&loaded_manifest.entries, loaded_manifest.total_bytes);
    let top_summary = ArchiveTopSummary {
        unexpected_count: top_unexpected,
        unsafe_entry_count: top_unsafe,
        permission_issue_count: root_permission_issues,
    };

    let mut archive_node_ids = HashSet::new();
    archive_node_ids.insert(root_node_id);

    let archive = verify_archive_payload(
        root_fd.as_fd(),
        &expected,
        euid,
        &top_summary,
        restored_opened.as_ref().map(|(_, id)| *id),
        &mut archive_node_ids,
    )?;

    let restored = match restored_opened {
        Some((restored_fd, _)) => Some(verify_tree_against_manifest(
            restored_fd.as_fd(),
            &expected,
            euid,
            AliasPolicy::Forbid(&archive_node_ids),
        )?),
        None => None,
    };

    let any_integrity_failure = archive.checks.has_integrity_failure()
        || (!archive.verified && archive.checks.permission_issue_count == 0)
        || restored.as_ref().is_some_and(|r| {
            r.checks.has_integrity_failure()
                || (!r.verified && r.checks.permission_issue_count == 0)
        });
    let any_permission_issue = archive.checks.permission_issue_count > 0
        || restored
            .as_ref()
            .is_some_and(|r| r.checks.permission_issue_count > 0);

    let verified = archive.verified && restored.as_ref().is_none_or(|r| r.verified);
    let status = if verified {
        VerificationStatus::Verified
    } else if any_integrity_failure {
        VerificationStatus::IntegrityMismatch
    } else if any_permission_issue {
        VerificationStatus::PermissionsNotPrivate
    } else {
        VerificationStatus::IntegrityMismatch
    };

    let coverage = coverage_for_format(format);
    let warnings = match &loaded_manifest.recorded_source_digests {
        Some(digests) => build_snapshot_warnings(digests),
        None => Vec::new(),
    };

    Ok(BackupReport {
        schema_version: BACKUP_VERIFY_REPORT_SCHEMA_VERSION,
        backup_format: format,
        manifest_schema_version: format.manifest_schema_version(),
        status,
        verified,
        file_count: loaded_manifest.entries.len(),
        total_bytes: loaded_manifest.total_bytes,
        archive,
        restored,
        recorded_source_digests: loaded_manifest.recorded_source_digests,
        coverage,
        warnings,
        privacy_guarantees: PrivacyGuarantees {
            serial_emitted: false,
            raw_paths_emitted: false,
            private_filenames_emitted: false,
            opaque_metadata_emitted: false,
            device_write_attempted: false,
            adb_invoked: false,
        },
    })
}

// ---------------------------------------------------------------------------
// Backup-specific host path validation and overlap checks
// ---------------------------------------------------------------------------

fn validate_backup_host_path(path: &Path, is_restored: bool) -> Result<PathBuf, FricoError> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            if is_restored {
                "Restored directory path must not be empty."
            } else {
                "Backup directory path must not be empty."
            },
        ));
    }
    if path.to_str().is_some_and(|text| text.trim().is_empty()) {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            if is_restored {
                "Restored directory path must not be blank."
            } else {
                "Backup directory path must not be blank."
            },
        ));
    }
    if raw_bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Directory path contains disallowed control characters.",
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(FricoError::new(
            "UNSAFE_PATH",
            "Refusing directory path containing '..' traversal components.",
        ));
    }

    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = env::current_dir().map_err(|_| {
            FricoError::new(
                "UNSAFE_PATH",
                "Unable to resolve current working directory for relative path.",
            )
        })?;
        cwd.join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(FricoError::new(
                    "UNSAFE_PATH",
                    "Refusing non-canonical path component.",
                ));
            }
        }
    }

    for &exact in FORBIDDEN_EXACT_DIRS {
        if normalized == Path::new(exact) {
            return Err(FricoError::new(
                "UNSAFE_PATH",
                "Refusing broad system or shared root directory.",
            ));
        }
    }
    for &prefix in FORBIDDEN_SUBTREE_PREFIXES {
        if normalized.starts_with(Path::new(prefix)) {
            return Err(FricoError::new(
                "UNSAFE_PATH",
                "Refusing host system directory tree.",
            ));
        }
    }

    Ok(normalized)
}

fn assert_non_overlapping(archive_dir: &Path, restored_dir: &Path) -> Result<(), FricoError> {
    if archive_dir == restored_dir
        || restored_dir.starts_with(archive_dir)
        || archive_dir.starts_with(restored_dir)
    {
        return Err(FricoError::new(
            "OVERLAPPING_PATHS",
            "Restored directory must not equal, lie inside, or contain the backup directory.",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Manifest autodetection, bounded confined reading, and schema validation
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ValidatedEntry {
    relpath: String,
    size: u64,
    sha256: String,
}

#[derive(Debug)]
struct LoadedManifest {
    entries: Vec<ValidatedEntry>,
    total_bytes: u64,
    permission_issues: usize,
    recorded_source_digests: Option<RecordedSourceDigests>,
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

fn detect_backup_format(top_names: &[CString]) -> Result<BackupFormat, FricoError> {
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

fn classify_extra_top_entries(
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

fn load_and_validate_manifest(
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

fn build_expected_dirs(entries: &[ValidatedEntry]) -> HashSet<String> {
    let mut dirs = HashSet::new();
    for entry in entries {
        let parts: Vec<&str> = entry.relpath.split('/').collect();
        for depth in 1..parts.len() {
            dirs.insert(parts[..depth].join("/"));
        }
    }
    dirs
}

// ---------------------------------------------------------------------------
// Bounded confined directory traversal and payload/restored tree verification
// ---------------------------------------------------------------------------

struct ExpectedInventory<'a> {
    files: HashMap<&'a str, &'a ValidatedEntry>,
    dirs: HashSet<String>,
    total_bytes: u64,
}

impl<'a> ExpectedInventory<'a> {
    fn from_entries(entries: &'a [ValidatedEntry], total_bytes: u64) -> Self {
        let files = entries
            .iter()
            .map(|entry| (entry.relpath.as_str(), entry))
            .collect();
        let dirs = build_expected_dirs(entries);
        Self {
            files,
            dirs,
            total_bytes,
        }
    }
}

struct ArchiveTopSummary {
    unexpected_count: usize,
    unsafe_entry_count: usize,
    permission_issue_count: usize,
}

fn missing_payload_result(
    expected_files: usize,
    top: &ArchiveTopSummary,
    extra_unsafe: usize,
) -> TreeVerification {
    TreeVerification {
        verified: false,
        verified_files: 0,
        verified_bytes: 0,
        checks: IntegrityChecks {
            missing_count: expected_files,
            unexpected_count: top.unexpected_count,
            size_mismatch_count: 0,
            hash_mismatch_count: 0,
            unsafe_entry_count: top.unsafe_entry_count.saturating_add(extra_unsafe),
            permission_issue_count: top.permission_issue_count,
        },
    }
}

fn verify_archive_payload(
    root_fd: BorrowedFd<'_>,
    expected: &ExpectedInventory<'_>,
    euid: u32,
    top: &ArchiveTopSummary,
    restored_node_id: Option<NodeId>,
    archive_node_ids: &mut HashSet<NodeId>,
) -> Result<TreeVerification, FricoError> {
    let payload_stat = match fs::statat(root_fd, PAYLOAD_DIR_CSTR, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(missing_payload_result(expected.files.len(), top, 0)),
        Err(_) => return Ok(missing_payload_result(expected.files.len(), top, 1)),
    };

    if FileType::from_raw_mode(payload_stat.st_mode) != FileType::Directory {
        return Ok(missing_payload_result(expected.files.len(), top, 1));
    }

    let payload_fd = match fs::openat(
        root_fd,
        PAYLOAD_DIR_CSTR,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Ok(missing_payload_result(expected.files.len(), top, 1)),
    };

    let opened_stat = fstat_checked(
        payload_fd.as_fd(),
        "BACKUP_UNREADABLE",
        "Unable to inspect payload directory metadata.",
    )?;
    if FileType::from_raw_mode(opened_stat.st_mode) != FileType::Directory {
        return Ok(missing_payload_result(expected.files.len(), top, 1));
    }

    let payload_node_id = node_id(&opened_stat);
    if restored_node_id == Some(payload_node_id) {
        return Err(FricoError::new(
            "RESTORED_ALIAS_REFUSED",
            "Restored directory aliases the source archive payload directory.",
        ));
    }
    archive_node_ids.insert(payload_node_id);

    let mut tree = verify_tree_against_manifest(
        payload_fd.as_fd(),
        expected,
        euid,
        AliasPolicy::Record(archive_node_ids),
    )?;

    tree.checks.unexpected_count = tree
        .checks
        .unexpected_count
        .saturating_add(top.unexpected_count);
    tree.checks.unsafe_entry_count = tree
        .checks
        .unsafe_entry_count
        .saturating_add(top.unsafe_entry_count);
    tree.checks.permission_issue_count = tree
        .checks
        .permission_issue_count
        .saturating_add(top.permission_issue_count);
    tree.verified = tree.checks.is_clean()
        && tree.verified_files == expected.files.len()
        && tree.verified_bytes == expected.total_bytes;

    Ok(tree)
}

enum AliasPolicy<'a> {
    Record(&'a mut HashSet<NodeId>),
    Forbid(&'a HashSet<NodeId>),
}

impl AliasPolicy<'_> {
    fn check_or_record(&mut self, id: NodeId, reason: &'static str) -> Result<(), FricoError> {
        match self {
            Self::Record(ids) => {
                ids.insert(id);
                Ok(())
            }
            Self::Forbid(forbidden) => {
                if forbidden.contains(&id) {
                    Err(FricoError::new("RESTORED_ALIAS_REFUSED", reason))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn verify_tree_against_manifest<'inv>(
    root_fd: BorrowedFd<'_>,
    expected: &ExpectedInventory<'inv>,
    euid: u32,
    mut alias_policy: AliasPolicy<'_>,
) -> Result<TreeVerification, FricoError> {
    let root_stat = fstat_checked(
        root_fd,
        "BACKUP_UNREADABLE",
        "Unable to inspect root directory metadata.",
    )?;
    alias_policy.check_or_record(
        node_id(&root_stat),
        "Restored directory aliases an archive inode.",
    )?;

    let mut state = WalkState {
        euid,
        expected,
        seen_files: HashSet::with_capacity(expected.files.len()),
        verified_files: 0,
        verified_bytes: 0,
        visited_entries: 0,
        checks: IntegrityChecks {
            permission_issue_count: usize::from(!is_private_owner(&root_stat, euid)),
            ..IntegrityChecks::default()
        },
        alias_policy,
    };

    walk_dir(root_fd, "", 1, &mut state)?;
    state.checks.missing_count = expected.files.len().saturating_sub(state.seen_files.len());

    let verified = state.checks.is_clean()
        && state.verified_files == expected.files.len()
        && state.verified_bytes == expected.total_bytes;

    Ok(TreeVerification {
        verified,
        verified_files: state.verified_files,
        verified_bytes: state.verified_bytes,
        checks: state.checks,
    })
}

struct WalkState<'exp, 'inv, 'pol> {
    euid: u32,
    expected: &'exp ExpectedInventory<'inv>,
    seen_files: HashSet<String>,
    verified_files: usize,
    verified_bytes: u64,
    visited_entries: usize,
    checks: IntegrityChecks,
    alias_policy: AliasPolicy<'pol>,
}

fn walk_dir(
    dir_fd: BorrowedFd<'_>,
    rel_prefix: &str,
    depth: usize,
    state: &mut WalkState<'_, '_, '_>,
) -> Result<(), FricoError> {
    if depth > MAX_PATH_DEPTH + 1 {
        state.checks.unsafe_entry_count += 1;
        return Ok(());
    }

    let remaining = MAX_TRAVERSAL_ENTRIES.saturating_sub(state.visited_entries);
    if remaining == 0 {
        state.checks.unsafe_entry_count += 1;
        return Ok(());
    }

    let (names, truncated) = match read_dir_names(dir_fd, remaining) {
        Ok(result) => result,
        Err(_) => {
            state.checks.unsafe_entry_count += 1;
            return Ok(());
        }
    };
    if truncated {
        state.checks.unsafe_entry_count += 1;
    }

    for name in names {
        state.visited_entries = state.visited_entries.saturating_add(1);
        let Ok(name_str) = name.to_str() else {
            state.checks.unsafe_entry_count += 1;
            continue;
        };

        let rel = if rel_prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };

        let st = match fs::statat(dir_fd, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(_) => {
                state.checks.unsafe_entry_count += 1;
                continue;
            }
        };

        match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink => {
                state.checks.unsafe_entry_count += 1;
            }
            FileType::Directory => {
                if !state.expected.dirs.contains(&rel) {
                    state.checks.unexpected_count += 1;
                }
                let sub_fd = match fs::openat(
                    dir_fd,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(_) => {
                        state.checks.unsafe_entry_count += 1;
                        continue;
                    }
                };
                let sub_stat = match fs::fstat(sub_fd.as_fd()) {
                    Ok(fst) => fst,
                    Err(_) => {
                        state.checks.unsafe_entry_count += 1;
                        continue;
                    }
                };
                if FileType::from_raw_mode(sub_stat.st_mode) != FileType::Directory {
                    state.checks.unsafe_entry_count += 1;
                    continue;
                }
                state.alias_policy.check_or_record(
                    node_id(&sub_stat),
                    "Restored subdirectory aliases an archive inode.",
                )?;
                if !is_private_owner(&sub_stat, state.euid) {
                    state.checks.permission_issue_count += 1;
                }
                walk_dir(sub_fd.as_fd(), &rel, depth + 1, state)?;
            }
            FileType::RegularFile => {
                let Some(expected) = state.expected.files.get(rel.as_str()).copied() else {
                    state.checks.unexpected_count += 1;
                    if st.st_nlink != 1 {
                        state.checks.unsafe_entry_count += 1;
                    }
                    continue;
                };

                state.seen_files.insert(rel);
                let file_fd = match fs::openat(
                    dir_fd,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(_) => {
                        state.checks.unsafe_entry_count += 1;
                        continue;
                    }
                };
                let file_stat = match fs::fstat(file_fd.as_fd()) {
                    Ok(fst) => fst,
                    Err(_) => {
                        state.checks.unsafe_entry_count += 1;
                        continue;
                    }
                };
                if FileType::from_raw_mode(file_stat.st_mode) != FileType::RegularFile {
                    state.checks.unsafe_entry_count += 1;
                    continue;
                }
                state.alias_policy.check_or_record(
                    node_id(&file_stat),
                    "Restored file aliases an archive inode.",
                )?;
                if file_stat.st_nlink != 1 {
                    state.checks.unsafe_entry_count += 1;
                    continue;
                }
                if !is_private_owner(&file_stat, state.euid) {
                    state.checks.permission_issue_count += 1;
                }

                let digest = match hash_open_regular_fd(file_fd.as_fd(), None) {
                    Ok(digest) => digest,
                    Err(_) => {
                        state.checks.unsafe_entry_count += 1;
                        continue;
                    }
                };

                let size_ok = digest.bytes == expected.size;
                let hash_ok = digest.sha256 == expected.sha256;
                if !size_ok {
                    state.checks.size_mismatch_count += 1;
                }
                if !hash_ok {
                    state.checks.hash_mismatch_count += 1;
                }
                if size_ok && hash_ok {
                    state.verified_files += 1;
                    state.verified_bytes = state.verified_bytes.saturating_add(digest.bytes);
                }
            }
            _ => {
                state.checks.unsafe_entry_count += 1;
            }
        }
    }

    Ok(())
}

fn read_dir_names(
    dir_fd: BorrowedFd<'_>,
    max_entries: usize,
) -> Result<(Vec<CString>, bool), FricoError> {
    let iter_fd = fs::openat(
        dir_fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| {
        FricoError::new(
            "BACKUP_UNREADABLE",
            "Unable to open directory for bounded listing.",
        )
    })?;

    let mut names = Vec::new();
    let mut truncated = false;
    let mut buf: Vec<u8> = Vec::with_capacity(INITIAL_DIR_BUF_BYTES);

    'read: loop {
        let mut need_grow = false;
        {
            let mut iter = RawDir::new(iter_fd.as_fd(), buf.spare_capacity_mut());
            while let Some(entry_res) = iter.next() {
                match entry_res {
                    Ok(entry) => {
                        let raw_name = entry.file_name();
                        let bytes = raw_name.to_bytes();
                        if bytes == b"." || bytes == b".." {
                            continue;
                        }
                        if names.len() >= max_entries {
                            truncated = true;
                            break 'read;
                        }
                        names.push(raw_name.to_owned());
                    }
                    Err(Errno::INVAL) => {
                        need_grow = true;
                        break;
                    }
                    Err(_) => {
                        return Err(FricoError::new(
                            "BACKUP_UNREADABLE",
                            "I/O error while enumerating directory entries.",
                        ));
                    }
                }
            }
        }
        if !need_grow {
            break;
        }
        let next_cap = buf.capacity().max(INITIAL_DIR_BUF_BYTES).saturating_mul(2);
        if next_cap > MAX_DIR_BUF_BYTES {
            return Err(FricoError::new(
                "BACKUP_UNREADABLE",
                "Directory entry exceeded bounded listing buffer limit.",
            ));
        }
        buf.reserve(next_cap);
    }

    names.sort();
    Ok((names, truncated))
}

fn fstat_checked(
    fd: BorrowedFd<'_>,
    code: &'static str,
    reason: &'static str,
) -> Result<Stat, FricoError> {
    fs::fstat(fd).map_err(|_| FricoError::new(code, reason))
}

fn is_private_owner(st: &Stat, euid: u32) -> bool {
    st.st_uid == euid && (st.st_mode & 0o077) == 0
}

fn node_id(st: &Stat) -> NodeId {
    (st.st_dev, st.st_ino)
}

fn coverage_for_format(format: BackupFormat) -> BackupCoverage {
    match format {
        BackupFormat::FricoAllowlistBackupV1 => BackupCoverage {
            scope: "allowlisted_shared_owner_files_only",
            is_frico_allowlist_backup: true,
            full_os_backup: false,
            private_internal_app_save_backup: false,
            supports_stock_os_rollback: false,
            implies_install_readiness: false,
            restore_method: "offline_host_export_only_for_owner_controlled_transfer",
        },
        BackupFormat::OwnerSharedSnapshotV1 => BackupCoverage {
            scope: "owner_shared_storage_snapshot_only",
            is_frico_allowlist_backup: false,
            full_os_backup: false,
            private_internal_app_save_backup: false,
            supports_stock_os_rollback: false,
            implies_install_readiness: false,
            restore_method: "offline_host_export_only_for_owner_controlled_transfer",
        },
    }
}

fn build_snapshot_warnings(digests: &RecordedSourceDigests) -> Vec<String> {
    let mut warnings = Vec::new();
    if digests.changed_on_device_after_pull_count > 0 {
        warnings.push(format!(
            "Manifest recorded {} file(s) with source_digest_status='changed_on_device_after_pull' (source_sha256_verified=false); those files changed on the device during capture.",
            digests.changed_on_device_after_pull_count
        ));
    }
    if digests.transient_size_changed_count > 0 {
        warnings.push(format!(
            "Manifest recorded {} file(s) with transient_size_changed=true during capture; verify point-in-time consistency even where capture-time source digests matched.",
            digests.transient_size_changed_count
        ));
    }
    warnings
}
