// SPDX-License-Identifier: MIT
//! Privacy-safe verification results for the paired Python CLI.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self, AtFlags, Dev, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::FricoError;

use super::{
    AliasPolicy, BackupFormat, ExpectedInventory, IntegrityChecks, MAX_TOP_LEVEL_ENTRIES,
    PAYLOAD_DIR_CSTR, RecordedSourceDigests, VerificationStatus, VerifyArgs, manifest, node_id,
    read_dir_names, verify_tree_against_manifest,
};

#[derive(Debug, Default, Serialize)]
pub(crate) struct SourceMetadata {
    source_kind: Option<&'static str>,
    target_identity: Option<IdentitySummary>,
}

#[derive(Debug, Serialize)]
struct IdentitySummary {
    status: &'static str,
    matched_signals: Vec<&'static str>,
}

impl SourceMetadata {
    pub(super) fn from_manifest(source: Option<&Value>, identity: Option<&Value>) -> Self {
        const SIGNALS: &[&str] = &[
            "vendor:pico_or_bytedance",
            "model:pico4",
            "model:a8110",
            "codename:phoenix",
            "abi:arm64",
            "platform:qcom_xr2_sm8250_family",
        ];
        let source_kind = match source.and_then(Value::as_str) {
            Some("usb_pico4_adb") => Some("usb_pico4_adb"),
            Some("offline_export_dir") => Some("offline_export_dir"),
            _ => None,
        };
        let target_identity = identity.and_then(|identity| {
            if identity["status"] != "confirmed_pico4_candidate" {
                return None;
            }
            let signals = identity["matched_signals"].as_array()?;
            if signals.len() > SIGNALS.len() {
                return None;
            }
            let matched_signals = signals
                .iter()
                .map(|signal| SIGNALS.iter().copied().find(|&label| signal == label))
                .collect::<Option<Vec<_>>>()?;
            Some(IdentitySummary {
                status: "confirmed_pico4_candidate",
                matched_signals,
            })
        });
        Self {
            source_kind,
            target_identity,
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct FolderSummary {
    file_count: usize,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Verification {
    Verified {
        format: BackupFormat,
        file_count: usize,
        total_bytes: u64,
        folders: BTreeMap<&'static str, FolderSummary>,
        source: SourceMetadata,
        recorded_source_digests: Option<RecordedSourceDigests>,
    },
    Refused {
        code: &'static str,
        checks: IntegrityChecks,
    },
}

pub(crate) fn verify(directory: PathBuf, format: BackupFormat) -> Result<Verification, FricoError> {
    let args = VerifyArgs {
        dir: directory,
        restored: None,
    };
    let (report, manifest) =
        super::verify_archive(&args, Some(format)).map_err(|err| format_error(format, err))?;
    if !report.verified {
        let code = match (format, report.status) {
            (BackupFormat::FricoAllowlistBackupV1, VerificationStatus::PermissionsNotPrivate) => {
                "BACKUP_PERMISSIONS_NOT_PRIVATE"
            }
            (BackupFormat::OwnerSharedSnapshotV1, VerificationStatus::PermissionsNotPrivate) => {
                "SNAPSHOT_PERMISSIONS_NOT_PRIVATE"
            }
            (BackupFormat::FricoAllowlistBackupV1, _) => "BACKUP_TAMPER_DETECTED",
            (BackupFormat::OwnerSharedSnapshotV1, _) => "SNAPSHOT_TAMPER_DETECTED",
        };
        return Ok(Verification::Refused {
            code,
            checks: report.archive.checks,
        });
    }

    let mut folders: BTreeMap<&'static str, FolderSummary> = BTreeMap::new();
    if format == BackupFormat::FricoAllowlistBackupV1 {
        for entry in &manifest.entries {
            let folder = super::manifest::allowlisted_folder(&entry.relpath).ok_or_else(|| {
                FricoError::new("BACKUP_MANIFEST_INVALID", "Archive folder is invalid.")
            })?;
            let summary = folders.entry(folder).or_default();
            summary.file_count += 1;
            summary.total_bytes += entry.size;
        }
    }
    Ok(Verification::Verified {
        format,
        file_count: report.file_count,
        total_bytes: report.total_bytes,
        folders,
        source: manifest.source_metadata,
        recorded_source_digests: report.recorded_source_digests,
    })
}

/// Opens only directories, pins each ancestor during lookup, and never follows links.
pub(super) fn open_archive(path: &Path) -> Result<OwnedFd, FricoError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let unsafe_path = || FricoError::new("UNSAFE_PATH", "Could not open a confined archive path.");
    let mut root = fs::open("/", flags, Mode::empty()).map_err(|_| unsafe_path())?;
    let mut components = path.components().peekable();
    if components.next() != Some(Component::RootDir) {
        return Err(unsafe_path());
    }
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(unsafe_path());
        };
        let child = fs::openat(&root, name, flags, Mode::empty()).map_err(|err| {
            if err == Errno::LOOP
                || fs::statat(&root, name, AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode).is_symlink())
            {
                FricoError::new(
                    "SYMLINK_PATH_REFUSED",
                    "An archive path component is a symlink.",
                )
            } else if err == Errno::NOENT {
                FricoError::new("PATH_NOT_FOUND", "An archive path component is missing.")
            } else {
                unsafe_path()
            }
        })?;
        let st = fs::fstat(&child).map_err(|_| unsafe_path())?;
        if st.st_mode & 0o022 != 0 && st.st_mode & 0o1000 == 0 {
            return Err(FricoError::new(
                "UNSAFE_PARENT_PERMISSIONS",
                "An archive path directory is writable and not sticky.",
            ));
        }
        if components.peek().is_some() && st.st_uid != 0 && st.st_uid != geteuid().as_raw() {
            return Err(FricoError::new(
                "UNSAFE_PARENT_OWNER",
                "An archive ancestor has an unrelated owner.",
            ));
        }
        root = child;
    }
    Ok(root)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveAt {
    format: BackupFormat,
    archive_root: u32,
    archive_payload: u32,
    manifest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExportReadbackAt {
    format: BackupFormat,
    archive_root: u32,
    export_output: u32,
    source_device: Dev,
    source_inode: u64,
    manifest_sha256: String,
}

#[derive(Serialize)]
pub(crate) struct DirectoryVerification {
    status: VerificationStatus,
    checks: IntegrityChecks,
    verified_files: usize,
    verified_bytes: u64,
    recorded_source_digests: Option<CaptureCounts>,
}

#[derive(Serialize)]
struct CaptureCounts {
    matched_count: usize,
    changed_on_device_after_pull_count: usize,
    transient_size_changed_count: usize,
}

fn invalid_pair() -> FricoError {
    FricoError::new(
        "INVALID_BACKUP_DIRECTORY_FDS",
        "The paired verifier needs two distinct private directory descriptors.",
    )
}

pub(super) fn tamper(format: BackupFormat, reason: &'static str) -> FricoError {
    FricoError::new(
        match format {
            BackupFormat::FricoAllowlistBackupV1 => "BACKUP_TAMPER_DETECTED",
            BackupFormat::OwnerSharedSnapshotV1 => "SNAPSHOT_TAMPER_DETECTED",
        },
        reason,
    )
}

fn format_error(format: BackupFormat, error: FricoError) -> FricoError {
    if format == BackupFormat::OwnerSharedSnapshotV1 {
        match error.code() {
            "BACKUP_UNREADABLE" => return FricoError::new("SNAPSHOT_UNREADABLE", error.reason()),
            "BACKUP_TAMPER_DETECTED" => return tamper(format, error.reason()),
            _ => {}
        }
    }
    error
}

fn check_digest(digest: &str) -> Result<(), FricoError> {
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(FricoError::new(
            "INVALID_BACKUP_DIRECTORY_FDS",
            "The private manifest fingerprint is invalid.",
        ))
    }
}

/// `/proc/self/fd` is a kernel alias for an inherited descriptor, never a user path.
/// Check both roles before creating any new descriptor (which could reuse a missing number).
fn open_pair(left: u32, right: u32) -> Result<(OwnedFd, OwnedFd), FricoError> {
    if left < 3 || right < 3 || left == right {
        return Err(invalid_pair());
    }
    let paths = [
        format!("/proc/self/fd/{left}"),
        format!("/proc/self/fd/{right}"),
    ];
    let inspect = |path: &str| -> Result<Stat, FricoError> {
        let st = fs::stat(path).map_err(|_| invalid_pair())?;
        if !FileType::from_raw_mode(st.st_mode).is_dir()
            || !super::is_private_owner(&st, geteuid().as_raw())
        {
            return Err(invalid_pair());
        }
        Ok(st)
    };
    let before = [inspect(&paths[0])?, inspect(&paths[1])?];
    if node_id(&before[0]) == node_id(&before[1]) {
        return Err(invalid_pair());
    }
    for number in [left, right] {
        let mut info = String::new();
        File::open(format!("/proc/self/fdinfo/{number}"))
            .map_err(|_| invalid_pair())?
            .take(4096)
            .read_to_string(&mut info)
            .map_err(|_| invalid_pair())?;
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            .ok_or_else(invalid_pair)?;
        if flags & (OFlags::ACCMODE | OFlags::PATH).bits() != 0 {
            return Err(invalid_pair());
        }
    }
    let open = |index: usize| {
        let fd = fs::open(
            paths[index].as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| invalid_pair())?;
        let actual = fs::fstat(&fd).map_err(|_| invalid_pair())?;
        if node_id(&before[index]) != node_id(&actual)
            || !super::is_private_owner(&actual, geteuid().as_raw())
        {
            return Err(invalid_pair());
        }
        Ok(fd)
    };
    Ok((open(0)?, open(1)?))
}

fn source_entry(root: &OwnedFd, format: BackupFormat) -> Result<super::NodeId, FricoError> {
    let stat = fs::statat(root, PAYLOAD_DIR_CSTR, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| tamper(format, "The archive payload directory is missing."))?;
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err(tamper(
            format,
            "The archive payload is no longer a directory.",
        ));
    }
    Ok(node_id(&stat))
}

fn directory_result(
    tree: super::TreeVerification,
    recorded_source_digests: Option<RecordedSourceDigests>,
) -> DirectoryVerification {
    let status = if tree.checks.has_integrity_failure() {
        VerificationStatus::IntegrityMismatch
    } else if tree.checks.permission_issue_count > 0 {
        VerificationStatus::PermissionsNotPrivate
    } else if tree.verified {
        VerificationStatus::Verified
    } else {
        VerificationStatus::IntegrityMismatch
    };
    DirectoryVerification {
        status,
        checks: tree.checks,
        verified_files: tree.verified_files,
        verified_bytes: tree.verified_bytes,
        recorded_source_digests: recorded_source_digests.map(|counts| CaptureCounts {
            matched_count: counts.matched_count,
            changed_on_device_after_pull_count: counts.changed_on_device_after_pull_count,
            transient_size_changed_count: counts.transient_size_changed_count,
        }),
    }
}

pub(crate) fn verify_archive_at(request: ArchiveAt) -> Result<DirectoryVerification, FricoError> {
    check_digest(&request.manifest_sha256)?;
    let format = request.format;
    let (root, payload) = open_pair(request.archive_root, request.archive_payload)?;
    let payload_id = node_id(&fs::fstat(&payload).map_err(|_| invalid_pair())?);
    if source_entry(&root, format)? != payload_id {
        return Err(tamper(
            format,
            "The archive payload directory changed after being pinned.",
        ));
    }
    let (names, truncated) = read_dir_names(root.as_fd(), MAX_TOP_LEVEL_ENTRIES)
        .map_err(|err| format_error(format, err))?;
    if truncated {
        return Err(tamper(
            format,
            "The archive has too many top-level entries.",
        ));
    }
    manifest::require_backup_format(&names, format)?;
    let (unexpected, unsafe_count) =
        manifest::classify_extra_top_entries(root.as_fd(), &names, format);
    let uid = geteuid().as_raw();
    let loaded = manifest::load_and_validate_manifest(
        root.as_fd(),
        format,
        uid,
        true,
        Some(&request.manifest_sha256),
    )
    .map_err(|err| format_error(format, err))?;
    let expected = ExpectedInventory::from_entries(&loaded.entries, loaded.total_bytes);
    let mut inodes = HashSet::new();
    let mut tree = verify_tree_against_manifest(
        payload.as_fd(),
        &expected,
        uid,
        AliasPolicy::Record(&mut inodes),
    )?;
    tree.checks.unexpected_count += unexpected;
    tree.checks.unsafe_entry_count += unsafe_count;
    tree.checks.permission_issue_count += loaded.permission_issues;
    if source_entry(&root, format)? != payload_id {
        return Err(tamper(
            format,
            "The archive payload directory changed during verification.",
        ));
    }
    let result = directory_result(tree, loaded.recorded_source_digests);
    if result.status == VerificationStatus::Verified {
        manifest::recheck_manifest(root.as_fd(), format, uid, &request.manifest_sha256)?;
    }
    Ok(result)
}

pub(crate) fn verify_export_readback_at(
    request: ExportReadbackAt,
) -> Result<DirectoryVerification, FricoError> {
    check_digest(&request.manifest_sha256)?;
    let format = request.format;
    let (root, output) = open_pair(request.archive_root, request.export_output)?;
    let payload_id = (request.source_device, request.source_inode);
    if source_entry(&root, format)? != payload_id {
        return Err(tamper(
            format,
            "The source payload changed before export readback.",
        ));
    }
    if node_id(&fs::fstat(&output).map_err(|_| invalid_pair())?) == payload_id {
        return Err(invalid_pair());
    }
    let loaded = manifest::load_and_validate_manifest(
        root.as_fd(),
        format,
        geteuid().as_raw(),
        true,
        Some(&request.manifest_sha256),
    )?;
    if loaded.permission_issues != 0 {
        return Err(tamper(
            format,
            "The source manifest permissions changed before export readback.",
        ));
    }
    let expected = ExpectedInventory::from_entries(&loaded.entries, loaded.total_bytes);
    let forbidden = HashSet::from([
        payload_id,
        node_id(&fs::fstat(&root).map_err(|_| invalid_pair())?),
    ]);
    let result = verify_tree_against_manifest(
        output.as_fd(),
        &expected,
        geteuid().as_raw(),
        AliasPolicy::Forbid(&forbidden),
    )?;
    if source_entry(&root, format)? != payload_id {
        return Err(tamper(
            format,
            "The source payload changed during export readback.",
        ));
    }
    manifest::recheck_manifest(
        root.as_fd(),
        format,
        geteuid().as_raw(),
        &request.manifest_sha256,
    )?;
    Ok(directory_result(result, loaded.recorded_source_digests))
}
