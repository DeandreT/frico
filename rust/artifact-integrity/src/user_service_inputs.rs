// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Confined host-side verification and deterministic payload assembly for the
//! fixed 5 public FOSS archives used by the ARM64 unprivileged `systemd --user`
//! and private user `dbus-broker` proof.
//!
//! No caller-supplied destinations, no broad archive unpack, no source writes,
//! no network access, no inherited directory FDs across exec, and no execution
//! of archive contents.

#[path = "user_service_inputs_policy.rs"]
pub mod policy;
pub mod wifi_policy;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{
    FileType, MemfdFlags, Mode, OFlags, ResolveFlags, SealFlags, Stat, fcntl_add_seals,
    fcntl_getfl, fcntl_setfl, fstat, memfd_create, open, openat2,
};
use rustix::io::Errno;
use serde::Deserialize;

use crate::arch_tar::serve_selective;
use crate::confined::{
    BoundedReadError, CopyRegularError, copy_regular_bounded, file_type, lstat_at, os_name,
};
use crate::digest::Sha256Digest;

use policy::{
    AGGREGATE_PAYLOAD_BYTES, AGGREGATE_PAYLOAD_SHA256, ARCHIVE_PINS, ArchivePin, REGULAR_FILES,
    RegularFileSpec, SPEC_IDENTITY_SHA256, SYMLINKS, SymlinkSpec, compute_spec_identity_sha256,
    validate_policy_invariants, verify_concatenated_payload,
};

const ZSTD_BINARY: &str = "/usr/bin/zstd";
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const DECOMPRESS_TIMEOUT: Duration = Duration::from_secs(30);
const DECOMPRESS_CHUNK_BYTES: usize = 64 * 1024;
const POLL_SLEEP: Duration = Duration::from_millis(2);
const MAX_LINK_BYTES: usize = 4096;

/// Verified deterministic concatenation of the 40 pinned regular files in
/// bytewise `policy::REGULAR_FILES` path order (with no path or mode headers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUserServicePayload {
    bytes: Vec<u8>,
    payload_sha256: Sha256Digest,
    spec_identity_sha256: Sha256Digest,
    regular_file_count: usize,
    symlink_count: usize,
}

impl VerifiedUserServicePayload {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    #[must_use]
    pub const fn payload_sha256(&self) -> Sha256Digest {
        self.payload_sha256
    }

    #[must_use]
    pub const fn spec_identity_sha256(&self) -> Sha256Digest {
        self.spec_identity_sha256
    }

    #[must_use]
    pub const fn regular_file_count(&self) -> usize {
        self.regular_file_count
    }

    #[must_use]
    pub const fn symlink_count(&self) -> usize {
        self.symlink_count
    }
}

/// Redacted, fail-closed refusal reasons for user-service FOSS input assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserServiceInputError {
    SpecPolicyInvalid,
    InvalidDirectory,
    InvalidArchiveName { archive_index: usize },
    MissingArchive { archive_index: usize },
    UnsafeArchiveInput { archive_index: usize },
    ArchiveReadFailed { archive_index: usize },
    ArchiveChanged { archive_index: usize },
    ArchiveSizeMismatch { archive_index: usize },
    ArchiveDigestMismatch { archive_index: usize },
    DecompressionFailed { archive_index: usize },
    DecodedSizeLimitExceeded { archive_index: usize },
    InvalidTarStream { archive_index: usize },
    PackageMetadataMismatch { archive_index: usize },
    UnsafeTarMember { archive_index: usize },
    DuplicateMember { archive_index: usize },
    MemberMetadataMismatch { archive_index: usize },
    MemberDigestMismatch { archive_index: usize },
    MissingMember { archive_index: usize },
    PayloadBoundExceeded,
    AggregateDigestMismatch,
}

impl fmt::Display for UserServiceInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpecPolicyInvalid => f.write_str("user_service_spec_policy_invalid"),
            Self::InvalidDirectory => f.write_str("user_service_invalid_directory"),
            Self::InvalidArchiveName { archive_index } => {
                write!(f, "user_service_invalid_archive_name:{archive_index}")
            }
            Self::MissingArchive { archive_index } => {
                write!(f, "user_service_missing_archive:{archive_index}")
            }
            Self::UnsafeArchiveInput { archive_index } => {
                write!(f, "user_service_unsafe_archive_input:{archive_index}")
            }
            Self::ArchiveReadFailed { archive_index } => {
                write!(f, "user_service_archive_read_failed:{archive_index}")
            }
            Self::ArchiveChanged { archive_index } => {
                write!(f, "user_service_archive_changed:{archive_index}")
            }
            Self::ArchiveSizeMismatch { archive_index } => {
                write!(f, "user_service_archive_size_mismatch:{archive_index}")
            }
            Self::ArchiveDigestMismatch { archive_index } => {
                write!(f, "user_service_archive_digest_mismatch:{archive_index}")
            }
            Self::DecompressionFailed { archive_index } => {
                write!(f, "user_service_decompression_failed:{archive_index}")
            }
            Self::DecodedSizeLimitExceeded { archive_index } => {
                write!(f, "user_service_decoded_limit_exceeded:{archive_index}")
            }
            Self::InvalidTarStream { archive_index } => {
                write!(f, "user_service_invalid_tar_stream:{archive_index}")
            }
            Self::PackageMetadataMismatch { archive_index } => {
                write!(f, "user_service_package_metadata_mismatch:{archive_index}")
            }
            Self::UnsafeTarMember { archive_index } => {
                write!(f, "user_service_unsafe_tar_member:{archive_index}")
            }
            Self::DuplicateMember { archive_index } => {
                write!(f, "user_service_duplicate_member:{archive_index}")
            }
            Self::MemberMetadataMismatch { archive_index } => {
                write!(f, "user_service_member_metadata_mismatch:{archive_index}")
            }
            Self::MemberDigestMismatch { archive_index } => {
                write!(f, "user_service_member_digest_mismatch:{archive_index}")
            }
            Self::MissingMember { archive_index } => {
                write!(f, "user_service_missing_member:{archive_index}")
            }
            Self::PayloadBoundExceeded => f.write_str("user_service_payload_bound_exceeded"),
            Self::AggregateDigestMismatch => f.write_str("user_service_aggregate_digest_mismatch"),
        }
    }
}

impl std::error::Error for UserServiceInputError {}

/// Verify the fixed 5 public FOSS `.pkg.tar.zst` archives inside the caller's
/// borrowed directory FD, validate package metadata and all 43 pinned member
/// specifications through `arch_tar::serve_selective`, and return the single
/// size-bounded deterministic concatenation of the 40 regular files in fixed
/// bytewise path order.
pub fn collect_verified_payload(
    archives_dir: BorrowedFd<'_>,
) -> Result<VerifiedUserServicePayload, UserServiceInputError> {
    if !validate_policy_invariants() {
        return Err(UserServiceInputError::SpecPolicyInvalid);
    }
    let spec_identity = Sha256Digest::parse_strict(SPEC_IDENTITY_SHA256)
        .map_err(|_| UserServiceInputError::SpecPolicyInvalid)?;
    if !spec_identity.ct_eq(&Sha256Digest::from_bytes(compute_spec_identity_sha256())) {
        return Err(UserServiceInputError::SpecPolicyInvalid);
    }
    let spec = CollectionSpec {
        archives: &ARCHIVE_PINS,
        files: &REGULAR_FILES,
        symlinks: &SYMLINKS,
        aggregate_payload_bytes: AGGREGATE_PAYLOAD_BYTES,
        max_payload_bytes: AGGREGATE_PAYLOAD_BYTES,
        aggregate_payload_sha256: AGGREGATE_PAYLOAD_SHA256,
        spec_identity_sha256: spec_identity,
        verify_compiled_policy: true,
    };
    collect_with_spec(archives_dir, &spec)
}

struct CollectionSpec<'a> {
    archives: &'a [ArchivePin],
    files: &'a [RegularFileSpec],
    symlinks: &'a [SymlinkSpec],
    aggregate_payload_bytes: usize,
    max_payload_bytes: usize,
    aggregate_payload_sha256: &'a str,
    spec_identity_sha256: Sha256Digest,
    verify_compiled_policy: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TarMemberKind {
    File,
    #[serde(rename = "dir")]
    Directory,
    Symlink,
    Hardlink,
    CharacterDevice,
    BlockDevice,
    Fifo,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TarPackageInfo {
    pkgname: String,
    pkgver: String,
    arch: String,
    #[allow(dead_code)]
    pkgdesc: String,
    licenses: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum SelectiveRecord {
    Header {
        version: u8,
        #[serde(default)]
        profile: Option<String>,
    },
    Member {
        path: String,
        #[allow(dead_code)]
        path_chars: usize,
        kind: TarMemberKind,
        mode: u32,
        #[allow(dead_code)]
        uid: u32,
        #[allow(dead_code)]
        gid: u32,
        #[allow(dead_code)]
        mtime: i64,
        offset: u64,
        size: u64,
        link: Option<String>,
    },
    Complete {
        bytes: u64,
        members: usize,
        pkginfo: Option<TarPackageInfo>,
        #[allow(dead_code)]
        install_scripts: usize,
    },
    Refused {
        #[allow(dead_code)]
        code: String,
    },
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn collect_with_spec(
    archives_dir: BorrowedFd<'_>,
    spec: &CollectionSpec<'_>,
) -> Result<VerifiedUserServicePayload, UserServiceInputError> {
    let dir_stat = fstat(archives_dir).map_err(|_| UserServiceInputError::InvalidDirectory)?;
    if file_type(&dir_stat) != FileType::Directory {
        return Err(UserServiceInputError::InvalidDirectory);
    }
    let dir_dev = dir_stat.st_dev;

    validate_runtime_spec(spec)?;
    let expected_aggregate_sha = Sha256Digest::parse_strict(spec.aggregate_payload_sha256)
        .map_err(|_| UserServiceInputError::SpecPolicyInvalid)?;

    let mut file_lookup: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, entry) in spec.files.iter().enumerate() {
        if file_lookup.insert(entry.path, idx).is_some() {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
    }
    let mut symlink_lookup: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, entry) in spec.symlinks.iter().enumerate() {
        if file_lookup.contains_key(entry.path) || symlink_lookup.insert(entry.path, idx).is_some()
        {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
    }

    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut collected_files: Vec<Option<Vec<u8>>> = vec![None; spec.files.len()];
    let mut seen_symlinks: Vec<bool> = vec![false; spec.symlinks.len()];
    let mut collected_bytes: usize = 0;

    for (archive_index, archive) in spec.archives.iter().enumerate() {
        let ro_snapshot = snapshot_verified_archive(
            archives_dir,
            dir_dev,
            archive_index,
            archive,
            &mut seen_inodes,
        )?;
        let tar_bytes =
            decompress_zstd_bounded(ro_snapshot, archive_index, archive.max_decoded_bytes)?;
        extract_archive_members(
            archive_index,
            archive,
            &tar_bytes,
            spec,
            &file_lookup,
            &symlink_lookup,
            &mut collected_files,
            &mut seen_symlinks,
            &mut collected_bytes,
        )?;
    }

    if collected_bytes > spec.max_payload_bytes {
        return Err(UserServiceInputError::PayloadBoundExceeded);
    }

    let mut payload = Vec::with_capacity(collected_bytes);
    for (idx, maybe_bytes) in collected_files.into_iter().enumerate() {
        let Some(bytes) = maybe_bytes else {
            return Err(UserServiceInputError::MissingMember {
                archive_index: spec.files[idx].archive_index,
            });
        };
        if payload.len().saturating_add(bytes.len()) > spec.max_payload_bytes {
            return Err(UserServiceInputError::PayloadBoundExceeded);
        }
        payload.extend_from_slice(&bytes);
    }

    if payload.len() != spec.aggregate_payload_bytes {
        return Err(UserServiceInputError::AggregateDigestMismatch);
    }
    let payload_sha256 = Sha256Digest::of(&payload);
    if !payload_sha256.ct_eq(&expected_aggregate_sha) {
        return Err(UserServiceInputError::AggregateDigestMismatch);
    }
    if spec.verify_compiled_policy && verify_concatenated_payload(&payload).is_err() {
        return Err(UserServiceInputError::AggregateDigestMismatch);
    }

    Ok(VerifiedUserServicePayload {
        bytes: payload,
        payload_sha256,
        spec_identity_sha256: spec.spec_identity_sha256,
        regular_file_count: spec.files.len(),
        symlink_count: spec.symlinks.len(),
    })
}

fn validate_runtime_spec(spec: &CollectionSpec<'_>) -> Result<(), UserServiceInputError> {
    if spec.aggregate_payload_bytes > spec.max_payload_bytes {
        return Err(UserServiceInputError::PayloadBoundExceeded);
    }
    let mut prev_file: Option<&[u8]> = None;
    let mut sum_bytes: usize = 0;
    for entry in spec.files {
        if entry.archive_index >= spec.archives.len()
            || !is_canonical_member_path(entry.path)
            || (entry.mode & 0o6000) != 0
            || (entry.mode & 0o0002) != 0
            || Sha256Digest::parse_strict(entry.sha256).is_err()
        {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
        if let Some(prev) = prev_file
            && prev >= entry.path.as_bytes()
        {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
        prev_file = Some(entry.path.as_bytes());
        sum_bytes = sum_bytes
            .checked_add(entry.size_bytes)
            .ok_or(UserServiceInputError::PayloadBoundExceeded)?;
        if sum_bytes > spec.max_payload_bytes {
            return Err(UserServiceInputError::PayloadBoundExceeded);
        }
    }
    if sum_bytes != spec.aggregate_payload_bytes {
        return Err(UserServiceInputError::SpecPolicyInvalid);
    }

    let mut prev_link: Option<&[u8]> = None;
    for link in spec.symlinks {
        if link.archive_index >= spec.archives.len()
            || !is_canonical_member_path(link.path)
            || !is_canonical_member_path(link.resolved_target)
            || !valid_relative_symlink_target(link.path, link.linkname)
            || link.mode != 0o777
            || Sha256Digest::parse_strict(link.resolved_target_sha256).is_err()
        {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
        if let Some(prev) = prev_link
            && prev >= link.path.as_bytes()
        {
            return Err(UserServiceInputError::SpecPolicyInvalid);
        }
        prev_link = Some(link.path.as_bytes());
    }
    Ok(())
}

fn valid_archive_filename(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\', '\0'])
        && !name.bytes().any(|b| b.is_ascii_control())
}

fn same_stat(before: &Stat, after: &Stat) -> bool {
    before.st_dev == after.st_dev
        && before.st_ino == after.st_ino
        && before.st_mode == after.st_mode
        && before.st_uid == after.st_uid
        && before.st_gid == after.st_gid
        && before.st_size == after.st_size
        && before.st_mtime == after.st_mtime
        && before.st_mtime_nsec == after.st_mtime_nsec
        && before.st_ctime == after.st_ctime
        && before.st_ctime_nsec == after.st_ctime_nsec
}

fn snapshot_verified_archive(
    archives_dir: BorrowedFd<'_>,
    dir_dev: u64,
    archive_index: usize,
    archive: &ArchivePin,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
) -> Result<OwnedFd, UserServiceInputError> {
    if !valid_archive_filename(archive.filename) {
        return Err(UserServiceInputError::InvalidArchiveName { archive_index });
    }
    let expected_sha = Sha256Digest::parse_strict(archive.sha256)
        .map_err(|_| UserServiceInputError::SpecPolicyInvalid)?;

    let before = lstat_at(archives_dir, os_name(archive.filename.as_bytes())).map_err(|err| {
        if err == Errno::NOENT {
            UserServiceInputError::MissingArchive { archive_index }
        } else {
            UserServiceInputError::ArchiveReadFailed { archive_index }
        }
    })?;
    if file_type(&before) != FileType::RegularFile
        || before.st_dev != dir_dev
        || (before.st_mode & 0o6000) != 0
        || (before.st_nlink != 1 && wifi_policy::ARCHIVES.contains(archive))
    {
        return Err(UserServiceInputError::UnsafeArchiveInput { archive_index });
    }
    if u64::try_from(before.st_size).ok() != Some(archive.size_bytes) {
        return Err(UserServiceInputError::ArchiveSizeMismatch { archive_index });
    }

    let fd = openat2(
        archives_dir,
        archive.filename,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|err| match err {
        Errno::NOENT => UserServiceInputError::MissingArchive { archive_index },
        Errno::LOOP | Errno::XDEV | Errno::ISDIR | Errno::NOTDIR => {
            UserServiceInputError::UnsafeArchiveInput { archive_index }
        }
        _ => UserServiceInputError::ArchiveReadFailed { archive_index },
    })?;

    let opened =
        fstat(&fd).map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;
    if file_type(&opened) != FileType::RegularFile || opened.st_dev != dir_dev {
        return Err(UserServiceInputError::UnsafeArchiveInput { archive_index });
    }
    if !same_stat(&before, &opened) {
        return Err(UserServiceInputError::ArchiveChanged { archive_index });
    }
    if !seen_inodes.insert((opened.st_dev, opened.st_ino)) {
        return Err(UserServiceInputError::UnsafeArchiveInput { archive_index });
    }

    let memfd = memfd_create(
        "frico-user-service-pkg",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;
    let mut snapshot = File::from(memfd);

    let (actual_sha, copied_bytes) = copy_regular_bounded(
        fd.as_fd(),
        archive.size_bytes,
        &mut snapshot,
    )
    .map_err(|err| match err {
        CopyRegularError::Write => UserServiceInputError::ArchiveReadFailed { archive_index },
        CopyRegularError::Read(BoundedReadError::NotRegular) => {
            UserServiceInputError::UnsafeArchiveInput { archive_index }
        }
        CopyRegularError::Read(
            BoundedReadError::TooLarge { .. }
            | BoundedReadError::InvalidSize
            | BoundedReadError::GrewPastLimit
            | BoundedReadError::CountOverflow
            | BoundedReadError::Capacity,
        ) => UserServiceInputError::ArchiveSizeMismatch { archive_index },
        CopyRegularError::Read(BoundedReadError::Inspect(_) | BoundedReadError::Read(_)) => {
            UserServiceInputError::ArchiveReadFailed { archive_index }
        }
    })?;

    if copied_bytes != archive.size_bytes {
        return Err(UserServiceInputError::ArchiveSizeMismatch { archive_index });
    }

    let after_fd =
        fstat(&fd).map_err(|_| UserServiceInputError::ArchiveChanged { archive_index })?;
    let after_lstat = lstat_at(archives_dir, os_name(archive.filename.as_bytes()))
        .map_err(|_| UserServiceInputError::ArchiveChanged { archive_index })?;
    drop(fd);
    if !same_stat(&before, &after_fd) || !same_stat(&before, &after_lstat) {
        return Err(UserServiceInputError::ArchiveChanged { archive_index });
    }
    if !actual_sha.ct_eq(&expected_sha) {
        return Err(UserServiceInputError::ArchiveDigestMismatch { archive_index });
    }

    snapshot
        .flush()
        .and_then(|()| snapshot.seek(SeekFrom::Start(0)))
        .map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;

    let mut magic = [0u8; 4];
    if snapshot.read_exact(&mut magic).is_err() || magic != ZSTD_MAGIC {
        return Err(UserServiceInputError::DecompressionFailed { archive_index });
    }
    snapshot
        .seek(SeekFrom::Start(0))
        .map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;

    fcntl_add_seals(
        snapshot.as_fd(),
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )
    .map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;

    let ro_path = format!("/proc/self/fd/{}", snapshot.as_raw_fd());
    let ro_fd = open(
        ro_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| UserServiceInputError::ArchiveReadFailed { archive_index })?;
    drop(snapshot);
    Ok(ro_fd)
}

fn decompress_zstd_bounded(
    ro_snapshot: OwnedFd,
    archive_index: usize,
    max_decoded_bytes: u64,
) -> Result<Vec<u8>, UserServiceInputError> {
    let max_bytes = usize::try_from(max_decoded_bytes)
        .map_err(|_| UserServiceInputError::DecodedSizeLimitExceeded { archive_index })?;
    let mut command = Command::new(ZSTD_BINARY);
    command
        .args(["-dc", "--no-progress", "-M64MB"])
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::from(File::from(ro_snapshot)))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = command
        .spawn()
        .map_err(|_| UserServiceInputError::DecompressionFailed { archive_index })?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or(UserServiceInputError::DecompressionFailed { archive_index })?;
    let mut guard = ChildGuard::new(child);

    let flags = fcntl_getfl(stdout.as_fd())
        .map_err(|_| UserServiceInputError::DecompressionFailed { archive_index })?;
    fcntl_setfl(stdout.as_fd(), flags | OFlags::NONBLOCK)
        .map_err(|_| UserServiceInputError::DecompressionFailed { archive_index })?;

    let deadline = Instant::now() + DECOMPRESS_TIMEOUT;
    let mut decoded = Vec::new();
    let mut chunk = vec![0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        if Instant::now() >= deadline {
            return Err(UserServiceInputError::DecompressionFailed { archive_index });
        }
        let allowance = max_bytes
            .saturating_sub(decoded.len())
            .saturating_add(1)
            .min(chunk.len());
        match stdout.read(&mut chunk[..allowance]) {
            Ok(0) => break,
            Ok(n) => {
                if decoded.len().saturating_add(n) > max_bytes {
                    return Err(UserServiceInputError::DecodedSizeLimitExceeded { archive_index });
                }
                decoded.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                thread::sleep(POLL_SLEEP);
            }
            Err(_) => {
                return Err(UserServiceInputError::DecompressionFailed { archive_index });
            }
        }
    }
    drop(stdout);

    let child = guard
        .as_mut()
        .ok_or(UserServiceInputError::DecompressionFailed { archive_index })?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(UserServiceInputError::DecompressionFailed { archive_index });
                }
                thread::sleep(POLL_SLEEP);
            }
            Err(_) => return Err(UserServiceInputError::DecompressionFailed { archive_index }),
        }
    };
    guard.disarm();
    if !status.success() {
        return Err(UserServiceInputError::DecompressionFailed { archive_index });
    }
    if decoded.is_empty() {
        return Err(UserServiceInputError::InvalidTarStream { archive_index });
    }
    Ok(decoded)
}

#[allow(clippy::too_many_arguments)]
fn extract_archive_members(
    archive_index: usize,
    archive: &ArchivePin,
    tar_bytes: &[u8],
    spec: &CollectionSpec<'_>,
    file_lookup: &BTreeMap<&str, usize>,
    symlink_lookup: &BTreeMap<&str, usize>,
    collected_files: &mut [Option<Vec<u8>>],
    seen_symlinks: &mut [bool],
    collected_bytes: &mut usize,
) -> Result<(), UserServiceInputError> {
    let mut index_buf = Vec::new();
    if serve_selective(Cursor::new(tar_bytes), &mut index_buf) != 0 {
        return Err(UserServiceInputError::InvalidTarStream { archive_index });
    }
    let index_text = std::str::from_utf8(&index_buf)
        .map_err(|_| UserServiceInputError::InvalidTarStream { archive_index })?;

    let mut lines = index_text.lines();
    let Some(first_line) = lines.next() else {
        return Err(UserServiceInputError::InvalidTarStream { archive_index });
    };
    match serde_json::from_str::<SelectiveRecord>(first_line) {
        Ok(SelectiveRecord::Header {
            version: 1,
            profile: Some(ref p),
        }) if p == "selective" => {}
        _ => return Err(UserServiceInputError::InvalidTarStream { archive_index }),
    }

    let mut member_count: usize = 0;
    let mut completed = false;
    for line in lines {
        if completed {
            return Err(UserServiceInputError::InvalidTarStream { archive_index });
        }
        let record: SelectiveRecord = serde_json::from_str(line)
            .map_err(|_| UserServiceInputError::InvalidTarStream { archive_index })?;
        match record {
            SelectiveRecord::Header { .. } | SelectiveRecord::Refused { .. } => {
                return Err(UserServiceInputError::InvalidTarStream { archive_index });
            }
            SelectiveRecord::Complete {
                bytes,
                members,
                pkginfo,
                ..
            } => {
                if usize::try_from(bytes).ok() != Some(tar_bytes.len()) || members != member_count {
                    return Err(UserServiceInputError::InvalidTarStream { archive_index });
                }
                verify_pkginfo(archive_index, archive, pkginfo.as_ref())?;
                completed = true;
            }
            SelectiveRecord::Member {
                path,
                kind,
                mode,
                offset,
                size,
                link,
                ..
            } => {
                member_count += 1;
                // The pinned NM archive also contains five hardlinked manual
                // pages. Never resolve them or admit them as payload.
                if kind == TarMemberKind::Hardlink
                    && archive == &wifi_policy::ARCHIVES[0]
                    && size == 0
                    && link.as_deref().is_some_and(|target| {
                        wifi_policy::MAN_PAGES.contains(&(path.as_str(), target))
                    })
                {
                    continue;
                }
                if matches!(
                    kind,
                    TarMemberKind::Hardlink
                        | TarMemberKind::CharacterDevice
                        | TarMemberKind::BlockDevice
                        | TarMemberKind::Fifo
                ) {
                    return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                }
                let canonical = canonicalize_tar_path(&path, archive_index)?;
                if path.contains('\\') {
                    let slash_alias =
                        canonicalize_tar_path(&path.replace('\\', "/"), archive_index)?;
                    if file_lookup.contains_key(slash_alias.as_str())
                        || symlink_lookup.contains_key(slash_alias.as_str())
                    {
                        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                    }
                }
                if let Some(&file_idx) = file_lookup.get(canonical.as_str()) {
                    let file_spec = &spec.files[file_idx];
                    if file_spec.archive_index != archive_index || path != canonical {
                        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                    }
                    if link.is_some() || (mode & 0o6000) != 0 || (mode & 0o0002) != 0 {
                        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                    }
                    if kind != TarMemberKind::File || mode != u32::from(file_spec.mode) {
                        return Err(UserServiceInputError::MemberMetadataMismatch {
                            archive_index,
                        });
                    }
                    if collected_files[file_idx].is_some() {
                        return Err(UserServiceInputError::DuplicateMember { archive_index });
                    }
                    if usize::try_from(size).ok() != Some(file_spec.size_bytes) {
                        return Err(UserServiceInputError::MemberMetadataMismatch {
                            archive_index,
                        });
                    }
                    let start = usize::try_from(offset)
                        .map_err(|_| UserServiceInputError::InvalidTarStream { archive_index })?;
                    let end = start
                        .checked_add(file_spec.size_bytes)
                        .filter(|&end| end <= tar_bytes.len())
                        .ok_or(UserServiceInputError::InvalidTarStream { archive_index })?;
                    let content = &tar_bytes[start..end];
                    let expected_digest = Sha256Digest::parse_strict(file_spec.sha256)
                        .map_err(|_| UserServiceInputError::SpecPolicyInvalid)?;
                    if !Sha256Digest::of(content).ct_eq(&expected_digest) {
                        return Err(UserServiceInputError::MemberDigestMismatch { archive_index });
                    }
                    let next_total = collected_bytes
                        .checked_add(content.len())
                        .ok_or(UserServiceInputError::PayloadBoundExceeded)?;
                    if next_total > spec.max_payload_bytes {
                        return Err(UserServiceInputError::PayloadBoundExceeded);
                    }
                    *collected_bytes = next_total;
                    collected_files[file_idx] = Some(content.to_vec());
                } else if let Some(&link_idx) = symlink_lookup.get(canonical.as_str()) {
                    let link_spec = &spec.symlinks[link_idx];
                    if link_spec.archive_index != archive_index || path != canonical {
                        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                    }
                    if kind != TarMemberKind::Symlink
                        || size != 0
                        || mode != u32::from(link_spec.mode)
                    {
                        return Err(UserServiceInputError::MemberMetadataMismatch {
                            archive_index,
                        });
                    }
                    if seen_symlinks[link_idx] {
                        return Err(UserServiceInputError::DuplicateMember { archive_index });
                    }
                    let Some(target) = link.as_deref() else {
                        return Err(UserServiceInputError::MemberMetadataMismatch {
                            archive_index,
                        });
                    };
                    if !valid_relative_symlink_target(&canonical, target) {
                        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
                    }
                    if target != link_spec.linkname {
                        return Err(UserServiceInputError::MemberMetadataMismatch {
                            archive_index,
                        });
                    }
                    seen_symlinks[link_idx] = true;
                }
            }
        }
    }

    if !completed {
        return Err(UserServiceInputError::InvalidTarStream { archive_index });
    }
    for (idx, entry) in spec.files.iter().enumerate() {
        if entry.archive_index == archive_index && collected_files[idx].is_none() {
            return Err(UserServiceInputError::MissingMember { archive_index });
        }
    }
    for (idx, link) in spec.symlinks.iter().enumerate() {
        if link.archive_index == archive_index && !seen_symlinks[idx] {
            return Err(UserServiceInputError::MissingMember { archive_index });
        }
    }
    Ok(())
}

fn verify_pkginfo(
    archive_index: usize,
    archive: &ArchivePin,
    pkginfo: Option<&TarPackageInfo>,
) -> Result<(), UserServiceInputError> {
    let Some(info) = pkginfo else {
        return Err(UserServiceInputError::PackageMetadataMismatch { archive_index });
    };
    if info.pkgname != archive.pkgname
        || info.pkgver != archive.pkgver
        || info.arch != archive.arch
        || info.licenses.len() != archive.licenses.len()
        || !info
            .licenses
            .iter()
            .zip(archive.licenses.iter())
            .all(|(actual, expected)| actual == expected)
    {
        return Err(UserServiceInputError::PackageMetadataMismatch { archive_index });
    }
    Ok(())
}

fn is_canonical_member_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains(['\0', '\r', '\n', '\\'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn canonicalize_tar_path(raw: &str, archive_index: usize) -> Result<String, UserServiceInputError> {
    if raw.is_empty() || raw.contains(['\0', '\r', '\n']) {
        return Err(UserServiceInputError::UnsafeTarMember { archive_index });
    }
    let mut parts = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err(UserServiceInputError::UnsafeTarMember { archive_index }),
            _ => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

fn valid_relative_symlink_target(link_path: &str, target: &str) -> bool {
    if target.is_empty()
        || target.len() > MAX_LINK_BYTES
        || target.starts_with('/')
        || target.contains(['\0', '\r', '\n', '\\'])
    {
        return false;
    }
    let mut depth = link_path.bytes().filter(|&b| b == b'/').count();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                let Some(next) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next;
            }
            _ => depth += 1,
        }
    }
    true
}

#[cfg(test)]
mod tests;
