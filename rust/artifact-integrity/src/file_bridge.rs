// SPDX-License-Identifier: MIT
//! Explicit host-file inputs for the Python artifact bridge. Paths are never returned.

use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::{Deserialize, Serialize};

use crate::confined::{
    BoundedReadError, CopyRegularError, RegularOpenError, copy_regular_bounded,
    hash_regular_bounded, open_regular_at, open_regular_path, read_regular_bounded,
};
use crate::digest::Sha256Digest;
use crate::lockfile::{self, LockfileError, LockfilePins};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileRequest {
    path_hex: String,
    max_bytes: Option<u64>,
    expected_sha256: Option<String>,
    follow_symlinks: bool,
    #[serde(default)]
    reject_symlink_ancestry: bool,
}

#[derive(Serialize)]
pub(crate) struct FileDigest {
    sha256: Sha256Digest,
    bytes: u64,
}

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum FileError {
    InvalidPath,
    InvalidPin,
    FileOpenFailed {
        errno: i32,
    },
    FileNotRegular,
    FileReadFailed {
        errno: i32,
    },
    SnapshotWriteFailed,
    FileTooLarge {
        size: u64,
        limit: u64,
    },
    FileGrewPastLimit {
        limit: u64,
    },
    DigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[serde(untagged)]
    Lockfile(LockfileError),
}

impl FileError {
    fn from_read(error: BoundedReadError, limit: u64) -> Self {
        match error {
            BoundedReadError::Inspect(err) | BoundedReadError::Read(err) => Self::FileReadFailed {
                errno: err.raw_os_error(),
            },
            BoundedReadError::NotRegular => Self::FileNotRegular,
            BoundedReadError::TooLarge { size } => Self::FileTooLarge { size, limit },
            BoundedReadError::InvalidSize => Self::FileTooLarge {
                size: u64::MAX,
                limit,
            },
            BoundedReadError::GrewPastLimit
            | BoundedReadError::CountOverflow
            | BoundedReadError::Capacity => Self::FileGrewPastLimit { limit },
        }
    }
}

fn open(
    path_hex: &str,
    follow_symlinks: bool,
    reject_symlink_ancestry: bool,
) -> Result<OwnedFd, FileError> {
    let path_bytes = hex::decode(path_hex).map_err(|_| FileError::InvalidPath)?;
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return Err(FileError::InvalidPath);
    }
    let path = Path::new(OsStr::from_bytes(&path_bytes));
    let opened = if reject_symlink_ancestry {
        if follow_symlinks || !path.is_absolute() {
            return Err(FileError::InvalidPath);
        }
        let parent = path.parent().ok_or(FileError::InvalidPath)?;
        let name = path.file_name().ok_or(FileError::InvalidPath)?;
        let directory = openat2(
            CWD,
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|err| FileError::FileOpenFailed {
            errno: err.raw_os_error(),
        })?;
        open_regular_at(directory.as_fd(), name)
    } else {
        open_regular_path(path, follow_symlinks)
    };
    opened.map_err(|error| match error {
        RegularOpenError::NotRegular => FileError::FileNotRegular,
        RegularOpenError::Os(err) => FileError::FileOpenFailed {
            errno: err.raw_os_error(),
        },
    })
}

fn parse_pin(value: &str) -> Result<Sha256Digest, FileError> {
    Sha256Digest::parse_pin(value).map_err(|_| FileError::InvalidPin)
}

fn match_pin(expected: Sha256Digest, actual: Sha256Digest) -> Result<(), FileError> {
    if !expected.ct_eq(&actual) {
        return Err(FileError::DigestMismatch { expected, actual });
    }
    Ok(())
}

pub(crate) fn digest_file(request: &FileRequest) -> Result<FileDigest, FileError> {
    let expected = request
        .expected_sha256
        .as_deref()
        .map(parse_pin)
        .transpose()?;
    let limit = request.max_bytes.unwrap_or(u64::MAX);
    let fd = open(
        &request.path_hex,
        request.follow_symlinks,
        request.reject_symlink_ancestry,
    )?;
    let (sha256, bytes) =
        hash_regular_bounded(fd.as_fd(), limit).map_err(|err| FileError::from_read(err, limit))?;
    if let Some(pin) = expected {
        match_pin(pin, sha256)?;
    }
    Ok(FileDigest { sha256, bytes })
}

pub(crate) fn stage_pinned_package(
    path_hex: &str,
    value: &str,
    limit: u64,
    reject_symlink_ancestry: bool,
    output: &mut dyn Write,
) -> Result<FileDigest, FileError> {
    let expected = parse_pin(value)?;
    let fd = open(path_hex, false, reject_symlink_ancestry)?;
    let (sha256, bytes) =
        copy_regular_bounded(fd.as_fd(), limit, output).map_err(|error| match error {
            CopyRegularError::Read(error) => FileError::from_read(error, limit),
            CopyRegularError::Write => FileError::SnapshotWriteFailed,
        })?;
    match_pin(expected, sha256)?;
    Ok(FileDigest { sha256, bytes })
}

pub(crate) fn read_pinned_lockfile(
    path_hex: &str,
    value: &str,
    limit: u64,
) -> Result<LockfilePins, FileError> {
    let expected = parse_pin(value)?;
    let fd = open(path_hex, false, false)?;
    let bytes =
        read_regular_bounded(fd.as_fd(), limit).map_err(|err| FileError::from_read(err, limit))?;
    match_pin(expected, Sha256Digest::of(&bytes))?;
    lockfile::parse(&bytes).map_err(FileError::Lockfile)
}
