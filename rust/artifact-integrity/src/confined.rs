// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Descriptor-relative, no-follow filesystem primitives.
//!
//! Every lookup below a caller-held directory descriptor uses `openat`/`statat` with
//! `O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW`, so a symlink swapped into an already-checked ancestor can
//! never redirect a later read. Errors keep the raw OS errno so callers can report exactly what the
//! kernel said.

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, open, openat, statat};
use rustix::io::{Errno, pread, read};
use sha2::{Digest as _, Sha256};

use crate::digest::Sha256Digest;

const CHUNK_BYTES: usize = 64 * 1024;

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[must_use]
pub fn file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

/// `lstat` of `name` inside `dir`.
pub fn lstat_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<Stat, Errno> {
    statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
}

/// `lstat` of a host path relative to the working directory (ancestors are followed).
pub fn lstat_path(path: &Path) -> Result<Stat, Errno> {
    statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)
}

/// Open a host directory path; its final component must not be a symlink.
pub fn open_dir_path(path: &Path) -> Result<OwnedFd, Errno> {
    openat(CWD, path, dir_flags(), Mode::empty())
}

/// Open the directory `name` inside `dir` without following a symlink.
pub fn open_dir_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<OwnedFd, Errno> {
    openat(dir, name, dir_flags(), Mode::empty())
}

/// Why a regular file could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegularOpenError {
    /// The kernel refused the lookup or open (a symlink leaf reports `ELOOP`).
    Os(Errno),
    /// The entry exists but is a directory, FIFO, socket or device node.
    NotRegular,
}

/// Open the regular file `name` inside `dir` read-only without following a symlink.
///
/// Inspect metadata without opening the entry for I/O, then read through the pinned inode.
/// This prevents a concurrent replacement with a FIFO or device node from being data-opened.
pub fn open_regular_at(dir: BorrowedFd<'_>, name: &OsStr) -> Result<OwnedFd, RegularOpenError> {
    open_regular(dir, name, false)
}

/// Open an explicit host path; ancestors follow normal host path resolution.
pub fn open_regular_path(path: &Path, follow_leaf: bool) -> Result<OwnedFd, RegularOpenError> {
    open_regular(CWD, path.as_os_str(), follow_leaf)
}

fn open_regular(
    dir: BorrowedFd<'_>,
    path: &OsStr,
    follow_leaf: bool,
) -> Result<OwnedFd, RegularOpenError> {
    let mut flags = OFlags::PATH | OFlags::CLOEXEC;
    if !follow_leaf {
        flags |= OFlags::NOFOLLOW;
    }
    let metadata = openat(dir, path, flags, Mode::empty()).map_err(RegularOpenError::Os)?;
    let st = fstat(&metadata).map_err(RegularOpenError::Os)?;
    let kind = file_type(&st);
    if kind == FileType::Symlink {
        return Err(RegularOpenError::Os(Errno::LOOP));
    }
    if kind != FileType::RegularFile {
        return Err(RegularOpenError::NotRegular);
    }
    open(
        format!("/proc/self/fd/{}", metadata.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(RegularOpenError::Os)
}

/// Why a bounded read of an open regular file failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedReadError {
    Inspect(Errno),
    Read(Errno),
    /// The descriptor no longer refers to a regular file.
    NotRegular,
    InvalidSize,
    /// `fstat` reported more than the limit before reading.
    TooLarge {
        size: u64,
    },
    /// More than the limit was read even though `fstat` reported less.
    GrewPastLimit,
    CountOverflow,
    Capacity,
}

fn checked_size(fd: BorrowedFd<'_>, limit: u64) -> Result<u64, BoundedReadError> {
    let st = fstat(fd).map_err(BoundedReadError::Inspect)?;
    if file_type(&st) != FileType::RegularFile {
        return Err(BoundedReadError::NotRegular);
    }
    let size = u64::try_from(st.st_size).map_err(|_| BoundedReadError::InvalidSize)?;
    if size > limit {
        return Err(BoundedReadError::TooLarge { size });
    }
    Ok(size)
}

#[derive(Clone, Copy)]
enum Start {
    Current,
    Beginning,
}

fn stream_bounded<E: From<BoundedReadError>>(
    fd: BorrowedFd<'_>,
    limit: u64,
    start: Start,
    mut sink: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<u64, E> {
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let size = usize::try_from(limit.saturating_sub(total).saturating_add(1))
            .map_or(CHUNK_BYTES, |remaining| remaining.min(CHUNK_BYTES));
        let chunk = &mut buf[..size];
        let result = match start {
            Start::Current => read(fd, chunk),
            Start::Beginning => pread(fd, chunk, total),
        };
        let n = match result {
            Ok(n) => n,
            Err(Errno::INTR) => continue,
            Err(err) => return Err(BoundedReadError::Read(err).into()),
        };
        if n == 0 {
            return Ok(total);
        }
        total = total
            .checked_add(n as u64)
            .ok_or(BoundedReadError::CountOverflow)?;
        if total > limit {
            return Err(BoundedReadError::GrewPastLimit.into());
        }
        sink(&buf[..n])?;
    }
}

/// SHA-256 and byte length of an open regular file, at most `limit` bytes.
pub fn hash_regular_bounded(
    fd: BorrowedFd<'_>,
    limit: u64,
) -> Result<(Sha256Digest, u64), BoundedReadError> {
    hash_regular(fd, limit, Start::Current)
}

/// SHA-256 from byte zero without altering the open descriptor's position.
pub fn hash_regular_from_start(
    fd: BorrowedFd<'_>,
    limit: u64,
) -> Result<(Sha256Digest, u64), BoundedReadError> {
    hash_regular(fd, limit, Start::Beginning)
}

fn hash_regular(
    fd: BorrowedFd<'_>,
    limit: u64,
    start: Start,
) -> Result<(Sha256Digest, u64), BoundedReadError> {
    hash_regular_to(fd, limit, start, |_| Ok(()))
}

pub(crate) enum CopyRegularError {
    Read(BoundedReadError),
    Write,
}

impl From<BoundedReadError> for CopyRegularError {
    fn from(value: BoundedReadError) -> Self {
        Self::Read(value)
    }
}

/// Copy and hash the same chunks in a single bounded read. The caller must
/// withhold the output until the returned digest has been checked.
pub(crate) fn copy_regular_bounded(
    fd: BorrowedFd<'_>,
    limit: u64,
    output: &mut dyn std::io::Write,
) -> Result<(Sha256Digest, u64), CopyRegularError> {
    hash_regular_to(fd, limit, Start::Current, |chunk| {
        output.write_all(chunk).map_err(|_| CopyRegularError::Write)
    })
}

fn hash_regular_to<E: From<BoundedReadError>>(
    fd: BorrowedFd<'_>,
    limit: u64,
    start: Start,
    mut sink: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(Sha256Digest, u64), E> {
    checked_size(fd, limit)?;
    let mut hasher = Sha256::new();
    let total = stream_bounded(fd, limit, start, |chunk| {
        hasher.update(chunk);
        sink(chunk)
    })?;
    Ok((Sha256Digest::from_bytes(hasher.finalize().into()), total))
}

/// Contents of an open regular file, at most `limit` bytes.
pub fn read_regular_bounded(fd: BorrowedFd<'_>, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    read_regular(fd, limit, Start::Current)
}

/// Contents from byte zero without altering the open descriptor's position.
pub fn read_regular_from_start(
    fd: BorrowedFd<'_>,
    limit: u64,
) -> Result<Vec<u8>, BoundedReadError> {
    read_regular(fd, limit, Start::Beginning)
}

fn read_regular(fd: BorrowedFd<'_>, limit: u64, start: Start) -> Result<Vec<u8>, BoundedReadError> {
    let size = checked_size(fd, limit)?;
    usize::try_from(limit).map_err(|_| BoundedReadError::Capacity)?;
    let mut out = Vec::with_capacity(usize::try_from(size.min(1024 * 1024)).unwrap_or(0));
    stream_bounded::<BoundedReadError>(fd, limit, start, |chunk| {
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

/// Entry names of `dir` (without `.` and `..`) in [`python_name_order`].
pub fn list_dir_sorted(dir: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, Errno> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir.as_fd())? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    names.sort_by(|a, b| python_name_order(a, b));
    Ok(names)
}

/// The order Python gives `sorted()` over `os.fsdecode` names: code points, with each byte of an
/// invalid UTF-8 sequence counted as its `surrogateescape` code point `U+DC80..=U+DCFF`.
#[must_use]
pub fn python_name_order(a: &[u8], b: &[u8]) -> Ordering {
    python_code_points(a).cmp(python_code_points(b))
}

fn python_code_points(name: &[u8]) -> impl Iterator<Item = u32> + '_ {
    name.utf8_chunks().flat_map(|chunk| {
        chunk
            .valid()
            .chars()
            .map(u32::from)
            .chain(chunk.invalid().iter().map(|&b| 0xDC00 + u32::from(b)))
    })
}

/// Borrow raw name bytes as an `OsStr` for `*at` calls.
#[must_use]
pub fn os_name(name: &[u8]) -> &OsStr {
    OsStr::from_bytes(name)
}
