// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Descriptor-relative opens and directory enumeration shared by the verifier and launcher.

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, Stat, fstat, open, openat};
use rustix::io::Errno;

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[must_use]
pub fn file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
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

pub(super) fn open_regular(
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
