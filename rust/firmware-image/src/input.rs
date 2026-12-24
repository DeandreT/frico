// SPDX-License-Identifier: MIT
//! Pin an owner-selected regular file before opening it for data.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use artifact_integrity::confined::{file_type, lstat_at, open_dir_at, open_dir_path};
use rustix::fs::{FileType, Mode, OFlags, fstat, open as open_fd, openat};

use crate::{Error, Result, check};

const MAX_PROC_TEXT: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    pub len: u64,
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

pub(crate) fn identity(file: &File) -> Result<Identity> {
    let stat = file.metadata()?;
    Ok(Identity {
        len: stat.len(),
        dev: stat.dev(),
        ino: stat.ino(),
        mtime: (stat.mtime(), stat.mtime_nsec()),
        ctime: (stat.ctime(), stat.ctime_nsec()),
    })
}

fn proc_text(path: &str) -> Result<String> {
    let mut body = String::new();
    File::open(path)?
        .take(MAX_PROC_TEXT + 1)
        .read_to_string(&mut body)?;
    check(
        body.len() as u64 <= MAX_PROC_TEXT,
        "Local filesystem check exceeded its bound",
    )?;
    Ok(body)
}

pub(crate) fn check_mount(fd: i32) -> Result<()> {
    let descriptor = proc_text(&format!("/proc/self/fdinfo/{fd}"))?;
    let id = descriptor
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .ok_or(Error("Could not establish a local filesystem"))?;
    let mounts = proc_text("/proc/self/mountinfo")?;
    let fs = mounts
        .lines()
        .filter_map(|line| line.split_once(" - "))
        .find_map(|(left, right)| {
            (left.split_ascii_whitespace().next() == Some(id))
                .then(|| right.split_ascii_whitespace().next())
                .flatten()
        });
    check(
        matches!(
            fs,
            Some("btrfs" | "ext4" | "xfs" | "f2fs" | "tmpfs" | "zfs" | "bcachefs")
        ),
        "Unsupported non-local filesystem",
    )
}

pub(crate) fn parent(path: &Path, outside_checkout: bool) -> Result<(OwnedFd, &OsStr)> {
    let tail = path
        .as_os_str()
        .as_bytes()
        .strip_prefix(b"/")
        .ok_or(Error("Absolute local OTA path required"))?;
    let mut segments = tail.split(|&b| b == b'/').peekable();
    let mut parent = open_dir_path(Path::new("/"))?;
    while let Some(component) = segments.next() {
        if outside_checkout {
            match lstat_at(parent.as_fd(), OsStr::new(".git")) {
                Err(rustix::io::Errno::NOENT) => {}
                Ok(_) => return Err(Error("Firmware output must be outside a checkout")),
                Err(error) => return Err(error.into()),
            }
        }
        check(
            !matches!(component, b"" | b"." | b"..") && !component.contains(&0),
            "Unsafe local OTA path",
        )?;
        let name = OsStr::from_bytes(component);
        if segments.peek().is_some() {
            parent = open_dir_at(parent.as_fd(), name)?;
            continue;
        }
        return Ok((parent, name));
    }
    Err(Error("Unsafe local OTA path"))
}

pub(crate) fn open(path: &Path) -> Result<File> {
    check(
        !rustix::process::geteuid().is_root(),
        "Run only as an unprivileged owner",
    )?;
    let (parent, name) = parent(path, false)?;
    let pinned = openat(
        &parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    check(
        file_type(&fstat(&pinned)?) == FileType::RegularFile,
        "OTA must be a regular file",
    )?;
    check_mount(pinned.as_raw_fd())?;
    let file = open_fd(
        format!("/proc/self/fd/{}", pinned.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOATIME | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    Ok(File::from(file))
}
