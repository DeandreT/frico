// SPDX-License-Identifier: MIT
//! Linux descriptor-confined inputs and fresh private outputs.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use artifact_integrity::confined::{
    file_type, lstat_at, open_dir_at, open_dir_path, read_regular_bounded,
};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::{Error, Result, require};

fn directory(path: &Path, output: bool) -> Result<OwnedFd> {
    let mut dir = open_dir_path(Path::new("/")).map_err(|_| Error("could not open path root"))?;
    for part in path.components() {
        match part {
            Component::RootDir => continue,
            Component::Normal(name) => {
                dir = open_dir_at(dir.as_fd(), name)
                    .map_err(|_| Error("path must use existing non-symlink directories"))?;
            }
            _ => {
                return Err(Error(
                    "path must not contain '..' or unsupported path components",
                ));
            }
        }
        if output && !matches!(lstat_at(dir.as_fd(), OsStr::new(".git")), Err(Errno::NOENT)) {
            return Err(Error("output must be outside Git worktrees"));
        }
    }
    Ok(dir)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|_| Error("could not resolve local path"))
}

pub(crate) fn open_directory(path: &Path) -> Result<OwnedFd> {
    directory(&absolute(path)?, false)
}

fn parent(path: &Path, output: bool) -> Result<(OwnedFd, PathBuf)> {
    require(
        !output || path.is_absolute(),
        "output path must be absolute",
    )?;
    let path = absolute(path)?;
    let name = path
        .file_name()
        .ok_or(Error("path must name a file or directory"))?;
    if output {
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2);
        require(
            !checkout.is_some_and(|root| path.starts_with(root)),
            "output must be outside the repository",
        )?;
    }
    let dir = directory(
        path.parent().ok_or(Error("path has no parent directory"))?,
        output,
    )?;
    if output {
        let info = fstat(&dir).map_err(|_| Error("could not inspect output parent"))?;
        require(
            info.st_uid == geteuid().as_raw() && info.st_mode & 0o7777 == 0o700,
            "output parent must be caller-owned with mode 0700",
        )?;
    }
    Ok((dir, PathBuf::from(name)))
}

fn proc_fd(fd: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

fn read_descriptor(fd: BorrowedFd<'_>, limit: usize) -> Result<Vec<u8>> {
    let before = fstat(fd).map_err(|_| Error("could not inspect input file"))?;
    require(
        file_type(&before) == FileType::RegularFile
            && before.st_size > 0
            && before.st_size as u64 <= limit as u64,
        "expected a bounded nonempty regular file",
    )?;
    // O_PATH cannot activate a device. Follow only this process's pinned descriptor after fstat.
    let file = File::open(proc_fd(fd)).map_err(|_| Error("could not read regular file"))?;
    let data = read_regular_bounded(file.as_fd(), limit as u64)
        .map_err(|_| Error("bounded file read failed"))?;
    let after = fstat(&file).map_err(|_| Error("could not inspect readback file"))?;
    require(
        data.len() as u64 == before.st_size as u64
            && (
                before.st_size,
                before.st_mtime,
                before.st_mtime_nsec,
                before.st_ctime,
                before.st_ctime_nsec,
            ) == (
                after.st_size,
                after.st_mtime,
                after.st_mtime_nsec,
                after.st_ctime,
                after.st_ctime_nsec,
            ),
        "file changed during read",
    )?;
    Ok(data)
}

pub(crate) fn read_member(dir: BorrowedFd<'_>, name: &OsStr, limit: usize) -> Result<Vec<u8>> {
    let fd = openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error("could not open input file"))?;
    read_descriptor(fd.as_fd(), limit)
}

pub(crate) fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let (dir, name) = parent(path, false)?;
    read_member(dir.as_fd(), name.as_os_str(), limit)
}

pub(crate) fn write_fresh(
    path: &Path,
    data: &[u8],
    check: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<()> {
    let (dir, name) = parent(path, true)?;
    require(
        matches!(lstat_at(dir.as_fd(), name.as_os_str()), Err(Errno::NOENT)),
        "output already exists or cannot be safely inspected",
    )?;
    let anchor = proc_fd(dir.as_fd());
    let mut temporary = tempfile::Builder::new()
        .prefix(".frico-")
        .tempfile_in(&anchor)
        .map_err(|_| Error("could not create private temporary output"))?;
    fchmod(temporary.as_file(), Mode::from_bits_truncate(0o600))
        .map_err(|_| Error("could not set private output mode"))?;
    temporary
        .write_all(data)
        .map_err(|_| Error("could not write boot image"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| Error("could not sync boot image"))?;
    let written = read_descriptor(temporary.as_file().as_fd(), data.len())?;
    check(&written)?;
    temporary
        .persist_noclobber(anchor.join(name))
        .map_err(|_| Error("could not publish fresh output image"))?;
    fsync(dir).map_err(|_| Error("could not sync output directory"))?;
    Ok(())
}

pub(crate) fn write_extracted(path: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    let (parent, name) = parent(path, true)?;
    mkdirat(&parent, &name, Mode::from_bits_truncate(0o700))
        .map_err(|_| Error("could not create fresh extraction directory"))?;
    let Ok(dir) = open_dir_at(parent.as_fd(), name.as_os_str()) else {
        let _ = unlinkat(&parent, &name, AtFlags::REMOVEDIR);
        return Err(Error("could not open fresh extraction directory"));
    };
    let mut made = Vec::new();
    let result = (|| {
        fchmod(&dir, Mode::from_bits_truncate(0o700))
            .map_err(|_| Error("could not set private extraction mode"))?;
        for &(filename, data) in files {
            let file = openat(
                &dir,
                filename,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(|_| Error("could not create fresh payload output"))?;
            made.push(filename);
            fchmod(&file, Mode::from_bits_truncate(0o600))
                .map_err(|_| Error("could not set private payload mode"))?;
            File::from(file)
                .write_all(data)
                .map_err(|_| Error("could not write extracted payload"))?;
        }
        Ok(())
    })();
    if result.is_err() {
        for filename in made {
            let _ = unlinkat(&dir, filename, AtFlags::empty());
        }
        let _ = unlinkat(&parent, name, AtFlags::REMOVEDIR);
    }
    result
}
