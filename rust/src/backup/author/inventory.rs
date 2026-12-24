// SPDX-License-Identifier: MIT
//! One descriptor-relative inventory per offline backup worker.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use artifact_integrity::confined::{
    RegularOpenError, file_type, lstat_at, open_dir_at, open_dir_path, open_regular_at,
};
use rustix::fs::{Dir, FileType, Stat, fstat};
use rustix::io::Errno;
use serde::Serialize;

use crate::common::{MAX_BACKUP_FILES, validate_posix_relpath};

use super::super::{manifest::allowlisted_folders, validate_backup_host_path};
use super::{CHANGED, Result};

#[derive(PartialEq, Eq)]
pub(super) struct Stamp {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) size: i64,
    times: [i128; 4],
    owner: (u32, u32),
    mode: u32,
    links: u128,
}

impl From<Stat> for Stamp {
    fn from(st: Stat) -> Self {
        Self {
            device: st.st_dev,
            inode: st.st_ino,
            size: st.st_size,
            times: [
                st.st_mtime.into(),
                st.st_mtime_nsec.into(),
                st.st_ctime.into(),
                st.st_ctime_nsec.into(),
            ],
            owner: (st.st_uid, st.st_gid),
            mode: st.st_mode,
            links: st.st_nlink.into(),
        }
    }
}

pub(super) struct Entry {
    pub(super) path: String,
    pub(super) parts: Vec<String>,
    pub(super) stamp: Stamp,
}

impl Entry {
    pub(super) fn open(&self, root: BorrowedFd<'_>) -> Result<OwnedFd> {
        let (leaf, dirs) = self.parts.split_last().ok_or(CHANGED)?;
        let parent = descend(root, dirs)?;
        let file = open_regular_at(
            parent.as_ref().map_or(root, OwnedFd::as_fd),
            OsStr::new(leaf),
        )
        .map_err(|_| CHANGED)?;
        self.check_file(&file)?;
        Ok(file)
    }

    pub(super) fn check_file(&self, fd: impl AsFd) -> Result<()> {
        if Stamp::from(fstat(fd).map_err(|_| CHANGED)?) != self.stamp {
            return Err(CHANGED);
        }
        Ok(())
    }
}

#[derive(Default, Serialize)]
pub(super) struct Folder {
    file_count: usize,
    total_bytes: u64,
}

#[derive(Default, Serialize)]
pub(super) struct Summary {
    pub(super) file_count: usize,
    pub(super) total_bytes: u64,
    folders: BTreeMap<&'static str, Folder>,
    excluded_top_level_count: u64,
    pub(super) unreadable_count: u64,
}

pub(super) struct Inventory {
    pub(super) path: PathBuf,
    pub(super) root: OwnedFd,
    pub(super) files: Vec<Entry>,
    dirs: Vec<(Vec<String>, Stamp)>,
    pub(super) summary: Summary,
}

pub(super) fn backup_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err("UNSAFE_PATH");
    }
    let path = validate_backup_host_path(path, false).map_err(|error| error.code())?;
    if let Some(checkout) = Path::new(env!("CARGO_MANIFEST_DIR")).parent()
        && (path.starts_with(checkout) || checkout.starts_with(&path))
    {
        return Err("PATH_INSIDE_PROJECT_REPO");
    }
    Ok(path)
}

pub(super) fn open_ancestors(path: &Path, exclude: Option<(u64, u64)>) -> Result<OwnedFd> {
    let mut fd = open_dir_path(Path::new("/")).map_err(|_| "UNSAFE_PATH")?;
    for part in path.components() {
        let Component::Normal(part) = part else {
            continue;
        };
        fd = open_dir_at(fd.as_fd(), part).map_err(|error| {
            if lstat_at(fd.as_fd(), part).is_ok_and(|st| file_type(&st).is_symlink()) {
                "SYMLINK_PATH_REFUSED"
            } else if error == Errno::NOENT {
                "PATH_NOT_FOUND"
            } else {
                "UNSAFE_PATH"
            }
        })?;
        let st = fstat(&fd).map_err(|_| "UNSAFE_PATH")?;
        if st.st_mode & 0o002 != 0 && st.st_mode & 0o1000 == 0 {
            return Err("UNSAFE_PARENT_PERMISSIONS");
        }
        if exclude == Some((st.st_dev, st.st_ino)) {
            return Err("OVERLAPPING_PATHS");
        }
    }
    Ok(fd)
}

fn descend(root: BorrowedFd<'_>, parts: &[String]) -> Result<Option<OwnedFd>> {
    let mut current = None;
    for part in parts {
        let dir = current.as_ref().map_or(root, OwnedFd::as_fd);
        current = Some(open_dir_at(dir, OsStr::new(part)).map_err(|_| CHANGED)?);
    }
    Ok(current)
}

fn names(fd: BorrowedFd<'_>) -> rustix::io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for item in Dir::read_from(fd)? {
        let item = item?;
        let name = item.file_name();
        if !matches!(name.to_bytes(), b"." | b"..") {
            names.push(name.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

impl Inventory {
    pub(super) fn scan(path: &Path) -> Result<Self> {
        let path = backup_path(path)?;
        let root = open_ancestors(&path, None)?;
        let initial = Stamp::from(fstat(&root).map_err(|_| "SOURCE_UNREADABLE")?);
        let mut out = Self {
            path,
            root,
            files: Vec::new(),
            dirs: Vec::new(),
            summary: Summary::default(),
        };
        let front = rustix::io::dup(&out.root).map_err(|_| "SOURCE_UNREADABLE")?;
        for top in names(front.as_fd()).map_err(|_| "SOURCE_UNREADABLE")? {
            let Some(&folder) = allowlisted_folders()
                .iter()
                .find(|folder| folder.as_bytes() == top.as_bytes())
            else {
                out.summary.excluded_top_level_count += 1;
                continue;
            };
            let name = OsStr::from_bytes(top.as_bytes());
            let info = lstat_at(front.as_fd(), name).map_err(|_| CHANGED)?;
            if !file_type(&info).is_dir() {
                return Err("UNSAFE_SYMLINK_OR_SPECIAL_FILE");
            }
            out.scan_child(front.as_fd(), name, folder, folder, Stamp::from(info))?;
        }
        if Stamp::from(fstat(&out.root).map_err(|_| CHANGED)?) != initial {
            return Err(CHANGED);
        }
        out.dirs.push((Vec::new(), initial));
        out.files
            .sort_unstable_by(|left, right| left.path.cmp(&right.path));
        out.summary.file_count = out.files.len();
        Ok(out)
    }

    fn scan_child(
        &mut self,
        parent: BorrowedFd<'_>,
        leaf: &OsStr,
        path: &str,
        folder: &'static str,
        stamp: Stamp,
    ) -> Result<()> {
        // Keep the old extra probe segment for directory depth and length limits.
        validate_posix_relpath(&format!("{path}/_check"), 2, "UNSAFE_FILENAME")
            .map_err(|error| error.code())?;
        let opened = open_dir_at(parent, leaf).and_then(|dir| {
            let entries = names(dir.as_fd())?;
            Ok((dir, entries))
        });
        let (dir, entries) = match opened {
            Ok(opened) => opened,
            Err(Errno::ACCESS | Errno::PERM) => {
                self.summary.unreadable_count += 1;
                return Ok(());
            }
            Err(_) => return Err(CHANGED),
        };
        for name in &entries {
            let leaf = OsStr::from_bytes(name.as_bytes());
            let info = match lstat_at(dir.as_fd(), leaf) {
                Ok(info) => info,
                Err(Errno::ACCESS | Errno::PERM) => {
                    self.summary.unreadable_count += 1;
                    continue;
                }
                Err(_) => return Err(CHANGED),
            };
            let kind = file_type(&info);
            if !matches!(kind, FileType::Directory | FileType::RegularFile) {
                return Err("UNSAFE_SYMLINK_OR_SPECIAL_FILE");
            }
            let rel = format!("{path}/{}", leaf.to_str().ok_or("UNSAFE_FILENAME")?);
            if kind == FileType::Directory {
                self.scan_child(dir.as_fd(), leaf, &rel, folder, Stamp::from(info))?;
            } else {
                self.record_file(dir.as_fd(), leaf, rel, folder, Stamp::from(info))?;
            }
        }
        if Stamp::from(fstat(&dir).map_err(|_| CHANGED)?) != stamp {
            return Err(CHANGED);
        }
        let parts = path.split('/').map(str::to_owned).collect();
        self.dirs.push((parts, stamp));
        Ok(())
    }

    fn record_file(
        &mut self,
        parent: BorrowedFd<'_>,
        leaf: &OsStr,
        path: String,
        folder: &'static str,
        stamp: Stamp,
    ) -> Result<()> {
        let parts =
            validate_posix_relpath(&path, 2, "UNSAFE_FILENAME").map_err(|error| error.code())?;
        let entry = Entry { path, parts, stamp };
        let fd = match open_regular_at(parent, leaf) {
            Ok(fd) => fd,
            Err(RegularOpenError::Os(Errno::ACCESS | Errno::PERM)) => {
                self.summary.unreadable_count += 1;
                return Ok(());
            }
            Err(_) => return Err(CHANGED),
        };
        entry.check_file(fd)?;
        if self.files.len() >= MAX_BACKUP_FILES {
            return Err("BACKUP_FILE_LIMIT_EXCEEDED");
        }
        let size = u64::try_from(entry.stamp.size).map_err(|_| "INVALID_FILE_METADATA")?;
        self.summary.total_bytes = self
            .summary
            .total_bytes
            .checked_add(size)
            .ok_or("INVALID_FILE_METADATA")?;
        let bucket = self.summary.folders.entry(folder).or_default();
        bucket.total_bytes += size;
        bucket.file_count += 1;
        self.files.push(entry);
        Ok(())
    }

    pub(super) fn root_id(&self) -> Result<(u64, u64)> {
        let root = fstat(&self.root).map_err(|_| CHANGED)?;
        Ok((root.st_dev, root.st_ino))
    }

    pub(super) fn check_dirs(&self) -> Result<()> {
        let current = open_ancestors(&self.path, None).map_err(|_| CHANGED)?;
        let st = fstat(&current).map_err(|_| CHANGED)?;
        if (st.st_dev, st.st_ino) != self.root_id()? {
            return Err(CHANGED);
        }
        for (parts, stamp) in &self.dirs {
            let fd = descend(self.root.as_fd(), parts)?;
            if Stamp::from(fstat(fd.as_ref().unwrap_or(&self.root)).map_err(|_| CHANGED)?) != *stamp
            {
                return Err(CHANGED);
            }
        }
        Ok(())
    }
}
