// SPDX-License-Identifier: MIT

use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::confined::open_dir_path;

use super::{Check, Status};

const MAX_DIR_ENTRIES: usize = 64;

pub(super) struct Root(OwnedFd, u64);

pub(super) enum EntryKind {
    Absent,
    Regular(u64),
    Symlink(Vec<u8>),
}

fn lookup_error(error: Errno) -> Status {
    match error {
        Errno::NOENT => "missing",
        Errno::NOTDIR | Errno::LOOP | Errno::XDEV => "unsafe_path",
        Errno::AGAIN => "changed",
        _ => "unreadable",
    }
}

fn identity(meta: &Metadata) -> (u64, u64, u64, u32, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.nlink(),
        meta.mode(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

impl Root {
    pub(super) fn from_fd(fd: OwnedFd) -> Check<Self> {
        let st = fs::fstat(&fd).map_err(lookup_error)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err("unsafe_path");
        }
        Ok(Self(fd, st.st_dev))
    }

    pub(super) fn open(root: &Path) -> Check<Self> {
        Self::from_fd(open_dir_path(root).map_err(lookup_error)?)
    }

    fn lookup(&self, path: &str, flags: OFlags) -> Check<OwnedFd> {
        let relative = path.strip_prefix('/').ok_or("unsafe_path")?;
        let mut parts = relative.split('/').peekable();
        let mut parent = None;
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            let mode = if last {
                flags
            } else {
                OFlags::PATH | OFlags::DIRECTORY
            };
            let fd = fs::openat2(
                parent.as_ref().unwrap_or(&self.0),
                part,
                mode | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
            .map_err(lookup_error)?;
            let st = fs::fstat(&fd).map_err(lookup_error)?;
            // Btrfs subvolume crossings need not create a new VFS mount.
            if st.st_dev != self.1
                || (st.st_ino == 256 && FileType::from_raw_mode(st.st_mode) == FileType::Directory)
            {
                return Err("unsafe_path");
            }
            if last {
                return Ok(fd);
            }
            parent = Some(fd);
        }
        Err("unsafe_path")
    }

    pub(super) fn present(&self, path: &str) -> Check<bool> {
        match self.lookup(path, OFlags::PATH) {
            Ok(_) => Ok(true),
            Err("missing") => Ok(false),
            Err(status) => Err(status),
        }
    }

    pub(super) fn open_dir(&self, directory: &str) -> Check<Option<OwnedFd>> {
        match self.lookup(directory, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => Ok(Some(fd)),
            Err("missing") => Ok(None),
            Err(status) => Err(status),
        }
    }

    pub(super) fn stat_child(&self, dir: &OwnedFd, leaf: &str) -> Check<EntryKind> {
        if leaf.is_empty() || leaf.contains('/') || matches!(leaf, "." | "..") {
            return Err("unsafe_path");
        }
        let node = match fs::openat2(
            dir,
            leaf,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(EntryKind::Absent),
            Err(error) => return Err(lookup_error(error)),
        };
        let st = fs::fstat(&node).map_err(lookup_error)?;
        let kind = FileType::from_raw_mode(st.st_mode);
        if st.st_dev != self.1
            || st.st_nlink != 1
            || (st.st_ino == 256 && kind == FileType::Directory)
        {
            return Err("unsafe_path");
        }
        match kind {
            FileType::RegularFile => {
                let len = u64::try_from(st.st_size).map_err(|_| "unreadable")?;
                Ok(EntryKind::Regular(len))
            }
            FileType::Symlink => {
                // O_PATH | O_NOFOLLOW pins the symlink inode itself for readlinkat("", ...).
                let dest = fs::readlinkat(&node, "", Vec::new()).map_err(lookup_error)?;
                let bytes = dest.into_bytes();
                if bytes.len() > 4096 {
                    return Err("limit");
                }
                Ok(EntryKind::Symlink(bytes))
            }
            _ => Err("unsafe_path"),
        }
    }

    pub(super) fn regular_child_present(&self, directory: &str, leaf: &str) -> Check<bool> {
        let Some(dir) = self.open_dir(directory)? else {
            return Ok(false);
        };
        match self.stat_child(&dir, leaf)? {
            EntryKind::Absent => Ok(false),
            EntryKind::Regular(_) => Ok(true),
            EntryKind::Symlink(_) => Err("unsafe_path"),
        }
    }

    pub(super) fn has_conf_entry(
        &self,
        directory: &str,
        exclude: Option<&str>,
        allow_symlink: bool,
    ) -> Check<bool> {
        let Some(dir) = self.open_dir(directory)? else {
            return Ok(false);
        };
        let mut found = false;
        let entries = Dir::read_from(&dir).map_err(lookup_error)?;
        for (index, entry) in entries.enumerate() {
            if index >= MAX_DIR_ENTRIES {
                return Err("limit");
            }
            let entry = entry.map_err(lookup_error)?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if !name.ends_with(b".conf") || exclude.map(str::as_bytes) == Some(name) {
                continue;
            }
            let node = fs::openat2(
                &dir,
                entry.file_name(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
            )
            .map_err(lookup_error)?;
            let st = fs::fstat(&node).map_err(lookup_error)?;
            let kind = FileType::from_raw_mode(st.st_mode);
            if st.st_dev != self.1
                || st.st_nlink != 1
                || (st.st_ino == 256 && kind == FileType::Directory)
            {
                return Err("unsafe_path");
            }
            match kind {
                FileType::RegularFile => found = true,
                FileType::Symlink if allow_symlink => found = true,
                _ => return Err("unsafe_path"),
            }
        }
        Ok(found)
    }

    pub(super) fn reject_other_config(&self, directory: &str, chosen: &str) -> Check<()> {
        let fd = match self.lookup(directory, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err("missing") => return Ok(()),
            Err(status) => return Err(status),
        };
        let selected = chosen
            .strip_prefix(directory)
            .and_then(|p| p.strip_prefix('/'));
        let entries = Dir::read_from(&fd).map_err(lookup_error)?;
        for (index, entry) in entries.enumerate() {
            if index >= MAX_DIR_ENTRIES {
                return Err("limit");
            }
            let entry = entry.map_err(lookup_error)?;
            let name = entry.file_name().to_bytes();
            if name.ends_with(b".conf") && selected.map(str::as_bytes) != Some(name) {
                return Err("unsupported_override");
            }
        }
        Ok(())
    }

    pub(super) fn read<T>(
        &self,
        path: &str,
        inspect: impl FnOnce(&File, &Metadata) -> Check<T>,
    ) -> Check<T> {
        let node = File::from(self.lookup(path, OFlags::PATH)?);
        let before = node.metadata().map_err(|_| "unreadable")?;
        if !before.is_file() || before.nlink() != 1 {
            return Err("unsafe_path");
        }
        // Only reopen a pinned regular inode; never open a named special node.
        let file =
            File::open(format!("/proc/self/fd/{}", node.as_raw_fd())).map_err(|_| "unreadable")?;
        let stamp = identity(&before);
        if identity(&file.metadata().map_err(|_| "unreadable")?) != stamp {
            return Err("changed");
        }
        let result = inspect(&file, &before);
        let current = File::from(self.lookup(path, OFlags::PATH).map_err(|_| "changed")?);
        if identity(&file.metadata().map_err(|_| "changed")?) != stamp
            || identity(&current.metadata().map_err(|_| "changed")?) != stamp
        {
            return Err("changed");
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn refuses_a_replacement_even_with_the_same_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        fs::write(&file, b"inert").unwrap();
        let root = Root::open(temp.path()).unwrap();
        let result = root.read("/file", |_, _| {
            let replacement = temp.path().join("replacement");
            fs::write(&replacement, b"inert").unwrap();
            fs::rename(replacement, &file).unwrap();
            Ok(())
        });
        assert_eq!(result, Err("changed"));
    }
}
