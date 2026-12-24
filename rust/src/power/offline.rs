// SPDX-License-Identifier: MIT

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat2};

use crate::common::{FricoError, open_confined_dir};

pub(super) struct Tree(OwnedFd);

impl Tree {
    pub(super) fn open(root: &Path) -> Result<Self, FricoError> {
        const FORBIDDEN: [&str; 6] = ["/sys", "/proc", "/dev", "/run", "/etc", "/mnt/vendor"];
        if !root.is_absolute()
            || root == Path::new("/")
            || root.components().any(|part| part == Component::ParentDir)
            || FORBIDDEN.iter().any(|base| root.starts_with(base))
        {
            return Err(FricoError::new(
                "UNSAFE_POWER_ROOT",
                "Refusing a live host or traversal path.",
            ));
        }
        open_confined_dir(root).map(Self)
    }

    fn at(&self, path: &str, flags: OFlags) -> Option<OwnedFd> {
        rustix::io::retry_on_intr(|| {
            openat2(
                &self.0,
                path,
                flags | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
            )
        })
        .ok()
    }

    pub(super) fn exists(&self, path: &str) -> bool {
        self.at(path, OFlags::PATH).is_some()
    }

    pub(super) fn lexists(&self, path: &str) -> bool {
        self.at(path, OFlags::PATH | OFlags::NOFOLLOW).is_some()
    }

    pub(super) fn regular(&self, path: &str, nofollow: bool) -> Option<OwnedFd> {
        let flags = OFlags::PATH
            | if nofollow {
                OFlags::NOFOLLOW
            } else {
                OFlags::empty()
            };
        let fd = self.at(path, flags)?;
        let metadata = fstat(&fd).ok()?;
        (FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile).then_some(fd)
    }

    pub(super) fn executable(&self, path: &str) -> bool {
        self.regular(path, true).is_some_and(|fd| {
            rustix::fs::access(
                format!("/proc/self/fd/{}", fd.as_raw_fd()),
                rustix::fs::Access::READ_OK | rustix::fs::Access::EXEC_OK,
            )
            .is_ok()
        })
    }

    pub(super) fn read(&self, path: &str, limit: usize, allow_prefix: bool) -> Option<Vec<u8>> {
        let metadata = self.regular(path, true)?;
        let file = Self::read_file(&metadata).ok()?;
        let mut bytes = Vec::new();
        file.take((limit + usize::from(!allow_prefix)) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() <= limit).then_some(bytes)
    }

    pub(super) fn read_file(metadata: &OwnedFd) -> std::io::Result<File> {
        // The opened metadata descriptor pins the already verified regular inode.
        File::open(format!("/proc/self/fd/{}", metadata.as_raw_fd()))
    }

    pub(super) fn text(&self, path: &str, limit: usize, allow_prefix: bool) -> Option<String> {
        self.read(path, limit, allow_prefix)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(super) fn entries(&self, path: &str) -> Vec<String> {
        let Some(fd) = self.at(path, OFlags::RDONLY | OFlags::DIRECTORY) else {
            return Vec::new();
        };
        let Ok(dir) = Dir::new(fd) else {
            return Vec::new();
        };
        const ENTRY_LIMIT: usize = 8192;
        let mut entries = Vec::new();
        for (index, item) in dir.enumerate() {
            if index >= ENTRY_LIMIT {
                return Vec::new();
            }
            let Ok(entry) = item else { continue };
            if let Ok(name) = entry.file_name().to_str()
                && name != "."
                && name != ".."
            {
                entries.push(name.to_owned());
            }
        }
        entries.sort_unstable();
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn power_attributes_reuse_only_confined_regular_files() -> std::io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("tree");
        std::fs::create_dir_all(root.join("safe"))?;
        std::fs::write(root.join("safe/temp"), b"315\nbad")?;
        std::fs::write(fixture.path().join("outside"), b"must not be read")?;
        symlink("safe", root.join("internal"))?;
        symlink("../outside", root.join("escape"))?;
        let tree = Tree::open(&root).expect("fixture root");
        assert_eq!(
            tree.read("internal/temp", 4, true).as_deref(),
            Some(&b"315\n"[..])
        );
        assert!(tree.read("internal/temp", 4, false).is_none());
        assert!(tree.read("escape", 64, true).is_none());
        assert!(Tree::open(Path::new("/sys")).is_err());
        Ok(())
    }
}
