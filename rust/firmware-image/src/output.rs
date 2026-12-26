// SPDX-License-Identifier: MIT
//! Descriptor-anchored private output and atomic no-replace publication.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;

use artifact_integrity::confined::{
    file_type, hash_regular_bounded, lstat_at, open_dir_at, open_regular_at,
};
use artifact_integrity::digest::Sha256Digest;
use artifact_integrity::relpath::OverlayRelPath;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat, fchmod, fstat, mkdirat, openat,
    renameat_with, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use rustix::rand::{GetRandomFlags, getrandom};

use crate::payload::Payloads;
use crate::{Error, Result, check, input};

const DIR_MODE: Mode = Mode::RWXU;
const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
pub(crate) const MANIFEST: &str = "firmware-manifest.json";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Inode {
    device: u64,
    number: u64,
}

impl From<Stat> for Inode {
    fn from(stat: Stat) -> Self {
        Self {
            device: stat.st_dev,
            number: stat.st_ino,
        }
    }
}

struct Directory {
    fd: OwnedFd,
    id: Inode,
}

struct Written {
    id: Inode,
    length: u64,
    digest: Sha256Digest,
}

struct Transaction<'a> {
    parent: OwnedFd,
    temporary: String,
    destination: &'a OsStr,
    directories: BTreeMap<String, Directory>,
    files: BTreeMap<String, Written>,
    finished: bool,
}

fn split(path: &str) -> (&str, &OsStr) {
    let (prefix, leaf) = path.rsplit_once('/').unwrap_or(("", path));
    (prefix, OsStr::new(leaf))
}

pub(crate) fn private(stat: Stat, device: u64, directory: bool) -> Result<()> {
    let (kind, mask) = if directory {
        (FileType::Directory, 0o700)
    } else {
        (FileType::RegularFile, 0o600)
    };
    check(
        stat.st_uid == geteuid().as_raw()
            && stat.st_dev == device
            && file_type(&stat) == kind
            && stat.st_mode & 0o7777 == mask
            && (directory || stat.st_nlink == 1),
        "Firmware output is not a private owned entry",
    )
}

fn same(fd: &OwnedFd, name: &OsStr, expected: Inode) -> Result<()> {
    check(
        Inode::from(lstat_at(fd.as_fd(), name)?) == expected,
        "Firmware output entry changed during staging",
    )
}

fn directory(parent: &OwnedFd, name: &OsStr) -> Result<Directory> {
    mkdirat(parent, name, DIR_MODE)?;
    let original = Inode::from(lstat_at(parent.as_fd(), name)?);
    let result = (|| {
        let fd = open_dir_at(parent.as_fd(), name)?;
        let stat = fstat(&fd)?;
        check(
            Inode::from(stat) == original,
            "Firmware stage directory changed during creation",
        )?;
        fchmod(&fd, DIR_MODE)?;
        private(fstat(&fd)?, fstat(parent)?.st_dev, true)?;
        Ok(Directory { fd, id: original })
    })();
    if result.is_err() && same(parent, name, original).is_ok() {
        let _ = unlinkat(parent, name, AtFlags::REMOVEDIR);
    }
    result
}

fn fresh(parent: &OwnedFd, name: &OsStr) -> Result<()> {
    match lstat_at(parent.as_fd(), name) {
        Err(Errno::NOENT) => Ok(()),
        Ok(_) => Err(Error("Firmware output must be a fresh destination")),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn stage_parent(path: &Path) -> Result<(OwnedFd, &OsStr)> {
    let source_root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2);
    check(
        !source_root.is_some_and(|root| path.starts_with(root)),
        "Firmware output must be outside the source workspace",
    )?;
    let (parent, destination) = input::parent(path, true)?;
    input::check_mount(parent.as_raw_fd())?;
    let stat = fstat(&parent)?;
    check(
        stat.st_uid == geteuid().as_raw() && stat.st_mode & 0o022 == 0,
        "Firmware output parent must be owned by the caller and not writable by others",
    )?;
    Ok((parent, destination))
}

impl<'a> Transaction<'a> {
    fn start(path: &'a Path) -> Result<Self> {
        let (parent, destination) = stage_parent(path)?;
        fresh(&parent, destination)?;
        let mut random = [0; 16];
        check(
            getrandom(&mut random[..], GetRandomFlags::empty())? == random.len(),
            "Could not allocate a private firmware transaction name",
        )?;
        let mut temporary = String::from(".firmware-image-");
        for byte in random {
            write!(&mut temporary, "{byte:02x}")
                .map_err(|_| Error("Could not form a private stage name"))?;
        }
        let root = directory(&parent, OsStr::new(&temporary))?;
        Ok(Self {
            parent,
            temporary,
            destination,
            directories: BTreeMap::from([(String::new(), root)]),
            files: BTreeMap::new(),
            finished: false,
        })
    }

    fn dir(&self, key: &str) -> Result<&Directory> {
        self.directories
            .get(key)
            .ok_or(Error("Firmware stage directory is missing"))
    }

    fn put(&mut self, relative: &str, data: &[u8]) -> Result<()> {
        let path =
            OverlayRelPath::parse(relative).map_err(|_| Error("Invalid firmware destination"))?;
        let (folder, name) = split(path.as_str());
        let mut ancestors = String::new();
        for part in folder.split('/').filter(|part| !part.is_empty()) {
            let parent = ancestors.clone();
            if !ancestors.is_empty() {
                ancestors.push('/');
            }
            ancestors.push_str(part);
            if !self.directories.contains_key(&ancestors) {
                let child = directory(&self.dir(&parent)?.fd, OsStr::new(part))?;
                self.directories.insert(ancestors.clone(), child);
            }
        }
        let parent = self.dir(folder)?;
        let device = parent.id.device;
        let fd = openat(
            &parent.fd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FILE_MODE,
        )?;
        let id = Inode::from(fstat(&fd)?);
        self.files.insert(
            relative.to_owned(),
            Written {
                id,
                length: data.len() as u64,
                digest: Sha256Digest::of(data),
            },
        );
        fchmod(&fd, FILE_MODE)?;
        private(fstat(&fd)?, device, false)?;
        let mut file = File::from(fd);
        file.write_all(data)?;
        Ok(())
    }

    fn audit(&self) -> Result<()> {
        let root = self.dir("")?;
        same(&self.parent, OsStr::new(&self.temporary), root.id)?;
        for (path, directory) in &self.directories {
            private(fstat(&directory.fd)?, root.id.device, true)?;
            if !path.is_empty() {
                let (parent, leaf) = split(path);
                same(&self.dir(parent)?.fd, leaf, directory.id)?;
            }
            for item in Dir::read_from(&directory.fd)? {
                let item = item?;
                let name = item
                    .file_name()
                    .to_str()
                    .map_err(|_| Error("Unexpected private stage entry"))?;
                if matches!(name, "." | "..") {
                    continue;
                }
                let relative = if path.is_empty() {
                    name.to_owned()
                } else {
                    format!("{path}/{name}")
                };
                check(
                    self.directories.contains_key(&relative) || self.files.contains_key(&relative),
                    "Unexpected private stage entry",
                )?;
            }
        }
        for (path, written) in &self.files {
            let (folder, name) = split(path);
            let fd = open_regular_at(self.dir(folder)?.fd.as_fd(), name)
                .map_err(|_| Error("Could not verify the private stage entry"))?;
            let stat = fstat(&fd)?;
            private(stat, root.id.device, false)?;
            check(
                Inode::from(stat) == written.id,
                "Firmware stage file changed during publication",
            )?;
            let (digest, length) = hash_regular_bounded(fd.as_fd(), written.length)
                .map_err(|_| Error("Could not verify staged firmware bytes"))?;
            check(
                length == written.length && digest.ct_eq(&written.digest),
                "Firmware stage bytes changed before publication",
            )?;
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        self.audit()?;
        renameat_with(
            &self.parent,
            self.temporary.as_str(),
            &self.parent,
            self.destination,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Error("Could not atomically publish to a fresh firmware destination"))?;
        self.finished = true;
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        let mut clean = true;
        for (path, written) in &self.files {
            let (folder, name) = split(path);
            let parent = &self.dir(folder)?.fd;
            clean &= remove_owned(parent, name, written.id, AtFlags::empty());
        }
        for (path, directory) in self.directories.iter().rev() {
            let (parent, name) = if path.is_empty() {
                (&self.parent, OsStr::new(&self.temporary))
            } else {
                let (folder, name) = split(path);
                (&self.dir(folder)?.fd, name)
            };
            clean &= remove_owned(parent, name, directory.id, AtFlags::REMOVEDIR);
        }
        self.finished = true;
        check(
            clean,
            "Could not clean the private firmware transaction without touching changed entries",
        )
    }
}

fn remove_owned(parent: &OwnedFd, name: &OsStr, id: Inode, flags: AtFlags) -> bool {
    let kind = if flags.contains(AtFlags::REMOVEDIR) {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    match lstat_at(parent.as_fd(), name) {
        Ok(stat) if Inode::from(stat) == id && file_type(&stat) == kind => {
            unlinkat(parent, name, flags).is_ok()
        }
        Err(Errno::NOENT) => true,
        _ => false,
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.rollback();
        }
    }
}

pub(crate) fn publish(path: &Path, data: &Payloads) -> Result<()> {
    let mut transaction = Transaction::start(path)?;
    let result = (|| {
        for (path, contents) in &data.files {
            transaction.put(path, contents)?;
        }
        transaction.put(MANIFEST, &data.manifest()?)?;
        transaction.commit()
    })();
    if result.is_err() {
        transaction.rollback()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn failed_partial_transaction_cleans_its_output_but_keeps_existing_destination() {
        let folder = tempfile::tempdir().expect("test parent");
        let target = folder.path().join("output");
        let mut transaction = Transaction::start(&target).expect("private working root");
        let pending = folder.path().join(&transaction.temporary);
        transaction
            .put("usr/lib/sample.bin", b"invented")
            .expect("partial write");
        fs::write(&target, b"keep").expect("concurrent destination");
        assert!(transaction.commit().is_err());
        transaction
            .rollback()
            .expect("fully remove owned partial output");
        assert!(!pending.exists());
        assert_eq!(fs::read(&target).expect("original destination"), b"keep");
    }

    #[test]
    fn tampered_contents_never_become_a_published_tree() {
        let folder = tempfile::tempdir().expect("test parent");
        let target = folder.path().join("output");
        let mut transaction = Transaction::start(&target).expect("private working root");
        let pending = folder.path().join(&transaction.temporary);
        transaction.put("sample.bin", b"invented").expect("write");
        fs::write(pending.join("sample.bin"), b"modified").expect("edit incomplete file");
        assert!(transaction.commit().is_err());
        transaction
            .rollback()
            .expect("remove its own pending entry");
        assert!(!target.exists());
        assert!(!pending.exists());
    }

    #[test]
    fn substituted_symlink_is_not_followed_or_removed_as_our_own_entry() {
        let folder = tempfile::tempdir().expect("test parent");
        let target = folder.path().join("output");
        let unrelated = folder.path().join("unrelated");
        fs::write(&unrelated, b"keep").expect("unrelated file");
        let mut transaction = Transaction::start(&target).expect("private working root");
        let pending = folder.path().join(&transaction.temporary);
        transaction.put("sample.bin", b"invented").expect("write");
        fs::remove_file(pending.join("sample.bin")).expect("remove pending fixture");
        symlink(&unrelated, pending.join("sample.bin")).expect("substitute link");
        assert!(transaction.commit().is_err());
        assert!(transaction.rollback().is_err());
        assert!(pending.join("sample.bin").is_symlink());
        assert!(!target.exists());
        assert_eq!(
            fs::read(&unrelated).expect("untouched outside file"),
            b"keep"
        );
    }
}
