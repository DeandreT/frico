// SPDX-License-Identifier: MIT
//! Descriptor-relative lookup for the fixed synthetic loader policy.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::{ARCHIVE, Budget, Status};
use crate::confined::{open_dir_at, open_dir_path};

pub(super) const DEFAULT_DIRS: [&str; 2] = ["lib", "usr/lib"];
const LIB_DIRS: &[&str] = &[
    "lib",
    "usr/lib",
    "usr/lib/steam/steamrtarm64",
    "opt/steamvr/bin/linuxarm64",
    "opt/steamvr/lib/linuxarm64",
];
const MAX_COMPONENTS: usize = 24;
const MAX_LINKS: usize = 12;
const MAX_PATH: usize = 512;

pub(super) struct Root(OwnedFd);

pub(super) struct Node {
    pub file: File,
    pub path: String,
    pub mode: u32,
    pub len: u64,
}

#[derive(Clone, Copy)]
pub(super) enum Leaves<'a> {
    Program { requested: &'a str, main: &'a str },
    Library,
    Interpreter,
    Archive,
    Unit { suffix: &'a str },
}

impl Leaves<'_> {
    fn permits(self, path: &str) -> bool {
        match self {
            Self::Program { requested, main } => path == requested || path == main,
            Self::Interpreter => {
                matches!(
                    path,
                    "lib/ld-linux-aarch64.so.1" | "usr/lib/ld-linux-aarch64.so.1"
                )
            }
            Self::Archive => path == ARCHIVE,
            Self::Unit { suffix } => super::session::unit_path(path, suffix),
            Self::Library => path
                .rsplit_once('/')
                .is_some_and(|(dir, name)| LIB_DIRS.contains(&dir) && library_name(name)),
        }
    }

    fn permits_parent(self, path: &str) -> bool {
        let prefix_of = |candidate: &str| {
            candidate
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        match self {
            Self::Program { requested, main } => prefix_of(requested) || prefix_of(main),
            Self::Interpreter => {
                prefix_of("lib/ld-linux-aarch64.so.1") || prefix_of("usr/lib/ld-linux-aarch64.so.1")
            }
            Self::Archive => prefix_of(ARCHIVE),
            Self::Unit { suffix } => super::session::UNIT_DIRS
                .iter()
                .any(|dir| prefix_of(&format!("{dir}/{suffix}"))),
            Self::Library => LIB_DIRS.iter().any(|dir| *dir == path || prefix_of(dir)),
        }
    }
}

pub(super) fn library_name(value: &str) -> bool {
    let Some((stem, suffix)) = value.split_once(".so") else {
        return false;
    };
    value.len() <= 128
        && !stem.is_empty()
        && !stem.starts_with('.')
        && (suffix.is_empty() || suffix.starts_with('.') && suffix.len() > 1)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

fn path_parts(path: &str) -> Result<VecDeque<String>, Status> {
    if path.is_empty() || path.len() > MAX_PATH || path.ends_with('/') || path.starts_with("//") {
        return Err(Status::UnsafePath);
    }
    let parts: VecDeque<_> = path
        .trim_start_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect();
    if parts.len() > MAX_COMPONENTS
        || parts.iter().any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
        })
    {
        return Err(Status::UnsafePath);
    }
    Ok(parts)
}

pub(super) fn runpath_dirs(value: &str, origin: &str) -> Result<Vec<String>, Status> {
    let mut dirs = Vec::new();
    for item in value.split(':') {
        let dir = if item == "$ORIGIN" {
            origin
        } else {
            item.strip_prefix('/').ok_or(Status::UnsupportedSearch)?
        };
        if dirs.contains(&dir.to_owned())
            || !LIB_DIRS.contains(&dir)
            || dirs.len() >= LIB_DIRS.len()
        {
            return Err(Status::UnsupportedSearch);
        }
        dirs.push(dir.to_owned());
    }
    Ok(dirs)
}

impl Root {
    pub fn open(path: &Path) -> Result<Self, Status> {
        let raw = path.as_os_str().as_bytes();
        if !raw.starts_with(b"/") || raw.len() > 4096 {
            return Err(Status::UnsafeRoot);
        }
        if [b"/home".as_slice(), b"/root", b"/var/home"]
            .iter()
            .any(|prefix| {
                raw == *prefix
                    || raw
                        .strip_prefix(*prefix)
                        .is_some_and(|rest| rest.starts_with(b"/"))
            })
        {
            return Err(Status::UnsafeRoot);
        }
        let mut fd = open_dir_path(Path::new("/")).map_err(|_| Status::UnsafeRoot)?;
        for part in raw[1..].split(|&b| b == b'/') {
            if part.is_empty() || part == b"." || part == b".." {
                return Err(Status::UnsafeRoot);
            }
            fd =
                open_dir_at(fd.as_fd(), OsStr::from_bytes(part)).map_err(|_| Status::UnsafeRoot)?;
        }
        Ok(Self(fd))
    }

    // Unit directories and dependency-link names are fixed by the session
    // policy. Open only beneath this root, without crossing mounts or links.
    fn unit_at(&self, path: &str, flags: OFlags, budget: &mut Budget) -> Result<OwnedFd, Status> {
        budget.lookup()?;
        fs::openat2(
            &self.0,
            path,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|error| match error {
            Errno::NOENT => Status::Missing,
            Errno::XDEV | Errno::LOOP => Status::UnsafePath,
            _ => Status::Unreadable,
        })
    }

    pub fn unit_directory(&self, path: &str, budget: &mut Budget) -> Result<Dir, Status> {
        Dir::new(self.unit_at(path, OFlags::RDONLY | OFlags::DIRECTORY, budget)?)
            .map_err(|_| Status::Unreadable)
    }

    pub fn unit_link(&self, path: &str, budget: &mut Budget) -> Result<String, Status> {
        let fd = self.unit_at(path, OFlags::PATH, budget)?;
        if FileType::from_raw_mode(fs::fstat(&fd).map_err(|_| Status::Unreadable)?.st_mode)
            != FileType::Symlink
        {
            return Err(Status::WrongKind);
        }
        let dest = fs::readlinkat(&fd, "", Vec::new()).map_err(|_| Status::Unreadable)?;
        let text = dest.to_str().map_err(|_| Status::UnsafePath)?;
        if text.len() > MAX_PATH {
            return Err(Status::UnsafePath);
        }
        Ok(text.to_owned())
    }

    pub fn unit_present(&self, path: &str, budget: &mut Budget) -> Result<bool, Status> {
        match self.unit_at(path, OFlags::PATH, budget) {
            Ok(_) => Ok(true),
            Err(Status::Missing) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn resolve(
        &self,
        path: &str,
        leaves: Leaves<'_>,
        budget: &mut Budget,
    ) -> Result<Node, Status> {
        if !leaves.permits(path) {
            return Err(Status::UnsafePath);
        }
        let mut pending: VecDeque<_> = path_parts(path)?
            .into_iter()
            .map(|part| (part, false))
            .collect();
        let mut dirs = Vec::<OwnedFd>::new();
        let mut names = Vec::<String>::new();
        let mut links = 0;
        while let Some((piece, from_link)) = pending.pop_front() {
            budget.lookup()?;
            match piece.as_str() {
                "." => continue,
                ".." => {
                    dirs.pop().ok_or(Status::UnsafePath)?;
                    names.pop();
                    continue;
                }
                _ => {}
            }
            let dir = dirs.last().unwrap_or(&self.0);
            let candidate = if names.is_empty() {
                piece.clone()
            } else {
                format!("{}/{}", names.join("/"), piece)
            };
            if !if pending.is_empty() {
                leaves.permits(&candidate)
            } else {
                leaves.permits_parent(&candidate)
            } {
                return Err(Status::UnsafePath);
            }
            // Only one component, and never cross a mount or follow a symlink.
            // O_PATH can pin a symlink itself for readlinkat("", …).
            let fd = fs::openat2(
                dir,
                piece.as_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
            )
            .map_err(|error| match error {
                Errno::NOENT if !from_link => Status::Missing,
                Errno::NOENT => Status::DanglingAlias,
                Errno::XDEV | Errno::LOOP => Status::UnsafePath,
                _ => Status::Unreadable,
            })?;
            let st = fs::fstat(&fd).map_err(|_| Status::Unreadable)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(Status::LinkLimit);
                    }
                    let dest =
                        fs::readlinkat(&fd, "", Vec::new()).map_err(|_| Status::Unreadable)?;
                    let text = dest.to_str().map_err(|_| Status::UnsafePath)?;
                    if matches!(leaves, Leaves::Unit { .. })
                        && pending.is_empty()
                        && text == "/dev/null"
                    {
                        return Err(Status::Masked);
                    }
                    let target = path_parts(text)?;
                    if text.starts_with('/') {
                        names.clear();
                        dirs.clear();
                    }
                    if target.len() + pending.len() + dirs.len() > MAX_COMPONENTS {
                        return Err(Status::UnsafePath);
                    }
                    for component in target.into_iter().rev() {
                        pending.push_front((component, true));
                    }
                }
                FileType::Directory if !pending.is_empty() => {
                    dirs.push(fd);
                    names.push(piece);
                }
                FileType::RegularFile if pending.is_empty() => {
                    if st.st_nlink != 1 {
                        return Err(Status::UnsafePath);
                    }
                    // Open only the regular inode we just pinned, never re-resolve its name.
                    let read_fd = fs::open(
                        format!("/proc/self/fd/{}", fd.as_raw_fd()),
                        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| Status::Unreadable)?;
                    return Ok(Node {
                        file: File::from(read_fd),
                        path: candidate,
                        mode: st.st_mode,
                        len: u64::try_from(st.st_size).map_err(|_| Status::Unreadable)?,
                    });
                }
                _ => return Err(Status::WrongKind),
            }
        }
        Err(Status::UnsafePath)
    }
}
