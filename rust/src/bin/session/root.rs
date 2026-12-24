// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Read-only observation beneath a held root descriptor.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use rustix::fs::{
    Access, AtFlags, FileType, Mode, OFlags, Stat, accessat, fstat, openat, readlinkat, statat,
};

use crate::lookup::{
    RegularOpenError, file_type, list_dir_sorted, open_dir_at, open_dir_path, open_regular_at,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum Links {
    Resolve,
    Reject,
    KeepLeaf,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum Status {
    Missing,
    Dangling,
    Escaping,
    Loop,
    Invalid,
}

impl Status {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Dangling => "dangling_symlink",
            Self::Escaping => "escaping_symlink",
            Self::Loop => "symlink_loop",
            Self::Invalid => "invalid_symlink",
        }
    }
}

#[derive(Debug)]
pub(super) struct LookupError(pub(super) Status, pub(super) String);

pub(super) fn quote(s: &str) -> String {
    // Match the familiar quoted values in preflight diagnostics.
    if s.contains('\'') {
        return format!("{s:?}");
    }
    format!("'{}'", s.escape_debug().to_string().replace("\\\"", "\""))
}

pub(super) fn normalize(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

pub(super) struct Root {
    fd: OwnedFd,
    #[cfg(test)]
    drm_fixture: std::collections::BTreeMap<String, [u32; 2]>,
}

#[derive(Debug)]
pub(super) struct Entry {
    parent: OwnedFd,
    name: String,
    pub(super) canonical: String,
    pub(super) stat: Stat,
}

impl Root {
    pub(super) fn open(path: &Path) -> Result<Self, rustix::io::Errno> {
        Ok(Self {
            fd: open_dir_path(path)?,
            #[cfg(test)]
            drm_fixture: Default::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn with_drm_fixture(
        mut self,
        fixture: std::collections::BTreeMap<String, [u32; 2]>,
    ) -> Self {
        self.drm_fixture = fixture;
        self
    }

    #[cfg(test)]
    pub(super) fn drm_fixture_number(&self, path: &str) -> Option<[u32; 2]> {
        self.drm_fixture.get(path).copied()
    }

    pub(super) fn lookup(&self, path: &str, links: Links) -> Result<Entry, LookupError> {
        if links == Links::Reject && path.split('/').any(|seg| matches!(seg, "." | "..")) {
            return Err(LookupError(
                Status::Escaping,
                format!("non-canonical path containing '.' or '..': {}", quote(path)),
            ));
        }
        let norm = normalize(path).ok_or_else(|| {
            LookupError(
                Status::Escaping,
                format!("unsafe non-absolute or escaping path {}", quote(path)),
            )
        })?;
        let mut pending: VecDeque<String> = components(&norm).collect();
        let mut dirs = Vec::new();
        let mut parts: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(name) = pending.pop_front() {
            if name == ".." {
                if dirs.pop().is_none() {
                    return Err(LookupError(
                        Status::Escaping,
                        format!("path escapes root while resolving {}", quote(path)),
                    ));
                }
                parts.pop();
                continue;
            }
            let dir = dirs.last().unwrap_or(&self.fd);
            parts.push(name.clone());
            let canonical = format!("/{}", parts.join("/"));
            let missing = if hops == 0 {
                Status::Missing
            } else {
                Status::Dangling
            };
            let stat = statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| LookupError(missing, format!("missing path {canonical}")))?;
            match file_type(&stat) {
                FileType::Symlink if links == Links::Reject => {
                    return Err(LookupError(
                        Status::Invalid,
                        format!(
                            "refusing symlink component at {} in {}",
                            quote(&name),
                            quote(path)
                        ),
                    ));
                }
                FileType::Symlink if links == Links::Resolve || !pending.is_empty() => {
                    hops += 1;
                    if hops > 16 {
                        return Err(LookupError(
                            Status::Loop,
                            format!("symlink loop while resolving {}", quote(path)),
                        ));
                    }
                    let link = readlinkat(dir, name.as_str(), Vec::new()).map_err(|err| {
                        LookupError(
                            Status::Invalid,
                            format!("cannot readlink {canonical}: {err}"),
                        )
                    })?;
                    let target = link.to_str().map_err(|_| {
                        LookupError(Status::Invalid, format!("non-UTF-8 symlink at {canonical}"))
                    })?;
                    if target.is_empty() {
                        return Err(LookupError(
                            Status::Invalid,
                            format!("empty symlink at {canonical}"),
                        ));
                    }
                    parts.pop();
                    if target.starts_with('/') {
                        parts.clear();
                        dirs.clear();
                    }
                    for segment in components(target).rev() {
                        pending.push_front(segment);
                    }
                }
                _ if pending.is_empty() => {
                    let parent = rustix::io::fcntl_dupfd_cloexec(dir, 0)
                        .map_err(|err| LookupError(missing, err.to_string()))?;
                    return Ok(Entry {
                        parent,
                        name,
                        canonical,
                        stat,
                    });
                }
                FileType::Directory => {
                    let fd = openat(
                        dir,
                        name.as_str(),
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|err| {
                        LookupError(missing, format!("cannot resolve {canonical}: {err}"))
                    })?;
                    dirs.push(fd);
                }
                _ => {
                    return Err(LookupError(
                        missing,
                        format!("non-directory ancestor {canonical}"),
                    ));
                }
            }
        }
        let parent = rustix::io::fcntl_dupfd_cloexec(dirs.last().unwrap_or(&self.fd), 0)
            .map_err(|err| LookupError(Status::Missing, err.to_string()))?;
        let stat = fstat(&parent).map_err(|err| LookupError(Status::Missing, err.to_string()))?;
        Ok(Entry {
            parent,
            name: ".".to_owned(),
            stat,
            canonical: format!("/{}", parts.join("/")),
        })
    }

    pub(super) fn names(&self, path: &str) -> Result<Vec<String>, String> {
        let entry = self.lookup(path, Links::Resolve).map_err(|err| err.1)?;
        let dir = open_dir_at(entry.parent.as_fd(), OsStr::new(&entry.name))
            .map_err(|err| err.to_string())?;
        Ok(list_dir_sorted(dir.as_fd())
            .map_err(|err| err.to_string())?
            .into_iter()
            .filter_map(|name| String::from_utf8(name).ok())
            .collect())
    }

    pub(super) fn bounded_names(&self, path: &str, cap: usize) -> Result<Vec<String>, String> {
        let entry = self.lookup(path, Links::Reject).map_err(|err| err.1)?;
        let dir = open_dir_at(entry.parent.as_fd(), OsStr::new(&entry.name))
            .map_err(|err| err.to_string())?;
        let mut names = Vec::new();
        for child in rustix::fs::Dir::read_from(&dir).map_err(|err| err.to_string())? {
            let child = child.map_err(|err| err.to_string())?;
            let name = child.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if names.len() == cap {
                return Err(format!("too many entries in {path} (limit {cap})"));
            }
            names.push(
                std::str::from_utf8(name)
                    .map_err(|err| err.to_string())?
                    .to_owned(),
            );
        }
        Ok(names)
    }

    pub(super) fn accessible(&self, path: &str, flags: Access) -> bool {
        self.lookup(path, Links::Resolve)
            .is_ok_and(|entry| entry.accessible(flags))
    }

    pub(super) fn text(&self, path: &str, limit: usize, prefix: bool) -> Option<String> {
        self.lookup(path, Links::Resolve)
            .ok()?
            .read(limit, prefix)
            .ok()
            .map(|raw| String::from_utf8_lossy(&raw).into_owned())
    }
}

fn components(path: &str) -> impl DoubleEndedIterator<Item = String> + '_ {
    path.split('/')
        .filter(|seg| !matches!(*seg, "" | "."))
        .map(str::to_owned)
}

impl Entry {
    pub(super) fn kind(&self) -> FileType {
        file_type(&self.stat)
    }

    pub(super) fn accessible(&self, flags: Access) -> bool {
        // Do not open device or firmware leaves, even with O_PATH.
        accessat(
            &self.parent,
            self.name.as_str(),
            flags,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .is_ok()
            && statat(&self.parent, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
                |stat| stat.st_ino == self.stat.st_ino && stat.st_dev == self.stat.st_dev,
            )
    }

    pub(super) fn read(&self, limit: usize, prefix: bool) -> Result<Vec<u8>, String> {
        if self.kind() != FileType::RegularFile {
            return Err("not a regular file".to_owned());
        }
        // Sysfs advertises an allocation size that can exceed the actual record.
        // Enforce the bound on bytes read, rather than rejecting the allocation size.
        let fd =
            open_regular_at(self.parent.as_fd(), OsStr::new(&self.name)).map_err(
                |err| match err {
                    RegularOpenError::Os(err) => err.to_string(),
                    RegularOpenError::NotRegular => "not a regular file".to_owned(),
                },
            )?;
        let mut raw = Vec::new();
        File::from(fd)
            .take((limit + usize::from(!prefix)) as u64)
            .read_to_end(&mut raw)
            .map_err(|err| err.to_string())?;
        if raw.len() > limit {
            return Err(format!("file exceeded {limit} byte limit while reading"));
        }
        Ok(raw)
    }
}

pub(super) fn strict_int(text: &str) -> Option<i64> {
    let s = text.trim_matches(|ch: char| ch.is_ascii_whitespace() || ch == '\x0b');
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub(super) fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.as_bytes().first())
        .is_some_and(u8::is_ascii_digit)
}
