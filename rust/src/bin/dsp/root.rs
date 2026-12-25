// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use rustix::fs::{self as at, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;

#[path = "controllers.rs"]
mod controllers;

pub type Status = &'static str;
pub const SCAN_LIMIT: usize = 512;
pub const SENSOR_LIMIT: usize = 4096;
const LINK_LIMIT: usize = 16;

const NODE_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const DIR_FLAGS: OFlags = NODE_FLAGS.union(OFlags::DIRECTORY);
const PRIVATE_DIR: Mode = Mode::from_raw_mode(0o700);
const PRIVATE_FILE: Mode = Mode::from_raw_mode(0o600);

pub struct Root {
    path: PathBuf,
    fd: OwnedFd,
}

pub struct Node {
    fd: OwnedFd,
    pub relative: PathBuf,
    pub kind: FileType,
    mode: u32,
}

fn parts(path: &Path) -> impl Iterator<Item = &OsStr> {
    path.as_os_str()
        .as_bytes()
        .split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .map(OsStr::from_bytes)
}

fn pinned_path(fd: &OwnedFd) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

impl Root {
    pub fn open(input: &Path) -> Result<Self, String> {
        let raw = input.as_os_str().as_bytes();
        if raw.is_empty() || raw.starts_with(b"//") || raw.contains(&0) {
            return Err("Root path must be non-empty without leading '//' or NUL bytes.".into());
        }
        let path = fs::canonicalize(input).map_err(|_| "Root path inaccessible.")?;
        let mut fd =
            at::open("/", DIR_FLAGS, Mode::empty()).map_err(|_| "Root path inaccessible.")?;
        for part in parts(&path) {
            fd = at::openat(&fd, part, DIR_FLAGS, Mode::empty())
                .map_err(|_| "Root path must be an existing directory.")?;
        }
        Ok(Self { path, fd })
    }

    pub fn synthetic(&self) -> bool {
        self.path != Path::new("/")
    }

    pub fn resolve(&self, relative: impl AsRef<Path>) -> Result<Node, Status> {
        let relative = relative.as_ref();
        let mut pending: VecDeque<_> = parts(relative).map(OsStr::to_os_string).collect();
        let mut dirs: Vec<OwnedFd> = Vec::new();
        let mut resolved = PathBuf::new();
        let mut from_link = 0usize;
        let mut hops = 0;
        while let Some(part) = pending.pop_front() {
            let in_link = from_link > 0;
            from_link = from_link.saturating_sub(1);
            if part == ".." {
                if dirs.pop().is_none() {
                    return Err("blocked");
                }
                resolved.pop();
                continue;
            }
            let parent = dirs.last().unwrap_or(&self.fd);
            let fd =
                at::openat(parent, &part, NODE_FLAGS, Mode::empty()).map_err(
                    |error| match error {
                        Errno::NOENT if in_link => "dangling_symlink",
                        Errno::NOENT => "absent",
                        Errno::NOTDIR => "wrong_kind",
                        _ => "unreadable",
                    },
                )?;
            let st = at::fstat(&fd).map_err(|_| "unreadable")?;
            let kind = FileType::from_raw_mode(st.st_mode);
            if kind == FileType::Symlink {
                hops += 1;
                if hops > LINK_LIMIT {
                    return Err("blocked");
                }
                let target = at::readlinkat(&fd, "", Vec::new()).map_err(|_| "unreadable")?;
                let raw = target.as_bytes();
                if raw.is_empty() || raw.starts_with(b"//") {
                    return Err("blocked");
                }
                if raw[0] == b'/' {
                    dirs.clear();
                    resolved.clear();
                }
                let target_parts: Vec<_> = parts(Path::new(OsStr::from_bytes(raw))).collect();
                from_link += target_parts.len();
                for part in target_parts.into_iter().rev() {
                    pending.push_front(part.to_os_string());
                }
                continue;
            }
            resolved.push(part);
            if pending.is_empty() {
                return Ok(Node {
                    fd,
                    relative: resolved,
                    kind,
                    mode: st.st_mode,
                });
            }
            if kind != FileType::Directory {
                return Err("wrong_kind");
            }
            dirs.push(fd);
        }
        let parent = dirs.last().unwrap_or(&self.fd);
        let fd = at::openat(parent, ".", DIR_FLAGS, Mode::empty()).map_err(|_| "unreadable")?;
        let st = at::fstat(&fd).map_err(|_| "unreadable")?;
        Ok(Node {
            fd,
            relative: resolved,
            kind: FileType::Directory,
            mode: st.st_mode,
        })
    }

    pub fn text(&self, path: impl AsRef<Path>, limit: usize) -> Result<String, Status> {
        String::from_utf8(self.resolve(path)?.read(limit, false)?).map_err(|_| "invalid_encoding")
    }

    pub fn scan(&self, path: &Path, limit: usize) -> Result<Vec<(OsString, Node)>, Status> {
        let names = self.resolve(path)?.names(limit)?;
        let mut entries = Vec::new();
        for name in names {
            match self.resolve(path.join(&name)) {
                Ok(node) => entries.push((name, node)),
                Err("blocked") => return Err("blocked"),
                Err(_) => {}
            }
        }
        Ok(entries)
    }

    pub fn output_path(&self, path: &Path, protected: &[&Path]) -> Result<PathBuf, String> {
        let raw = path.as_os_str().as_bytes();
        if !raw.starts_with(b"/") || raw.starts_with(b"//") || raw.contains(&0) {
            return Err(
                "Output must be an absolute path starting with a single '/' and no NUL bytes."
                    .into(),
            );
        }
        let mut normalized = PathBuf::from("/");
        for part in parts(path) {
            if part == ".." {
                return Err("Output path contains invalid root or '..' traversal.".into());
            }
            normalized.push(part);
        }
        let relative = normalized
            .strip_prefix(&self.path)
            .map_err(|_| "Output must be a fresh directory strictly under <root>/run/.")?;
        if relative == Path::new("run") || !relative.starts_with("run") {
            return Err("Output must be a fresh directory strictly under <root>/run/.".into());
        }
        let collides = |other: &Path| relative.starts_with(other) || other.starts_with(relative);
        if collides(Path::new("run/pico4/firmware")) {
            return Err("Output collides with protected <root>/run/pico4/firmware tree.".into());
        }
        if protected.iter().any(|other| collides(other)) {
            return Err("Output overlaps an input sensor resource.".into());
        }
        Ok(relative.to_path_buf())
    }

    pub fn link_target(&self, output: &Path, input: &Path) -> PathBuf {
        if !self.synthetic() {
            return self.path.join(input);
        }
        let from = output.join("sensors");
        let common = from
            .components()
            .zip(input.components())
            .take_while(|(a, b)| a == b)
            .count();
        let depth = from.components().count() - common;
        let target: PathBuf = std::iter::repeat_n(OsStr::new(".."), depth)
            .chain(input.iter().skip(common))
            .collect();
        if target.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            target
        }
    }

    pub fn write_output(
        &self,
        relative: &Path,
        values: &[(&str, String)],
        links: &[(&str, PathBuf)],
    ) -> Result<(), String> {
        let mut entries = NewEntries::default();
        let mut current = self
            .fd
            .try_clone()
            .map_err(|_| "Cannot open output root.")?;
        let mut names = parts(relative).peekable();
        while let Some(name) = names.next() {
            // A different UID must not be able to rename an anchored parent during creation.
            let st = at::fstat(&current).map_err(|_| "Cannot inspect output parent.")?;
            if (st.st_uid != 0 && st.st_uid != geteuid().as_raw()) || st.st_mode & 0o022 != 0 {
                return Err("Output parent must be owned by the caller or root and not group/world writable.".into());
            }
            current = match at::openat(&current, name, NODE_FLAGS, Mode::empty()) {
                Ok(fd) => {
                    let st = at::fstat(&fd).map_err(|_| "Cannot inspect output component.")?;
                    let kind = FileType::from_raw_mode(st.st_mode);
                    if kind == FileType::Symlink {
                        return Err(
                            "Refusing output path with a symlinked component or destination."
                                .into(),
                        );
                    }
                    if names.peek().is_none() {
                        return Err(
                            "Refusing existing output destination; destination must be fresh."
                                .into(),
                        );
                    }
                    if kind != FileType::Directory {
                        return Err("Output parent path contains a non-directory component.".into());
                    }
                    fd
                }
                Err(Errno::NOENT) => entries.mkdir(&current, name)?,
                Err(_) => return Err("Cannot inspect output component.".into()),
            };
        }
        let socinfo = entries.mkdir(&current, OsStr::new("socinfo"))?;
        let sensors = entries.mkdir(&current, OsStr::new("sensors"))?;
        for (name, value) in values {
            let fd = entries.create(&socinfo, OsStr::new(name))?;
            File::from(fd)
                .write_all(value.as_bytes())
                .map_err(|_| "Cannot write socinfo output file.")?;
        }
        for (name, target) in links {
            entries.symlink(&sensors, OsStr::new(name), target)?;
        }
        entries.0.clear();
        Ok(())
    }
}

impl Node {
    pub fn read(&self, limit: usize, prefix: bool) -> Result<Vec<u8>, Status> {
        if self.kind != FileType::RegularFile {
            return Err("wrong_kind");
        }
        // Reopen the *pinned regular inode*, never the caller-controlled pathname.
        let fd = at::open(
            pinned_path(&self.fd),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "unreadable")?;
        let mut bytes = Vec::new();
        File::from(fd)
            .take((limit + usize::from(!prefix)) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "unreadable")?;
        if bytes.is_empty() {
            return Err("empty_file");
        }
        if bytes.len() > limit {
            return Err("oversized");
        }
        Ok(bytes)
    }

    pub fn file(&self, executable: bool) -> Result<(), Status> {
        if self.kind != FileType::RegularFile {
            return Err("wrong_kind");
        }
        if executable && self.mode & 0o111 == 0 {
            return Err("not_executable");
        }
        self.read(1, true).map(|_| ())
    }

    pub fn child(&self, name: &str) -> Result<Node, Status> {
        if self.kind != FileType::Directory {
            return Err("wrong_kind");
        }
        let fd =
            at::openat(&self.fd, name, NODE_FLAGS, Mode::empty()).map_err(|error| match error {
                Errno::NOENT => "absent",
                Errno::NOTDIR => "wrong_kind",
                _ => "unreadable",
            })?;
        let st = at::fstat(&fd).map_err(|_| "unreadable")?;
        Ok(Node {
            fd,
            relative: self.relative.join(name),
            kind: FileType::from_raw_mode(st.st_mode),
            mode: st.st_mode,
        })
    }

    pub fn link_target(&self) -> Result<PathBuf, Status> {
        if self.kind != FileType::Symlink {
            return Err("wrong_kind");
        }
        let target = at::readlinkat(&self.fd, "", Vec::new()).map_err(|_| "unreadable")?;
        let raw = target.as_bytes();
        if raw.is_empty() || raw.starts_with(b"//") {
            return Err("blocked");
        }
        Ok(PathBuf::from(OsStr::from_bytes(raw)))
    }

    pub fn names(&self, limit: usize) -> Result<Vec<OsString>, Status> {
        if self.kind != FileType::Directory {
            return Err("wrong_kind");
        }
        // O_PATH pins the directory but is not readable by getdents.
        let fd = at::openat(
            &self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "unreadable")?;
        let mut names = Vec::new();
        for entry in Dir::new(fd).map_err(|_| "unreadable")? {
            let entry = entry.map_err(|_| "unreadable")?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if names.len() == limit {
                return Err("too_many_entries");
            }
            names.push(OsString::from_vec(name.to_vec()));
        }
        names.sort_unstable();
        Ok(names)
    }
}

/// Roll back only entries this invocation created, in reverse order, by parent fd.
#[derive(Default)]
struct NewEntries(Vec<(OwnedFd, OsString, AtFlags)>);

impl NewEntries {
    fn mkdir(&mut self, parent: &OwnedFd, name: &OsStr) -> Result<OwnedFd, String> {
        let owner = parent
            .try_clone()
            .map_err(|_| "Cannot open output parent.")?;
        at::mkdirat(parent, name, PRIVATE_DIR)
            .map_err(|_| "Cannot create fresh output directory.")?;
        self.0
            .push((owner, name.to_os_string(), AtFlags::REMOVEDIR));
        let fd = at::openat(parent, name, DIR_FLAGS, Mode::empty())
            .map_err(|_| "Cannot open fresh output directory.")?;
        at::chmod(pinned_path(&fd), PRIVATE_DIR)
            .map_err(|_| "Cannot set private output directory mode.")?;
        Ok(fd)
    }

    fn create(&mut self, parent: &OwnedFd, name: &OsStr) -> Result<OwnedFd, String> {
        let owner = parent
            .try_clone()
            .map_err(|_| "Cannot open output parent.")?;
        let fd = at::openat(
            parent,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE_FILE,
        )
        .map_err(|_| "Cannot create fresh private output file.")?;
        self.0.push((owner, name.to_os_string(), AtFlags::empty()));
        at::fchmod(&fd, PRIVATE_FILE).map_err(|_| "Cannot set private output file mode.")?;
        Ok(fd)
    }

    fn symlink(&mut self, parent: &OwnedFd, name: &OsStr, target: &Path) -> Result<(), String> {
        let owner = parent
            .try_clone()
            .map_err(|_| "Cannot open output parent.")?;
        at::symlinkat(target, parent, name).map_err(|_| "Cannot create fresh sensor link.")?;
        self.0.push((owner, name.to_os_string(), AtFlags::empty()));
        Ok(())
    }
}

impl Drop for NewEntries {
    fn drop(&mut self) {
        while let Some((parent, name, flags)) = self.0.pop() {
            let _ = at::unlinkat(parent, name, flags);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn resolver_remaps_absolute_links_and_refuses_escapes_and_loops() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path();
        fs::create_dir(fixture.join("dir")).unwrap();
        fs::write(fixture.join("dir/data"), b"offline").unwrap();
        symlink("/dir/data", fixture.join("absolute")).unwrap();
        symlink("../dir/data", fixture.join("dir/relative")).unwrap();
        symlink("../outside", fixture.join("escape")).unwrap();
        symlink("loop", fixture.join("loop")).unwrap();
        let root = Root::open(fixture).unwrap();
        assert_eq!(root.text("absolute", 64), Ok("offline".into()));
        assert_eq!(root.text("dir/relative", 64), Ok("offline".into()));
        assert_eq!(root.text("escape", 64), Err("blocked"));
        assert_eq!(root.text("loop", 64), Err("blocked"));
        assert_eq!(root.text("absolute", 2), Err("oversized"));
        assert_eq!(
            root.resolve("dir").unwrap().names(2).unwrap(),
            ["data", "relative"]
        );
        assert_eq!(
            root.resolve("dir").unwrap().names(1),
            Err("too_many_entries")
        );
    }

    #[test]
    fn partial_create_rolls_back_only_owned_entries() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path();
        fs::create_dir(fixture.join("run")).unwrap();
        fs::write(fixture.join("run/keep"), b"unchanged").unwrap();
        let root = Root::open(fixture).unwrap();
        let values = [("duplicate", "one".into()), ("duplicate", "two".into())];
        assert!(
            root.write_output(Path::new("run/new/leaf"), &values, &[])
                .is_err()
        );
        assert!(!fixture.join("run/new").exists());
        assert_eq!(fs::read(fixture.join("run/keep")).unwrap(), b"unchanged");
    }
}
