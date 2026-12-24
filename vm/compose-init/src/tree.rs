// SPDX-License-Identifier: MIT
//! Inspect only mounted, immutable paths. Never follow any layer symlink.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Check, same_directory};

const MAX_ENTRIES: usize = 4096;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOWER_ENTRIES: usize = 1_000_000;
const MAX_DEPTH: usize = 128;
const XATTR_LIST_MAX: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Symlink,
}

struct Entry<'a> {
    kind: Kind,
    path: &'a Path,
    mode: u32,
    expected: &'a str,
}

pub struct Index<'a> {
    entries: Vec<Entry<'a>>,
}

pub struct Counts {
    pub leaves: usize,
    pub shared: usize,
}

fn has_control(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_control())
}

impl<'a> Index<'a> {
    pub fn parse(bytes: &'a [u8]) -> Check<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| "target_index")?;
        let text = text.strip_suffix('\n').ok_or("target_index")?;
        let mut entries = Vec::new();
        let mut directories = HashSet::new();
        let mut paths = HashSet::new();
        for row in text.split('\n') {
            let [kind, mode, expected, relative] = row
                .splitn(4, '\t')
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| "target_index")?;
            let kind = match kind {
                "dir" if expected == "-" => Kind::Dir,
                "file" if crate::is_hex(expected, 64) => Kind::File,
                "symlink" if !expected.is_empty() && !has_control(expected) => Kind::Symlink,
                _ => return Err("target_index"),
            };
            let mode = u32::from_str_radix(mode, 8).map_err(|_| "target_index")?;
            let path = Path::new(relative);
            if entries.len() >= MAX_ENTRIES
                || mode > 0o7777
                || relative.len() > 4095
                || relative.starts_with('-')
                || relative.contains('\\')
                || has_control(relative)
                || relative
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
                || !paths.insert(path)
            {
                return Err("target_index");
            }
            let parent = path.parent().ok_or("target_index")?;
            if !parent.as_os_str().is_empty() && !directories.contains(parent) {
                return Err("target_index");
            }
            if kind == Kind::Dir {
                directories.insert(path);
            }
            entries.push(Entry {
                kind,
                path,
                mode,
                expected,
            });
        }
        if !entries.iter().any(|entry| entry.kind != Kind::Dir) {
            return Err("target_index");
        }
        Ok(Self { entries })
    }

    pub fn check_conflicts(&self, lower: &Path) -> Check<()> {
        // All real parents are checked before any descendant. A link is never traversed.
        for entry in &self.entries {
            let Some(st) = lookup(&lower.join(entry.path))? else {
                continue;
            };
            if entry.kind != Kind::Dir {
                return Err("leaf_overlap");
            }
            if st.is_symlink() {
                return Err("symlink_ancestor");
            }
            if !st.is_dir() {
                return Err("structure");
            }
        }
        Ok(())
    }

    pub fn verify(&self, lower: &Path, merged: &Path) -> Check<Counts> {
        same_directory(lower, merged)?;
        let mut counts = Counts {
            leaves: 0,
            shared: 1,
        };
        for entry in &self.entries {
            let item = merged.join(entry.path);
            let st = fs::symlink_metadata(&item).map_err(|_| "target_mismatch")?;
            match entry.kind {
                Kind::Dir if st.is_dir() => {
                    let system = lower.join(entry.path);
                    if lookup(&system)?.is_some() {
                        same_directory(&system, &item)?;
                        counts.shared += 1;
                        continue;
                    }
                }
                Kind::File if st.is_file() => {
                    if !file_matches(&item, entry.expected)? {
                        return Err("target_mismatch");
                    }
                    counts.leaves += 1;
                }
                Kind::Symlink if st.is_symlink() => {
                    let target = fs::read_link(&item).map_err(|_| "target_mismatch")?;
                    if target.as_os_str().as_bytes() != entry.expected.as_bytes() {
                        return Err("target_mismatch");
                    }
                    counts.leaves += 1;
                }
                _ => return Err("target_mismatch"),
            }
            if st.mode() & 0o7777 != entry.mode {
                return Err("target_mismatch");
            }
        }
        Ok(counts)
    }
}

fn lookup(path: &Path) -> Check<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(st) => Ok(Some(st)),
        Err(exc) if exc.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("structure"),
    }
}

fn file_matches(path: &Path, expected: &str) -> Check<bool> {
    let mut file = File::open(path)
        .map_err(|_| "target_mismatch")?
        .take(MAX_FILE_BYTES + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let len = file.read(&mut buffer).map_err(|_| "target_mismatch")?;
        if len == 0 {
            break;
        }
        hash.update(&buffer[..len]);
    }
    if file.limit() == 0 {
        return Err("target_mismatch");
    }
    let hex = b"0123456789abcdef";
    let (pairs, remainder) = expected.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !remainder.is_empty() {
        return Err("target_index");
    }
    Ok(hash
        .finalize()
        .iter()
        .zip(pairs)
        .all(|(&byte, pair)| *pair == [hex[usize::from(byte >> 4)], hex[usize::from(byte & 15)]]))
}

fn check_xattrs(path: &Path, buffer: &mut [u8]) -> Check<()> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "unsupported_lower")?;
    // SAFETY: path is NUL terminated and buffer is writable for its entire length.
    let size = unsafe { libc::llistxattr(path.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    let length = usize::try_from(size).map_err(|_| "unsupported_lower")?;
    if buffer[..length]
        .split(|&byte| byte == 0)
        .any(|name| name.starts_with(b"trusted.overlay.") || name.starts_with(b"user.overlay."))
    {
        return Err("unsupported_lower");
    }
    Ok(())
}

pub fn check_lower(lower: &Path) -> Check<()> {
    let st = fs::symlink_metadata(lower).map_err(|_| "unsupported_lower")?;
    let device = st.dev();
    let mut stack = Vec::new();
    let mut buffer = vec![0; XATTR_LIST_MAX];
    let open = |path: &Path| fs::read_dir(path).map_err(|_| "unsupported_lower");
    stack.push(open(lower)?);
    check_xattrs(lower, &mut buffer)?;
    let mut visited = 0;
    while let Some(directory) = stack.last_mut() {
        let Some(entry) = directory.next() else {
            stack.pop();
            continue;
        };
        visited += 1;
        if visited > MAX_LOWER_ENTRIES {
            return Err("lower_limit");
        }
        let path: PathBuf = entry.map_err(|_| "unsupported_lower")?.path();
        let st = fs::symlink_metadata(&path).map_err(|_| "unsupported_lower")?;
        if st.dev() != device || (st.is_dir() && st.ino() == 256) {
            return Err("btrfs_nested_subvolume");
        }
        if !(st.is_file() || st.is_dir() || st.is_symlink()) {
            return Err("unsupported_lower");
        }
        check_xattrs(&path, &mut buffer)?;
        if st.is_dir() {
            if stack.len() >= MAX_DEPTH {
                return Err("lower_limit");
            }
            stack.push(open(&path)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_index_requires_unique_ancestor_first_entries() {
        let parent = "dir\t755\t-\tusr\n";
        let leaf = "symlink\t777\ttarget\tusr/link\n";
        assert!(Index::parse(format!("{parent}{leaf}").as_bytes()).is_ok());
        for malformed in [
            format!("{leaf}{parent}"),
            format!("{parent}{leaf}{leaf}"),
            format!("{parent}symlink\t777\ttarget\tusr/../other\n"),
            format!("{parent}symlink\t777\ttarget\t/usr/link\n"),
            format!("{parent}symlink\t777\ttarget\tusr//link\n"),
            format!("{parent}symlink\t777\ttarget\tusr/missing/link\n"),
            format!("{parent}file\t644\tNOT-A-SHA\tusr/inert\n"),
            parent.to_owned(),
        ] {
            assert!(Index::parse(malformed.as_bytes()).is_err(), "{malformed:?}");
        }
    }
}
