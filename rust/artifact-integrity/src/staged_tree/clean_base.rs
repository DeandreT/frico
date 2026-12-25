// SPDX-License-Identifier: MIT
//! Clean-base policy: explicit directories, normalized link modes, and indexed diagnostics.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, Stat, fstat, readlinkat_raw};
use serde::{Deserialize, Serialize};

use super::{
    MAX_LINK_BYTES, TreeError, bounded_names, check_directory_path, hash_listed_file, same_stat,
    valid_virtual_target,
};
use crate::confined::{
    BoundedReadError, file_type, lstat_at, open_dir_at, os_name, python_name_order,
};
use crate::digest::Sha256Digest;
use crate::tree_digest::{DigestNode, digest_clean_base};

const MAX_ENTRIES: usize = 50_000;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
// Paths and links are hex-encoded on refusal. Leave room for all fixed-size
// fields under the existing 32 MiB bridge reply ceiling.
const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
pub(crate) struct Entry {
    path: String,
    mode: String,
    #[serde(flatten)]
    node: EntryNode,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum EntryNode {
    Dir,
    File { size_bytes: u64, sha256: String },
    Symlink { linkname: String },
}

struct Expected<'a> {
    index: usize,
    mode: u16,
    node: DigestNode<'a>,
}

impl Entry {
    fn expected(&self, index: usize) -> Result<Expected<'_>, TreeError> {
        let bad = TreeError::InvalidEntry { index };
        if self.path.contains(['\0', '\\'])
            || self
                .path
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || self.mode.len() != 4
            || !self.mode.bytes().all(|b| matches!(b, b'0'..=b'7'))
        {
            return Err(bad);
        }
        let mode =
            u16::from_str_radix(&self.mode, 8).map_err(|_| TreeError::InvalidEntry { index })?;
        let node = match &self.node {
            EntryNode::Dir => DigestNode::Directory,
            EntryNode::File { size_bytes, sha256 } => DigestNode::File {
                size: *size_bytes,
                sha256: Sha256Digest::parse_strict(sha256)
                    .map_err(|_| TreeError::InvalidEntry { index })?,
            },
            EntryNode::Symlink { linkname } => DigestNode::Symlink(linkname),
        };
        Ok(Expected { index, mode, node })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Dir,
    File,
    Symlink,
}

impl Expected<'_> {
    fn kind(&self) -> Kind {
        match self.node {
            DigestNode::Directory => Kind::Dir,
            DigestNode::File { .. } => Kind::File,
            DigestNode::Symlink(_) => Kind::Symlink,
        }
    }
}

#[derive(Serialize)]
struct Observed {
    kind: Kind,
    mode: u16,
    size_bytes: u64,
    link: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Difference {
    Kind,
    Mode,
    DigestSize,
    Link,
    UnsafeMode,
    UnsafeLink,
}

#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum Event {
    Match {
        index: usize,
    },
    Mismatch {
        index: usize,
        difference: Difference,
        observed: Observed,
    },
    Extra {
        path_hex: String,
    },
    Missing {
        index: usize,
    },
    Special {
        index: usize,
    },
    TooLarge {
        index: usize,
        size: u64,
    },
    Read {
        index: usize,
        errno: i32,
    },
}

#[derive(Default, Serialize)]
pub(crate) struct Verdict {
    checked_entries: usize,
    directories: usize,
    regular_files: usize,
    symlinks: usize,
    regular_file_bytes: u64,
    tree_sha256: Option<Sha256Digest>,
    events: Vec<Event>,
}

struct Frame {
    dir: OwnedFd,
    path: Vec<u8>,
    names: std::vec::IntoIter<Vec<u8>>,
}

pub(crate) fn verify(
    root: OwnedFd,
    entries: &[Entry],
    profile: &str,
) -> Result<Verdict, TreeError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(TreeError::EntryLimit);
    }
    let mut expected = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if expected
            .insert(entry.path.as_bytes(), entry.expected(index)?)
            .is_some()
        {
            return Err(TreeError::DuplicateEntry { index });
        }
    }
    let mut remaining = MAX_ENTRIES;
    let mut diagnostics = MAX_DIAGNOSTIC_BYTES;
    let root_stat = fstat(&root).map_err(TreeError::Io)?;
    let mut directories = BTreeMap::from([(Vec::new(), root_stat)]);
    let mut stack = vec![Frame {
        names: bounded_names(root.as_fd(), &mut remaining)?.into_iter(),
        dir: root,
        path: Vec::new(),
    }];
    let mut report = Verdict::default();
    let mut seen = vec![false; entries.len()];
    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.names.next() else {
            if stack.len() == 1 {
                break;
            }
            stack.pop();
            continue;
        };
        let mut path = frame.path.clone();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&name);
        let name = os_name(&name);
        let dir = frame.dir.as_fd();
        let info = lstat_at(dir, name).map_err(TreeError::Io)?;
        report.checked_entries += 1;
        if let Some(entry) = expected.get(path.as_slice()) {
            seen[entry.index] = true;
            let event = inspect(
                dir,
                name,
                &info,
                &entries[entry.index].path,
                entry,
                &mut report,
            )?;
            if let Event::Mismatch {
                observed: Observed {
                    link: Some(link), ..
                },
                ..
            } = &event
            {
                diagnostics = diagnostics
                    .checked_sub(link.len() / 2)
                    .ok_or(TreeError::EntryLimit)?;
            }
            report.events.push(event);
        } else {
            diagnostics = diagnostics
                .checked_sub(path.len())
                .ok_or(TreeError::EntryLimit)?;
            report.events.push(Event::Extra {
                path_hex: hex::encode(&path),
            });
        }
        if file_type(&info) == FileType::Directory {
            let child = open_dir_at(dir, name).map_err(TreeError::Io)?;
            same_stat(&info, &fstat(&child).map_err(TreeError::Io)?)?;
            let names = bounded_names(child.as_fd(), &mut remaining)?.into_iter();
            directories.insert(path.clone(), info);
            stack.push(Frame {
                dir: child,
                path,
                names,
            });
        }
    }
    let root = stack.first().ok_or(TreeError::Changed)?.dir.as_fd();
    for path in directories.keys() {
        check_directory_path(root, &directories, path)?;
    }
    let mut missing = expected
        .iter()
        .filter(|(_, entry)| !seen[entry.index])
        .collect::<Vec<_>>();
    missing.sort_unstable_by(|(a, _), (b, _)| python_name_order(a, b));
    for (_, entry) in missing {
        report.events.push(Event::Missing { index: entry.index });
    }
    if report
        .events
        .iter()
        .all(|event| matches!(event, Event::Match { .. }))
    {
        report.tree_sha256 = digest_clean_base(
            profile,
            expected
                .into_values()
                .map(|entry| (entries[entry.index].path.as_str(), entry.mode, entry.node)),
        );
    }
    Ok(report)
}

fn inspect(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    info: &Stat,
    path: &str,
    expected: &Expected<'_>,
    report: &mut Verdict,
) -> Result<Event, TreeError> {
    let index = expected.index;
    let mode = (info.st_mode & 0o7777) as u16;
    let mut link = [0; MAX_LINK_BYTES + 1];
    let (kind, mode, size, target) = match file_type(info) {
        FileType::Directory => {
            report.directories += 1;
            (Kind::Dir, mode, 0, &[][..])
        }
        FileType::RegularFile => {
            let size = u64::try_from(info.st_size).map_err(|_| TreeError::Changed)?;
            if size > MAX_FILE_BYTES {
                return Ok(Event::TooLarge { index, size });
            }
            report.regular_files += 1;
            report.regular_file_bytes += size;
            (Kind::File, mode, size, &[][..])
        }
        FileType::Symlink => {
            let n = readlinkat_raw(dir, name, &mut link[..]).map_err(TreeError::Io)?;
            same_stat(info, &lstat_at(dir, name).map_err(TreeError::Io)?)?;
            if n > MAX_LINK_BYTES {
                return Err(TreeError::EntryLimit);
            }
            report.symlinks += 1;
            (Kind::Symlink, 0o777, 0, &link[..n])
        }
        _ => return Ok(Event::Special { index }),
    };
    let difference = if kind != expected.kind() {
        Some(Difference::Kind)
    } else if mode != expected.mode {
        Some(Difference::Mode)
    } else if mode & 0o6000 != 0 {
        Some(Difference::UnsafeMode)
    } else {
        match expected.node {
            DigestNode::Directory => None,
            DigestNode::File {
                size: expected_size,
                sha256,
            } => {
                if size != expected_size {
                    Some(Difference::DigestSize)
                } else {
                    match hash_listed_file(dir, name, index, info, MAX_FILE_BYTES) {
                        Ok((actual, _)) => {
                            (!actual.ct_eq(&sha256)).then_some(Difference::DigestSize)
                        }
                        Err(TreeError::OpenFile {
                            error: crate::confined::RegularOpenError::Os(errno),
                            ..
                        })
                        | Err(TreeError::ReadFile {
                            error: BoundedReadError::Read(errno) | BoundedReadError::Inspect(errno),
                            ..
                        }) => {
                            return Ok(Event::Read {
                                index,
                                errno: errno.raw_os_error(),
                            });
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            DigestNode::Symlink(linkname) if linkname.as_bytes() != target => {
                Some(Difference::Link)
            }
            DigestNode::Symlink(linkname) => {
                (!valid_virtual_target(path, linkname)).then_some(Difference::UnsafeLink)
            }
        }
    };
    Ok(match difference {
        None => Event::Match { index },
        Some(difference) => Event::Mismatch {
            index,
            difference,
            observed: Observed {
                kind,
                mode,
                size_bytes: size,
                link: (kind == Kind::Symlink).then(|| hex::encode(target)),
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;
    use crate::confined::open_dir_path;

    #[test]
    fn clean_base_directory_recheck_refuses_parent_swap() {
        let parent = tempdir().unwrap();
        let root = open_dir_path(parent.path()).unwrap();
        fs::create_dir(parent.path().join("usr")).unwrap();
        fs::write(parent.path().join("usr/fixture"), b"unchanged").unwrap();
        let dirs = BTreeMap::from([
            (Vec::new(), fstat(&root).unwrap()),
            (
                b"usr".to_vec(),
                lstat_at(root.as_fd(), OsStr::new("usr")).unwrap(),
            ),
        ]);
        assert!(check_directory_path(root.as_fd(), &dirs, b"usr").is_ok());
        fs::rename(parent.path().join("usr"), parent.path().join("saved")).unwrap();
        symlink("saved", parent.path().join("usr")).unwrap();
        assert!(check_directory_path(root.as_fd(), &dirs, b"usr").is_err());
    }

    #[test]
    fn clean_base_keeps_its_own_entry_cap() {
        let parent = tempdir().unwrap();
        let root = open_dir_path(parent.path()).unwrap();
        let entries: Vec<Entry> = (0..=MAX_ENTRIES)
            .map(|index| Entry {
                path: index.to_string(),
                mode: "0755".to_owned(),
                node: EntryNode::Dir,
            })
            .collect();
        assert!(matches!(
            verify(root, &entries, "minimal"),
            Err(TreeError::EntryLimit)
        ));
    }
}
