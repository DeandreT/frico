// SPDX-License-Identifier: MIT
//! Bounded descriptor walk shared by materialized trees with explicit directories.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, Stat, fstat};

use super::{TreeError, bounded_names, check_directory_path, same_stat};
use crate::confined::{file_type, lstat_at, open_dir_at, os_name};

pub(super) type Directories = BTreeMap<Vec<u8>, Stat>;

struct Frame {
    dir: Option<OwnedFd>,
    path: Vec<u8>,
    names: std::vec::IntoIter<Vec<u8>>,
}

pub(super) fn walk(
    root: BorrowedFd<'_>,
    mut remaining: usize,
    mut visit: impl FnMut(BorrowedFd<'_>, &OsStr, &[u8], &Stat) -> Result<(), TreeError>,
) -> Result<Directories, TreeError> {
    let root_stat = fstat(root).map_err(TreeError::Io)?;
    let mut directories = BTreeMap::from([(Vec::new(), root_stat)]);
    let mut stack = vec![Frame {
        names: bounded_names(root, &mut remaining)?.into_iter(),
        dir: None,
        path: Vec::new(),
    }];
    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.names.next() else {
            stack.pop();
            continue;
        };
        let mut path = frame.path.clone();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&name);
        let name = os_name(&name);
        let dir = frame.dir.as_ref().map_or(root, AsFd::as_fd);
        let info = lstat_at(dir, name).map_err(TreeError::Io)?;
        visit(dir, name, &path, &info)?;
        if file_type(&info) == FileType::Directory {
            let child = open_dir_at(dir, name).map_err(TreeError::Io)?;
            same_stat(&info, &fstat(&child).map_err(TreeError::Io)?)?;
            let names = bounded_names(child.as_fd(), &mut remaining)?.into_iter();
            directories.insert(path.clone(), info);
            stack.push(Frame {
                dir: Some(child),
                path,
                names,
            });
        }
    }
    Ok(directories)
}

pub(super) fn recheck(root: BorrowedFd<'_>, directories: &Directories) -> Result<(), TreeError> {
    for path in directories.keys() {
        check_directory_path(root, directories, path)?;
    }
    Ok(())
}
