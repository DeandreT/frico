// SPDX-License-Identifier: MIT
//! Extra comparisons needed without the receiver's fresh-directory invariant.
use crate::generation::{self, Measurement, WIFI, WITNESS};
use crate::require;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn attrs(path: &Path) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut names = vec![0u8; 65536];
    // SAFETY: terminated path and writable list buffer. Never follow a link.
    let n = unsafe { libc::llistxattr(path.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut values = BTreeMap::new();
    for name in names[..n as usize].split_inclusive(|&b| b == 0) {
        let mut value = vec![0u8; 65536];
        // SAFETY: llistxattr includes each terminating NUL; value is writable.
        let len = unsafe {
            libc::lgetxattr(
                path.as_ptr(),
                name.as_ptr().cast(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        values.insert(name.to_vec(), value[..len as usize].to_vec());
    }
    Ok(values)
}

// The forward pass has already checked the type, mode, owner, distinct inode,
// data and transformed link text for each selected entry. Never open a FIFO.
fn copied(src: &Path, dst: &Path) -> io::Result<()> {
    let a = src.symlink_metadata()?;
    let b = dst.symlink_metadata()?;
    require(
        (a.is_dir() || (a.nlink() == 1 && b.nlink() == 1))
            && a.accessed()? == b.accessed()?
            && a.modified()? == b.modified()?
            && attrs(src)? == attrs(dst)?,
        "copied metadata",
    )
}

fn count(dir: &Path, expected: usize) -> io::Result<()> {
    let mut entries = fs::read_dir(dir)?;
    let n = entries.try_fold(0usize, |n, item| item.map(|_| n + 1))?;
    require(n == expected, "generation membership")
}

fn home(src: &Path, dst: &Path, relative: &Path) -> io::Result<()> {
    copied(src, dst)?;
    let mut expected = 0;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let child = relative.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_symlink()
            && generation::copied_link(&child, from.read_link()?, relative.components().count())?
                .is_none()
        {
            continue;
        }
        if kind.is_dir() {
            home(&from, &to, &child)?;
        } else {
            copied(&from, &to)?;
        }
        expected += 1;
    }
    count(dst, expected)
}

fn fresh(dir: &Path, mode: u32, expected: usize) -> io::Result<()> {
    let m = dir.symlink_metadata()?;
    require(
        m.is_dir()
            && m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == mode
            && attrs(dir)?.is_empty(),
        "fresh directory metadata",
    )?;
    count(dir, expected)
}

fn settings(src: &Path, dst: &Path, relative: &str) -> io::Result<usize> {
    let old = src.join(relative);
    if !old.try_exists()? {
        return Ok(0);
    }
    let new = dst.join(relative);
    let mut expected = 0;
    if relative == WIFI {
        for item in fs::read_dir(old)? {
            let entry = item?;
            if entry.file_name().as_bytes().ends_with(b".nmconnection") {
                copied(&entry.path(), &new.join(entry.file_name()))?;
                expected += 1;
            }
        }
        fresh(&new, 0o700, expected)?;
    } else {
        if src.join(WITNESS).try_exists()? {
            copied(&src.join(WITNESS), &dst.join(WITNESS))?;
            expected = 1;
        }
        fresh(&new, 0o755, expected)?;
    }
    for parent in Path::new(relative).ancestors().skip(1) {
        if !parent.as_os_str().is_empty() {
            fresh(&dst.join(parent), 0o755, 1)?;
        }
    }
    Ok(1)
}

pub(super) fn compare(root: &Path, m: Measurement) -> io::Result<()> {
    match m.partial(root).symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
        Ok(_) => return Err(io::Error::other("partial generation")),
    }
    // Validate all ancestors, supported source attributes and required names
    // before comparing the reverse membership on this quiescent noatime mount.
    generation::inspect(root, m)?;
    generation::verify(root, m)?;
    let state = m.state(root);
    fresh(&state, 0o700, 3)?;
    fresh(&state.join("work"), 0o755, 0)?;
    home(&root.join("home"), &state.join("home"), Path::new(""))?;
    let old = root.join("upper");
    let new = state.join("upper");
    let branches = settings(&old, &new, WIFI)? + settings(&old, &new, "var/lib")?;
    fresh(&new, 0o755, branches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn dangling_partial_is_occupied() {
        let root = tempfile::tempdir().unwrap();
        let m = Measurement([1; 32]);
        symlink("absent", m.partial(root.path())).unwrap();
        assert_eq!(
            compare(root.path(), m).unwrap_err().to_string(),
            "partial generation"
        );
    }

    #[test]
    fn counts_hidden_and_non_utf8_entries() {
        let root = tempfile::tempdir().unwrap();
        count(root.path(), 0).unwrap();
        symlink(
            "missing",
            root.path().join(std::ffi::OsStr::from_bytes(b".\xff")),
        )
        .unwrap();
        assert!(count(root.path(), 0).is_err());
    }
}
