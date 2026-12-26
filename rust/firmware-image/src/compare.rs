// SPDX-License-Identifier: MIT
//! Read an existing stage without constructing a publication transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use rustix::fs::{Dir, Mode, OFlags, ResolveFlags, fstat, open, openat2};

use crate::input::{Identity, identity};
use crate::output::{MANIFEST, private, stage_parent};
use crate::payload::Payloads;
use crate::{Error, Result, check};

const REFUSED: &str = "Firmware comparison refused";
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

fn root(path: &Path) -> Result<File> {
    let (parent, name) = stage_parent(path)?;
    let fd = openat2(
        &parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    private(fstat(&fd)?, fstat(&parent)?.st_dev, true)?;
    Ok(fd.into())
}

fn entry(root: &File, name: &str, directory: bool) -> Result<File> {
    let fd = openat2(
        root,
        name,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    private(fstat(&fd)?, fstat(root)?.st_dev, directory)?;
    Ok(fd.into())
}

// Only reopen a pinned, type-checked inode. Never data-open an unexpected device or FIFO.
fn reader(pin: &File) -> Result<OwnedFd> {
    Ok(open(
        format!("/proc/self/fd/{}", pin.as_raw_fd()),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOATIME | OFlags::NONBLOCK,
        Mode::empty(),
    )?)
}

fn contents(pin: &File, expected: &[u8]) -> Result<()> {
    check(pin.metadata()?.len() == expected.len() as u64, REFUSED)?;
    let mut file = File::from(reader(pin)?);
    let mut buffer = [0; 16384];
    for chunk in expected.chunks(buffer.len()) {
        file.read_exact(&mut buffer[..chunk.len()])?;
        check(&buffer[..chunk.len()] == chunk, REFUSED)?;
    }
    check(file.read(&mut buffer[..1])? == 0, REFUSED)
}

// Check exact spelling even on case-folded filesystems. Only expected names
// from the verified extraction are ever passed to openat2.
fn names(pin: &File, prefix: &str, remaining: &mut BTreeSet<&str>) -> Result<()> {
    for item in Dir::new(reader(pin)?)? {
        let item = item?;
        let name = item.file_name().to_str().map_err(|_| Error(REFUSED))?;
        if !matches!(name, "." | "..") {
            let relative = format!("{prefix}{name}");
            check(remaining.remove(relative.as_str()), REFUSED)?;
        }
    }
    Ok(())
}

pub(crate) fn verify(path: &Path, data: &Payloads) -> Result<()> {
    let manifest = data.manifest()?;
    let mut expected = BTreeMap::from([(MANIFEST, Some(manifest.as_slice()))]);
    for (name, bytes) in &data.files {
        for (offset, _) in name.match_indices('/') {
            expected.entry(&name[..offset]).or_insert(None);
        }
        expected.insert(name, Some(bytes.as_slice()));
    }
    let stage = root(path)?;
    let initial = identity(&stage)?;
    let mut remaining = expected.keys().copied().collect();
    names(&stage, "", &mut remaining)?;
    let mut seen: Vec<(&str, bool, Identity)> = Vec::with_capacity(expected.len());
    for (name, bytes) in expected {
        let directory = bytes.is_none();
        let pin = entry(&stage, name, directory)?;
        let before = identity(&pin)?;
        if let Some(bytes) = bytes {
            contents(&pin, bytes)?;
        } else {
            names(&pin, &format!("{name}/"), &mut remaining)?;
        }
        check(identity(&pin)? == before, REFUSED)?;
        seen.push((name, directory, before));
    }
    check(remaining.is_empty(), REFUSED)?;
    // Revalidate leaves before their ancestors, including the absolute root binding.
    for (name, directory, before) in seen.into_iter().rev() {
        check(
            identity(&entry(&stage, name, directory)?)? == before,
            REFUSED,
        )?;
    }
    check(identity(&root(path)?)? == initial, REFUSED)
}
