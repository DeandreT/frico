// SPDX-License-Identifier: MIT
//! Build as a disposable example in the pinned #1071 UFS crate.
#![allow(dead_code)]
use std::fs::{self, File};
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

#[path = "../src/inventory.rs"]
mod physical;
mod inventory {
    pub(crate) use super::physical::{Partition, ROLES, geometry, invalid, partitions};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::fs::MetadataExt;
    pub fn check_file(p: &Partition, file: &File) -> io::Result<()> {
        let current = std::fs::symlink_metadata(&p.node)?;
        let fd = file.metadata()?;
        if !current.is_file()
            || current.len() != p.sectors * 512
            || (fd.dev(), fd.ino()) != (current.dev(), current.ino())
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn open_checked(p: &Partition, _: &mut OpenOptions) -> io::Result<File> {
        let file = File::open(&p.node)?;
        check_file(p, &file)?;
        Ok(file)
    }
}
mod quiet {
    pub fn check() -> std::io::Result<()> {
        Ok(())
    }
    pub fn holders(_: &[super::inventory::Partition]) -> std::io::Result<()> {
        Ok(())
    }
}
#[path = "../src/capture.rs"]
mod capture;
#[path = "../src/measurement.rs"]
mod measurement;
#[path = "../src/session_source.rs"]
mod session_source;
#[path = "../src/source.rs"]
mod source;
#[path = "../src/preservation_transport.rs"]
mod transport;
#[path = "../src/wire.rs"]
mod wire;

const SECTORS: u64 = ((64 << 20) + 69_017_600) / 512;

fn scan() -> io::Result<session_source::Inventory> {
    let mut rows = vec![];
    let mut links = session_source::Links::new();
    for (i, role) in ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"]
        .into_iter()
        .enumerate()
    {
        let disk = format!("sd{}", char::from(b'a' + i as u8));
        links.insert(disk.clone(), [2, 0, 3, 1, 5, 4][i]);
        let m = fs::symlink_metadata(role)?;
        assert!(m.is_file());
        rows.push(inventory::Partition {
            disk,
            index: 1,
            start: 2048,
            sectors: m.len() / 512,
            dev: format!("8:{i}"),
            node: role.into(),
            role: role.into(),
        });
    }
    Ok(session_source::Inventory { rows, links })
}

fn main() -> io::Result<()> {
    assert!(Path::new("generated-only").is_file());
    let initial = scan()?;
    let port = File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    if let Some(name) = std::env::args().nth(1) {
        assert!(matches!(name.as_str(), "linux-A" | "linux-B"));
        let root = Path::new(&name);
        return capture::Request::new(
            fs::read("images/geometry.txt")?,
            &fs::read(root.join("backup.plan"))?,
            &fs::read(root.join("overlay/usr/lib/frico/ufs-recipient.der"))?,
            &initial,
        )?
        .run(&port, initial, scan, |_| panic!("capture timeout"))
        .map_err(|(_, e)| e);
    }
    let request = measurement::Request::new(
        fs::read("images/geometry.txt")?,
        &fs::read("measure.plan")?,
        &fs::read("recipient/overlay/usr/lib/frico/ufs-recipient.der")?,
        &initial,
    )?;
    request
        .run(&port, initial, scan, |_| panic!("observer timeout"))
        .map_err(|(_, e)| e)
}
