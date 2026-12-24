// SPDX-License-Identifier: MIT
//! Static initramfs PID 1. This program never runs another executable.

mod fixture;
mod mounts;
mod tree;

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use mounts::{LOWER, MERGED, Mounts, Options};
use tree::{Counts, Index};

type Check<T> = Result<T, &'static str>;

fn bounded_read(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(data)
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn same_directory(lower: &Path, merged: &Path) -> Check<()> {
    let metadata = |path: &Path| {
        let st = fs::symlink_metadata(path).map_err(|_| "system_metadata")?;
        if !st.is_dir() {
            return Err("system_metadata");
        }
        Ok((st.mode(), st.uid(), st.gid()))
    };
    if metadata(lower)? != metadata(merged)? {
        return Err("system_metadata");
    }
    Ok(())
}

fn refuse_write(tree: &str) -> Check<()> {
    let probe = Path::new(tree).join(".frico-compose-write-check");
    match probe.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err("write_probe"),
    }
    match fs::create_dir(probe) {
        Err(error) if error.raw_os_error() == Some(libc::EROFS) => Ok(()),
        _ => Err("write_probe"),
    }
}

fn inspect(mounts: &mut Mounts, options: Options<'_>) -> Check<Counts> {
    let raw_index = bounded_read("/target-index", 2 * 1024 * 1024).map_err(|_| "target_index")?;
    let index = Index::parse(&raw_index)?;
    let lower = Path::new(LOWER);
    let merged = Path::new(MERGED);
    mounts.prepare(options.subvolid)?;
    index.check_conflicts(lower)?;
    tree::check_lower(lower)?;
    mounts.compose(options.subvolid)?;
    let counts = index.verify(lower, merged)?;
    refuse_write(LOWER)?;
    refuse_write(MERGED)?;
    if options.metadata_fixture {
        fixture::verify(lower)?;
        fixture::verify(merged)?;
    }
    Ok(counts)
}

fn main() {
    // SAFETY: getpid has no pointer arguments or side effects.
    if unsafe { libc::getpid() } != 1 {
        std::process::exit(2);
    }
    let input = bounded_read("/compose-options", 128).unwrap_or_default();
    if let Some(options) = Options::parse(&input) {
        let mut mounts = Mounts::default();
        let mut result = inspect(&mut mounts, options);
        if mounts.close().is_err() {
            result = Err("unmount");
        }
        let nonce = options.nonce;
        match result {
            Ok(counts) => println!(
                "FRICO_COMPOSE_BTRFS {nonce} pass {} {} {} {}",
                options.subvolid,
                counts.leaves,
                counts.shared,
                u8::from(options.metadata_fixture)
            ),
            Err(code) => println!("FRICO_COMPOSE_BTRFS {nonce} fail {code}"),
        }
        println!("FRICO_COMPOSE_BTRFS {nonce} shutdown");
    }
    // SAFETY: PID 1 requests poweroff of the isolated QEMU machine only.
    unsafe { libc::reboot(libc::RB_POWER_OFF) };
    loop {
        std::thread::park();
    }
}
