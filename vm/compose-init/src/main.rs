// SPDX-License-Identifier: MIT
//! Static initramfs PID 1. This program never runs another executable.

mod board;
mod board_index;
mod board_prereqs;
mod board_toml;
mod ext4;
mod fixture;
mod mounts;
mod session_binding;
mod system_observation;
mod tree;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

use mounts::{LOWER, MERGED, Mode, Mounts, Options};
use tree::{Counts, Index};

type Check<T> = Result<T, &'static str>;

pub(crate) fn bounded_read(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(data)
}

pub(crate) fn bounded_read_nofollow(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(data)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(hex[usize::from(b >> 4)] as char);
        out.push(hex[usize::from(b & 15)] as char);
    }
    out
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

pub(crate) fn refuse_write(tree: &str) -> Check<()> {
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
    board::reject_board_control_files()?;
    let raw_index = bounded_read("/target-index", 2 * 1024 * 1024).map_err(|_| "target_index")?;
    let index = Index::parse(&raw_index)?;
    let lower = Path::new(LOWER);
    let merged = Path::new(MERGED);
    mounts.prepare(options.subvolid)?;
    system_observation::inspect(lower, options, &raw_index)?;
    index.check_conflicts(lower)?;
    tree::check_lower(lower)?;
    mounts.compose(options.subvolid)?;
    let counts = index.verify(lower, merged)?;
    refuse_write(LOWER)?;
    refuse_write(MERGED)?;
    if options.metadata_fixture {
        fixture::verify(lower)?;
        fixture::verify(merged)?;
        #[cfg(feature = "loader-preflight-fixture")]
        loader_fixture_digest(merged, options.nonce)?;
    }
    session_binding::inspect(merged, options, &raw_index)?;
    Ok(counts)
}

#[cfg(feature = "loader-preflight-fixture")]
fn loader_fixture_digest(root: &Path, nonce: &str) -> Check<()> {
    use artifact_integrity::digest::Sha256Digest;
    use artifact_integrity::loader_preflight::{ClientEntry, inspect_synthetic_arm64_v1};

    // PID 1 runs the Rust policy directly after verifying the noexec mount;
    // neither the selected volume nor the target layer supplies executables.
    let report =
        inspect_synthetic_arm64_v1(root, ClientEntry::Direct).map_err(|_| "loader_fixture")?;
    let bytes = serde_json::to_vec(&report).map_err(|_| "loader_fixture")?;
    println!("FRICO_LOADER_FIXTURE {nonce} {}", Sha256Digest::of(&bytes));
    Ok(())
}

fn main() {
    // SAFETY: getpid has no pointer arguments or side effects.
    if unsafe { libc::getpid() } != 1 {
        std::process::exit(2);
    }
    let input = bounded_read("/compose-options", 128).unwrap_or_default();
    if let Some(mode) = Mode::parse(&input) {
        let mut mounts = Mounts::default();
        match mode {
            Mode::Btrfs(options) => {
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
            Mode::Ext4(options) => {
                let mut result = ext4::inspect(&mut mounts, options);
                if mounts.close().is_err() {
                    result = Err("unmount");
                }
                let nonce = options.nonce;
                match result {
                    Ok(counts) => println!(
                        "FRICO_COMPOSE {nonce} pass {} {} {}",
                        counts.leaves,
                        counts.shared,
                        u8::from(options.metadata_fixture)
                    ),
                    Err(code) => println!("FRICO_COMPOSE {nonce} fail {code}"),
                }
                println!("FRICO_COMPOSE {nonce} shutdown");
            }
            Mode::BtrfsBoard(options) => {
                let mut result = board::inspect(&mut mounts, options);
                if mounts.close().is_err() {
                    result = Err("unmount");
                }
                let nonce = options.nonce;
                match result {
                    Ok(report) => println!(
                        "FRICO_COMPOSE_BTRFS_BOARD {nonce} pass {} {} {} {} {}",
                        options.subvolid,
                        report.counts.leaves,
                        report.counts.shared,
                        u8::from(options.metadata_fixture),
                        report.receipt_sha256
                    ),
                    Err(code) => println!("FRICO_COMPOSE_BTRFS_BOARD {nonce} fail {code}"),
                }
                println!("FRICO_COMPOSE_BTRFS_BOARD {nonce} shutdown");
            }
        }
        let _ = io::stdout().flush();
    }
    // SAFETY: PID 1 requests poweroff of the isolated QEMU machine only.
    unsafe { libc::reboot(libc::RB_POWER_OFF) };
    loop {
        std::thread::park();
    }
}
