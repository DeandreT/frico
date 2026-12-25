// SPDX-License-Identifier: MIT

use std::ffi::CStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

pub type Check<T = ()> = Result<T, &'static str>;
pub const SYSTEMD: &str = "/usr/lib/systemd/systemd";
pub const SYSTEMD_SHA: &str = "e1c5a7e5631b928d8910164f98bde1b26c7fe1b93e99a3952ed26d189c8e3fa1";
pub const EXECUTOR: &str = "/usr/lib/systemd/systemd-executor";
pub const TARGET_FILE: &str = "usr/share/pico4/frame-controller-remapping.json";
pub const TARGET_FILE_SHA: &str =
    "5a154fdb20619c372a353ab650aa7a55048a31860590c823a33f55ea01f7242b";
pub const SHUTDOWN: &str = "/usr/lib/systemd/systemd-shutdown";
pub const POLICY: &str = "foss-compose-boot-v1";
pub const BOOT_DIR: &str = "/run/frico-compose";
pub const WRITE_PROBE: &str = ".frico-compose-write-check";
pub const TARGET: &str = "frico-compose-boot.target";
pub const CMDLINE: &str = "console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4";

pub fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn relative(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4095
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

pub fn open_regular(path: impl AsRef<Path>) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not regular"));
    }
    Ok(file)
}

pub fn bounded_read(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    bounded_read_path(Path::new(path), limit)
}

pub fn bounded_read_path(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    open_regular(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other("too large"));
    }
    Ok(data)
}

pub fn digest(bytes: &[u8]) -> String {
    digest_hex(&Sha256::digest(bytes))
}

pub fn digest_reader(reader: impl Read, size: u64) -> io::Result<String> {
    let limit = size
        .checked_add(1)
        .ok_or_else(|| io::Error::other("too large"))?;
    let mut reader = reader.take(limit);
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    if reader.limit() != 1 {
        return Err(io::Error::other("wrong size"));
    }
    Ok(digest_hex(&hash.finalize()))
}

fn digest_hex(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(digits[usize::from(byte >> 4)]));
        text.push(char::from(digits[usize::from(byte & 15)]));
    }
    text
}

pub fn file_digest(path: impl AsRef<Path>, limit: u64) -> io::Result<String> {
    let file = open_regular(path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Err(io::Error::other("too large"));
    }
    digest_reader(file, size)
}

pub fn only_directories(root: &Path, path: &str) -> bool {
    let mut parent = root.to_path_buf();
    path.split('/').all(|part| {
        parent.push(part);
        fs::symlink_metadata(&parent).is_ok_and(|meta| meta.is_dir())
    })
}

pub fn same_dir(a: &Metadata, b: &Metadata) -> bool {
    a.is_dir() && b.is_dir() && (a.mode(), a.uid(), a.gid()) == (b.mode(), b.uid(), b.gid())
}

pub fn emit(nonce: &str, phase: &str, value: &str) -> io::Result<()> {
    let mut console = io::stdout().lock();
    writeln!(console, "FRICO_COMPOSE_BOOT {nonce} {phase} {value}")?;
    console.flush()
}

pub fn read_nonce() -> Check<String> {
    let bytes = bounded_read("/boot-nonce", 33).map_err(|_| "nonce")?;
    let nonce = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|nonce| is_hex(nonce, 32))
        .ok_or("nonce")?;
    Ok(nonce.to_owned())
}

pub fn inspect_fs(path: &CStr, kind: u64, read_only: bool, noexec: bool) -> Check {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: statfs initializes info on success.
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("mount_contract");
    }
    // SAFETY: statfs succeeded.
    let info = unsafe { info.assume_init() };
    let mut vfs = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs initializes vfs on success.
    if unsafe { libc::statvfs(path.as_ptr(), vfs.as_mut_ptr()) } != 0 {
        return Err("mount_contract");
    }
    // SAFETY: statvfs succeeded.
    let flags = unsafe { vfs.assume_init() }.f_flag;
    let has = |flag: libc::c_ulong| flags & flag != 0;
    if info.f_type as u64 != kind
        || has(libc::ST_RDONLY) != read_only
        || has(libc::ST_NOEXEC) != noexec
        || !has(libc::ST_NOSUID)
        || !has(libc::ST_NODEV)
    {
        return Err("mount_contract");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_digest_requires_exact_eof() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(digest_reader(&b"abc"[..], 3).unwrap(), expected);
        assert!(digest_reader(&b"abc"[..], 2).is_err());
        assert!(digest_reader(&b"abc"[..], 4).is_err());
    }
}
