// SPDX-License-Identifier: MIT

use std::ffi::CStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

pub mod audio;
pub mod av;
#[allow(dead_code)]
#[path = "../../../rust/artifact-integrity/src/elf.rs"]
pub(crate) mod elf;
pub mod graphics;
pub mod services;
pub mod user_services;
pub mod xr;
// Fixed #241 user-service FOSS policy shared verbatim with the host verifier.
#[path = "../../../rust/artifact-integrity/src/user_service_inputs_policy.rs"]
pub mod user_policy;

pub type Check<T = ()> = Result<T, &'static str>;
pub const SYSTEMD: &str = "/usr/lib/systemd/systemd";
pub const SYSTEMD_SHA: &str = "e1c5a7e5631b928d8910164f98bde1b26c7fe1b93e99a3952ed26d189c8e3fa1";
pub const EXECUTOR: &str = "/usr/lib/systemd/systemd-executor";
pub const INTERPRETER_CANONICAL: &str = "/usr/lib/ld-linux-aarch64.so.1";
pub const INTERPRETER_SHA: &str =
    "a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1";
pub const SYSUSERS: &str = "/usr/bin/systemd-sysusers";
pub const SYSUSERS_SHA: &str = "6ed608d81a708c87ec73588708085e49767057eacae9afdda5be6bf8055359d6";
pub const JOURNALD: &str = "/usr/lib/systemd/systemd-journald";
pub const JOURNALD_SHA: &str = "fc4b39c81aa26ce6fb0af3395f2eb2d28968355f69d37a5dbea605a067bf2254";
pub const LDCONFIG: &str = "/usr/bin/ldconfig";
pub const LDCONFIG_SHA: &str = "166d557329bbd5bc2e308159da62536a9ba6011aa5e2607e8ab9484d4efeb87e";
pub const DBUS_BROKER_LAUNCH: &str = "/usr/bin/dbus-broker-launch";
pub const DBUS_BROKER_LAUNCH_SHA: &str =
    "bfb22f9aab3fea3d6d5a06a74de925903415753a995a7ffe18cd86c3c5e69062";
pub const DBUS_BROKER: &str = "/usr/bin/dbus-broker";
pub const DBUS_BROKER_SHA: &str =
    "d5e3e745f0de0827fa702c4a18f9d315edad0e924a534ad54af360f99e202c91";
pub const LOGIND: &str = "/usr/lib/systemd/systemd-logind";
pub const LOGIND_SHA: &str = "33c4b181475a71c8ccf1aa8c2dff687657ab13586c6ea308bc6513a7c4f6fdd5";
pub const BUSCTL: &str = "/usr/bin/busctl";
pub const BUSCTL_SHA: &str = "4ba869072d82721e5b57d5ee1f1656f5ef13cb0e9164a3899f4ae8f2f7358260";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
pub const SYSTEMCTL_SHA: &str = "7c665d7b34af2978a6f0f100425f486a2a8243bc367ab0e7b44d13c23f7c5b8f";
pub const TARGET_FILE: &str = "usr/share/pico4/frame-controller-remapping.json";
pub const TARGET_FILE_SHA: &str =
    "5a154fdb20619c372a353ab650aa7a55048a31860590c823a33f55ea01f7242b";
pub const SHUTDOWN: &str = "/usr/lib/systemd/systemd-shutdown";
pub const POLICY: &str = "foss-compose-boot-v1";
pub const SERVICES_POLICY: &str = "foss-compose-services-v1";
pub const SERVICES_FLAG: &str = "/boot-services";
pub const USER_SERVICES_POLICY: &str = "foss-compose-user-services-v1";
pub const USER_SERVICES_FLAG: &str = "/boot-user-services";
pub const USER_SERVICES_PAYLOAD: &str = "/user-service-payload";
pub const BOOT_DIR: &str = "/run/frico-compose";
pub const SERVICES_CACHE_DIR: &str = "/run/frico-compose/cache";
pub const SERVICES_CACHE: &str = "/run/frico-compose/cache/ld.so.cache";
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

pub fn read_services_flag(path: &Path, expected_owners: (u32, u32)) -> Check<bool> {
    read_marker(path, expected_owners, SERVICES_POLICY, "services_input")
}

/// Read one fixed root-owned mode-0400 initramfs mode marker. `ENOENT` means
/// the mode is off; any other metadata, error, or content fails closed.
pub fn read_marker(
    path: &Path,
    expected_owners: (u32, u32),
    policy: &str,
    fail: &'static str,
) -> Check<bool> {
    let st = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(fail),
    };
    let expected = format!("{policy}\n");
    if !st.is_file()
        || (st.uid(), st.gid()) != expected_owners
        || st.mode() & 0o7777 != 0o400
        || st.len() != expected.len() as u64
    {
        return Err(fail);
    }
    let file = open_regular(path).map_err(|_| fail)?;
    let opened = file.metadata().map_err(|_| fail)?;
    if (
        opened.dev(),
        opened.ino(),
        opened.mode(),
        opened.uid(),
        opened.gid(),
        opened.len(),
    ) != (st.dev(), st.ino(), st.mode(), st.uid(), st.gid(), st.len())
    {
        return Err(fail);
    }
    let mut data = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| fail)?;
    if data != expected.as_bytes() {
        return Err(fail);
    }
    Ok(true)
}

pub fn services_digest(context_sha256: &str) -> String {
    digest(
        format!(
            "{SERVICES_POLICY}\n{context_sha256}\nsysusers\nldconfig\ndbus-broker\nlogind\nsystemd1-architecture\nlogin1-idle-hint\ntarget-loader\n"
        )
        .as_bytes(),
    )
}

/// SHA-256 of the 12 LF-terminated `foss-compose-user-services-v1` lines bound
/// to the run context, the services digest, and the fixed payload and spec.
pub fn user_services_digest(context_sha256: &str, services_sha256: &str) -> String {
    digest(
        format!(
            "{USER_SERVICES_POLICY}\n{context_sha256}\n{services_sha256}\n{}\n{}\nuser-payload\nuser-account\nuser-pam-session\nuser-manager\nuser-cgroup-delegation\nuser-bus\nuser-service\n",
            user_policy::AGGREGATE_PAYLOAD_SHA256,
            user_policy::SPEC_IDENTITY_SHA256,
        )
        .as_bytes(),
    )
}

pub fn verify_process_exe(
    pid: u32,
    expected_path: &str,
    expected_sha: &str,
    fail: &'static str,
) -> Check {
    let parent = expected_path
        .strip_prefix('/')
        .and_then(|rest| rest.rsplit_once('/'))
        .ok_or(fail)?
        .0;
    let executable = format!("/proc/{pid}/exe");
    let running = fs::metadata(&executable).map_err(|_| fail)?;
    let expected = fs::symlink_metadata(expected_path).map_err(|_| fail)?;
    if !only_directories(Path::new("/"), parent)
        || !expected.is_file()
        || !running.is_file()
        || running.len() > 8 * 1024 * 1024
        || (running.dev(), running.ino()) != (expected.dev(), expected.ino())
        || fs::read_link(&executable).map_err(|_| fail)? != Path::new(expected_path)
        || file_digest(expected_path, 8 * 1024 * 1024).map_err(|_| fail)? != expected_sha
    {
        return Err(fail);
    }
    let running_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&executable)
        .map_err(|_| fail)?;
    if digest_reader(running_file, running.len()).map_err(|_| fail)? != expected_sha {
        return Err(fail);
    }
    Ok(())
}

/// Filesystem magic of `path`, or `None` when `statfs` fails.
pub fn inspect_fs_kind(path: &str) -> Option<u64> {
    let path = std::ffi::CString::new(path).ok()?;
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: statfs initializes info on success.
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statfs succeeded.
    Some(unsafe { info.assume_init() }.f_type as u64)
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
