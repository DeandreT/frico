// SPDX-License-Identifier: MIT
//! Untrusted claim-order hints from xr/driver/tests/present/present.h.
use std::ffi::CStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

#[cfg(feature = "present-poll")]
pub(crate) mod poll;
#[cfg(all(test, feature = "present-summary"))]
pub(crate) mod tests;

#[cfg(feature = "present-summary")]
const VERSION: u64 = 0xa1 << 56;
#[cfg(feature = "present-summary")]
const CLOSED: u64 = 1 << 55;
#[cfg(feature = "present-summary")]
const FAILED: u64 = 1 << 54;
#[cfg(feature = "present-summary")]
const RACE: u64 = 1 << 53;
#[cfg(feature = "present-summary")]
const MASK: u64 = (1 << 23) - 1;
#[cfg(feature = "present-summary")]
const FLAGS: [&str; 23] = [
    "ok",
    "timeout",
    "error",
    "base",
    "advanced",
    "equal",
    "unavailable",
    "decreased",
    "run8",
    "run64",
    "cpu1",
    "cpu10",
    "cpu50",
    "cpu90",
    "rt",
    "other",
    "policyunknown",
    "cpuunknown",
    "rt50",
    "rt90",
    "nextadvanced",
    "nextequal",
    "nextunknown",
];

#[cfg(feature = "present-summary")]
fn phase(bits: u64) -> String {
    if bits == 0 {
        return "unknown".into();
    }
    FLAGS
        .iter()
        .enumerate()
        .filter_map(|(i, &name)| (bits & (1 << i) != 0).then_some(name))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(feature = "present-summary")]
fn valid_phase(bits: u64) -> bool {
    // Every wait and every first equal sample includes a policy. Run
    // thresholds accumulate; the joint RT thresholds also imply CPU time.
    let has = |i: u32| bits & (1u64 << i) != 0;
    let sampled = bits & 0x27 != 0;
    sampled == (bits & (7 << 14) != 0)
        && (bits & (0x3f << 8 | 7 << 17) == 0 || has(5))
        && [
            (9, 8),
            (10, 8),
            (11, 10),
            (12, 11),
            (13, 12),
            (18, 12),
            (18, 14),
            (19, 13),
            (19, 18),
            (20, 4),
            (21, 5),
        ]
        .into_iter()
        .all(|(a, b)| !has(a) || has(b))
        && (!has(22) || bits & 0xc8 != 0)
}

#[cfg(feature = "present-summary")]
fn classify(word: u64) -> String {
    let before = word & MASK;
    let after = (word >> 24) & MASK;
    let failed = word & FAILED != 0;
    let policy = (word >> 48) & 7;
    let allowed = MASK | MASK << 24 | 7 << 48 | RACE | FAILED | CLOSED;
    if word & !allowed != VERSION
        || !valid_phase(before)
        || !valid_phase(after)
        || failed != (before & 6 != 0)
        || (!failed && (after != 0 || policy != 0 || word & RACE != 0))
        || (failed
            && (!policy.is_power_of_two() || (before >> 14) & policy == 0 || before & 6 == 6))
    {
        return "invalid".into();
    }
    let budget = if word & CLOSED != 0 {
        "truncated"
    } else {
        "unknown"
    };
    if word & RACE != 0 {
        return format!("phase-race/{budget}");
    }
    if before == 0 {
        return format!("unknown/{budget}");
    }
    let policy = match policy {
        0 => "none",
        1 => "rt",
        2 => "other",
        _ => "unknown",
    };
    format!(
        "observed/{budget}/{policy}/{}/{}",
        phase(before),
        phase(after)
    )
}

type Result<T> = std::result::Result<T, &'static str>;

fn error(e: io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::ENOENT) => "missing",
        Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR) => "invalid",
        _ => "unknown",
    }
}

// Pin first, without opening a device or waiting for a FIFO writer.
fn pin(parent: &File, name: &CStr) -> Result<File> {
    // SAFETY: all fields are integers; zero initializes unused fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: both the name and the open_how structure live through the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(error(io::Error::last_os_error()));
    }
    // SAFETY: openat2 returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
        && a.len() == b.len()
        && a.nlink() == b.nlink()
}

fn slot(dir: &File, name: &CStr, uid: u32) -> Result<u64> {
    let pinned = pin(dir, name)?;
    let meta = pinned.metadata().map_err(error)?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() != 8
    {
        return Err("invalid");
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOATIME)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| "unknown")?;
    // Two bounded copies, never mmap a user-truncatable file. An equal pair
    // does not prove the producer stopped or that a later update won't occur.
    let mut first = [0; 8];
    let mut second = [0; 8];
    if file.read_at(&mut first, 0).ok() != Some(8)
        || file.read_at(&mut second, 0).ok() != Some(8)
        || first != second
        || !same(&meta, &pin(dir, name)?.metadata().map_err(error)?)
    {
        return Err("unstable");
    }
    Ok(u64::from_le_bytes(first))
}

fn read_slots(
    run: &File,
    uid: u32,
    path: &CStr,
    classify: impl Fn(u64) -> String,
) -> Result<String> {
    let dir = pin(run, path)?;
    let meta = dir.metadata().map_err(error)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err("invalid");
    }
    let mut fs = std::mem::MaybeUninit::uninit();
    // SAFETY: successful fstatfs initializes the supplied buffer.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err("unknown");
    }
    // SAFETY: checked success above.
    if i128::from(unsafe { fs.assume_init() }.f_type) != i128::from(libc::TMPFS_MAGIC) {
        return Err("invalid");
    }
    let project = |name| {
        slot(&dir, name, uid)
            .map(&classify)
            .unwrap_or_else(String::from)
    };
    let first = project(c"first");
    let replacement = project(c"replacement");
    if !same(&meta, &pin(run, path)?.metadata().map_err(error)?) {
        return Err("unstable");
    }
    Ok(format!("{first} {replacement}"))
}

#[cfg(feature = "present-summary")]
fn read(run: &File, uid: u32) -> Result<String> {
    read_slots(run, uid, c"frico-present-v1", classify)
}

#[cfg(feature = "present-summary")]
pub(super) fn snapshot() -> String {
    capture(read)
}

fn capture(reader: fn(&File, u32) -> Result<String>) -> String {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/run")
        .map_err(error)
        .and_then(|run| reader(&run, 1000))
        .unwrap_or_else(|status| format!("{status} {status}"))
}
