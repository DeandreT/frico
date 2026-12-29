// SPDX-License-Identifier: MIT
//! Optional metadata only. Never delay the reply to collect a result.
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

const SIZE: u64 = 26_214_416;
const LIMIT: usize = 1024;
type Result<T> = std::result::Result<T, &'static str>;
type Pass = BTreeMap<Vec<u8>, (u64, u64, u64, i64, i64)>;

fn error(e: io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::ENOENT) => "churn",
        Some(libc::EXDEV | libc::ELOOP) => "mismatch",
        Some(libc::EACCES | libc::EPERM) => "denied",
        _ => "incomplete",
    }
}

struct Directory(*mut libc::DIR);
impl Drop for Directory {
    fn drop(&mut self) {
        // SAFETY: the stream owns exactly one descriptor after fdopendir.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn pass(root: &File, uid: u32, cancelled: &AtomicBool) -> Result<Pass> {
    let dev = root.metadata().map_err(error)?.dev();
    let prefix = format!("u{uid}-Shm_");
    // Open a fresh directory description for each pass (dup shares position).
    // SAFETY: root remains open and the path is a literal.
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(error(io::Error::last_os_error()));
    }
    // SAFETY: fd is owned and closed here on failure or by Directory on success.
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        unsafe {
            libc::close(fd);
        }
        return Err("incomplete");
    }
    let dir = Directory(dir);
    let mut rows = Pass::new();
    let mut count = 0;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err("late");
        }
        // SAFETY: private stream; consume the NUL-terminated name before readdir again.
        let name = unsafe {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(dir.0);
            if entry.is_null() {
                return if *libc::__errno_location() == 0 {
                    Ok(rows)
                } else {
                    Err(error(io::Error::last_os_error()))
                };
            }
            CStr::from_ptr((*entry).d_name.as_ptr())
        };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        count += 1;
        if count > LIMIT {
            return Err("truncated");
        }
        let Some(hex) = name.to_bytes().strip_prefix(prefix.as_bytes()) else {
            continue;
        };
        if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
            continue;
        }
        // SAFETY: zero is valid for all fields, including unused mode.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
        // SAFETY: name and directory are live. O_PATH cannot read file contents.
        let file = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                name.as_ptr(),
                &how,
                size_of_val(&how),
            )
        };
        if file < 0 {
            return Err(error(io::Error::last_os_error()));
        }
        // SAFETY: openat2 returned a new owned descriptor.
        let meta = unsafe { File::from_raw_fd(file as i32) }
            .metadata()
            .map_err(error)?;
        if !meta.is_file() {
            continue;
        }
        if meta.dev() != dev || meta.uid() != uid {
            return Err("mismatch");
        }
        let row = (
            meta.ino(),
            meta.len(),
            meta.blocks(),
            meta.ctime(),
            meta.ctime_nsec(),
        );
        if rows.insert(name.to_bytes().to_vec(), row).is_some() {
            return Err("churn");
        }
    }
}

fn aggregate(first: Pass, second: Pass) -> Result<String> {
    if first != second {
        return Err("churn");
    }
    let mut seen = BTreeSet::new();
    let mut blocks = 0u64;
    for (inode, size, n, _, _) in first.into_values() {
        if size == SIZE && seen.insert(inode) {
            blocks = blocks
                .checked_add(n)
                .filter(|v| *v <= 999_999_999_999)
                .ok_or("overflow")?;
        }
    }
    Ok(format!("{}/{blocks}", seen.len()))
}

fn scan(path: &Path, uid: u32, cancelled: &AtomicBool) -> Result<String> {
    if cancelled.load(Ordering::Relaxed) {
        return Err("late");
    }
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(error)?;
    let mut fs = std::mem::MaybeUninit::uninit();
    // SAFETY: fstatfs initializes the structure on success.
    if unsafe { libc::fstatfs(root.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err("incomplete");
    }
    // SAFETY: fstatfs succeeded above.
    let kind = unsafe { fs.assume_init() }.f_type;
    // musl uses unsigned long for f_type; libc exports the magic as long.
    if i128::from(kind) != i128::from(libc::TMPFS_MAGIC) {
        return Err("mismatch");
    }
    let before = root.metadata().map_err(error)?;
    let a = pass(&root, uid, cancelled)?;
    let b = pass(&root, uid, cancelled)?;
    let end = path.symlink_metadata().map_err(error)?;
    if (
        before.dev(),
        before.ino(),
        before.ctime(),
        before.ctime_nsec(),
    ) != (end.dev(), end.ino(), end.ctime(), end.ctime_nsec())
    {
        return Err("churn");
    }
    aggregate(a, b)
}

// One worker at most, even if a syscall stalls across multiple requests.
// Each result channel belongs to one request. Dropping it discards late data.
fn paired(
    busy: &'static AtomicBool,
    collect: impl FnOnce(&AtomicBool) -> Result<String> + Send + 'static,
    system: impl FnOnce() -> String,
) -> String {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let failure = if busy.swap(true, Ordering::Acquire) {
        Some("busy")
    } else if std::thread::Builder::new()
        .spawn(move || {
            let result = collect(&stop).unwrap_or_else(String::from);
            let _ = tx.send(result);
            busy.store(false, Ordering::Release);
        })
        .is_err()
    {
        busy.store(false, Ordering::Release);
        Some("incomplete")
    } else {
        None
    };
    let legacy = system();
    cancel.store(true, Ordering::Relaxed);
    let value = failure
        .map(String::from)
        .unwrap_or_else(|| rx.try_recv().unwrap_or_else(|_| "late".into()));
    format!("{legacy} {value}")
}

pub(crate) fn snapshot() -> String {
    static BUSY: AtomicBool = AtomicBool::new(false);
    let files = super::part(true).unwrap_or_else(|| "unavailable".into());
    let rest = paired(
        &BUSY,
        |stop| scan(Path::new("/dev/shm"), 1000, stop),
        || super::part(false).unwrap_or_else(|| "unavailable".into()),
    );
    format!("{files} {rest}")
}

#[cfg(test)]
mod tests;
