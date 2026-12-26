// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Fixed private serial framing, bounded file I/O, progress, and teardown rules.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};

use crate::process::{Process, check_interrupted, pause_until};

pub const MAX_PNG_BYTES: usize = 280_000;
pub const CAPTURE_SUFFIXES: &[&str] = if cfg!(feature = "wine-visible") {
    &["-first", ""]
} else {
    &[""]
};
pub const MAX_CLIENT_JSON_BYTES: usize = 524_288;
pub const PNG_IEND_TAIL: [u8; 8] = [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
pub const CONTINUED_POLLS: usize = 25;
pub const CONTINUED_INTERVAL: Duration = Duration::from_millis(40);
pub const GAMESCOPE_REAP_GRACE: Duration = Duration::from_secs(10);

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Read a bounded regular file without following symlinks and verify its
/// metadata stamp did not change during the read.
pub fn read_regular_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() as usize > limit {
        return Err(io::Error::other("invalid file type or size"));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > limit
        || bytes.len() as u64 != before.len()
        || (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        )
    {
        return Err(io::Error::other("file changed during read"));
    }
    Ok(bytes)
}

/// Read a bounded virtual file (such as `/proc/*` or `/sys/*`).
pub fn read_proc_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("proc read limit"));
    }
    Ok(bytes)
}

pub fn read_u64_file(path: &Path) -> io::Result<u64> {
    let raw = read_regular_bounded(path, 64)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::other("non-utf8 integer"))?
        .trim();
    text.parse::<u64>()
        .map_err(|_| io::Error::other("invalid integer"))
}

pub fn non_empty_regular(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
}

pub fn atomic_write(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = Path::new(&tmp);
    let _ = fs::remove_file(tmp_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(tmp_path)?;
    // SAFETY: valid owned file descriptor; ensure coordination files remain
    // readable inside private 0700 directories regardless of process umask.
    unsafe {
        use std::os::fd::AsRawFd;
        if libc::fchmod(file.as_raw_fd(), 0o644) != 0 {
            let err = io::Error::last_os_error();
            drop(file);
            let _ = fs::remove_file(tmp_path);
            return Err(err);
        }
    }
    file.write_all(content)?;
    drop(file);
    fs::rename(tmp_path, path)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn is_valid_display(display: &str) -> bool {
    let Some(rest) = display.strip_prefix(':') else {
        return false;
    };
    (1..=2).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_complete_png(path: &Path, max_bytes: usize) -> bool {
    let Ok(bytes) = read_regular_bounded(path, max_bytes) else {
        return false;
    };
    bytes.len() >= PNG_IEND_TAIL.len() && bytes.ends_with(&PNG_IEND_TAIL)
}

/// Encode bytes using the exact `FRICO_VISIBLE_<TAG>` canonical framing.
pub fn write_packet_bytes(
    out: &mut impl Write,
    tag: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(io::Error::other("packet byte bounds"));
    }
    let digest = sha256_hex(bytes);
    writeln!(out, "FRICO_VISIBLE_{tag} {} {digest}", bytes.len())?;
    for row in bytes.chunks(57) {
        let mut line = [0u8; 77];
        let mut end = 0;
        for triple in row.chunks(3) {
            let a = triple[0];
            let b = triple.get(1).copied().unwrap_or(0);
            let c = triple.get(2).copied().unwrap_or(0);
            line[end..end + 4].copy_from_slice(&[
                BASE64[(a >> 2) as usize],
                BASE64[(((a & 3) << 4) | (b >> 4)) as usize],
                if triple.len() > 1 {
                    BASE64[(((b & 15) << 2) | (c >> 6)) as usize]
                } else {
                    b'='
                },
                if triple.len() > 2 {
                    BASE64[(c & 63) as usize]
                } else {
                    b'='
                },
            ]);
            end += 4;
        }
        line[end] = b'\n';
        out.write_all(&line[..=end])?;
    }
    writeln!(out, "FRICO_VISIBLE_END")?;
    out.flush()
}

pub fn emit_packet(
    out: &mut impl Write,
    tag: &str,
    path: &Path,
    max_bytes: usize,
) -> io::Result<()> {
    let bytes = read_regular_bounded(path, max_bytes)?;
    write_packet_bytes(out, tag, &bytes, max_bytes)
}

/// Wait for a new submission after image completion (`count > complete` and
/// `count >= before + 3`), including one final check after the last sleep.
pub fn continued_submission<FAlive, FSleep>(
    mut worker_alive: FAlive,
    before: u64,
    complete: u64,
    count_file: &Path,
    polls: usize,
    interval: Duration,
    mut sleep_fn: FSleep,
) -> Option<u64>
where
    FAlive: FnMut() -> bool,
    FSleep: FnMut(Duration),
{
    let target = before.checked_add(3)?;
    for attempt in 0..=polls {
        if !worker_alive() {
            return None;
        }
        let count = read_u64_file(count_file).ok()?;
        if count > complete && count >= target {
            return Some(count);
        }
        if attempt == polls {
            return None;
        }
        sleep_fn(interval);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GamescopeReap {
    pub status: i32,
    pub accepted: bool,
    pub forced_kill: bool,
}

/// Reap Gamescope with `SIGTERM` and a bounded grace period. Exit `143` is
/// accepted only when this supervisor actually delivered `SIGTERM` to a live
/// compositor; pre-existing crashes or forced kills fail closed.
pub fn reap_gamescope(
    game: &mut Process,
    grace: Duration,
    out: &mut impl Write,
) -> io::Result<GamescopeReap> {
    if game.exited()? {
        let status = game.finish()?;
        return Ok(GamescopeReap {
            status,
            accepted: status == 0,
            forced_kill: false,
        });
    }
    game.signal_group(libc::SIGTERM)?;
    let deadline = Instant::now() + grace;
    loop {
        if game.exited()? {
            let status = game.finish()?;
            return Ok(GamescopeReap {
                status,
                accepted: status == 0 || status == 143,
                forced_kill: false,
            });
        }
        if Instant::now() >= deadline {
            let _ = writeln!(out, "FRICO_VISIBLE_ERROR=gamescope_forced_kill");
            let _ = out.flush();
            let status = game.finish()?;
            return Ok(GamescopeReap {
                status,
                accepted: false,
                forced_kill: true,
            });
        }
        pause_until(deadline);
    }
}

pub fn sleep_checked(duration: Duration) -> io::Result<()> {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        check_interrupted()?;
        pause_until(deadline);
    }
    Ok(())
}
