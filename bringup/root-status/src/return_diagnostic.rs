// SPDX-License-Identifier: MIT
//! No acknowledgment, durable I/O or observer launch on the return path.
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;

fn notify(bytes: &[u8]) {
    if let Ok(socket) = UnixDatagram::unbound()
        && socket.set_nonblocking(true).is_ok()
    {
        let _ = socket.send_to(bytes, "/run/frico-late.sock");
    }
}

pub(super) fn accepted() {
    // SAFETY: clock_gettime fills the supplied timespec on success.
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } == 0 {
        notify(&(t.tv_sec * 1_000_000 + t.tv_nsec / 1000).to_le_bytes());
    }
}

fn label(phase: u8, status: u8) -> Option<String> {
    let name = match (phase, status) {
        (0, 0) => return Some("unknown".into()),
        (_, 0) => return None,
        (1, _) => "main",
        (2, _) => "stop",
        (3, _) => "post",
        _ => return None,
    };
    Some(format!("{name}-{status}"))
}

fn read() -> Option<String> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/run/frico-late.result")
        .ok()?;
    let m = file.metadata().ok()?;
    if m.uid() != 0 || m.gid() != 0 || m.nlink() != 1 || m.mode() != libc::S_IFREG | 0o600 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(5).read_to_end(&mut bytes).ok()?;
    match bytes.as_slice() {
        b"arm" => Some("armed".into()),
        &[a, b, c, d] => Some(format!("{} {}", label(a, b)?, label(c, d)?)),
        _ => None,
    }
}

pub(super) fn snapshot() -> String {
    read().unwrap_or_else(|| {
        notify(b"prepare");
        "unknown unknown".into()
    })
}
