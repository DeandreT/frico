// SPDX-License-Identifier: MIT
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const UNKNOWN: &str = "unknown ?????????????";

fn validated(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?.strip_suffix('\n')?;
    let (stage, bits) = text.split_once(' ')?;
    if !matches!(
        stage,
        "manifest"
            | "imports"
            | "negotiation"
            | "loader"
            | "extensions"
            | "instance"
            | "empty"
            | "enumeration"
            | "other"
            | "a650"
    ) || bits.len() != 13
        || !bits.bytes().all(|b| matches!(b, b'0' | b'1' | b'?'))
    {
        return None;
    }
    Some(text.into())
}

fn bounded(cmd: &mut Command, limit: Duration) -> Option<String> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                // The child leads its own group and has not been reaped.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return None;
            }
        }
    }
    // A descendant holding stdout open must never stall the serial loop.
    let pipe = child.stdout.take()?;
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return None;
    }
    let mut data = Vec::new();
    pipe.take(48).read_to_end(&mut data).ok()?;
    validated(&data)
}

pub fn snapshot() -> String {
    // UID alone drops the Frame user's supplementary video/render groups.
    let mut cmd = Command::new("/usr/bin/setpriv");
    cmd.env_clear()
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .args([
            "--reuid=steamos",
            "--regid=steamos",
            "--init-groups",
            "--no-new-privs",
            "/usr/lib/frico/gfx-check",
            "--turnip-status",
        ]);
    bounded(&mut cmd, Duration::from_secs(8)).unwrap_or_else(|| UNKNOWN.into())
}

#[test]
fn helper_failure_is_bounded() {
    for script in [
        "echo private",
        "echo 'a650 1111111111111'; exit 1",
        "sleep 5",
        "yes",
    ] {
        let mut cmd = Command::new("/bin/sh");
        assert!(bounded(cmd.args(["-c", script]), Duration::from_millis(150)).is_none());
    }
    assert_eq!(
        validated(b"empty 1111?????????\n").unwrap(),
        "empty 1111?????????"
    );
}
