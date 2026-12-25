// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Bounded subprocess execution with strict output caps and process-group deadlines.

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const POLL_DELAY: Duration = Duration::from_millis(10);
const REAP_GRACE: Duration = Duration::from_millis(200);

#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: i32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    Spawn,
    Read,
    Timeout,
    OutputLimit,
}

pub fn run_fixed(
    program: &str,
    args: &[&str],
    limit: usize,
    deadline: Instant,
) -> Result<Reply, CommandError> {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .args(args);
    run_command(command, limit, deadline)
}

pub fn run_command(
    mut command: Command,
    limit: usize,
    deadline: Instant,
) -> Result<Reply, CommandError> {
    if Instant::now() >= deadline {
        return Err(CommandError::Timeout);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| CommandError::Spawn)?;
    let result = collect(&mut child, limit, deadline);
    if result.is_err() {
        terminate_and_reap(&mut child);
    }
    result
}

fn terminate_and_reap(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id())
        && pid > 0
    {
        // SAFETY: `child` leads its own process group (`process_group(0)`) and has not
        // been reaped yet, so signaling `-pid` targets only this child and descendants.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let reap_deadline = Instant::now() + REAP_GRACE;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < reap_deadline {
        thread::sleep(POLL_DELAY);
    }
    let _ = child.try_wait();
}

fn collect(child: &mut Child, limit: usize, deadline: Instant) -> Result<Reply, CommandError> {
    let mut pipe = child.stdout.take().ok_or(CommandError::Read)?;
    let fd = pipe.as_raw_fd();
    // SAFETY: `fd` is an open pipe read end owned by `pipe`. Setting O_NONBLOCK only
    // affects reads on this file description.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(CommandError::Read);
    }

    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut eof = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(CommandError::Timeout);
        }
        if !eof {
            match pipe.read(&mut chunk) {
                Ok(0) => eof = true,
                Ok(size) if output.len().saturating_add(size) <= limit => {
                    output.extend_from_slice(&chunk[..size]);
                    continue;
                }
                Ok(_) => return Err(CommandError::OutputLimit),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(CommandError::Read),
            }
        }
        if eof && let Some(status) = child.try_wait().map_err(|_| CommandError::Read)? {
            return Ok(Reply {
                code: status.code().unwrap_or(125),
                bytes: output,
            });
        }
        thread::sleep(POLL_DELAY.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("frico-sf-cmd-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_script(dir: &PathBuf, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .expect("create script");
        io::Write::write_all(&mut file, body.as_bytes()).expect("write script");
        path
    }

    #[test]
    fn captures_bounded_output_and_exit_code() {
        let dir = temp_dir("ok");
        let script = write_script(&dir, "ok.sh", "#!/bin/sh\nprintf 'hello\\n'\nexit 7\n");
        let reply = run_command(
            Command::new(&script),
            64,
            Instant::now() + Duration::from_secs(3),
        )
        .expect("run ok script");
        assert_eq!(reply.code, 7);
        assert_eq!(reply.bytes, b"hello\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_output_exceeding_limit() {
        let dir = temp_dir("limit");
        let script = write_script(
            &dir,
            "big.sh",
            "#!/bin/sh\nprintf '0123456789abcdef0123456789abcdef'\n",
        );
        let err = run_command(
            Command::new(&script),
            16,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap_err();
        assert_eq!(err, CommandError::OutputLimit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kills_timed_out_child_process_group() {
        let dir = temp_dir("timeout");
        let script = write_script(&dir, "hang.sh", "#!/bin/sh\nsleep 30\n");
        let err = run_command(
            Command::new(&script),
            64,
            Instant::now() + Duration::from_millis(80),
        )
        .unwrap_err();
        assert_eq!(err, CommandError::Timeout);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_spawn_failure_for_missing_program() {
        let err = run_fixed(
            "/nonexistent/frico-smoke-missing-bin",
            &[],
            64,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err, CommandError::Spawn);
    }
}
