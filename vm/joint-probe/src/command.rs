// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Bounded subprocess execution with concurrent stdout/stderr capture and process-group deadlines.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_STDERR_BYTES: usize = 4096;
pub const MAX_DRAIN_BYTES: usize = 2 * 1024 * 1024;
const POLL_DELAY: Duration = Duration::from_millis(10);
const REAP_GRACE: Duration = Duration::from_millis(200);

#[derive(Debug, PartialEq, Eq)]
pub struct ChildOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub output_limit: bool,
}

pub fn run_child(
    program: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    capture_stderr: bool,
    timeout: Duration,
) -> ChildOutput {
    run_child_with_caps(
        program,
        args,
        extra_env,
        capture_stderr,
        MAX_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        MAX_DRAIN_BYTES,
        timeout,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_child_with_caps(
    program: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    capture_stderr: bool,
    stdout_cap: usize,
    stderr_cap: usize,
    drain_cap: usize,
    timeout: Duration,
) -> ChildOutput {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .process_group(0);
    for &(key, val) in extra_env {
        cmd.env(key, val);
    }

    let Ok(mut child) = cmd.spawn() else {
        return ChildOutput {
            code: 127,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_limit: false,
        };
    };

    let deadline = Instant::now() + timeout;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref pipe) = stdout_pipe
        && !set_nonblocking(pipe.as_raw_fd())
    {
        drop(stdout_pipe);
        drop(stderr_pipe);
        terminate_and_reap(&mut child);
        return ChildOutput {
            code: 127,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_limit: false,
        };
    }
    if let Some(ref pipe) = stderr_pipe
        && !set_nonblocking(pipe.as_raw_fd())
    {
        drop(stdout_pipe);
        drop(stderr_pipe);
        terminate_and_reap(&mut child);
        return ChildOutput {
            code: 127,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            output_limit: false,
        };
    }

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut total_read = 0usize;
    let mut timed_out = false;
    let mut output_limit = false;

    while stdout_pipe.is_some() || stderr_pipe.is_some() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            timed_out = true;
            break;
        };
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;

        let mut pfds = [
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        ];
        let mut nfds: libc::nfds_t = 0;
        let mut stdout_idx = None;
        let mut stderr_idx = None;
        if let Some(ref pipe) = stdout_pipe {
            stdout_idx = Some(nfds as usize);
            pfds[nfds as usize] = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref pipe) = stderr_pipe {
            stderr_idx = Some(nfds as usize);
            pfds[nfds as usize] = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        // SAFETY: pfds contains `nfds` valid pollfd entries referencing open pipe descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if rc == 0 {
            timed_out = true;
            break;
        }

        if let Some(idx) = stdout_idx
            && pfds[idx].revents != 0
            && let Some(ref pipe) = stdout_pipe
        {
            match drain_pipe(
                pipe.as_raw_fd(),
                &mut stdout_buf,
                stdout_cap,
                &mut total_read,
                drain_cap,
            ) {
                DrainState::More => {}
                DrainState::Eof => stdout_pipe = None,
                DrainState::Overflow => {
                    output_limit = true;
                    break;
                }
            }
        }
        if let Some(idx) = stderr_idx
            && pfds[idx].revents != 0
            && let Some(ref pipe) = stderr_pipe
        {
            match drain_pipe(
                pipe.as_raw_fd(),
                &mut stderr_buf,
                stderr_cap,
                &mut total_read,
                drain_cap,
            ) {
                DrainState::More => {}
                DrainState::Eof => stderr_pipe = None,
                DrainState::Overflow => {
                    output_limit = true;
                    break;
                }
            }
        }
    }

    drop(stdout_pipe);
    drop(stderr_pipe);

    if timed_out || output_limit {
        terminate_and_reap(&mut child);
        return ChildOutput {
            code: 127,
            stdout: stdout_buf,
            stderr: stderr_buf,
            timed_out,
            output_limit,
        };
    }

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status
                    .code()
                    .or_else(|| status.signal().map(|sig| 128 + sig))
                    .unwrap_or(127);
                return ChildOutput {
                    code,
                    stdout: stdout_buf,
                    stderr: stderr_buf,
                    timed_out: false,
                    output_limit: false,
                };
            }
            Ok(None) => {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    terminate_and_reap(&mut child);
                    return ChildOutput {
                        code: 127,
                        stdout: stdout_buf,
                        stderr: stderr_buf,
                        timed_out: true,
                        output_limit: false,
                    };
                };
                thread::sleep(POLL_DELAY.min(remaining));
            }
            Err(_) => {
                terminate_and_reap(&mut child);
                return ChildOutput {
                    code: 127,
                    stdout: stdout_buf,
                    stderr: stderr_buf,
                    timed_out: false,
                    output_limit: false,
                };
            }
        }
    }
}

enum DrainState {
    More,
    Eof,
    Overflow,
}

fn drain_pipe(
    fd: libc::c_int,
    buf: &mut Vec<u8>,
    cap: usize,
    total_read: &mut usize,
    drain_cap: usize,
) -> DrainState {
    let mut chunk = [0u8; 4096];
    loop {
        // SAFETY: chunk is writable and fd is an open non-blocking pipe descriptor.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n > 0 {
            let count = n as usize;
            *total_read = total_read.saturating_add(count);
            if buf.len() < cap {
                let room = cap - buf.len();
                buf.extend_from_slice(&chunk[..count.min(room)]);
            }
            if *total_read > drain_cap {
                return DrainState::Overflow;
            }
            continue;
        }
        if n == 0 {
            return DrainState::Eof;
        }
        let err = io::Error::last_os_error().raw_os_error();
        if err == Some(libc::EINTR) {
            continue;
        }
        if err == Some(libc::EAGAIN) || err == Some(libc::EWOULDBLOCK) {
            return DrainState::More;
        }
        return DrainState::Eof;
    }
}

fn set_nonblocking(fd: libc::c_int) -> bool {
    // SAFETY: fd is an open pipe read end owned by the child handle.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0
}

fn terminate_and_reap(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id())
        && pid > 0
    {
        // SAFETY: child leads its own process group (`process_group(0)`) and has not
        // been reaped yet, so signaling `-pid` targets only this child and descendants.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let reap_deadline = Instant::now() + REAP_GRACE;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < reap_deadline {
        thread::sleep(POLL_DELAY);
    }
    let _ = child.try_wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("frico-jp-cmd-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .expect("create script");
        file.write_all(body.as_bytes()).expect("write script");
        path
    }

    #[test]
    fn captures_clean_env_and_concurrent_capped_stderr() {
        let dir = temp_dir("dual");
        let script = write_script(
            &dir,
            "dual.sh",
            concat!(
                "#!/bin/sh\n",
                "i=0; while [ $i -lt 200 ]; do printf '0123456789abcdef0123456789abcdef' >&2; i=$((i+1)); done\n",
                "printf '{\"ok\":true,\"env\":\"%s\",\"secret\":\"%s\"}\\n' \"$CUSTOM_VAR\" \"${HOST_LEAK:-}\"\n",
                "exit 1\n",
            ),
        );
        let out = run_child(
            &script,
            &[],
            &[("CUSTOM_VAR", "expected")],
            true,
            Duration::from_secs(5),
        );
        assert_eq!(out.code, 1);
        assert!(!out.timed_out);
        assert!(!out.output_limit);
        assert_eq!(out.stderr.len(), MAX_STDERR_BYTES);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "{\"ok\":true,\"env\":\"expected\",\"secret\":\"\"}\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_drain_limit_and_timeout_and_missing_program() {
        let dir = temp_dir("limits");
        let flood = write_script(
            &dir,
            "flood.sh",
            "#!/bin/sh\nwhile true; do printf '0123456789abcdef0123456789abcdef'; done\n",
        );
        let over =
            run_child_with_caps(&flood, &[], &[], false, 64, 64, 512, Duration::from_secs(5));
        assert!(over.output_limit);
        assert_eq!(over.code, 127);

        let hang = write_script(&dir, "hang.sh", "#!/bin/sh\nsleep 30\n");
        let timed = run_child(&hang, &[], &[], false, Duration::from_millis(80));
        assert!(timed.timed_out);
        assert_eq!(timed.code, 127);

        let missing = run_child(
            Path::new("/nonexistent/frico-joint-probe-missing"),
            &[],
            &[],
            false,
            Duration::from_secs(1),
        );
        assert_eq!(missing.code, 127);
        assert!(!missing.timed_out);
        let _ = fs::remove_dir_all(&dir);
    }
}
