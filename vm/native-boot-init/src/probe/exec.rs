// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Bounded subject execution and receipt sanitization for the native guest probe.

use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const POLL_DELAY: Duration = Duration::from_millis(10);
pub const MAX_STDERR_KEEP: usize = 4096;
pub const MAX_STDERR_DRAIN: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    InvalidSubject,
    Spawn,
    Read,
    Timeout,
    StdoutLimit,
    StderrLimit,
}

impl ExecError {
    pub fn rc(self) -> i32 {
        match self {
            Self::InvalidSubject | Self::Spawn => 127,
            Self::Timeout => 124,
            Self::Read | Self::StdoutLimit | Self::StderrLimit => 1,
        }
    }
}

#[derive(Debug)]
pub struct Capture {
    #[cfg(feature = "wifi-authorization")]
    pub pid: u32,
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub fn verify_real_dir_chain(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Normal(part) => current.push(part),
            _ => return false,
        }
        let Ok(meta) = fs::symlink_metadata(&current) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
    }
    true
}

pub fn verify_regular_file(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if !verify_real_dir_chain(parent) {
        return false;
    }
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

pub fn verify_regular_executable(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if !verify_real_dir_chain(parent) {
        return false;
    }
    fs::symlink_metadata(path).is_ok_and(|meta| {
        !meta.file_type().is_symlink() && meta.is_file() && meta.permissions().mode() & 0o111 != 0
    })
}

fn set_nonblocking(fd: i32) -> Result<(), ExecError> {
    // SAFETY: fd is a live pipe owned by this process; O_NONBLOCK affects only this descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(ExecError::Read);
    }
    Ok(())
}

pub fn run_subject(
    binary: &Path,
    args: &[&str],
    env_pairs: &[(&str, &str)],
    timeout: Duration,
    max_stdout: usize,
) -> Result<Capture, ExecError> {
    if !verify_regular_executable(binary) {
        return Err(ExecError::InvalidSubject);
    }
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(binary);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for &(key, value) in env_pairs {
        command.env(key, value);
    }
    run_command(command, deadline, max_stdout)
}

pub(crate) fn run_command(
    mut command: Command,
    deadline: Instant,
    max_stdout: usize,
) -> Result<Capture, ExecError> {
    let mut child = command.spawn().map_err(|_| ExecError::Spawn)?;
    let result = collect_pipes(&mut child, deadline, max_stdout);
    if result.is_err() {
        // SAFETY: child leads its process group and has not been reaped yet.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let reap_deadline = Instant::now() + Duration::from_millis(100);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < reap_deadline {
            thread::sleep(POLL_DELAY);
        }
    }
    result
}

fn collect_pipes(
    child: &mut Child,
    deadline: Instant,
    max_stdout: usize,
) -> Result<Capture, ExecError> {
    let mut out_pipe = child.stdout.take().ok_or(ExecError::Read)?;
    let mut err_pipe = child.stderr.take().ok_or(ExecError::Read)?;
    set_nonblocking(out_pipe.as_raw_fd())?;
    set_nonblocking(err_pipe.as_raw_fd())?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stderr_total = 0usize;
    let mut buf = [0u8; 4096];
    let mut out_eof = false;
    let mut err_eof = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ExecError::Timeout);
        }
        let mut progressed = false;
        if !out_eof {
            match out_pipe.read(&mut buf) {
                Ok(0) => {
                    out_eof = true;
                    progressed = true;
                }
                Ok(n) if stdout.len() + n <= max_stdout => {
                    stdout.extend_from_slice(&buf[..n]);
                    progressed = true;
                }
                Ok(_) => return Err(ExecError::StdoutLimit),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => progressed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(ExecError::Read),
            }
        }
        if !err_eof {
            match err_pipe.read(&mut buf) {
                Ok(0) => {
                    err_eof = true;
                    progressed = true;
                }
                Ok(n) if stderr_total + n <= MAX_STDERR_DRAIN => {
                    stderr_total += n;
                    let room = MAX_STDERR_KEEP.saturating_sub(stderr.len());
                    if room > 0 {
                        stderr.extend_from_slice(&buf[..n.min(room)]);
                    }
                    progressed = true;
                }
                Ok(_) => return Err(ExecError::StderrLimit),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => progressed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(ExecError::Read),
            }
        }
        if out_eof
            && err_eof
            && let Some(status) = child.try_wait().map_err(|_| ExecError::Read)?
        {
            return Ok(Capture {
                #[cfg(feature = "wifi-authorization")]
                pid: child.id(),
                code: status.code().unwrap_or(125),
                stdout,
                stderr,
            });
        }
        if !progressed {
            thread::sleep(POLL_DELAY.min(remaining));
        }
    }
}

pub fn sanitize_single_line(raw: &str, max_len: usize) -> String {
    let first = raw.split('\n').next().unwrap_or("").trim_end_matches('\r');
    let mut cleaned: String = first
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(max_len)
        .collect();
    if cleaned.contains("FRICO_NATIVE_") || cleaned.contains("FRICO_VM_") {
        cleaned = cleaned
            .replace("FRICO_NATIVE_", "REDACTED_")
            .replace("FRICO_VM_", "REDACTED_");
    }
    cleaned.trim().to_owned()
}

pub fn sanitize_block_lines(bytes: &[u8], max_bytes: usize) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let mut lines = Vec::new();
    for raw_line in text.split('\n') {
        let cleaned: String = raw_line
            .trim_end_matches('\r')
            .chars()
            .map(|ch| {
                if ch == '\t' || !ch.is_control() {
                    ch
                } else {
                    ' '
                }
            })
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let safe = if trimmed.contains("FRICO_NATIVE_") || trimmed.contains("FRICO_VM_") {
            cleaned
                .replace("FRICO_NATIVE_", "REDACTED_")
                .replace("FRICO_VM_", "REDACTED_")
        } else {
            cleaned
        };
        lines.push(safe);
    }
    lines
}

pub fn validate_json_object(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f)
    {
        return None;
    }
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    // Reject embedded marker lines that could prematurely end an unprefixed JSON block.
    if trimmed.lines().any(|line| {
        let s = line.trim();
        s.starts_with("FRICO_NATIVE_") || s.starts_with("FRICO_VM_")
    }) {
        return None;
    }
    Some(trimmed)
}

pub fn parse_sha256_stdout(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.lines().next()?.trim_end_matches('\r');
    let digest = line.split_ascii_whitespace().next()?;
    if digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(digest.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "frico-probe-exec-{label}-{}-{n}",
                std::process::id()
            ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn refuses_symlink_subject_timeout_and_stdout_cap() {
        let dir = temp_dir("bounds");
        let real = dir.join("ok");
        fs::write(&real, "#!/usr/bin/sh\nprintf 'hello\\n'\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.join("link");
        symlink(&real, &link).unwrap();

        assert_eq!(
            run_subject(&link, &[], &[], Duration::from_secs(2), 1024).unwrap_err(),
            ExecError::InvalidSubject
        );
        let ok = run_subject(&real, &[], &[], Duration::from_secs(2), 1024).unwrap();
        assert_eq!((ok.code, ok.stdout.as_slice()), (0, b"hello\n".as_slice()));

        assert_eq!(
            run_subject(&real, &[], &[], Duration::from_secs(2), 3).unwrap_err(),
            ExecError::StdoutLimit
        );

        let slow = dir.join("slow");
        fs::write(&slow, "#!/usr/bin/sh\n/usr/bin/sleep 10\n").unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run_subject(&slow, &[], &[], Duration::from_millis(60), 1024).unwrap_err(),
            ExecError::Timeout
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_sha256_and_sanitizes_marker_spoofs() {
        let hex = "a".repeat(64);
        assert_eq!(
            parse_sha256_stdout(format!("{hex}  /usr/bin/true\n").as_bytes()),
            Some(hex)
        );
        assert_eq!(parse_sha256_stdout(b"not-a-digest  /usr/bin/true\n"), None);
        assert_eq!(
            sanitize_block_lines(b"FRICO_NATIVE_LD_END /x\nnormal line\n", 1024),
            vec!["REDACTED_LD_END /x", "normal line"]
        );
        assert!(validate_json_object(b"{\"ok\":true}\n").is_some());
        assert!(validate_json_object(b"{\"ok\":true}\nFRICO_VM_XR_MONADO_JSON_END\n{}").is_none());
        assert!(validate_json_object(b"{\"ok\":\x1b[31m}").is_none());
    }
}
