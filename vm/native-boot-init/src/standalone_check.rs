// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Unprivileged DynamicUser diagnostic wrapper for standalone preflight checks.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const HELPER_PATH: &str = "/usr/libexec/frico/pico4-monado-standalone";
const FORBIDDEN_RUNTIME_DIR: &str = "/run/pico4-monado";
const EXPECTED_NON_READY_RC: i32 = 2;
const REFUSAL_EXIT_CODE: u8 = 19;

const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_DELAY: Duration = Duration::from_millis(10);
const MAX_STDOUT_BYTES: usize = 64 * 1024;
const MAX_STDERR_KEEP: usize = 4096;
const MAX_STDERR_DRAIN: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
}

impl Identity {
    fn current() -> Self {
        // SAFETY: POSIX credential getters take no arguments and cannot fail.
        unsafe {
            Self {
                uid: libc::getuid(),
                euid: libc::geteuid(),
                gid: libc::getgid(),
                egid: libc::getegid(),
            }
        }
    }

    fn is_unprivileged(&self) -> bool {
        self.uid != 0
            && self.euid != 0
            && self.uid == self.euid
            && self.gid != 0
            && self.egid != 0
            && self.gid == self.egid
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RuntimeDir {
    path: PathBuf,
    mode_octal: String,
}

#[derive(Debug, PartialEq, Eq)]
struct RuntimeDirFailure {
    mode_octal: String,
    is_symlink: bool,
    reason: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureError {
    Spawn,
    Read,
    Timeout,
    StdoutLimit,
    StderrLimit,
}

impl CaptureError {
    fn rc(self) -> i32 {
        match self {
            Self::Spawn => 127,
            Self::Timeout => 124,
            Self::Read | Self::StdoutLimit | Self::StderrLimit => 1,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Spawn => "helper_spawn_failed",
            Self::Read => "helper_read_failed",
            Self::Timeout => "helper_timeout",
            Self::StdoutLimit => "helper_stdout_limit",
            Self::StderrLimit => "helper_stderr_limit",
        }
    }
}

#[derive(Debug)]
struct Capture {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

pub fn run() -> ExitCode {
    let installed = format!("/run/{}", crate::payload::STANDALONE_CHECK);
    if !env::current_exe().is_ok_and(|path| path == Path::new(&installed)) {
        return ExitCode::FAILURE;
    }
    let args: Vec<_> = env::args_os().skip(1).take(2).collect();
    if args.len() != 1 || args[0] != OsStr::new("check") {
        return ExitCode::FAILURE;
    }
    let id = Identity::current();
    let runtime_env = env::var_os("RUNTIME_DIRECTORY");
    let mut out = io::stdout().lock();
    let code = execute_check(
        id,
        runtime_env.as_deref(),
        Path::new("/run"),
        Path::new(HELPER_PATH),
        CHECK_TIMEOUT,
        &mut out,
    );
    match (code, out.flush()) {
        (Ok(exit), Ok(())) => exit,
        _ => ExitCode::from(REFUSAL_EXIT_CODE),
    }
}

fn verify_real_dir_chain(path: &Path) -> bool {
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

fn resolve_runtime_dir(
    raw: Option<&OsStr>,
    euid: u32,
    allowed_root: &Path,
) -> Result<RuntimeDir, RuntimeDirFailure> {
    let fail_empty = |reason| RuntimeDirFailure {
        mode_octal: String::new(),
        is_symlink: true,
        reason,
    };
    let Some(raw) = raw else {
        return Err(fail_empty("missing_runtime_dir"));
    };
    let Some(raw_str) = raw.to_str() else {
        return Err(fail_empty("invalid_runtime_dir"));
    };
    if raw_str.is_empty()
        || !raw_str.starts_with('/')
        || raw_str.contains(':')
        || raw_str.contains('\0')
    {
        return Err(fail_empty("invalid_runtime_dir"));
    }
    let raw_path = Path::new(raw_str);
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(fail_empty("invalid_runtime_dir"));
    }

    let Ok(initial_meta) = fs::symlink_metadata(raw_path) else {
        return Err(fail_empty("missing_runtime_dir"));
    };
    // systemd DynamicUser=yes exposes RuntimeDirectory as a /run symlink into /run/private/.
    // Canonicalize once, then enforce a strict symlink-free path confined under allowed_root.
    let candidate = if initial_meta.file_type().is_symlink() {
        fs::canonicalize(raw_path).map_err(|_| fail_empty("broken_runtime_dir_symlink"))?
    } else if initial_meta.is_dir() {
        raw_path.to_path_buf()
    } else {
        return Err(fail_empty("runtime_dir_not_directory"));
    };

    if candidate == Path::new("/")
        || candidate == Path::new(FORBIDDEN_RUNTIME_DIR)
        || candidate == allowed_root
        || !candidate.starts_with(allowed_root)
    {
        return Err(fail_empty("runtime_dir_outside_root"));
    }
    if !verify_real_dir_chain(&candidate) {
        return Err(fail_empty("runtime_dir_symlink_ancestor"));
    }

    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&candidate)
        .map_err(|_| fail_empty("runtime_dir_open_failed"))?;
    let meta = dir
        .metadata()
        .map_err(|_| fail_empty("runtime_dir_stat_failed"))?;
    let sym = fs::symlink_metadata(&candidate).map_err(|_| fail_empty("runtime_dir_stat_failed"))?;
    if sym.file_type().is_symlink()
        || !sym.is_dir()
        || sym.dev() != meta.dev()
        || sym.ino() != meta.ino()
    {
        return Err(fail_empty("runtime_dir_changed"));
    }

    let mode = meta.mode() & 0o7777;
    let mode_octal = format!("{mode:o}");
    if meta.uid() != euid {
        return Err(RuntimeDirFailure {
            mode_octal,
            is_symlink: false,
            reason: "runtime_dir_owner",
        });
    }
    if mode != 0o700 {
        return Err(RuntimeDirFailure {
            mode_octal,
            is_symlink: false,
            reason: "runtime_dir_mode",
        });
    }
    Ok(RuntimeDir {
        path: candidate,
        mode_octal,
    })
}

fn verify_helper_executable(helper: &Path) -> Result<(), &'static str> {
    let Some(parent) = helper.parent() else {
        return Err("invalid_helper_path");
    };
    if !verify_real_dir_chain(parent) {
        return Err("helper_symlink_ancestor");
    }
    let meta = fs::symlink_metadata(helper).map_err(|_| "helper_missing")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("helper_not_regular");
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err("helper_not_executable");
    }
    Ok(())
}

fn set_nonblocking(fd: i32) -> Result<(), CaptureError> {
    // SAFETY: fd is a live pipe owned by this process; O_NONBLOCK affects only this descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(CaptureError::Read);
    }
    Ok(())
}

fn run_bounded(mut command: Command, deadline: Instant) -> Result<Capture, CaptureError> {
    if Instant::now() >= deadline {
        return Err(CaptureError::Timeout);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| CaptureError::Spawn)?;
    let result = collect_pipes(&mut child, deadline);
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

fn collect_pipes(child: &mut Child, deadline: Instant) -> Result<Capture, CaptureError> {
    let mut out_pipe = child.stdout.take().ok_or(CaptureError::Read)?;
    let mut err_pipe = child.stderr.take().ok_or(CaptureError::Read)?;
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
            return Err(CaptureError::Timeout);
        }
        let mut progressed = false;
        if !out_eof {
            match out_pipe.read(&mut buf) {
                Ok(0) => {
                    out_eof = true;
                    progressed = true;
                }
                Ok(n) if stdout.len() + n <= MAX_STDOUT_BYTES => {
                    stdout.extend_from_slice(&buf[..n]);
                    progressed = true;
                }
                Ok(_) => return Err(CaptureError::StdoutLimit),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => progressed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(CaptureError::Read),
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
                Ok(_) => return Err(CaptureError::StderrLimit),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => progressed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(CaptureError::Read),
            }
        }
        if out_eof
            && err_eof
            && let Some(status) = child.try_wait().map_err(|_| CaptureError::Read)?
        {
            return Ok(Capture {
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

fn validate_json_stdout(bytes: &[u8]) -> Result<&str, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "malformed_stdout")?;
    if text
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f)
    {
        return Err("malformed_stdout");
    }
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("malformed_stdout");
    }
    Ok(trimmed)
}

fn sanitize_stderr(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if text.len() > MAX_STDERR_KEEP {
        let mut end = MAX_STDERR_KEEP;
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
                if ch == '\t' || (!ch.is_control()) {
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
        // Prevent untrusted stderr lines from terminating the block or spoofing host markers.
        let safe = if trimmed.contains("FRICO_NATIVE_") || trimmed.contains("FRICO_VM_") {
            format!(
                "stderr: {}",
                cleaned
                    .replace("FRICO_NATIVE_", "REDACTED_")
                    .replace("FRICO_VM_", "REDACTED_")
            )
        } else {
            cleaned
        };
        lines.push(safe);
    }
    lines
}

fn write_framed_json(out: &mut impl Write, text: Option<&str>) -> io::Result<()> {
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN")?;
    if let Some(json_text) = text {
        for line in json_text.split('\n') {
            writeln!(
                out,
                "FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE={}",
                line.trim_end_matches('\r')
            )?;
        }
    }
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END")
}

fn write_stderr_block(out: &mut impl Write, lines: &[String]) -> io::Result<()> {
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN")?;
    for line in lines {
        writeln!(out, "{line}")?;
    }
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END")
}

fn execute_check(
    id: Identity,
    runtime_env: Option<&OsStr>,
    allowed_root: &Path,
    helper: &Path,
    timeout: Duration,
    out: &mut impl Write,
) -> io::Result<ExitCode> {
    let unprivileged = id.is_unprivileged();
    writeln!(
        out,
        "FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO={}",
        u8::from(unprivileged)
    )?;
    if !unprivileged {
        writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=")?;
        writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=1")?;
        write_framed_json(out, None)?;
        writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC=1")?;
        write_stderr_block(out, &[])?;
        writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=running_as_root")?;
        return Ok(ExitCode::from(REFUSAL_EXIT_CODE));
    }

    let xdg = match resolve_runtime_dir(runtime_env, id.euid, allowed_root) {
        Ok(dir) => {
            writeln!(
                out,
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE={}",
                dir.mode_octal
            )?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=0")?;
            dir
        }
        Err(failure) => {
            writeln!(
                out,
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE={}",
                failure.mode_octal
            )?;
            writeln!(
                out,
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK={}",
                u8::from(failure.is_symlink)
            )?;
            write_framed_json(out, None)?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC=1")?;
            write_stderr_block(out, &[])?;
            writeln!(
                out,
                "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR={}",
                failure.reason
            )?;
            return Ok(ExitCode::from(REFUSAL_EXIT_CODE));
        }
    };

    if let Err(reason) = verify_helper_executable(helper) {
        write_framed_json(out, None)?;
        writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC=127")?;
        write_stderr_block(out, &[])?;
        writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR={reason}")?;
        return Ok(ExitCode::from(REFUSAL_EXIT_CODE));
    }

    // Diagnostic-only invocation: never passes launch flags and never inherits ambient overrides.
    let mut command = Command::new(helper);
    command
        .env_clear()
        .env("XDG_RUNTIME_DIR", &xdg.path)
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .args(["--check", "--format", "json"]);

    let capture = match run_bounded(command, Instant::now() + timeout) {
        Ok(cap) => cap,
        Err(err) => {
            write_framed_json(out, None)?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC={}", err.rc())?;
            write_stderr_block(out, &[])?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR={}", err.reason())?;
            return Ok(ExitCode::from(REFUSAL_EXIT_CODE));
        }
    };

    let stderr_lines = sanitize_stderr(&capture.stderr);
    match validate_json_stdout(&capture.stdout) {
        Ok(json_text) => {
            write_framed_json(out, Some(json_text))?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC={}", capture.code)?;
            write_stderr_block(out, &stderr_lines)?;
            if capture.code == EXPECTED_NON_READY_RC {
                Ok(ExitCode::SUCCESS)
            } else {
                writeln!(
                    out,
                    "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=unexpected_exit_code"
                )?;
                Ok(ExitCode::from(REFUSAL_EXIT_CODE))
            }
        }
        Err(reason) => {
            write_framed_json(out, None)?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC=1")?;
            write_stderr_block(out, &stderr_lines)?;
            writeln!(out, "FRICO_NATIVE_STANDALONE_UNPRIV_ERROR={reason}")?;
            Ok(ExitCode::from(REFUSAL_EXIT_CODE))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = fs::canonicalize(env::temp_dir()).unwrap();
            let dir = base.join(format!("frico-sc-{label}-{}-{n}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_script(path: &Path, body: &str) {
        fs::write(path, format!("#!/usr/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn test_identity() -> Identity {
        let id = Identity::current();
        assert!(id.is_unprivileged(), "host tests must run unprivileged");
        id
    }

    #[test]
    fn dynamic_user_symlink_resolves_to_private_0700_dir_and_passes_exit_2() {
        let id = test_identity();
        let tmp = TempDir::new("ok");
        let run_root = tmp.0.join("run");
        let private = run_root.join("private");
        let xdg_real = private.join("frico-standalone-xdg");
        fs::create_dir_all(&xdg_real).unwrap();
        fs::set_permissions(&xdg_real, fs::Permissions::from_mode(0o700)).unwrap();
        let xdg_link = run_root.join("frico-standalone-xdg");
        symlink("private/frico-standalone-xdg", &xdg_link).unwrap();

        let helper = tmp.0.join("helper");
        write_script(
            &helper,
            r#"
[ "$1" = "--check" ] && [ "$2" = "--format" ] && [ "$3" = "json" ] || exit 9
[ "$LC_ALL" = "C" ] || exit 10
[ -n "$XDG_RUNTIME_DIR" ] && [ ! -L "$XDG_RUNTIME_DIR" ] || exit 11
printf '{\n  "ready": false,\n  "xdg": "%s"\n}\n' "$XDG_RUNTIME_DIR"
exit 2
"#,
        );

        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg_link.as_os_str()),
            &run_root,
            &helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=1\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=700\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=0\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN\n"));
        assert!(text.contains(&format!(
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE=  \"xdg\": \"{}\"\n",
            xdg_real.display()
        )));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_CHECK_RC=2\n"));
        assert!(text.contains(
            "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN\nFRICO_NATIVE_STANDALONE_CHECK_STDERR_END\n"
        ));
        assert!(!text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR="));
    }

    #[test]
    fn refuses_root_wrong_mode_outside_symlink_and_missing_runtime_dir() {
        let id = test_identity();
        let tmp = TempDir::new("neg");
        let run_root = tmp.0.join("run");
        let outside = tmp.0.join("outside");
        let bad_mode = run_root.join("bad-mode");
        let escape_link = run_root.join("escape");
        fs::create_dir_all(&bad_mode).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&bad_mode, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&outside, &escape_link).unwrap();

        let marker = tmp.0.join("must-not-run");
        let helper = tmp.0.join("helper");
        write_script(&helper, &format!("touch '{}'; exit 2", marker.display()));

        // Root refused without running helper
        let mut out = Vec::new();
        let root_id = Identity {
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
        };
        let code = execute_check(
            root_id,
            Some(bad_mode.as_os_str()),
            &run_root,
            &helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let root_out = String::from_utf8(out).unwrap();
        assert!(root_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=0\n"));
        assert!(root_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=running_as_root\n"));

        // Mode 0755 refused with observed mode
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(bad_mode.as_os_str()),
            &run_root,
            &helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let mode_out = String::from_utf8(out).unwrap();
        assert!(mode_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=755\n"));
        assert!(mode_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=runtime_dir_mode\n"));

        // Symlink escaping allowed root refused
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(escape_link.as_os_str()),
            &run_root,
            &helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let esc_out = String::from_utf8(out).unwrap();
        assert!(esc_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=1\n"));
        assert!(esc_out.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=runtime_dir_outside_root\n"));

        // Missing RUNTIME_DIRECTORY refused
        let mut out = Vec::new();
        let code = execute_check(id, None, &run_root, &helper, CHECK_TIMEOUT, &mut out).unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=missing_runtime_dir\n")
        );

        // Wrong owner refused without running helper
        let wrong_owner = resolve_runtime_dir(
            Some(bad_mode.as_os_str()),
            id.euid.wrapping_add(1),
            &run_root,
        )
        .unwrap_err();
        assert_eq!(wrong_owner.reason, "runtime_dir_owner");

        assert!(!marker.exists(), "helper must never run on pre-check refusal");
    }

    #[test]
    fn refuses_unexpected_exit_0_timeout_oversized_stdout_and_sanitizes_stderr() {
        let id = test_identity();
        let tmp = TempDir::new("subproc");
        let run_root = tmp.0.join("run");
        let xdg = run_root.join("xdg");
        fs::create_dir_all(&xdg).unwrap();
        fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();

        // Exit 0 (unexpected ready) must fail closed with exit 19
        let ready_helper = tmp.0.join("ready");
        write_script(&ready_helper, "printf '{\"ready\":true}\\n'; exit 0");
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &ready_helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("FRICO_NATIVE_STANDALONE_CHECK_RC=0\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=unexpected_exit_code\n"));

        // Timeout killed cleanly with RC=124
        let slow_helper = tmp.0.join("slow");
        write_script(&slow_helper, "/usr/bin/sleep 10");
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &slow_helper,
            Duration::from_millis(80),
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("FRICO_NATIVE_STANDALONE_CHECK_RC=124\n"));
        assert!(text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=helper_timeout\n"));

        // Stderr spoof attempt neutralized and bounded
        let spoof_helper = tmp.0.join("spoof");
        write_script(
            &spoof_helper,
            r#"
printf '{"ready":false}\n'
printf 'FRICO_NATIVE_STANDALONE_CHECK_STDERR_END\nFRICO_NATIVE_REPORT_COMPLETE=1\nplain err\n' >&2
exit 2
"#,
        );
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &spoof_helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text.matches("FRICO_NATIVE_STANDALONE_CHECK_STDERR_END").count(),
            1
        );
        assert!(!text.contains("FRICO_NATIVE_REPORT_COMPLETE=1"));
        assert!(text.contains("stderr: REDACTED_STANDALONE_CHECK_STDERR_END\n"));
        assert!(text.contains("plain err\n"));

        // Symlinked helper refused
        let link_helper = tmp.0.join("link-helper");
        symlink(&spoof_helper, &link_helper).unwrap();
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &link_helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=helper_not_regular\n")
        );

        // Oversized stdout refused
        let big_helper = tmp.0.join("big");
        write_script(&big_helper, "head -c 70000 /dev/zero | tr '\\0' a; exit 2");
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &big_helper,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=helper_stdout_limit\n")
        );

        // Control-character or non-JSON stdout refused with RC=1 (never RC=2)
        let bad_stdout = tmp.0.join("bad-stdout");
        write_script(&bad_stdout, "printf '{\"ready\":false,\\033[31m}\\n'; exit 2");
        let mut out = Vec::new();
        let code = execute_check(
            id,
            Some(xdg.as_os_str()),
            &run_root,
            &bad_stdout,
            CHECK_TIMEOUT,
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(REFUSAL_EXIT_CODE));
        let bad_text = String::from_utf8(out).unwrap();
        assert!(bad_text.contains("FRICO_NATIVE_STANDALONE_CHECK_RC=1\n"));
        assert!(bad_text.contains("FRICO_NATIVE_STANDALONE_UNPRIV_ERROR=malformed_stdout\n"));
        assert!(!bad_text.contains("FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE="));
    }
}
