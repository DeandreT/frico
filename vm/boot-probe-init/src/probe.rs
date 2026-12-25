// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Core guest verification probe matching the ordinary frico_vm serial contract.

use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

use crate::options::BootProbeOptions;

const MAX_TEXT_FILE_BYTES: usize = 256 * 1024;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHILD_STDOUT_BYTES: usize = 256 * 1024;
const MAX_CHILD_DRAIN_BYTES: usize = 2 * 1024 * 1024;
const MAX_HANDSHAKE_LINE_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub struct UnameInfo {
    pub sysname: String,
    pub machine: String,
    pub release: String,
}

impl UnameInfo {
    pub fn from_kernel() -> Self {
        let mut uts = MaybeUninit::<libc::utsname>::uninit();
        // SAFETY: uts is writable and initialized by uname on return 0.
        if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
            return Self {
                sysname: String::new(),
                machine: String::new(),
                release: String::new(),
            };
        }
        // SAFETY: uname succeeded.
        let uts = unsafe { uts.assume_init() };
        Self {
            sysname: c_char_buf_to_string(&uts.sysname),
            machine: c_char_buf_to_string(&uts.machine),
            release: c_char_buf_to_string(&uts.release),
        }
    }
}

fn c_char_buf_to_string(buf: &[libc::c_char]) -> String {
    // SAFETY: kernel uname buffers are always NUL-terminated.
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    sanitize_single_line(&cstr.to_string_lossy())
}

pub struct ProbeContext {
    pub root: PathBuf,
    pub is_live_guest: bool,
    pub root_fs_is_initramfs: Option<bool>,
    pub probe_mode_env: Option<String>,
    pub uname: UnameInfo,
    pub handshake_timeout: Duration,
    pub child_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub passed: bool,
    pub options_error: Option<&'static str>,
}

struct ChildOutput {
    code: i32,
    stdout: Vec<u8>,
}

#[derive(Default)]
struct MountRootInfo {
    fstype: String,
    source: String,
    majmin: String,
    opts: String,
    block_dev: String,
}

enum HandshakeRead {
    Line(Vec<u8>),
    TimeoutOrEof,
    Oversized,
}

enum ProbeMode {
    Normal,
    ForceFail,
    Invalid(String),
}

pub fn run(ctx: &ProbeContext, stdin_fd: RawFd, out: &mut impl Write) -> ProbeOutcome {
    let options = match BootProbeOptions::read_from(&ctx.root) {
        Ok(opts) => opts,
        Err(reason) => {
            emit_kv(out, "FRICO_VM_OPTIONS_ERROR", reason);
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            emit_kv(out, "FRICO_VM_SHUTDOWN_REQUEST", "1");
            return ProbeOutcome {
                passed: false,
                options_error: Some(reason),
            };
        }
    };

    // Refuse accidental cross-mode execution of initramfs options on a non-initramfs root.
    if !options.expect_ext4_root && ctx.root_fs_is_initramfs == Some(false) {
        emit_kv(out, "FRICO_VM_OPTIONS_ERROR", "unexpected_root_fs");
        emit_kv(out, "FRICO_VM_RESULT", "FAIL");
        emit_kv(out, "FRICO_VM_SHUTDOWN_REQUEST", "1");
        return ProbeOutcome {
            passed: false,
            options_error: Some("unexpected_root_fs"),
        };
    }

    emit_kv(out, "FRICO_VM_BOOT_START", "1");

    let mut ext4_ok = true;
    if options.expect_ext4_root {
        ext4_ok = run_ext4_root_checks(ctx, out);
    }

    emit_kv(out, "FRICO_VM_UNAME_S", &ctx.uname.sysname);
    emit_kv(out, "FRICO_VM_UNAME_M", &ctx.uname.machine);
    emit_kv(out, "FRICO_VM_UNAME_R", &ctx.uname.release);

    if let Some(proc_ver) = read_bounded_text(&ctx.root.join("proc/version"), MAX_TEXT_FILE_BYTES) {
        emit_kv(out, "FRICO_VM_PROC_VERSION", &first_line(&proc_ver));
    }

    if let Some(cpuinfo) = read_bounded_text(&ctx.root.join("proc/cpuinfo"), MAX_TEXT_FILE_BYTES) {
        let mut cpu_arch = String::new();
        let mut cpu_feat = String::new();
        for raw_line in cpuinfo.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.starts_with("CPU architecture") && cpu_arch.is_empty() {
                if let Some((_, val)) = line.split_once(": ") {
                    cpu_arch = sanitize_single_line(val);
                }
            } else if line.starts_with("Features")
                && cpu_feat.is_empty()
                && let Some((_, val)) = line.split_once(": ")
            {
                cpu_feat = sanitize_single_line(val);
            }
        }
        emit_kv(out, "FRICO_VM_CPU_ARCH", &cpu_arch);
        emit_kv(out, "FRICO_VM_CPU_FEATURES", &cpu_feat);
    }

    let getconf = ctx.root.join("usr/bin/getconf");
    let bash = ctx.root.join("usr/bin/bash");
    let ldso = ctx.root.join("usr/lib/ld-linux-aarch64.so.1");
    let libc_so = ctx.root.join("usr/lib/libc.so.6");
    let busybox = ctx.root.join("usr/bin/busybox");

    emit_kv(
        out,
        "FRICO_VM_PAGESIZE",
        &run_first_line(ctx, &getconf, &["PAGESIZE"]),
    );
    emit_kv(
        out,
        "FRICO_VM_LONG_BIT",
        &run_first_line(ctx, &getconf, &["LONG_BIT"]),
    );
    emit_kv(
        out,
        "FRICO_VM_GLIBC_CONF",
        &run_first_line(ctx, &getconf, &["GNU_LIBC_VERSION"]),
    );

    let (bash_ver, machtype) = read_bash_identity(ctx, &bash);
    emit_kv(out, "FRICO_VM_BASH_VERSION", &bash_ver);
    emit_kv(out, "FRICO_VM_MACHTYPE", &machtype);

    if let Some(os_rel) = read_bounded_text(&ctx.root.join("etc/os-release"), MAX_TEXT_FILE_BYTES) {
        let mut os_id = String::new();
        for raw_line in os_rel.lines() {
            let line = raw_line.trim_end_matches('\r');
            if let Some(rest) = line.strip_prefix("ID=") {
                os_id = sanitize_single_line(rest);
            }
        }
        emit_kv(out, "FRICO_VM_OS_RELEASE_ID", &os_id);
    }

    emit_kv(
        out,
        "FRICO_VM_BASH_BANNER",
        &run_first_line(ctx, &bash, &["--version"]),
    );
    emit_kv(
        out,
        "FRICO_VM_LDSO_BANNER",
        &run_first_line(ctx, &ldso, &["--version"]),
    );
    emit_kv(
        out,
        "FRICO_VM_LIBC_BANNER",
        &run_first_line(ctx, &libc_so, &[]),
    );
    emit_kv(
        out,
        "FRICO_VM_BUSYBOX_BANNER",
        &run_first_line(ctx, &busybox, &["--help"]),
    );

    emit_kv(out, "FRICO_VM_BASH_SHA256", &sha256_file(&bash));
    emit_kv(out, "FRICO_VM_LIBC_SHA256", &sha256_file(&libc_so));
    emit_kv(out, "FRICO_VM_LDSO_SHA256", &sha256_file(&ldso));
    emit_kv(out, "FRICO_VM_BUSYBOX_SHA256", &sha256_file(&busybox));

    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_LDD_BASH_BEGIN",
        "FRICO_VM_LDD_BASH_END",
        &ldso,
        &bash,
    );

    let handshake_ok = run_handshake(ctx, stdin_fd, out);

    let rc_exit = run_child(ctx, &bash, &["-c", "exit 42"], &[]).code;
    emit_kv(out, "FRICO_VM_FAIL_EXIT_RC", &rc_exit.to_string());

    let missing_target = ctx.root.join("nonexistent-frico-probe-target");
    let rc_missing = run_child(
        ctx,
        &bash,
        &[missing_target.to_string_lossy().as_ref()],
        &[],
    )
    .code;
    emit_kv(out, "FRICO_VM_FAIL_MISSING_RC", &rc_missing.to_string());

    let mut xr_ok = true;
    if options.enable_xr {
        let profile = options.mock_profile.as_deref().unwrap_or("");
        xr_ok = run_xr_checks(ctx, &ldso, profile, out);
    }

    let mode = resolve_probe_mode(ctx);
    let passed = match mode {
        ProbeMode::ForceFail => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", "force-fail");
            emit_kv(out, "FRICO_VM_FORCED_FAILURE", "1");
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            false
        }
        ProbeMode::Invalid(label) => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", &label);
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            false
        }
        ProbeMode::Normal => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", "normal");
            let ok = handshake_ok && rc_exit == 42 && rc_missing == 127 && ext4_ok && xr_ok;
            emit_kv(out, "FRICO_VM_RESULT", if ok { "PASS" } else { "FAIL" });
            ok
        }
    };

    emit_kv(out, "FRICO_VM_SHUTDOWN_REQUEST", "1");
    ProbeOutcome {
        passed,
        options_error: None,
    }
}

fn run_ext4_root_checks(ctx: &ProbeContext, out: &mut impl Write) -> bool {
    if ctx.is_live_guest {
        mount_ignore_err(c"tmpfs", c"/tmp", c"tmpfs");
        mount_ignore_err(c"tmpfs", c"/run", c"tmpfs");
    }

    emit_kv(out, "FRICO_VM_EXT4_ROOT_MODE", "1");
    let info = read_mountinfo_root(&ctx.root);
    emit_kv(out, "FRICO_VM_ROOT_FSTYPE", &info.fstype);
    emit_kv(out, "FRICO_VM_ROOT_SOURCE", &info.source);
    emit_kv(out, "FRICO_VM_ROOT_DEV_MAJMIN", &info.majmin);
    emit_kv(out, "FRICO_VM_ROOT_BLOCK_DEV", &info.block_dev);
    emit_kv(out, "FRICO_VM_ROOT_OPTS", &info.opts);

    let probe_path = ctx.root.join(".frico_ro_probe");
    let write_succeeded = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&probe_path)
        .and_then(|mut file| file.write_all(b"ro-probe\n"))
        .is_ok();
    let root_write_rc = if write_succeeded { 0 } else { 1 };
    emit_kv(out, "FRICO_VM_ROOT_WRITE_RC", &root_write_rc.to_string());

    let assembly_present =
        open_regular_file(&ctx.root.join("usr/share/frico/assembly-info.json")).is_ok();
    emit_kv(
        out,
        "FRICO_VM_ASSEMBLY_INFO_PRESENT",
        if assembly_present { "1" } else { "0" },
    );

    emit_kv(
        out,
        "FRICO_VM_PICO4_ZRAM_SHA256",
        &sha256_file(
            &ctx.root
                .join("usr/lib/systemd/zram-generator.conf.d/50-pico4.conf"),
        ),
    );
    emit_kv(
        out,
        "FRICO_VM_PICO4_SYSCTL_SHA256",
        &sha256_file(&ctx.root.join("etc/sysctl.d/50-pico4-memory.conf")),
    );
    emit_kv(
        out,
        "FRICO_VM_PICO4_PRESET_SHA256",
        &sha256_file(
            &ctx.root
                .join("usr/lib/systemd/system-preset/50-pico4-base.preset"),
        ),
    );

    info.fstype == "ext4" && root_write_rc != 0
}

fn run_xr_checks(
    ctx: &ProbeContext,
    ldso: &Path,
    mock_profile: &str,
    out: &mut impl Write,
) -> bool {
    emit_kv(out, "FRICO_VM_XR_ENABLED", "1");

    let xr_loader = ctx.root.join("usr/lib/libopenxr_loader.so.1");
    let xr_probe = ctx.root.join("usr/bin/frico-xr-probe");
    let xr_mock = ctx.root.join("usr/lib/libfrico_mock_openxr_runtime.so");

    emit_kv(out, "FRICO_VM_XR_LOADER_SHA256", &sha256_file(&xr_loader));
    emit_kv(
        out,
        "FRICO_VM_XR_JSONCPP_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libjsoncpp.so.26")),
    );
    emit_kv(
        out,
        "FRICO_VM_XR_LIBSTDCXX_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libstdc++.so.6")),
    );
    emit_kv(
        out,
        "FRICO_VM_XR_LIBGCC_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libgcc_s.so.1")),
    );
    emit_kv(
        out,
        "FRICO_VM_XR_LIBM_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libm.so.6")),
    );
    emit_kv(
        out,
        "FRICO_VM_XR_LIBDL_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libdl.so.2")),
    );
    emit_kv(out, "FRICO_VM_XR_PROBE_SHA256", &sha256_file(&xr_probe));
    emit_kv(out, "FRICO_VM_XR_MOCK_SHA256", &sha256_file(&xr_mock));

    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_XR_LDD_LOADER_BEGIN",
        "FRICO_VM_XR_LDD_LOADER_END",
        ldso,
        &xr_loader,
    );
    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_XR_LDD_PROBE_BEGIN",
        "FRICO_VM_XR_LDD_PROBE_END",
        ldso,
        &xr_probe,
    );

    let xr_empty = ctx.root.join("tmp/xr_empty");
    let _ = fs::create_dir_all(&xr_empty);
    let xr_empty_s = xr_empty.to_string_lossy().into_owned();
    let pos_runtime = ctx
        .root
        .join("etc/openxr/frico_mock_runtime.json")
        .to_string_lossy()
        .into_owned();
    let neg_runtime = ctx
        .root
        .join("etc/openxr/does_not_exist_runtime.json")
        .to_string_lossy()
        .into_owned();

    let pos_env = [
        ("HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_DIRS", xr_empty_s.as_str()),
        ("XDG_DATA_HOME", xr_empty_s.as_str()),
        ("XDG_DATA_DIRS", xr_empty_s.as_str()),
        ("XR_API_LAYER_PATH", xr_empty_s.as_str()),
        ("XR_RUNTIME_JSON", pos_runtime.as_str()),
        ("FRICO_MOCK_PROFILE", mock_profile),
    ];
    emit_line(out, "FRICO_VM_XR_POS_JSON_BEGIN");
    let pos = run_child(ctx, &xr_probe, &["--format", "json"], &pos_env);
    write_raw_block(out, &pos.stdout, true);
    emit_line(out, "FRICO_VM_XR_POS_JSON_END");
    emit_kv(out, "FRICO_VM_XR_POS_RC", &pos.code.to_string());

    let neg_env = [
        ("HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_DIRS", xr_empty_s.as_str()),
        ("XDG_DATA_HOME", xr_empty_s.as_str()),
        ("XDG_DATA_DIRS", xr_empty_s.as_str()),
        ("XR_API_LAYER_PATH", xr_empty_s.as_str()),
        ("XR_RUNTIME_JSON", neg_runtime.as_str()),
    ];
    emit_line(out, "FRICO_VM_XR_NEG_JSON_BEGIN");
    let neg = run_child(ctx, &xr_probe, &["--format", "json"], &neg_env);
    write_raw_block(out, &neg.stdout, true);
    emit_line(out, "FRICO_VM_XR_NEG_JSON_END");
    emit_kv(out, "FRICO_VM_XR_NEG_RC", &neg.code.to_string());

    pos.code == 0 && neg.code == 1
}

fn run_handshake(ctx: &ProbeContext, stdin_fd: RawFd, out: &mut impl Write) -> bool {
    emit_line(out, "FRICO_VM_HANDSHAKE_READY");
    match read_handshake_line(stdin_fd, ctx.handshake_timeout) {
        HandshakeRead::TimeoutOrEof => {
            emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "timeout");
            false
        }
        HandshakeRead::Oversized => {
            emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "bad_command");
            false
        }
        HandshakeRead::Line(mut raw) => {
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
            let Ok(line) = std::str::from_utf8(&raw) else {
                emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "bad_command");
                return false;
            };
            let Some(nonce) = line.strip_prefix("FRICO_PING ") else {
                emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "bad_command");
                return false;
            };
            if nonce.is_empty() {
                emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "empty_nonce");
                return false;
            }
            if nonce.len() > 128 || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
                emit_kv(out, "FRICO_VM_HANDSHAKE_ERROR", "bad_command");
                return false;
            }
            emit_kv(out, "FRICO_VM_HANDSHAKE_PONG", nonce);
            true
        }
    }
}

fn read_handshake_line(stdin_fd: RawFd, timeout: Duration) -> HandshakeRead {
    let deadline = Instant::now() + timeout;
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return HandshakeRead::TimeoutOrEof;
        };
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: stdin_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to one valid pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return HandshakeRead::TimeoutOrEof;
        }
        if rc == 0 {
            return HandshakeRead::TimeoutOrEof;
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) == 0 {
            return HandshakeRead::TimeoutOrEof;
        }
        // SAFETY: byte is a valid 1-byte buffer and stdin_fd is open.
        let n = unsafe { libc::read(stdin_fd, byte.as_mut_ptr().cast(), 1) };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) || err == Some(libc::EAGAIN) {
                continue;
            }
            return HandshakeRead::TimeoutOrEof;
        }
        if n == 0 {
            return HandshakeRead::TimeoutOrEof;
        }
        if byte[0] == b'\n' {
            return HandshakeRead::Line(line);
        }
        if line.len() >= MAX_HANDSHAKE_LINE_BYTES {
            return HandshakeRead::Oversized;
        }
        line.push(byte[0]);
    }
}

fn read_mountinfo_root(root: &Path) -> MountRootInfo {
    let mut info = MountRootInfo::default();
    let Some(content) = read_bounded_text(&root.join("proc/self/mountinfo"), MAX_TEXT_FILE_BYTES)
    else {
        return info;
    };
    for raw_line in content.lines() {
        let fields: Vec<&str> = raw_line.split_ascii_whitespace().collect();
        if fields.get(4) == Some(&"/") {
            info.majmin = sanitize_single_line(fields.get(2).copied().unwrap_or(""));
            let vfs_opts = fields.get(5).copied().unwrap_or("");
            if let Some(rel_sep) = fields.iter().skip(6).position(|&tok| tok == "-") {
                let sep = 6 + rel_sep;
                info.fstype = sanitize_single_line(fields.get(sep + 1).copied().unwrap_or(""));
                info.source = sanitize_single_line(fields.get(sep + 2).copied().unwrap_or(""));
                let super_opts = fields.get(sep + 3).copied().unwrap_or("");
                info.opts = sanitize_single_line(&format!("{vfs_opts},{super_opts}"));
            }
            break;
        }
    }
    if is_valid_majmin(&info.majmin) {
        let sys_link = root.join("sys/dev/block").join(&info.majmin);
        if let Ok(resolved) = fs::canonicalize(&sys_link)
            && let Some(name) = resolved.file_name()
        {
            info.block_dev = sanitize_single_line(&name.to_string_lossy());
        }
    }
    info
}

fn is_valid_majmin(s: &str) -> bool {
    let Some((maj, min)) = s.split_once(':') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.len() <= 10
        && min.len() <= 10
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

fn resolve_probe_mode(ctx: &ProbeContext) -> ProbeMode {
    let mut raw_mode: Option<String> = ctx
        .probe_mode_env
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if raw_mode.is_none()
        && let Some(cmdline) =
            read_bounded_text(&ctx.root.join("proc/cmdline"), MAX_TEXT_FILE_BYTES)
    {
        for tok in cmdline.split_ascii_whitespace() {
            if let Some(val) = tok.strip_prefix("FRICO_VM_PROBE_MODE=") {
                raw_mode = Some(val.to_owned());
            }
        }
    }
    match raw_mode.as_deref().unwrap_or("normal") {
        "normal" => ProbeMode::Normal,
        "force-fail" => ProbeMode::ForceFail,
        other => {
            let safe = if !other.is_empty()
                && other.len() <= 32
                && other
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                other.to_owned()
            } else {
                "invalid".to_owned()
            };
            ProbeMode::Invalid(safe)
        }
    }
}

fn read_bash_identity(ctx: &ProbeContext, bash: &Path) -> (String, String) {
    let out = run_child(
        ctx,
        bash,
        &["-c", r#"printf '%s\n%s\n' "$BASH_VERSION" "$MACHTYPE""#],
        &[],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let version = lines.next().map(sanitize_single_line).unwrap_or_default();
    let machtype = lines.next().map(sanitize_single_line).unwrap_or_default();
    (version, machtype)
}

fn run_first_line(ctx: &ProbeContext, program: &Path, args: &[&str]) -> String {
    let out = run_child(ctx, program, args, &[]);
    first_line(&String::from_utf8_lossy(&out.stdout))
}

fn emit_ldd_block(
    ctx: &ProbeContext,
    out: &mut impl Write,
    begin: &str,
    end: &str,
    ldso: &Path,
    target: &Path,
) {
    emit_line(out, begin);
    let res = run_child(
        ctx,
        ldso,
        &["--list", target.to_string_lossy().as_ref()],
        &[],
    );
    write_raw_block(out, &res.stdout, false);
    emit_line(out, end);
}

fn write_raw_block(out: &mut impl Write, data: &[u8], always_trailing_newline: bool) {
    if !data.is_empty() {
        let _ = out.write_all(data);
        if always_trailing_newline || data.last() != Some(&b'\n') {
            let _ = out.write_all(b"\n");
        }
    } else if always_trailing_newline {
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
}

fn run_child(
    ctx: &ProbeContext,
    program: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> ChildOutput {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for &(key, val) in extra_env {
        cmd.env(key, val);
    }
    // SAFETY: setsid is async-signal-safe and puts the child in its own group for timeout cleanup.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    let Ok(mut child) = cmd.spawn() else {
        return ChildOutput {
            code: 127,
            stdout: Vec::new(),
        };
    };

    let mut stdout_pipe = child.stdout.take();
    let deadline = Instant::now() + ctx.child_timeout;
    let mut captured = Vec::new();
    let mut total_read = 0usize;
    let mut timed_out = false;

    if let Some(ref mut pipe) = stdout_pipe {
        let fd = pipe.as_raw_fd();
        let mut buf = [0u8; 4096];
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                timed_out = true;
                break;
            };
            let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd points to one valid pollfd struct.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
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
            // SAFETY: buf is writable and fd is open.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EINTR) || err == Some(libc::EAGAIN) {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            let count = n as usize;
            total_read = total_read.saturating_add(count);
            if captured.len() < MAX_CHILD_STDOUT_BYTES {
                let room = MAX_CHILD_STDOUT_BYTES - captured.len();
                captured.extend_from_slice(&buf[..count.min(room)]);
            }
            if total_read > MAX_CHILD_DRAIN_BYTES {
                timed_out = true;
                break;
            }
        }
    }
    drop(stdout_pipe);

    if timed_out {
        kill_child_group(&mut child);
        return ChildOutput {
            code: 127,
            stdout: captured,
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
                    stdout: captured,
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_group(&mut child);
                    return ChildOutput {
                        code: 127,
                        stdout: captured,
                    };
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                kill_child_group(&mut child);
                return ChildOutput {
                    code: 127,
                    stdout: captured,
                };
            }
        }
    }
}

fn kill_child_group(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    if pid > 1 {
        // SAFETY: pid is the session/process-group leader created by setsid().
        unsafe {
            let _ = libc::killpg(pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn sha256_file(path: &Path) -> String {
    let Ok(mut file) = open_regular_file(path) else {
        return String::new();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let Ok(n) = file.read(&mut buf) else {
            return String::new();
        };
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_HASH_FILE_BYTES {
            return String::new();
        }
        hasher.update(&buf[..n]);
    }
    hex_lower(&hasher.finalize())
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // Follows SONAME symlinks (e.g. libopenxr_loader.so.1 -> .1.1.53), never blocks on FIFOs.
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is open and st is writable.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(file)
}

pub fn read_bounded_bytes(path: &Path, limit: usize) -> Option<Vec<u8>> {
    let file = open_regular_file(path).ok()?;
    let mut buf = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > limit {
        buf.truncate(limit);
    }
    Some(buf)
}

pub fn read_bounded_text(path: &Path, limit: usize) -> Option<String> {
    let buf = read_bounded_bytes(path, limit)?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .map(sanitize_single_line)
        .unwrap_or_default()
}

fn sanitize_single_line(text: &str) -> String {
    text.chars()
        .take_while(|&c| c != '\n')
        .filter(|&c| c != '\r' && c != '\0')
        .collect()
}

fn emit_line(out: &mut impl Write, line: &str) {
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn emit_kv(out: &mut impl Write, key: &str, value: &str) {
    let _ = writeln!(out, "{key}={value}");
    let _ = out.flush();
}

pub fn mount_ignore_err(source: &CStr, target: &CStr, fstype: &CStr) {
    // SAFETY: all C strings are NUL-terminated and live for the syscall.
    let _ = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
}
