// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Bounded root-side orchestrator for frico-native-probe.service.
//!
//! Invokes genuine guest rootfs binaries (Bash, GNU coreutils, glibc getconf,
//! dynamic loader, systemd, D-Bus) as tested subjects and emits the exact
//! console markers consumed by the host evaluator.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub(crate) mod exec;
mod services;

use exec::{
    MAX_STDERR_KEEP, parse_sha256_stdout, run_subject, sanitize_block_lines, sanitize_single_line,
    verify_regular_file,
};

const CMD_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LD_STDOUT: usize = 256 * 1024;
const MAX_SMALL_STDOUT: usize = 4096;

const STANDALONE_LIBEXEC_DIR: &str = "usr/libexec/frico";
const STANDALONE_HELPER_REL: &str = "usr/libexec/frico/pico4-monado-standalone";
const STANDALONE_UNIT_REL: &str = "usr/lib/systemd/user/frico-pico4-monado.service";
const DSP_HELPER_REL: &str = "usr/libexec/frico/pico4-dsp-runtime";

const IDENTITY_REL: &str = "usr/libexec/frico/pico4-xr-identity";
/// Compile-time table matching NATIVE_KEY_DIGEST_CHECKS in _native_boot_contract.py (bits 0..15).
const KEY_DIGESTS: [(&str, &str); 16] = [
    ("usr/lib/systemd/systemd", "FRICO_NATIVE_SYSTEMD_SHA256"),
    ("usr/lib/libsystemd.so.0.40.0", "FRICO_NATIVE_LIBSYSTEMD_SHA256"),
    ("usr/lib/libc.so.6", "FRICO_NATIVE_LIBC_SHA256"),
    ("usr/share/frico/assembly-info.json", "FRICO_NATIVE_ASSEMBLY_INFO_SHA256"),
    ("usr/lib/libopenxr_loader.so.1.1.53", "FRICO_NATIVE_OPENXR_LOADER_SHA256"),
    ("usr/lib/libopenxr_monado.so", "FRICO_NATIVE_OPENXR_MONADO_SHA256"),
    ("usr/share/openxr/1/openxr_monado.json", "FRICO_NATIVE_OPENXR_MONADO_JSON_SHA256"),
    ("usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so", "FRICO_NATIVE_DRIVER_MONADO_SHA256"),
    ("usr/bin/monado-service", "FRICO_NATIVE_MONADO_SERVICE_SHA256"),
    ("usr/lib/libbasalt.so.2.0.1", "FRICO_NATIVE_BASALT_SHA256"),
    ("usr/lib/libvulkan.so.1.4.328", "FRICO_NATIVE_LIBVULKAN_SHA256"),
    ("usr/share/steamos-manager/devices/pico-phoenix.toml", "FRICO_NATIVE_MANAGER_PROFILE_SHA256"),
    (STANDALONE_HELPER_REL, "FRICO_NATIVE_STANDALONE_HELPER_SHA256"),
    (STANDALONE_UNIT_REL, "FRICO_NATIVE_STANDALONE_UNIT_SHA256"),
    (DSP_HELPER_REL, "FRICO_NATIVE_DSP_HELPER_SHA256"),
    (IDENTITY_REL, "FRICO_NATIVE_XR_IDENTITY_SHA256"),
];

/// Compile-time table matching NATIVE_LD_LIST_BASE_TARGETS + NATIVE_LD_LIST_XR_EXTENDED_TARGETS (bits 0..11).
const LD_TARGETS: [&str; 12] = [
    "/usr/lib/libopenxr_loader.so.1.1.53",
    "/usr/bin/hexagonrpcd",
    "/usr/lib/libopenxr_monado.so",
    "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
    "/usr/lib/libbasalt.so.2.0.1",
    "/usr/bin/monado-service",
    "/usr/bin/monado-ctl",
    "/usr/lib/libVkLayer_PICO4_swapchain_usage.so",
    "/usr/bin/pico4-openxr-display",
    "/usr/bin/pico4-openxr-pose",
    "/usr/bin/pico4-roomview",
    "/usr/bin/pico4-vulkan-test",
];

/// Compile-time table matching GUEST_CLEANLINESS_ABSENT_PATHS in _native_boot_contract.py.
const CLEANLINESS_ABSENT_PATHS: [&str; 8] = [
    "usr/bin/busybox",
    "init",
    "etc/openxr/frico_mock_runtime.json",
    "usr/lib/libfrico_mock_openxr_runtime.so",
    "usr/bin/frico-xr-probe",
    "usr/bin/frico-driver-smoke",
    "etc/systemd/system/frico-steamframe-smoke.target",
    "etc/systemd/system/frico-vm-joint-probe.service",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProbeConfig {
    overlay: bool,
    digest_mask: u16,
    ld_mask: u16,
    standalone: bool,
    dsp: bool,
    ext_xr: bool,
    ext_driver: bool,
}

impl ProbeConfig {
    fn parse(args: &[&str]) -> Option<Self> {
        if args.len() < 3 || args.len() > 7 {
            return None;
        }
        let overlay = match args[0] {
            "strict" => false,
            "overlay" => true,
            _ => return None,
        };
        let digest_hex = args[1].strip_prefix("--digests=")?;
        let ld_hex = args[2].strip_prefix("--ld=")?;
        if digest_hex.len() != 4
            || ld_hex.len() != 3
            || !digest_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !ld_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let digest_mask = u16::from_str_radix(digest_hex, 16).ok()?;
        let ld_mask = u16::from_str_radix(ld_hex, 16).ok()?;
        if ld_mask >= (1 << LD_TARGETS.len()) {
            return None;
        }

        let mut standalone = false;
        let mut dsp = false;
        let mut ext_xr = false;
        let mut ext_driver = false;
        for &flag in &args[3..] {
            let slot = match flag {
                "--standalone" => &mut standalone,
                "--dsp" => &mut dsp,
                "--ext-xr" => &mut ext_xr,
                "--ext-driver" => &mut ext_driver,
                _ => return None,
            };
            if *slot {
                return None;
            }
            *slot = true;
        }
        // Refuse digest bits for opt-in helpers unless the matching capability flag is set.
        if !standalone && (digest_mask & ((1 << 12) | (1 << 13) | (1 << 15)) != 0) {
            return None;
        }
        if !dsp && (digest_mask & (1 << 14) != 0) {
            return None;
        }
        Some(Self {
            overlay,
            digest_mask,
            ld_mask,
            standalone,
            dsp,
            ext_xr,
            ext_driver,
        })
    }
}

pub fn run() -> ExitCode {
    let installed = format!("/run/{}", crate::payload::PROBE);
    if !env::current_exe().is_ok_and(|path| path == Path::new(&installed)) {
        return ExitCode::FAILURE;
    }
    let raw_args: Vec<_> = env::args_os().skip(1).take(8).collect();
    let Some(args) = raw_args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>()
    else {
        return ExitCode::FAILURE;
    };
    let Some(config) = ProbeConfig::parse(&args) else {
        return ExitCode::FAILURE;
    };
    let invocation_present = env::var_os("INVOCATION_ID").is_some_and(|v| !v.is_empty());
    let env_probe_mode = env::var("FRICO_VM_PROBE_MODE").ok();
    let mut out = io::stdout().lock();
    let result = execute_probe(
        config,
        Path::new("/"),
        invocation_present,
        env_probe_mode.as_deref(),
        || read_handshake_line(libc::STDIN_FILENO, HANDSHAKE_TIMEOUT),
        &mut out,
    );
    match (result, out.flush()) {
        (Ok(code), Ok(())) => code,
        _ => ExitCode::from(18),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct MountEntry {
    majmin: String,
    fstype: String,
    source: String,
    opts: String,
}

fn parse_mountinfo(content: &str, target: &str) -> Option<MountEntry> {
    let mut found = None;
    for line in content.lines() {
        let mut fields = line.split_ascii_whitespace();
        let _id = fields.next()?;
        let _parent = fields.next()?;
        let majmin = fields.next()?;
        let _root = fields.next()?;
        let mp = fields.next()?;
        let vfs_opts = fields.next()?;
        if mp != target {
            continue;
        }
        for tok in fields.by_ref() {
            if tok == "-" {
                break;
            }
        }
        let fstype = fields.next().unwrap_or("");
        let source = fields.next().unwrap_or("");
        let super_opts = fields.next().unwrap_or("");
        found = Some(MountEntry {
            majmin: majmin.to_owned(),
            fstype: fstype.to_owned(),
            source: source.to_owned(),
            opts: format!("{vfs_opts},{super_opts}"),
        });
    }
    found
}

fn block_dev_name(root: &Path, majmin: &str) -> String {
    if majmin.is_empty()
        || !majmin
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b':')
    {
        return String::new();
    }
    // Trusted kernel sysfs symlink: /sys/dev/block/<maj>:<min> -> ../../devices/.../nvme0n1.
    let link = root.join("sys/dev/block").join(majmin);
    fs::canonicalize(&link)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

fn parse_os_release(content: &str) -> (String, String) {
    let mut id = String::new();
    let mut codename = String::new();
    for line in content.lines() {
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let val = raw_val.trim().trim_matches('"');
        match key.trim() {
            "ID" => id = sanitize_single_line(val, 64),
            "VERSION_CODENAME" => codename = sanitize_single_line(val, 64),
            _ => {}
        }
    }
    (id, codename)
}

fn parse_proc_version(content: &str) -> Option<String> {
    let mut fields = content.split_ascii_whitespace();
    if fields.next() == Some("Linux") && fields.next() == Some("version") {
        let release = fields.next()?;
        Some(format!("Linux version {}", sanitize_single_line(release, 128)))
    } else {
        None
    }
}

fn parse_probe_mode(env_mode: Option<&str>, cmdline: &str) -> String {
    let mut mode = env_mode.unwrap_or("normal").to_owned();
    for tok in cmdline.split_ascii_whitespace() {
        if let Some(val) = tok.strip_prefix("FRICO_VM_PROBE_MODE=") {
            mode = val.to_owned();
        }
    }
    sanitize_single_line(&mode, 32)
}

fn check_root_cleanliness(
    root: &Path,
    standalone: bool,
    dsp: bool,
    identity: bool,
) -> (bool, Vec<String>) {
    let mut dirty = Vec::new();
    for rel in CLEANLINESS_ABSENT_PATHS {
        if fs::symlink_metadata(root.join(rel)).is_ok() {
            dirty.push(format!("/{rel}"));
        }
    }

    let mut allowed: Vec<&str> = Vec::new();
    if standalone {
        allowed.push(STANDALONE_HELPER_REL);
        if identity {
            allowed.push(IDENTITY_REL);
        }
    }
    if dsp {
        allowed.push(DSP_HELPER_REL);
    }
    let libexec = root.join(STANDALONE_LIBEXEC_DIR);
    let unit = root.join(STANDALONE_UNIT_REL);

    if allowed.is_empty() {
        if fs::symlink_metadata(&libexec).is_ok() {
            dirty.push(format!("/{STANDALONE_LIBEXEC_DIR}"));
        }
        if fs::symlink_metadata(&unit).is_ok() {
            dirty.push(format!("/{STANDALONE_UNIT_REL}"));
        }
    } else {
        let dir_meta = fs::symlink_metadata(&libexec).ok();
        let dir_ok = dir_meta
            .as_ref()
            .is_some_and(|m| !m.file_type().is_symlink() && m.is_dir());
        let helpers_ok = allowed.iter().all(|rel| {
            fs::symlink_metadata(root.join(rel)).is_ok_and(|m| {
                !m.file_type().is_symlink() && m.is_file() && m.permissions().mode() & 0o111 != 0
            })
        });
        let unit_ok = !standalone
            || fs::symlink_metadata(&unit)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());

        if !dir_ok || !helpers_ok || !unit_ok {
            dirty.push(format!("/{STANDALONE_LIBEXEC_DIR}"));
        } else {
            if let Some(m) = dir_meta
                && m.permissions().mode() & 0o7777 != 0o755
            {
                dirty.push(format!("/{STANDALONE_LIBEXEC_DIR}(mode)"));
            }
            for rel in &allowed {
                if let Ok(m) = fs::symlink_metadata(root.join(rel))
                    && m.permissions().mode() & 0o7777 != 0o755
                {
                    dirty.push(format!("/{rel}(mode)"));
                }
            }
            if standalone
                && let Ok(m) = fs::symlink_metadata(&unit)
                && m.permissions().mode() & 0o7777 != 0o644
            {
                dirty.push(format!("/{STANDALONE_UNIT_REL}(mode)"));
            }
            match fs::read_dir(&libexec) {
                Ok(entries) => {
                    let mut names: Vec<String> = Vec::new();
                    for entry in entries {
                        match entry {
                            Ok(ent) => {
                                let name = ent.file_name().to_string_lossy().into_owned();
                                let rel = format!("{STANDALONE_LIBEXEC_DIR}/{name}");
                                if !allowed.contains(&rel.as_str()) {
                                    names.push(format!("/{rel}"));
                                }
                            }
                            Err(_) => dirty.push(format!("/{STANDALONE_LIBEXEC_DIR}(readdir)")),
                        }
                    }
                    names.sort();
                    dirty.extend(names);
                }
                Err(_) => dirty.push(format!("/{STANDALONE_LIBEXEC_DIR}(readdir)")),
            }
        }
        if !standalone && fs::symlink_metadata(&unit).is_ok() {
            dirty.push(format!("/{STANDALONE_UNIT_REL}"));
        }
    }
    (dirty.is_empty(), dirty)
}

fn subject_first_line(root: &Path, rel_bin: &str, args: &[&str]) -> String {
    match run_subject(&root.join(rel_bin), args, &[], CMD_TIMEOUT, MAX_SMALL_STDOUT) {
        Ok(cap) if cap.code == 0 => {
            let text = String::from_utf8_lossy(&cap.stdout);
            sanitize_single_line(&text, 256)
        }
        _ => String::new(),
    }
}

fn probe_write_denied(path: &Path) -> u8 {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(_) => {
            let _ = fs::remove_file(path);
            0
        }
        Err(_) => 1,
    }
}

fn probe_overlay_rw(path: &Path) -> u8 {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            let ok = file.write_all(b"overlay-rw-probe\n").is_ok();
            drop(file);
            let _ = fs::remove_file(path);
            if ok { 0 } else { 1 }
        }
        Err(_) => 1,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HandshakeRead {
    Line(String),
    Timeout,
}

fn read_handshake_line(fd: RawFd, timeout: Duration) -> HandshakeRead {
    // Use poll(2) before each byte read without altering O_NONBLOCK on shared /dev/console.
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::with_capacity(64);
    let mut got_newline = false;
    while bytes.len() < 256 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return HandshakeRead::Timeout;
        }
        let wait_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is a valid single pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return HandshakeRead::Timeout;
        }
        if rc == 0 {
            return HandshakeRead::Timeout;
        }
        let mut byte = 0u8;
        // SAFETY: fd is ready for read and byte points to 1 writable byte.
        let n = unsafe { libc::read(fd, (&raw mut byte).cast(), 1) };
        if n <= 0 {
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if byte == b'\n' {
            got_newline = true;
            break;
        }
        bytes.push(byte);
    }
    if bytes.is_empty() && !got_newline {
        return HandshakeRead::Timeout;
    }
    HandshakeRead::Line(String::from_utf8_lossy(&bytes).into_owned())
}

fn execute_probe(
    config: ProbeConfig,
    root: &Path,
    invocation_present: bool,
    env_probe_mode: Option<&str>,
    read_handshake: impl FnOnce() -> HandshakeRead,
    out: &mut impl Write,
) -> io::Result<ExitCode> {
    writeln!(out, "FRICO_NATIVE_PROBE_START=1")?;
    writeln!(
        out,
        "FRICO_NATIVE_SYSTEMD_INVOCATION_ID={}",
        if invocation_present { "present" } else { "" }
    )?;

    // Genuine rootfs subjects (never replaced with Rust stdlib/libc equivalents).
    writeln!(out, "FRICO_NATIVE_UNAME_S={}", subject_first_line(root, "usr/bin/uname", &["-s"]))?;
    writeln!(out, "FRICO_NATIVE_UNAME_M={}", subject_first_line(root, "usr/bin/uname", &["-m"]))?;
    writeln!(out, "FRICO_NATIVE_UNAME_R={}", subject_first_line(root, "usr/bin/uname", &["-r"]))?;
    writeln!(out, "FRICO_NATIVE_PAGESIZE={}", subject_first_line(root, "usr/bin/getconf", &["PAGESIZE"]))?;
    writeln!(out, "FRICO_NATIVE_LONG_BIT={}", subject_first_line(root, "usr/bin/getconf", &["LONG_BIT"]))?;
    writeln!(out, "FRICO_NATIVE_GLIBC_CONF={}", subject_first_line(root, "usr/bin/getconf", &["GNU_LIBC_VERSION"]))?;

    let pid1_comm = fs::read_to_string(root.join("proc/1/comm"))
        .map(|s| sanitize_single_line(&s, 64))
        .unwrap_or_default();
    let pid1_exe = fs::read_link(root.join("proc/1/exe"))
        .map(|p| sanitize_single_line(&p.to_string_lossy(), 256))
        .unwrap_or_default();
    writeln!(out, "FRICO_NATIVE_PID1_COMM={pid1_comm}")?;
    writeln!(out, "FRICO_NATIVE_PID1_EXE={pid1_exe}")?;
    if fs::read(root.join("proc/1/cmdline")).is_ok_and(|args| {
        args.starts_with(b"/sbin/init\0")
            && !args.split(|&b| b == 0).any(|arg| arg.starts_with(b"systemd.unit="))
    }) && fs::read_to_string(root.join("proc/cmdline")).is_ok_and(|args| {
        !args.split_ascii_whitespace().any(|arg| arg.starts_with("systemd.unit="))
    }) {
        let default = subject_first_line(root, "usr/bin/systemctl", &["get-default"]);
        writeln!(out, "FRICO_NATIVE_DEFAULT_TARGET={default}")?;
        for (tag, unit) in [
            ("GRAPHICAL", "graphical.target"),
            ("MULTI_USER", "multi-user.target"),
            ("UDEV", "systemd-udevd.service"),
            ("JOURNAL", "systemd-journald.service"),
            ("DBUSBROKER", "dbus-broker.service"),
            ("LOGIND", "systemd-logind.service"),
        ] {
            let state = subject_first_line(root, "usr/bin/systemctl", &["is-active", unit]);
            writeln!(out, "FRICO_NATIVE_{tag}={state}")?;
        }
    }

    writeln!(
        out,
        "FRICO_NATIVE_SYSTEMCTL_VERSION={}",
        subject_first_line(root, "usr/bin/systemctl", &["--version"])
    )?;
    writeln!(
        out,
        "FRICO_NATIVE_DETECT_VIRT={}",
        subject_first_line(root, "usr/bin/systemd-detect-virt", &[])
    )?;
    writeln!(
        out,
        "FRICO_NATIVE_BASH_VERSION={}",
        subject_first_line(root, "usr/bin/bash", &["--version"])
    )?;
    writeln!(
        out,
        "FRICO_NATIVE_COREUTILS_VERSION={}",
        subject_first_line(root, "usr/bin/uname", &["--version"])
    )?;

    if let Ok(proc_ver) = fs::read_to_string(root.join("proc/version"))
        && let Some(line) = parse_proc_version(&proc_ver)
    {
        writeln!(out, "FRICO_NATIVE_PROC_VERSION={line}")?;
    }

    let (os_id, os_codename) = fs::read_to_string(root.join("usr/lib/os-release"))
        .map(|s| parse_os_release(&s))
        .unwrap_or_default();
    writeln!(out, "FRICO_NATIVE_OS_ID={os_id}")?;
    writeln!(out, "FRICO_NATIVE_OS_CODENAME={os_codename}")?;

    // Explicitly trusted upstream symlinks.
    let os_rel_link = fs::read_link(root.join("etc/os-release"))
        .map(|p| sanitize_single_line(&p.to_string_lossy(), 256))
        .unwrap_or_default();
    let oxr_link = fs::read_link(root.join("etc/openxr/1/active_runtime.json"))
        .map(|p| sanitize_single_line(&p.to_string_lossy(), 256))
        .unwrap_or_default();
    writeln!(out, "FRICO_NATIVE_OS_RELEASE_LINK={os_rel_link}")?;
    writeln!(out, "FRICO_NATIVE_OPENXR_ACTIVE_LINK={oxr_link}")?;

    // Report machine-id presence & byte length ONLY; never print contents.
    let mid_path = root.join("etc/machine-id");
    let mid_present = fs::metadata(&mid_path).is_ok();
    let mid_len = fs::read_to_string(&mid_path)
        .ok()
        .map(|s| s.lines().next().unwrap_or("").len())
        .unwrap_or(0);
    writeln!(out, "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT={}", u8::from(mid_present))?;
    writeln!(out, "FRICO_NATIVE_ETC_MACHINE_ID_LEN={mid_len}")?;

    let mountinfo = fs::read_to_string(root.join("proc/self/mountinfo")).unwrap_or_default();
    let root_m = parse_mountinfo(&mountinfo, "/").unwrap_or_default();
    let run_m = parse_mountinfo(&mountinfo, "/run").unwrap_or_default();
    let root_blk = block_dev_name(root, &root_m.majmin);
    writeln!(out, "FRICO_NATIVE_ROOT_FSTYPE={}", root_m.fstype)?;
    writeln!(out, "FRICO_NATIVE_ROOT_SOURCE={}", root_m.source)?;
    writeln!(out, "FRICO_NATIVE_ROOT_DEV_MAJMIN={}", root_m.majmin)?;
    writeln!(out, "FRICO_NATIVE_ROOT_BLOCK_DEV={root_blk}")?;
    writeln!(out, "FRICO_NATIVE_ROOT_OPTS={}", root_m.opts)?;
    writeln!(out, "FRICO_NATIVE_RUN_FSTYPE={}", run_m.fstype)?;

    let root_pass = if config.overlay {
        let lower_m = parse_mountinfo(&mountinfo, "/run/frico-native-lower").unwrap_or_default();
        let lower_blk = block_dev_name(root, &lower_m.majmin);
        writeln!(out, "FRICO_NATIVE_LOWER_FSTYPE={}", lower_m.fstype)?;
        writeln!(out, "FRICO_NATIVE_LOWER_SOURCE={}", lower_m.source)?;
        writeln!(out, "FRICO_NATIVE_LOWER_DEV_MAJMIN={}", lower_m.majmin)?;
        writeln!(out, "FRICO_NATIVE_LOWER_BLOCK_DEV={lower_blk}")?;
        writeln!(out, "FRICO_NATIVE_LOWER_OPTS={}", lower_m.opts)?;

        let lower_write_rc = probe_write_denied(&root.join("run/frico-native-lower/.frico_ro_probe"));
        writeln!(out, "FRICO_NATIVE_LOWER_WRITE_RC={lower_write_rc}")?;
        let overlay_write_rc = probe_overlay_rw(&root.join("var/tmp/.frico_overlay_rw_probe"));
        writeln!(out, "FRICO_NATIVE_OVERLAY_WRITE_RC={overlay_write_rc}")?;

        root_m.fstype == "overlay"
            && lower_m.fstype == "ext4"
            && lower_write_rc != 0
            && overlay_write_rc == 0
    } else {
        let root_write_rc = probe_write_denied(&root.join(".frico_ro_probe"));
        writeln!(out, "FRICO_NATIVE_ROOT_WRITE_RC={root_write_rc}")?;
        root_m.fstype == "ext4" && root_write_rc != 0
    };

    let (clean_ok, dirty) = check_root_cleanliness(
        root,
        config.standalone,
        config.dsp,
        config.digest_mask & (1 << 15) != 0,
    );
    writeln!(out, "FRICO_NATIVE_ROOT_CLEAN={}", u8::from(clean_ok))?;
    writeln!(out, "FRICO_NATIVE_ROOT_DIRTY_PATHS={}", dirty.join(" "))?;

    // Key rootfs file digests via genuine /usr/bin/sha256sum.
    let sha_bin = root.join("usr/bin/sha256sum");
    for (bit, (rel, field)) in KEY_DIGESTS.iter().enumerate() {
        if config.digest_mask & (1 << bit) == 0 {
            continue;
        }
        let target = root.join(rel);
        let digest = if verify_regular_file(&target)
            && let Some(arg) = target.to_str()
            && let Ok(cap) = run_subject(&sha_bin, &["--", arg], &[], CMD_TIMEOUT, 1024)
            && cap.code == 0
        {
            parse_sha256_stdout(&cap.stdout).unwrap_or_default()
        } else {
            String::new()
        };
        writeln!(out, "{field}={digest}")?;
    }

    // Genuine /usr/lib/ld-linux-aarch64.so.1 --list across ordered selected targets.
    let ld_so = root.join("usr/lib/ld-linux-aarch64.so.1");
    let mut all_ld_ok = true;
    let mut ld_idx = 0usize;
    for (bit, target_abs) in LD_TARGETS.iter().enumerate() {
        if config.ld_mask & (1 << bit) == 0 {
            continue;
        }
        let target_rel = target_abs.trim_start_matches('/');
        let target_path = root.join(target_rel);
        let (rc, stdout_lines, stderr_lines) = if verify_regular_file(&target_path)
            && let Some(arg) = target_path.to_str()
        {
            match run_subject(
                &ld_so,
                &["--list", arg],
                &[("LD_WARN", "yes"), ("LD_BIND_NOW", "yes")],
                CMD_TIMEOUT,
                MAX_LD_STDOUT,
            ) {
                Ok(cap) => (
                    cap.code,
                    sanitize_block_lines(&cap.stdout, MAX_LD_STDOUT),
                    sanitize_block_lines(&cap.stderr, MAX_STDERR_KEEP),
                ),
                Err(err) => (err.rc(), Vec::new(), Vec::new()),
            }
        } else {
            (1, Vec::new(), Vec::new())
        };
        writeln!(out, "FRICO_NATIVE_LD_BEGIN {target_abs}")?;
        for line in &stdout_lines {
            writeln!(out, "{line}")?;
        }
        writeln!(out, "FRICO_NATIVE_LD_END {target_abs}")?;
        writeln!(out, "FRICO_NATIVE_LD_RC_{ld_idx}={rc}")?;
        writeln!(out, "FRICO_NATIVE_LD_STDERR_BEGIN {target_abs}")?;
        for line in &stderr_lines {
            writeln!(out, "{line}")?;
        }
        writeln!(out, "FRICO_NATIVE_LD_STDERR_END {target_abs}")?;
        if rc != 0 {
            all_ld_ok = false;
        }
        ld_idx += 1;
    }
    writeln!(out, "FRICO_NATIVE_ALL_LD_OK={}", u8::from(all_ld_ok))?;

    let overlay_bus_ok = if config.overlay {
        services::run_overlay_services(root, out)?
    } else {
        true
    };
    let standalone_ok = if config.standalone && !config.overlay {
        services::run_strict_standalone_check(root, out)?
    } else {
        true
    };
    let ext_xr_ok = if config.ext_xr {
        services::run_external_xr_probe(root, out)?
    } else {
        true
    };
    let ext_drv_ok = if config.ext_driver {
        services::run_external_driver_probe(root, out)?
    } else {
        true
    };

    // Bidirectional serial handshake (10s bounded wait).
    writeln!(out, "FRICO_VM_HANDSHAKE_READY")?;
    out.flush()?;
    #[cfg(feature = "android-user")]
    let mut challenge = String::new();
    let handshake_ok = match read_handshake() {
        HandshakeRead::Timeout => {
            writeln!(out, "FRICO_VM_HANDSHAKE_ERROR=timeout")?;
            false
        }
        HandshakeRead::Line(raw) => {
            let trimmed = raw.trim_end_matches('\r');
            if let Some(nonce) = trimmed.strip_prefix("FRICO_PING ") {
                if !nonce.is_empty()
                    && nonce.len() <= 128
                    && nonce
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
                {
                    writeln!(out, "FRICO_VM_HANDSHAKE_PONG={nonce}")?;
                    #[cfg(feature = "android-user")]
                    challenge.push_str(nonce);
                    true
                } else {
                    writeln!(out, "FRICO_VM_HANDSHAKE_ERROR=empty_nonce")?;
                    false
                }
            } else {
                writeln!(out, "FRICO_VM_HANDSHAKE_ERROR=bad_command")?;
                false
            }
        }
    };

    let cmdline = fs::read_to_string(root.join("proc/cmdline")).unwrap_or_default();
    let probe_mode = parse_probe_mode(env_probe_mode, &cmdline);
    writeln!(out, "FRICO_VM_PROBE_MODE={probe_mode}")?;

    if probe_mode == "force-fail" {
        writeln!(out, "FRICO_VM_FORCED_FAILURE=1")?;
        writeln!(out, "FRICO_VM_RESULT=FAIL")?;
        writeln!(out, "FRICO_NATIVE_PROBE_RAN=1")?;
        return Ok(ExitCode::from(17));
    }
    if root_pass
        && overlay_bus_ok
        && clean_ok
        && all_ld_ok
        && handshake_ok
        && standalone_ok
        && ext_xr_ok
        && ext_drv_ok
    {
        #[cfg(feature = "usb-root")]
        if crate::usb::live().is_ok() {
            writeln!(out, "FRICO_NATIVE_USB_LIVE={challenge} 8:0 tmpfs")?;
        } else {
            writeln!(out, "FRICO_NATIVE_USB_ERROR=live")?;
            writeln!(out, "FRICO_VM_RESULT=FAIL")?;
            return Ok(ExitCode::from(20));
        }
        #[cfg(feature = "android-user")]
        if let Some((start, end)) = crate::android::witness() {
            writeln!(
                out,
                "FRICO_NATIVE_ANDROID={challenge} {start:08x} {end:08x}"
            )?;
        } else {
            writeln!(out, "FRICO_NATIVE_ANDROID_ERROR=handoff")?;
            writeln!(out, "FRICO_VM_RESULT=FAIL")?;
            return Ok(ExitCode::from(20));
        }
        #[cfg(feature = "stock-user")]
        if let Err(reason) = crate::stock_user::verify(out) {
            writeln!(out, "FRICO_NATIVE_USER_ERROR={reason}")?;
            writeln!(out, "FRICO_VM_RESULT=FAIL")?;
            writeln!(out, "FRICO_NATIVE_PROBE_RAN=1")?;
            return Ok(ExitCode::from(18));
        }
        #[cfg(feature = "stock-wifi")]
        if let Err(reason) = crate::stock_wifi::verify(out) {
            writeln!(out, "FRICO_NATIVE_WIFI_ERROR={reason}")?;
            writeln!(out, "FRICO_VM_RESULT=FAIL")?;
            writeln!(out, "FRICO_NATIVE_PROBE_RAN=1")?;
            return Ok(ExitCode::from(19));
        }
        writeln!(out, "FRICO_VM_RESULT=PASS")?;
        writeln!(out, "FRICO_NATIVE_PROBE_RAN=1")?;
        Ok(ExitCode::SUCCESS)
    } else {
        writeln!(out, "FRICO_VM_RESULT=FAIL")?;
        writeln!(out, "FRICO_NATIVE_PROBE_RAN=1")?;
        Ok(ExitCode::from(18))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = fs::canonicalize(env::temp_dir())
            .unwrap()
            .join(format!("frico-probe-mod-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn identity_digest_requires_standalone_and_coexists_with_dsp() {
        let both = ProbeConfig::parse(&[
            "strict",
            "--digests=f000",
            "--ld=000",
            "--standalone",
            "--dsp",
        ])
        .unwrap();
        assert_eq!(both.digest_mask, 0xf000);
        assert_eq!(
            KEY_DIGESTS[15],
            (IDENTITY_REL, "FRICO_NATIVE_XR_IDENTITY_SHA256")
        );
        assert!(ProbeConfig::parse(&["strict", "--digests=8000", "--ld=000", "--dsp"]).is_none());
        assert!(
            ProbeConfig::parse(&["strict", "--digests=f000", "--ld=000", "--standalone"]).is_none()
        );
    }

    #[test]
    fn config_rejects_unknown_flags_out_of_range_masks_and_capability_mismatch() {
        assert_eq!(
            ProbeConfig::parse(&["strict", "--digests=7fff", "--ld=fff", "--standalone", "--dsp"]),
            Some(ProbeConfig {
                overlay: false,
                digest_mask: 0x7fff,
                ld_mask: 0xfff,
                standalone: true,
                dsp: true,
                ext_xr: false,
                ext_driver: false,
            })
        );
        // Bit 15 requires standalone.
        assert_eq!(
            ProbeConfig::parse(&["strict", "--digests=8000", "--ld=000"]),
            None
        );
        // Uppercase hex rejected
        assert_eq!(ProbeConfig::parse(&["strict", "--digests=000F", "--ld=000"]), None);
        // Standalone digest bit without --standalone rejected
        assert_eq!(ProbeConfig::parse(&["strict", "--digests=1000", "--ld=000"]), None);
        // DSP digest bit without --dsp rejected
        assert_eq!(ProbeConfig::parse(&["strict", "--digests=4000", "--ld=000"]), None);
        // Unknown mode / duplicate flag / arbitrary path rejected
        assert_eq!(ProbeConfig::parse(&["other", "--digests=0000", "--ld=000"]), None);
        assert_eq!(
            ProbeConfig::parse(&["overlay", "--digests=0000", "--ld=000", "--dsp", "--dsp"]),
            None
        );
        assert_eq!(
            ProbeConfig::parse(&["overlay", "--digests=0000", "--ld=000", "/usr/bin/sh"]),
            None
        );
    }

    #[test]
    fn cleanliness_gate_enforces_legacy_dsp_standalone_mixed_and_refuses_tamper() {
        let write_file = |p: &Path, mode: u32| {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"fixture").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        };

        // Legacy clean root
        let r_leg = temp_root("clean-leg");
        let check_root_cleanliness = |path: &Path, standalone, dsp| {
            super::check_root_cleanliness(path, standalone, dsp, false)
        };
        assert_eq!(check_root_cleanliness(&r_leg, false, false), (true, vec![]));
        write_file(&r_leg.join(DSP_HELPER_REL), 0o755);
        assert!(!check_root_cleanliness(&r_leg, false, false).0);
        // DSP-only passes with exact 0755 dir + 0755 helper
        fs::set_permissions(r_leg.join(STANDALONE_LIBEXEC_DIR), fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(check_root_cleanliness(&r_leg, false, true), (true, vec![]));
        // Bad mode (0777) refused
        fs::set_permissions(r_leg.join(DSP_HELPER_REL), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!check_root_cleanliness(&r_leg, false, true).0);
        fs::set_permissions(r_leg.join(DSP_HELPER_REL), fs::Permissions::from_mode(0o755)).unwrap();
        // Unexpected hidden file in /usr/libexec/frico refused
        write_file(&r_leg.join("usr/libexec/frico/.hidden"), 0o755);
        let (ok, dirty) = check_root_cleanliness(&r_leg, false, true);
        assert!(!ok && dirty.iter().any(|d| d.contains(".hidden")));
        fs::remove_file(r_leg.join("usr/libexec/frico/.hidden")).unwrap();
        // Standalone unit present without standalone flag refused
        write_file(&r_leg.join(STANDALONE_UNIT_REL), 0o644);
        assert!(!check_root_cleanliness(&r_leg, false, true).0);
        // Mixed passes once standalone helper is present with exact modes
        write_file(&r_leg.join(STANDALONE_HELPER_REL), 0o755);
        assert_eq!(check_root_cleanliness(&r_leg, true, true), (true, vec![]));
        assert!(!super::check_root_cleanliness(&r_leg, true, true, true).0);
        write_file(&r_leg.join(IDENTITY_REL), 0o755);
        assert!(super::check_root_cleanliness(&r_leg, true, true, true).0);
        assert!(!check_root_cleanliness(&r_leg, true, true).0);
        fs::remove_file(r_leg.join(IDENTITY_REL)).unwrap();
        // Symlinked helper refused
        fs::remove_file(r_leg.join(DSP_HELPER_REL)).unwrap();
        symlink("pico4-monado-standalone", r_leg.join(DSP_HELPER_REL)).unwrap();
        assert!(!check_root_cleanliness(&r_leg, true, true).0);
        let _ = fs::remove_dir_all(&r_leg);
    }

    #[test]
    fn mountinfo_os_release_and_forced_failure_exit_17() {
        let mi = "22 1 259:0 / / ro,relatime shared:1 - ext4 /dev/nvme0n1 ro,norecovery\n\
                  23 22 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw,size=32768k\n";
        let root_m = parse_mountinfo(mi, "/").unwrap();
        assert_eq!(root_m.fstype, "ext4");
        assert_eq!(root_m.majmin, "259:0");
        assert_eq!(root_m.opts, "ro,relatime,ro,norecovery");
        assert_eq!(parse_mountinfo(mi, "/run").unwrap().fstype, "tmpfs");
        assert_eq!(
            parse_os_release("ID=\"steamos\"\nVERSION_CODENAME=holo\n"),
            ("steamos".to_owned(), "holo".to_owned())
        );
        assert_eq!(
            parse_proc_version("Linux version 7.2.0-pico4 (builder@host) #1 SMP"),
            Some("Linux version 7.2.0-pico4".to_owned())
        );
        assert_eq!(
            parse_probe_mode(Some("normal"), "console=ttyAMA0 FRICO_VM_PROBE_MODE=force-fail"),
            "force-fail"
        );

        let root = temp_root("ff");
        fs::create_dir_all(root.join("proc/1")).unwrap();
        fs::create_dir_all(root.join("proc/self")).unwrap();
        fs::write(root.join("proc/cmdline"), "FRICO_VM_PROBE_MODE=force-fail\n").unwrap();
        fs::write(root.join("proc/self/mountinfo"), mi).unwrap();
        let mut out = Vec::new();
        let code = execute_probe(
            ProbeConfig::parse(&["strict", "--digests=0000", "--ld=000"]).unwrap(),
            &root,
            true,
            None,
            || HandshakeRead::Line("FRICO_PING frico-1234\r".to_owned()),
            &mut out,
        )
        .unwrap();
        assert_eq!(code, ExitCode::from(17));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present\n"));
        assert!(text.contains("FRICO_VM_HANDSHAKE_PONG=frico-1234\n"));
        assert!(text.contains("FRICO_VM_PROBE_MODE=force-fail\n"));
        assert!(text.contains("FRICO_VM_FORCED_FAILURE=1\n"));
        assert!(text.contains("FRICO_VM_RESULT=FAIL\n"));
        assert!(text.contains("FRICO_NATIVE_PROBE_RAN=1\n"));
        let _ = fs::remove_dir_all(&root);
    }
}
