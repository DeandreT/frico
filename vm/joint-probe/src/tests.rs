// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Unit tests for the joint Steam Frame ext4 guest probe contract.

use std::collections::HashMap;
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::command::MAX_STDERR_BYTES;
use crate::options::OPTIONS_REL_PATH;
use crate::probe::{ProbeContext, run, sha256_file};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct RootGuard {
    root: PathBuf,
}

impl RootGuard {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frico-jp-probe-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn set_readonly(&self) {
        fs::set_permissions(&self.root, Permissions::from_mode(0o500)).expect("chmod root 0500");
    }

    fn set_writable(&self) {
        let _ = fs::set_permissions(&self.root, Permissions::from_mode(0o700));
    }
}

impl Drop for RootGuard {
    fn drop(&mut self) {
        self.set_writable();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_file(root: &Path, rel: &str, data: &[u8]) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, data).expect("write fixture file");
    path
}

fn write_exec(root: &Path, rel: &str, body: &str) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(&path)
        .expect("create exec");
    file.write_all(body.as_bytes()).expect("write exec");
    path
}

fn pipe_with_input(input: &[u8]) -> fs::File {
    let mut fds = [-1i32; 2];
    // SAFETY: fds is a valid 2-element array for pipe().
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    if !input.is_empty() {
        // SAFETY: fds[1] is a valid open pipe write end.
        let written = unsafe { libc::write(fds[1], input.as_ptr().cast(), input.len()) };
        assert_eq!(written as usize, input.len());
    }
    // SAFETY: fds[1] is open; closing write end lets reader observe EOF after buffered bytes.
    unsafe {
        libc::close(fds[1]);
    }
    // SAFETY: fds[0] is a freshly opened owned pipe read end.
    unsafe { <fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[0]) }
}

fn parse_fields(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=')
            && k.starts_with("FRICO_VM_")
        {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    map
}

fn extract_block(text: &str, begin: &str, end: &str) -> String {
    let mut active = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if line == begin {
            active = true;
            continue;
        }
        if line == end {
            active = false;
            continue;
        }
        if active {
            lines.push(line);
        }
    }
    lines.join("\n")
}

fn populate_base_root(root: &Path, options: &[u8], cmdline: &str) {
    fs::create_dir_all(root.join("run")).expect("create run");
    write_file(root, OPTIONS_REL_PATH, options);
    write_file(
        root,
        "proc/version",
        b"Linux version 7.2.0-pico4 (overpressure@pico4) #1 SMP PREEMPT\n",
    );
    write_file(
        root,
        "proc/cpuinfo",
        b"processor\t: 0\nCPU architecture: 8\nFeatures\t: fp asimd\n",
    );
    write_file(
        root,
        "proc/self/mountinfo",
        concat!(
            "1 0 0:2 / / rw - rootfs rootfs rw\n",
            "22 1 259:0 / / ro,relatime - ext4 /dev/root ro,norecovery\n",
            "23 22 0:25 / /run rw,nosuid,nodev - tmpfs tmpfs rw,mode=755\n",
        )
        .as_bytes(),
    );
    write_file(root, "proc/cmdline", cmdline.as_bytes());

    let nvme = root.join("sys/devices/virtual/block/nvme0n1");
    fs::create_dir_all(&nvme).expect("create fake nvme0n1");
    fs::create_dir_all(root.join("sys/dev/block")).expect("create sys/dev/block");
    symlink(&nvme, root.join("sys/dev/block/259:0")).expect("link 259:0");

    write_exec(
        root,
        "usr/bin/busybox",
        "#!/bin/sh\nprintf 'BusyBox v1.36.1 (2025-01-01) multi-call binary.\\nUsage...\\n'\n",
    );
    write_file(root, "usr/lib/libm.so.6.real", b"fake-libm");
    symlink("libm.so.6.real", root.join("usr/lib/libm.so.6")).expect("link libm");
    write_file(root, "usr/lib/libdl.so.2", b"fake-libdl");
    write_file(root, "usr/share/frico/assembly-info.json", b"{\"ok\":true}");

    for (rel, body) in [
        (
            "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
            "drv",
        ),
        ("usr/lib/libopenxr_monado.so", "monado-so"),
        ("usr/share/openxr/1/openxr_monado.json", "{\"rt\":1}"),
        ("etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf", "pw"),
        ("usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf", "ucm"),
        (
            "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
            "wifi",
        ),
        ("usr/lib/systemd/network/10-pico4-wlan.link", "link"),
        (
            "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
            "zram",
        ),
        ("usr/bin/pico4-fan", "fan"),
        ("usr/libexec/pico4/battery-guard", "batt"),
        ("usr/share/frico/pico4-target-manifest.json", "{\"t\":1}"),
    ] {
        write_file(root, rel, body.as_bytes());
    }
    fs::create_dir_all(root.join("etc/openxr/1")).expect("create etc/openxr/1");
    symlink(
        "../../../usr/share/openxr/1/openxr_monado.json",
        root.join("etc/openxr/1/active_runtime.json"),
    )
    .expect("link active_runtime");
}

fn populate_xr_and_driver(root: &Path) {
    write_file(root, "usr/lib/libopenxr_loader.so.1.1.53", b"loader");
    symlink(
        "libopenxr_loader.so.1.1.53",
        root.join("usr/lib/libopenxr_loader.so.1"),
    )
    .expect("link loader");
    write_file(root, "usr/lib/libjsoncpp.so.26", b"jsoncpp");
    write_file(root, "usr/lib/libstdc++.so.6", b"stdcxx");
    write_file(root, "usr/lib/libgcc_s.so.1", b"gccs");
    write_file(root, "usr/lib/libfrico_mock_openxr_runtime.so", b"mock");
    write_file(root, "usr/lib/libvulkan.so.1.4.328", b"vulkan");
    symlink("libvulkan.so.1.4.328", root.join("usr/lib/libvulkan.so.1")).expect("link vulkan");
    write_file(root, "usr/bin/monado-service", b"monado-svc");
    write_file(root, "usr/lib/libbasalt.so.2.0.1", b"basalt");

    write_exec(
        root,
        "usr/lib/ld-linux-aarch64.so.1",
        concat!(
            "#!/bin/sh\n",
            "printf '\\tlibc.so.6 => /usr/lib/libc.so.6\\n\\t/usr/lib/ld-linux-aarch64.so.1\\n'\n",
            "if [ \"${LD_WARN:-}\" = \"yes\" ] && [ \"${LD_BIND_NOW:-}\" = \"yes\" ]; then\n",
            "  i=0; while [ $i -lt 180 ]; do printf '0123456789abcdef0123456789abcdef' >&2; i=$((i+1)); done\n",
            "fi\n",
            "exit 0\n",
        ),
    );
    write_exec(
        root,
        "usr/bin/frico-xr-probe",
        concat!(
            "#!/bin/sh\n",
            "case \"${XR_RUNTIME_JSON:-}\" in\n",
            "  *frico_mock_runtime.json)\n",
            "    printf '{\"mode\":\"pos\",\"profile\":\"%s\"}' \"${FRICO_MOCK_PROFILE:-}\"\n",
            "    exit 0\n",
            "    ;;\n",
            "  *does_not_exist_runtime.json)\n",
            "    printf '{\"mode\":\"neg\"}'\n",
            "    exit 1\n",
            "    ;;\n",
            "  \"\")\n",
            "    i=0; while [ $i -lt 180 ]; do printf 'monado-ipc-error-line-0123456789' >&2; i=$((i+1)); done\n",
            "    printf '{\"mode\":\"monado\"}'\n",
            "    exit 1\n",
            "    ;;\n",
            "esac\n",
            "exit 9\n",
        ),
    );
    write_exec(
        root,
        "usr/bin/frico-driver-smoke",
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = \"--vit\" ]; then\n",
            "  printf '{\"vit\":true,\"lc\":\"%s\"}' \"${LC_ALL:-}\"\n",
            "  exit 0\n",
            "fi\n",
            "printf '{\"drv\":true,\"lc\":\"%s\"}' \"${LC_ALL:-}\"\n",
            "exit 0\n",
        ),
    );
}

#[test]
fn baseline_no_xr_passes_and_emits_core_contract() {
    let guard = RootGuard::new("base");
    populate_base_root(
        guard.path(),
        b"FRICOJP1\x00\x00",
        "console=ttyAMA0 FRICO_VM_PROBE_MODE=normal",
    );
    guard.set_readonly();

    let stdin = pipe_with_input(b"FRICO_PING nonce-ok-1\n");
    let ctx = ProbeContext {
        root: guard.path().to_path_buf(),
        invocation_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        probe_mode_env: None,
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.passed);

    let text = String::from_utf8(out).expect("utf8 output");
    let fields = parse_fields(&text);
    assert_eq!(
        fields
            .get("FRICO_VM_JOINT_SERVICE_START")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_SYSTEMD_INVOCATION_ID")
            .map(String::as_str),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        fields.get("FRICO_VM_CPU_ARCH").map(String::as_str),
        Some("8")
    );
    assert_eq!(
        fields.get("FRICO_VM_ROOT_FSTYPE").map(String::as_str),
        Some("ext4")
    );
    assert_eq!(
        fields.get("FRICO_VM_ROOT_BLOCK_DEV").map(String::as_str),
        Some("nvme0n1")
    );
    assert_eq!(
        fields.get("FRICO_VM_ROOT_OPTS").map(String::as_str),
        Some("ro,relatime,ro,norecovery")
    );
    assert_eq!(
        fields.get("FRICO_VM_RUN_FSTYPE").map(String::as_str),
        Some("tmpfs")
    );
    assert_eq!(
        fields.get("FRICO_VM_ROOT_WRITE_RC").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_ASSEMBLY_INFO_PRESENT")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_TARGET_OMITTED_ABSENT")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields.get("FRICO_VM_HANDSHAKE_PONG").map(String::as_str),
        Some("nonce-ok-1")
    );
    assert_eq!(
        fields.get("FRICO_VM_PROBE_MODE").map(String::as_str),
        Some("normal")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("PASS")
    );
    assert_eq!(
        fields.get("FRICO_VM_JOINT_SERVICE_RAN").map(String::as_str),
        Some("1")
    );
    assert!(!fields.contains_key("FRICO_VM_XR_ENABLED"));
    assert!(!fields.contains_key("FRICO_VM_XR_DRIVER_ENABLED"));
    assert_eq!(
        fields
            .get("FRICO_VM_TARGET_ACTIVE_RUNTIME_SHA256")
            .map(String::as_str),
        Some(sha256_file(&guard.path().join("usr/share/openxr/1/openxr_monado.json")).as_str())
    );
    assert_eq!(
        fields.get("FRICO_VM_LIBM_SHA256").map(String::as_str),
        Some(sha256_file(&guard.path().join("usr/lib/libm.so.6.real")).as_str())
    );
}

#[test]
fn xr_and_driver_smoke_pass_cap_stderr_and_clean_run_dirs() {
    let guard = RootGuard::new("xr-drv");
    populate_base_root(
        guard.path(),
        b"FRICOJP1\x03\x0fsteam_frame_ref",
        "console=ttyAMA0",
    );
    populate_xr_and_driver(guard.path());
    guard.set_readonly();

    let stdin = pipe_with_input(b"FRICO_PING xr-nonce-2\r\n");
    let ctx = ProbeContext {
        root: guard.path().to_path_buf(),
        invocation_id: Some("abcdef0123456789abcdef0123456789".to_owned()),
        probe_mode_env: None,
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.passed);

    let text = String::from_utf8(out).expect("utf8 output");
    let fields = parse_fields(&text);
    assert_eq!(
        fields.get("FRICO_VM_XR_ENABLED").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_XR_SIMULATION_MODE")
            .map(String::as_str),
        Some("mock_openxr_runtime")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_POS_RC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_NEG_RC").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_MONADO_RC").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_MONADO_SCOPE").map(String::as_str),
        Some("client_abi_only_no_service_or_hardware")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_XR_MONADO_ACTIVE_LINK")
            .map(String::as_str),
        Some("../../../usr/share/openxr/1/openxr_monado.json")
    );
    assert_eq!(
        fields.get("FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256"),
        fields.get("FRICO_VM_TARGET_ACTIVE_RUNTIME_SHA256")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_DRIVER_ENABLED").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_DRIVER_RC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        fields.get("FRICO_VM_XR_VIT_RC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        fields
            .get("FRICO_VM_XR_LDD_MONADO_SERVICE_RC")
            .map(String::as_str),
        Some("0")
    );

    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_POS_JSON_BEGIN",
            "FRICO_VM_XR_POS_JSON_END"
        ),
        "{\"mode\":\"pos\",\"profile\":\"steam_frame_ref\"}"
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_NEG_JSON_BEGIN",
            "FRICO_VM_XR_NEG_JSON_END"
        ),
        "{\"mode\":\"neg\"}"
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_MONADO_JSON_BEGIN",
            "FRICO_VM_XR_MONADO_JSON_END"
        ),
        "{\"mode\":\"monado\"}"
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_MONADO_STDERR_BEGIN",
            "FRICO_VM_XR_MONADO_STDERR_END"
        )
        .len(),
        MAX_STDERR_BYTES
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_DRIVER_JSON_BEGIN",
            "FRICO_VM_XR_DRIVER_JSON_END"
        ),
        "{\"drv\":true,\"lc\":\"C\"}"
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_VIT_JSON_BEGIN",
            "FRICO_VM_XR_VIT_JSON_END"
        ),
        "{\"vit\":true,\"lc\":\"C\"}"
    );
    assert_eq!(
        extract_block(
            &text,
            "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN",
            "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END"
        )
        .len(),
        MAX_STDERR_BYTES
    );

    assert!(!guard.path().join("run/frico-vm-xr-empty").exists());
    assert!(!guard.path().join("run/frico-vm-xr-empty-run").exists());
    assert!(!guard.path().join("run/frico-vm-driver-home").exists());
}

#[test]
fn force_fail_cmdline_overrides_env_and_exits_17() {
    let guard = RootGuard::new("force-fail");
    populate_base_root(
        guard.path(),
        b"FRICOJP1\x00\x00",
        "FRICO_VM_PROBE_MODE=normal FRICO_VM_PROBE_MODE=force-fail",
    );
    guard.set_readonly();

    let stdin = pipe_with_input(b"FRICO_PING nonce-ff\n");
    let ctx = ProbeContext {
        root: guard.path().to_path_buf(),
        invocation_id: None,
        probe_mode_env: Some("normal".to_owned()),
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 17);
    assert!(!outcome.passed);

    let text = String::from_utf8(out).expect("utf8");
    let fields = parse_fields(&text);
    assert_eq!(
        fields.get("FRICO_VM_PROBE_MODE").map(String::as_str),
        Some("force-fail")
    );
    assert_eq!(
        fields.get("FRICO_VM_FORCED_FAILURE").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(
        fields.get("FRICO_VM_JOINT_SERVICE_RAN").map(String::as_str),
        Some("1")
    );
}

#[test]
fn authentic_failures_exit_18_with_exact_markers() {
    // 1. Missing options file fails closed.
    let missing = RootGuard::new("missing-opt");
    let stdin = pipe_with_input(b"");
    let ctx = ProbeContext {
        root: missing.path().to_path_buf(),
        invocation_id: None,
        probe_mode_env: None,
        handshake_timeout: Duration::from_millis(50),
        child_timeout: Duration::from_secs(2),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 18);
    assert_eq!(outcome.options_error, Some("missing_options"));
    let fields = parse_fields(&String::from_utf8(out).expect("utf8"));
    assert_eq!(
        fields.get("FRICO_VM_OPTIONS_ERROR").map(String::as_str),
        Some("missing_options")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(
        fields.get("FRICO_VM_JOINT_SERVICE_RAN").map(String::as_str),
        Some("1")
    );

    // 2. Writable rootfs fails and cleans up .frico_ro_probe.
    let writable = RootGuard::new("writable");
    populate_base_root(writable.path(), b"FRICOJP1\x00\x00", "");
    let stdin = pipe_with_input(b"FRICO_PING nonce-rw\n");
    let ctx = ProbeContext {
        root: writable.path().to_path_buf(),
        invocation_id: None,
        probe_mode_env: None,
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 18);
    let fields = parse_fields(&String::from_utf8(out).expect("utf8"));
    assert_eq!(
        fields.get("FRICO_VM_ROOT_WRITE_RC").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("FAIL")
    );
    assert!(!writable.path().join(".frico_ro_probe").exists());

    // 3. Forbidden uncropped target path present as dangling symlink fails.
    let uncropped = RootGuard::new("uncropped");
    populate_base_root(uncropped.path(), b"FRICOJP1\x00\x00", "");
    fs::create_dir_all(uncropped.path().join("usr/lib/systemd/system")).expect("mkdir");
    symlink(
        "/nonexistent/target",
        uncropped
            .path()
            .join("usr/lib/systemd/system/pico4-fan.service"),
    )
    .expect("dangling link");
    uncropped.set_readonly();
    let stdin = pipe_with_input(b"FRICO_PING nonce-uncropped\n");
    let ctx = ProbeContext {
        root: uncropped.path().to_path_buf(),
        invocation_id: None,
        probe_mode_env: None,
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 18);
    let fields = parse_fields(&String::from_utf8(out).expect("utf8"));
    assert_eq!(
        fields
            .get("FRICO_VM_TARGET_OMITTED_ABSENT")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("FAIL")
    );

    // 4. Handshake error cases: timeout/EOF, empty_nonce, bad_command.
    for (input, expected_err) in [
        (b"".as_slice(), "timeout"),
        (b"FRICO_PING \n".as_slice(), "empty_nonce"),
        (b"WRONG nonce\n".as_slice(), "bad_command"),
    ] {
        let guard = RootGuard::new(expected_err);
        populate_base_root(guard.path(), b"FRICOJP1\x00\x00", "");
        guard.set_readonly();
        let stdin = pipe_with_input(input);
        let ctx = ProbeContext {
            root: guard.path().to_path_buf(),
            invocation_id: None,
            probe_mode_env: None,
            handshake_timeout: Duration::from_millis(80),
            child_timeout: Duration::from_secs(5),
        };
        let mut out = Vec::new();
        let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
        assert_eq!(outcome.exit_code, 18);
        let fields = parse_fields(&String::from_utf8(out).expect("utf8"));
        assert_eq!(
            fields.get("FRICO_VM_HANDSHAKE_ERROR").map(String::as_str),
            Some(expected_err)
        );
        assert_eq!(
            fields.get("FRICO_VM_RESULT").map(String::as_str),
            Some("FAIL")
        );
    }

    // 5. Unknown FRICO_VM_PROBE_MODE fails closed with exit 18.
    let bad_mode = RootGuard::new("bad-mode");
    populate_base_root(
        bad_mode.path(),
        b"FRICOJP1\x00\x00",
        "FRICO_VM_PROBE_MODE=bogus",
    );
    bad_mode.set_readonly();
    let stdin = pipe_with_input(b"FRICO_PING nonce-bm\n");
    let ctx = ProbeContext {
        root: bad_mode.path().to_path_buf(),
        invocation_id: None,
        probe_mode_env: None,
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    };
    let mut out = Vec::new();
    let outcome = run(&ctx, stdin.as_raw_fd(), &mut out);
    assert_eq!(outcome.exit_code, 18);
    let fields = parse_fields(&String::from_utf8(out).expect("utf8"));
    assert_eq!(
        fields.get("FRICO_VM_PROBE_MODE").map(String::as_str),
        Some("bogus")
    );
    assert_eq!(
        fields.get("FRICO_VM_RESULT").map(String::as_str),
        Some("FAIL")
    );
}
