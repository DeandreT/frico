// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Core joint Steam Frame ext4 guest probe preserving the FRICO_VM_* serial contract.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

use crate::command::run_child;
use crate::options::JointProbeOptions;

const MAX_TEXT_FILE_BYTES: usize = 256 * 1024;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HANDSHAKE_LINE_BYTES: usize = 256;

const JOINT_TARGET_KEY_CHECKS: &[(&str, &str)] = &[
    (
        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        "FRICO_VM_TARGET_DRIVER_MONADO_SHA256",
    ),
    (
        "usr/lib/libopenxr_monado.so",
        "FRICO_VM_TARGET_LIBOPENXR_MONADO_SHA256",
    ),
    (
        "etc/openxr/1/active_runtime.json",
        "FRICO_VM_TARGET_ACTIVE_RUNTIME_SHA256",
    ),
    (
        "usr/share/openxr/1/openxr_monado.json",
        "FRICO_VM_TARGET_OPENXR_MONADO_JSON_SHA256",
    ),
    (
        "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
        "FRICO_VM_TARGET_AUDIO_PIPEWIRE_SHA256",
    ),
    (
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        "FRICO_VM_TARGET_AUDIO_UCM_SHA256",
    ),
    (
        "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
        "FRICO_VM_TARGET_NET_WIFI_SHA256",
    ),
    (
        "usr/lib/systemd/network/10-pico4-wlan.link",
        "FRICO_VM_TARGET_NET_LINK_SHA256",
    ),
    (
        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
        "FRICO_VM_TARGET_ZRAM_SHA256",
    ),
    ("usr/bin/pico4-fan", "FRICO_VM_TARGET_POWER_FAN_SHA256"),
    (
        "usr/libexec/pico4/battery-guard",
        "FRICO_VM_TARGET_POWER_BATT_SHA256",
    ),
    (
        "usr/share/frico/pico4-target-manifest.json",
        "FRICO_VM_TARGET_MANIFEST_SHA256",
    ),
];

const FORBIDDEN_UNCROPPED_TARGET_PATHS: &[&str] = &[
    "usr/lib/systemd/system-preset/50-pico4-base.preset",
    "etc/sysctl.d/50-pico4-memory.conf",
    "usr/lib/systemd/system/pico4-fan.service",
    "usr/lib/systemd/system/pico4-monado.service",
    "usr/lib/systemd/system/pico4-session.service",
];

pub struct ProbeContext {
    pub root: PathBuf,
    pub invocation_id: Option<String>,
    pub probe_mode_env: Option<String>,
    pub handshake_timeout: Duration,
    pub child_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub exit_code: i32,
    pub passed: bool,
    pub options_error: Option<&'static str>,
}

#[derive(Default)]
struct MountInfo {
    root_fstype: String,
    root_source: String,
    root_majmin: String,
    root_opts: String,
    root_block_dev: String,
    run_fstype: String,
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
    let options = match JointProbeOptions::read_from(&ctx.root) {
        Ok(opts) => opts,
        Err(reason) => {
            emit_kv(out, "FRICO_VM_OPTIONS_ERROR", reason);
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            emit_kv(out, "FRICO_VM_JOINT_SERVICE_RAN", "1");
            return ProbeOutcome {
                exit_code: 18,
                passed: false,
                options_error: Some(reason),
            };
        }
    };

    emit_kv(out, "FRICO_VM_JOINT_SERVICE_START", "1");
    emit_kv(
        out,
        "FRICO_VM_SYSTEMD_INVOCATION_ID",
        &sanitize_single_line(ctx.invocation_id.as_deref().unwrap_or("")),
    );

    if let Some(proc_ver) = read_bounded_text(&ctx.root.join("proc/version"), MAX_TEXT_FILE_BYTES) {
        emit_kv(out, "FRICO_VM_PROC_VERSION", &first_line(&proc_ver));
    }

    if let Some(cpuinfo) = read_bounded_text(&ctx.root.join("proc/cpuinfo"), MAX_TEXT_FILE_BYTES) {
        let mut cpu_arch = String::new();
        for raw_line in cpuinfo.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.starts_with("CPU architecture") && cpu_arch.is_empty() {
                if let Some((_, val)) = line.split_once(": ") {
                    cpu_arch = sanitize_single_line(val);
                }
            }
        }
        emit_kv(out, "FRICO_VM_CPU_ARCH", &cpu_arch);
    }

    let busybox = ctx.root.join("usr/bin/busybox");
    let bb_out = run_child(&busybox, &["--help"], &[], false, ctx.child_timeout);
    emit_kv(
        out,
        "FRICO_VM_BUSYBOX_BANNER",
        &first_line(&String::from_utf8_lossy(&bb_out.stdout)),
    );

    emit_kv(out, "FRICO_VM_EXT4_ROOT_MODE", "1");
    let mounts = read_mountinfo(&ctx.root);
    emit_kv(out, "FRICO_VM_ROOT_FSTYPE", &mounts.root_fstype);
    emit_kv(out, "FRICO_VM_ROOT_SOURCE", &mounts.root_source);
    emit_kv(out, "FRICO_VM_ROOT_DEV_MAJMIN", &mounts.root_majmin);
    emit_kv(out, "FRICO_VM_ROOT_BLOCK_DEV", &mounts.root_block_dev);
    emit_kv(out, "FRICO_VM_ROOT_OPTS", &mounts.root_opts);
    emit_kv(out, "FRICO_VM_RUN_FSTYPE", &mounts.run_fstype);

    let root_write_rc = probe_readonly_root(&ctx.root);
    emit_kv(out, "FRICO_VM_ROOT_WRITE_RC", &root_write_rc.to_string());

    let bb_sha = sha256_file(&busybox);
    let libm_sha = sha256_file(&ctx.root.join("usr/lib/libm.so.6"));
    let libdl_sha = sha256_file(&ctx.root.join("usr/lib/libdl.so.2"));
    emit_kv(out, "FRICO_VM_BUSYBOX_SHA256", &bb_sha);
    emit_kv(out, "FRICO_VM_LIBM_SHA256", &libm_sha);
    emit_kv(out, "FRICO_VM_LIBDL_SHA256", &libdl_sha);

    let asm_path = ctx.root.join("usr/share/frico/assembly-info.json");
    if open_regular_file(&asm_path).is_ok() {
        emit_kv(out, "FRICO_VM_ASSEMBLY_INFO_PRESENT", "1");
        emit_kv(
            out,
            "FRICO_VM_ASSEMBLY_INFO_SHA256",
            &sha256_file(&asm_path),
        );
    } else {
        emit_kv(out, "FRICO_VM_ASSEMBLY_INFO_PRESENT", "0");
    }

    for &(rel_path, field_name) in JOINT_TARGET_KEY_CHECKS {
        emit_kv(out, field_name, &sha256_file(&ctx.root.join(rel_path)));
    }

    let omitted_absent = check_omitted_paths_absent(&ctx.root);
    emit_kv(
        out,
        "FRICO_VM_TARGET_OMITTED_ABSENT",
        if omitted_absent { "1" } else { "0" },
    );

    let mut xr_ok = true;
    let mut driver_ok = true;
    if options.enable_xr {
        let profile = options.mock_profile.as_deref().unwrap_or("");
        let (x_ok, d_ok) = run_xr_and_driver_checks(
            ctx,
            profile,
            options.enable_driver_smoke,
            &libm_sha,
            &libdl_sha,
            out,
        );
        xr_ok = x_ok;
        driver_ok = d_ok;
    }

    let handshake_ok = run_handshake(ctx, stdin_fd, out);

    let mode = resolve_probe_mode(ctx);
    match mode {
        ProbeMode::ForceFail => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", "force-fail");
            emit_kv(out, "FRICO_VM_FORCED_FAILURE", "1");
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            emit_kv(out, "FRICO_VM_JOINT_SERVICE_RAN", "1");
            ProbeOutcome {
                exit_code: 17,
                passed: false,
                options_error: None,
            }
        }
        ProbeMode::Invalid(label) => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", &label);
            emit_kv(out, "FRICO_VM_RESULT", "FAIL");
            emit_kv(out, "FRICO_VM_JOINT_SERVICE_RAN", "1");
            ProbeOutcome {
                exit_code: 18,
                passed: false,
                options_error: None,
            }
        }
        ProbeMode::Normal => {
            emit_kv(out, "FRICO_VM_PROBE_MODE", "normal");
            let passed = mounts.root_fstype == "ext4"
                && root_write_rc != 0
                && omitted_absent
                && handshake_ok
                && xr_ok
                && driver_ok;
            emit_kv(out, "FRICO_VM_RESULT", if passed { "PASS" } else { "FAIL" });
            emit_kv(out, "FRICO_VM_JOINT_SERVICE_RAN", "1");
            ProbeOutcome {
                exit_code: if passed { 0 } else { 18 },
                passed,
                options_error: None,
            }
        }
    }
}

fn probe_readonly_root(root: &Path) -> i32 {
    let probe_path = root.join(".frico_ro_probe");
    let write_succeeded = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&probe_path)
        .and_then(|mut file| file.write_all(b"ro-probe\n"))
        .is_ok();
    if write_succeeded {
        let _ = fs::remove_file(&probe_path);
        0
    } else {
        1
    }
}

fn check_omitted_paths_absent(root: &Path) -> bool {
    FORBIDDEN_UNCROPPED_TARGET_PATHS.iter().all(|rel| {
        matches!(
            fs::symlink_metadata(root.join(rel)),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        )
    })
}

fn run_xr_and_driver_checks(
    ctx: &ProbeContext,
    mock_profile: &str,
    enable_driver_smoke: bool,
    libm_sha: &str,
    libdl_sha: &str,
    out: &mut impl Write,
) -> (bool, bool) {
    let ldso = ctx.root.join("usr/lib/ld-linux-aarch64.so.1");
    let xr_loader = ctx.root.join("usr/lib/libopenxr_loader.so.1");
    let xr_probe = ctx.root.join("usr/bin/frico-xr-probe");
    let xr_mock = ctx.root.join("usr/lib/libfrico_mock_openxr_runtime.so");
    let monado_so = ctx.root.join("usr/lib/libopenxr_monado.so");
    let active_rt = ctx.root.join("etc/openxr/1/active_runtime.json");

    emit_kv(out, "FRICO_VM_XR_ENABLED", "1");
    emit_kv(out, "FRICO_VM_XR_SIMULATION_MODE", "mock_openxr_runtime");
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
    emit_kv(out, "FRICO_VM_XR_LIBM_SHA256", libm_sha);
    emit_kv(out, "FRICO_VM_XR_LIBDL_SHA256", libdl_sha);
    emit_kv(out, "FRICO_VM_XR_PROBE_SHA256", &sha256_file(&xr_probe));
    emit_kv(out, "FRICO_VM_XR_MOCK_SHA256", &sha256_file(&xr_mock));

    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_XR_LDD_LOADER_BEGIN",
        "FRICO_VM_XR_LDD_LOADER_END",
        &ldso,
        &xr_loader,
    );
    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_XR_LDD_PROBE_BEGIN",
        "FRICO_VM_XR_LDD_PROBE_END",
        &ldso,
        &xr_probe,
    );

    // Use systemd-managed /run tmpfs (never mount over /run and never write to RO /).
    let xr_empty = ctx.root.join("run/frico-vm-xr-empty");
    let xr_empty_run = ctx.root.join("run/frico-vm-xr-empty-run");
    let _ = fs::create_dir_all(&xr_empty);
    let _ = fs::create_dir_all(&xr_empty_run);
    let xr_empty_s = xr_empty.to_string_lossy().into_owned();
    let xr_empty_run_s = xr_empty_run.to_string_lossy().into_owned();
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
        ("XDG_RUNTIME_DIR", xr_empty_run_s.as_str()),
        ("XDG_CONFIG_HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_DIRS", xr_empty_s.as_str()),
        ("XDG_DATA_HOME", xr_empty_s.as_str()),
        ("XDG_DATA_DIRS", xr_empty_s.as_str()),
        ("XR_API_LAYER_PATH", xr_empty_s.as_str()),
        ("XR_RUNTIME_JSON", pos_runtime.as_str()),
        ("FRICO_MOCK_PROFILE", mock_profile),
    ];
    emit_line(out, "FRICO_VM_XR_POS_JSON_BEGIN");
    let pos = run_child(
        &xr_probe,
        &["--format", "json"],
        &pos_env,
        false,
        ctx.child_timeout,
    );
    write_raw_block(out, &pos.stdout, true);
    emit_line(out, "FRICO_VM_XR_POS_JSON_END");
    emit_kv(out, "FRICO_VM_XR_POS_RC", &pos.code.to_string());

    let neg_env = [
        ("HOME", xr_empty_s.as_str()),
        ("XDG_RUNTIME_DIR", xr_empty_run_s.as_str()),
        ("XDG_CONFIG_HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_DIRS", xr_empty_s.as_str()),
        ("XDG_DATA_HOME", xr_empty_s.as_str()),
        ("XDG_DATA_DIRS", xr_empty_s.as_str()),
        ("XR_API_LAYER_PATH", xr_empty_s.as_str()),
        ("XR_RUNTIME_JSON", neg_runtime.as_str()),
    ];
    emit_line(out, "FRICO_VM_XR_NEG_JSON_BEGIN");
    let neg = run_child(
        &xr_probe,
        &["--format", "json"],
        &neg_env,
        false,
        ctx.child_timeout,
    );
    write_raw_block(out, &neg.stdout, true);
    emit_line(out, "FRICO_VM_XR_NEG_JSON_END");
    emit_kv(out, "FRICO_VM_XR_NEG_RC", &neg.code.to_string());

    // Real PICO 4 Monado OpenXR client-ABI check via active_runtime.json (XR_RUNTIME_JSON unset).
    emit_kv(
        out,
        "FRICO_VM_XR_MONADO_SCOPE",
        "client_abi_only_no_service_or_hardware",
    );
    let active_link = fs::read_link(&active_rt)
        .ok()
        .map(|p| sanitize_single_line(&p.to_string_lossy()))
        .unwrap_or_default();
    emit_kv(out, "FRICO_VM_XR_MONADO_ACTIVE_LINK", &active_link);
    emit_kv(
        out,
        "FRICO_VM_XR_LIBVULKAN_SHA256",
        &sha256_file(&ctx.root.join("usr/lib/libvulkan.so.1")),
    );
    emit_ldd_block(
        ctx,
        out,
        "FRICO_VM_XR_LDD_MONADO_BEGIN",
        "FRICO_VM_XR_LDD_MONADO_END",
        &ldso,
        &monado_so,
    );

    let monado_env = [
        ("HOME", xr_empty_s.as_str()),
        ("XDG_RUNTIME_DIR", xr_empty_run_s.as_str()),
        ("XDG_CONFIG_HOME", xr_empty_s.as_str()),
        ("XDG_CONFIG_DIRS", xr_empty_s.as_str()),
        ("XDG_DATA_HOME", xr_empty_s.as_str()),
        ("XDG_DATA_DIRS", xr_empty_s.as_str()),
        ("XR_API_LAYER_PATH", xr_empty_s.as_str()),
    ];
    emit_line(out, "FRICO_VM_XR_MONADO_JSON_BEGIN");
    let monado = run_child(
        &xr_probe,
        &["--format", "json"],
        &monado_env,
        true,
        ctx.child_timeout,
    );
    write_raw_block(out, &monado.stdout, true);
    emit_line(out, "FRICO_VM_XR_MONADO_JSON_END");
    emit_kv(out, "FRICO_VM_XR_MONADO_RC", &monado.code.to_string());

    emit_line(out, "FRICO_VM_XR_MONADO_STDERR_BEGIN");
    write_raw_block(out, &monado.stderr, true);
    emit_line(out, "FRICO_VM_XR_MONADO_STDERR_END");

    emit_kv(
        out,
        "FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256",
        &sha256_file(&active_rt),
    );

    let _ = fs::remove_dir_all(&xr_empty);
    let _ = fs::remove_dir_all(&xr_empty_run);

    let xr_ok = pos.code == 0 && neg.code == 1 && monado.code == 1;
    let driver_ok = if enable_driver_smoke {
        run_driver_smoke_checks(ctx, &ldso, out)
    } else {
        true
    };
    (xr_ok, driver_ok)
}

fn run_driver_smoke_checks(ctx: &ProbeContext, ldso: &Path, out: &mut impl Write) -> bool {
    let drv_probe = ctx.root.join("usr/bin/frico-driver-smoke");
    let monado_svc = ctx.root.join("usr/bin/monado-service");
    let basalt_so = ctx.root.join("usr/lib/libbasalt.so.2.0.1");
    let driver_monado = ctx
        .root
        .join("usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so");

    emit_kv(out, "FRICO_VM_XR_DRIVER_ENABLED", "1");
    emit_kv(
        out,
        "FRICO_VM_XR_DRIVER_PROBE_SHA256",
        &sha256_file(&drv_probe),
    );
    emit_kv(
        out,
        "FRICO_VM_XR_MONADO_SERVICE_SHA256",
        &sha256_file(&monado_svc),
    );
    emit_kv(out, "FRICO_VM_XR_BASALT_SHA256", &sha256_file(&basalt_so));

    let drv_home = ctx.root.join("run/frico-vm-driver-home");
    let _ = fs::create_dir_all(&drv_home);
    let drv_home_s = drv_home.to_string_lossy().into_owned();
    let drv_env = [
        ("HOME", drv_home_s.as_str()),
        ("XDG_CONFIG_HOME", drv_home_s.as_str()),
        ("XDG_DATA_HOME", drv_home_s.as_str()),
        ("LC_ALL", "C"),
    ];

    let driver_monado_s = driver_monado.to_string_lossy().into_owned();
    emit_line(out, "FRICO_VM_XR_DRIVER_JSON_BEGIN");
    let drv = run_child(
        &drv_probe,
        &[driver_monado_s.as_str()],
        &drv_env,
        false,
        ctx.child_timeout,
    );
    write_raw_block(out, &drv.stdout, true);
    emit_line(out, "FRICO_VM_XR_DRIVER_JSON_END");
    emit_kv(out, "FRICO_VM_XR_DRIVER_RC", &drv.code.to_string());

    let basalt_s = basalt_so.to_string_lossy().into_owned();
    emit_line(out, "FRICO_VM_XR_VIT_JSON_BEGIN");
    let vit = run_child(
        &drv_probe,
        &["--vit", basalt_s.as_str()],
        &drv_env,
        false,
        ctx.child_timeout,
    );
    write_raw_block(out, &vit.stdout, true);
    emit_line(out, "FRICO_VM_XR_VIT_JSON_END");
    emit_kv(out, "FRICO_VM_XR_VIT_RC", &vit.code.to_string());

    let monado_svc_s = monado_svc.to_string_lossy().into_owned();
    let ldd_env = [("LD_WARN", "yes"), ("LD_BIND_NOW", "yes")];
    emit_line(out, "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN");
    let svc_ldd = run_child(
        ldso,
        &["--list", monado_svc_s.as_str()],
        &ldd_env,
        true,
        ctx.child_timeout,
    );
    write_raw_block(out, &svc_ldd.stdout, false);
    emit_line(out, "FRICO_VM_XR_LDD_MONADO_SERVICE_END");
    emit_kv(
        out,
        "FRICO_VM_XR_LDD_MONADO_SERVICE_RC",
        &svc_ldd.code.to_string(),
    );

    emit_line(out, "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN");
    write_raw_block(out, &svc_ldd.stderr, true);
    emit_line(out, "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END");

    let _ = fs::remove_dir_all(&drv_home);

    drv.code == 0 && vit.code == 0 && svc_ldd.code == 0
}

fn emit_ldd_block(
    ctx: &ProbeContext,
    out: &mut impl Write,
    begin: &str,
    end: &str,
    ldso: &Path,
    target: &Path,
) {
    let target_s = target.to_string_lossy().into_owned();
    emit_line(out, begin);
    let res = run_child(
        ldso,
        &["--list", target_s.as_str()],
        &[],
        false,
        ctx.child_timeout,
    );
    write_raw_block(out, &res.stdout, false);
    emit_line(out, end);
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
        // SAFETY: pfd points to one valid pollfd struct for the open stdin_fd.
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

fn read_mountinfo(root: &Path) -> MountInfo {
    let mut info = MountInfo::default();
    let Some(content) = read_bounded_text(&root.join("proc/self/mountinfo"), MAX_TEXT_FILE_BYTES)
    else {
        return info;
    };
    for raw_line in content.lines() {
        let fields: Vec<&str> = raw_line.split_ascii_whitespace().collect();
        let Some(&mp) = fields.get(4) else {
            continue;
        };
        if mp != "/" && mp != "/run" {
            continue;
        }
        let majmin = fields.get(2).copied().unwrap_or("");
        let vfs_opts = fields.get(5).copied().unwrap_or("");
        let Some(rel_sep) = fields.iter().skip(6).position(|&tok| tok == "-") else {
            continue;
        };
        let sep = 6 + rel_sep;
        let fst = fields.get(sep + 1).copied().unwrap_or("");
        let src = fields.get(sep + 2).copied().unwrap_or("");
        let sopts = fields.get(sep + 3).copied().unwrap_or("");
        if mp == "/" {
            info.root_majmin = sanitize_single_line(majmin);
            info.root_fstype = sanitize_single_line(fst);
            info.root_source = sanitize_single_line(src);
            info.root_opts = sanitize_single_line(&format!("{vfs_opts},{sopts}"));
        } else {
            info.run_fstype = sanitize_single_line(fst);
        }
    }
    if is_valid_majmin(&info.root_majmin) {
        let sys_link = root.join("sys/dev/block").join(&info.root_majmin);
        if let Ok(resolved) = fs::canonicalize(&sys_link)
            && let Some(name) = resolved.file_name()
        {
            info.root_block_dev = sanitize_single_line(&name.to_string_lossy());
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
    if let Some(cmdline) = read_bounded_text(&ctx.root.join("proc/cmdline"), MAX_TEXT_FILE_BYTES) {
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
    // Follows SONAME/config symlinks (e.g. active_runtime.json, libopenxr_loader.so.1);
    // O_NONBLOCK avoids blocking on FIFOs before fstat verifies S_IFREG.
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

fn read_bounded_text(path: &Path, limit: usize) -> Option<String> {
    let file = open_regular_file(path).ok()?;
    let mut buf = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > limit {
        buf.truncate(limit);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .map(sanitize_single_line)
        .unwrap_or_default()
}

fn sanitize_single_line(text: &str) -> String {
    text.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn emit_line(out: &mut impl Write, line: &str) {
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

fn emit_kv(out: &mut impl Write, key: &str, value: &str) {
    let _ = out.write_all(key.as_bytes());
    let _ = out.write_all(b"=");
    let _ = out.write_all(value.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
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

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}
