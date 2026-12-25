// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::env;
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::options::{BootProbeOptions, OPTIONS_FILENAME};
use crate::probe::{ProbeContext, UnameInfo, run, sha256_file};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct Scratch {
    root: PathBuf,
    locked_root: bool,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!(
            "frico-boot-probe-test-{}-{}-{}",
            label,
            process::id(),
            id
        ));
        fs::create_dir_all(&root).unwrap();
        Self {
            root,
            locked_root: false,
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, data).unwrap();
        full
    }

    fn write_exec(&self, rel: &str, script: &str) -> PathBuf {
        let full = self.write(rel, script.as_bytes());
        fs::set_permissions(&full, fs::Permissions::from_mode(0o755)).unwrap();
        full
    }

    fn make_root_readonly(&mut self) {
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o555)).unwrap();
        self.locked_root = true;
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.locked_root {
            let _ = fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn encode_options(ext4: bool, xr: bool, profile: Option<&str>) -> Vec<u8> {
    let mut out = b"FRICOBP1".to_vec();
    let flags = u8::from(ext4) | (u8::from(xr) << 1);
    out.push(flags);
    match profile {
        Some(p) => {
            out.push(p.len() as u8);
            out.extend_from_slice(p.as_bytes());
        }
        None => out.push(0),
    }
    out
}

fn pipe_pair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds has space for two ints.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: pipe succeeded and returned two owned descriptors.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn populate_base_fixture(s: &Scratch, ext4: bool, xr: bool) {
    s.write(
        "proc/version",
        b"Linux version 6.12.117+deb13-arm64 (test@synthetic) #1 SMP\n",
    );
    s.write(
        "proc/cpuinfo",
        b"processor\t: 0\nFeatures\t: fp asimd evtstrm aes\nCPU architecture: 8\n",
    );
    s.write("etc/os-release", b"NAME=Holo\nID=steamos\n");
    s.write("proc/cmdline", b"console=ttyAMA0,115200 quiet\n");
    fs::create_dir_all(s.path().join("tmp")).unwrap();
    fs::create_dir_all(s.path().join("run")).unwrap();

    s.write_exec(
        "usr/bin/getconf",
        "#!/bin/sh\ncase \"$1\" in\nPAGESIZE) echo 4096 ;;\nLONG_BIT) echo 64 ;;\nGNU_LIBC_VERSION) echo 'glibc 2.42' ;;\nesac\n",
    );
    s.write_exec(
        "usr/bin/bash",
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)'\n  exit 0\nfi\nif [ \"$1\" = \"-c\" ]; then\n  case \"$2\" in\n    *BASH_VERSION*) printf '5.3.3(1)-release\\naarch64-unknown-linux-gnu\\n'; exit 0 ;;\n    'exit 42') exit 42 ;;\n  esac\nfi\nif [ ! -e \"$1\" ]; then exit 127; fi\nexit 0\n",
    );
    s.write_exec(
        "usr/lib/ld-linux-aarch64.so.1",
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'ld.so (Arch Linux glibc 2.42) stable release version 2.42.'\n  exit 0\nfi\nif [ \"$1\" = \"--list\" ]; then\n  case \"$2\" in\n    *bash)\n      printf '\\tlibreadline.so.8 => /usr/lib/libreadline.so.8\\n\\tlibc.so.6 => /usr/lib/libc.so.6\\n\\tlibncursesw.so.6 => /usr/lib/libncursesw.so.6\\n\\tld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1\\n'\n      ;;\n    *libopenxr_loader*)\n      printf '\\tlibjsoncpp.so.26 => /usr/lib/libjsoncpp.so.26\\n\\tlibstdc++.so.6 => /usr/lib/libstdc++.so.6\\n\\tlibgcc_s.so.1 => /usr/lib/libgcc_s.so.1\\n\\tlibm.so.6 => /usr/lib/libm.so.6\\n\\tlibc.so.6 => /usr/lib/libc.so.6\\n\\tld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1\\n'\n      ;;\n    *frico-xr-probe)\n      printf '\\tlibc.so.6 => /usr/lib/libc.so.6\\n\\tld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1\\n'\n      ;;\n  esac\n  exit 0\nfi\n",
    );
    s.write_exec(
        "usr/lib/libc.so.6",
        "#!/bin/sh\necho 'GNU C Library (GNU libc) stable release version 2.42.'\n",
    );
    s.write_exec(
        "usr/bin/busybox",
        "#!/bin/sh\necho 'BusyBox v1.36.1 (2025-11-18) multi-call binary.'\n",
    );

    if ext4 {
        s.write(
            "proc/self/mountinfo",
            b"18 1 259:0 / / ro,relatime - ext4 /dev/nvme0n1 ro,noload\n",
        );
        fs::create_dir_all(s.path().join("sys/devices/virtual/block/nvme0n1")).unwrap();
        fs::create_dir_all(s.path().join("sys/dev/block")).unwrap();
        symlink(
            "../../devices/virtual/block/nvme0n1",
            s.path().join("sys/dev/block/259:0"),
        )
        .unwrap();
        s.write("usr/share/frico/assembly-info.json", b"{\"ok\":true}\n");
        s.write(
            "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
            b"[zram0]\n",
        );
        s.write("etc/sysctl.d/50-pico4-memory.conf", b"vm.swappiness=10\n");
        s.write(
            "usr/lib/systemd/system-preset/50-pico4-base.preset",
            b"enable zram\n",
        );
    }

    if xr {
        s.write("usr/lib/libopenxr_loader.so.1.1.53", b"synthetic-loader");
        symlink(
            "libopenxr_loader.so.1.1.53",
            s.path().join("usr/lib/libopenxr_loader.so.1"),
        )
        .unwrap();
        s.write("usr/lib/libjsoncpp.so.26", b"synthetic-jsoncpp");
        s.write("usr/lib/libstdc++.so.6.0.34", b"synthetic-stdcxx");
        symlink(
            "libstdc++.so.6.0.34",
            s.path().join("usr/lib/libstdc++.so.6"),
        )
        .unwrap();
        s.write("usr/lib/libgcc_s.so.1", b"synthetic-gccs");
        s.write("usr/lib/libm.so.6", b"synthetic-libm");
        s.write("usr/lib/libdl.so.2", b"synthetic-libdl");
        s.write("usr/lib/libfrico_mock_openxr_runtime.so", b"synthetic-mock");
        s.write("etc/openxr/frico_mock_runtime.json", b"{}\n");
        s.write_exec(
            "usr/bin/frico-xr-probe",
            "#!/bin/sh\nif [ \"$XR_RUNTIME_JSON\" = \"${XR_RUNTIME_JSON%does_not_exist_runtime.json}\" ]; then\n  printf '{\"loader\":{\"available\":true,\"mode\":\"dlopen\"},\"runtime\":{\"available\":true,\"name\":\"Frico Mock SteamFrame Ref\",\"version\":\"2.19.0\",\"negotiated_api_version\":\"1.1\"},\"hmd\":{\"available\":true,\"tracking_capabilities\":{\"orientation_tracking\":true,\"position_tracking\":true,\"hand_tracking_supported\":true,\"eye_gaze_interaction_supported\":true,\"user_presence_supported\":true}},\"stereo_view_configuration\":{\"available\":true,\"view_count\":2,\"views\":[{\"recommended_image_rect_width\":2160,\"recommended_image_rect_height\":2160}]},\"display_refresh_rate\":{\"extension_advertised\":true,\"query_status\":\"enumerated_headless\",\"supported_rates_hz\":[72.0,90.0,120.0,144.0]},\"interaction_profile_checks\":{\"profiles\":[{\"profile\":\"/interaction_profiles/khr/simple_controller\",\"status\":\"accepted\"},{\"profile\":\"/interaction_profiles/bytedance/pico4_controller\",\"status\":\"accepted\"},{\"profile\":\"/interaction_profiles/valve/index_controller\",\"status\":\"accepted\"},{\"profile\":\"/interaction_profiles/khr/generic_controller\",\"status\":\"accepted\"}]},\"validation_scope\":{\"privacy_and_safety\":{\"read_only_no_settings_changes\":true}},\"profile\":\"%s\"}\\n' \"$FRICO_MOCK_PROFILE\"\n  exit 0\nelse\n  printf '{\"loader\":{\"available\":true,\"mode\":\"dlopen\"},\"runtime\":{\"available\":false,\"enumerate_extensions_result\":\"XR_ERROR_RUNTIME_UNAVAILABLE\"},\"hmd\":{\"available\":false},\"display_refresh_rate\":{\"query_status\":\"skipped_no_runtime\"}}\\n'\n  exit 1\nfi\n",
        );
    }
}

fn default_ctx(root: &Path, is_initramfs: bool, mode_env: Option<&str>) -> ProbeContext {
    ProbeContext {
        root: root.to_path_buf(),
        is_live_guest: false,
        root_fs_is_initramfs: Some(is_initramfs),
        probe_mode_env: mode_env.map(ToOwned::to_owned),
        uname: UnameInfo {
            sysname: "Linux".into(),
            machine: "aarch64".into(),
            release: if is_initramfs {
                "6.12.117+deb13-arm64".into()
            } else {
                "7.2.0-pico4".into()
            },
        },
        handshake_timeout: Duration::from_secs(2),
        child_timeout: Duration::from_secs(5),
    }
}

fn run_with_stdin(ctx: &ProbeContext, input: &[u8]) -> (crate::probe::ProbeOutcome, String) {
    let (r_fd, w_fd) = pipe_pair();
    let payload = input.to_vec();
    let writer = thread::spawn(move || {
        let mut f = fs::File::from(w_fd);
        if !payload.is_empty() {
            let _ = f.write_all(&payload);
            let _ = f.flush();
        }
    });
    let mut out = Vec::new();
    let outcome = run(ctx, r_fd.as_raw_fd(), &mut out);
    drop(r_fd);
    writer.join().unwrap();
    (outcome, String::from_utf8(out).unwrap())
}

#[test]
fn options_parser_enforces_exact_frame_and_cross_mode_rules() {
    assert_eq!(
        BootProbeOptions::parse(&encode_options(false, false, None)),
        Ok(BootProbeOptions {
            expect_ext4_root: false,
            enable_xr: false,
            mock_profile: None,
        })
    );
    assert_eq!(
        BootProbeOptions::parse(&encode_options(true, true, Some("steam_frame_ref"))),
        Ok(BootProbeOptions {
            expect_ext4_root: true,
            enable_xr: true,
            mock_profile: Some("steam_frame_ref".into()),
        })
    );

    // Bad magic, truncated, unknown flag, trailing byte, cross-mode profile, empty XR profile, bad chars
    let mut trailing = encode_options(false, false, None);
    trailing.push(0);
    let mut bad_flag = encode_options(false, false, None);
    bad_flag[8] = 0x04;
    let mut over_len = b"FRICOBP1".to_vec();
    over_len.extend_from_slice(&[0x02, 65]);
    over_len.extend_from_slice(&[b'a'; 65]);

    for invalid in [
        b"WRONGMAG\x00\x00".to_vec(),
        b"FRICOBP1\x00".to_vec(),
        trailing,
        bad_flag,
        encode_options(false, false, Some("steam_frame_ref")),
        encode_options(false, true, None),
        encode_options(false, true, Some("")),
        encode_options(false, true, Some("../evil")),
        encode_options(false, true, Some("bad profile")),
        encode_options(false, true, Some("bad\nline")),
        over_len,
    ] {
        assert_eq!(
            BootProbeOptions::parse(&invalid),
            Err("malformed_options"),
            "expected refusal for {invalid:?}"
        );
    }

    // Filesystem guards: missing, symlink, oversized, directory
    let s = Scratch::new("opts");
    assert_eq!(
        BootProbeOptions::read_from(s.path()),
        Err("missing_options")
    );

    let real = s.write("real-opts", &encode_options(false, false, None));
    symlink(&real, s.path().join(OPTIONS_FILENAME)).unwrap();
    assert_eq!(
        BootProbeOptions::read_from(s.path()),
        Err("symlink_options")
    );
    fs::remove_file(s.path().join(OPTIONS_FILENAME)).unwrap();

    fs::create_dir(s.path().join(OPTIONS_FILENAME)).unwrap();
    assert_eq!(
        BootProbeOptions::read_from(s.path()),
        Err("invalid_options_file")
    );
    fs::remove_dir(s.path().join(OPTIONS_FILENAME)).unwrap();

    s.write(OPTIONS_FILENAME, &[b'A'; 100]);
    assert_eq!(
        BootProbeOptions::read_from(s.path()),
        Err("options_oversized")
    );
}

#[test]
fn baseline_initramfs_parity_and_no_cross_mode_leakage() {
    let s = Scratch::new("baseline");
    // Stage ext4 AND XR files on disk while configuring baseline initramfs only:
    // neither ext4 nor XR probes may run.
    populate_base_fixture(&s, true, true);
    s.write(OPTIONS_FILENAME, &encode_options(false, false, None));

    let ctx = default_ctx(s.path(), true, Some("normal"));
    let (outcome, transcript) = run_with_stdin(&ctx, b"FRICO_PING nonce-base-1\n");
    assert!(outcome.passed, "transcript:\n{transcript}");
    assert!(transcript.contains("FRICO_VM_BOOT_START=1\n"));
    assert!(transcript.contains("FRICO_VM_UNAME_S=Linux\n"));
    assert!(transcript.contains("FRICO_VM_UNAME_M=aarch64\n"));
    assert!(transcript.contains("FRICO_VM_PAGESIZE=4096\n"));
    assert!(transcript.contains("FRICO_VM_LONG_BIT=64\n"));
    assert!(transcript.contains("FRICO_VM_GLIBC_CONF=glibc 2.42\n"));
    assert!(transcript.contains("FRICO_VM_BASH_VERSION=5.3.3(1)-release\n"));
    assert!(transcript.contains("FRICO_VM_MACHTYPE=aarch64-unknown-linux-gnu\n"));
    assert!(transcript.contains("FRICO_VM_OS_RELEASE_ID=steamos\n"));
    assert!(transcript.contains(&format!(
        "FRICO_VM_BASH_SHA256={}\n",
        sha256_file(&s.path().join("usr/bin/bash"))
    )));
    assert!(transcript.contains("FRICO_VM_HANDSHAKE_READY\n"));
    assert!(transcript.contains("FRICO_VM_HANDSHAKE_PONG=nonce-base-1\n"));
    assert!(transcript.contains("FRICO_VM_FAIL_EXIT_RC=42\n"));
    assert!(transcript.contains("FRICO_VM_FAIL_MISSING_RC=127\n"));
    assert!(transcript.contains("FRICO_VM_PROBE_MODE=normal\n"));
    assert!(transcript.contains("FRICO_VM_RESULT=PASS\n"));
    assert!(transcript.contains("FRICO_VM_SHUTDOWN_REQUEST=1\n"));

    // Cross-mode isolation: no ext4 or XR markers, and no ro-probe file created.
    assert!(!transcript.contains("FRICO_VM_EXT4_ROOT_MODE="));
    assert!(!transcript.contains("FRICO_VM_XR_ENABLED="));
    assert!(!s.path().join(".frico_ro_probe").exists());

    // Cross-mode refusal: initramfs options on a non-initramfs root must fail closed immediately.
    let bad_ctx = default_ctx(s.path(), false, Some("normal"));
    let (bad_outcome, bad_tx) = run_with_stdin(&bad_ctx, b"FRICO_PING unused\n");
    assert!(!bad_outcome.passed);
    assert_eq!(bad_outcome.options_error, Some("unexpected_root_fs"));
    assert!(bad_tx.contains("FRICO_VM_OPTIONS_ERROR=unexpected_root_fs\n"));
    assert!(bad_tx.contains("FRICO_VM_RESULT=FAIL\n"));
    assert!(!bad_tx.contains("FRICO_VM_BOOT_START=1\n"));

    if let Ok(dir) = env::var("FRICO_BOOT_PROBE_TRANSCRIPT_DIR") {
        let target = PathBuf::from(dir);
        fs::write(target.join("baseline.console"), &transcript).unwrap();
        let digests = format!(
            "bash={}\nlibc={}\nldso={}\nbusybox={}\n",
            sha256_file(&s.path().join("usr/bin/bash")),
            sha256_file(&s.path().join("usr/lib/libc.so.6")),
            sha256_file(&s.path().join("usr/lib/ld-linux-aarch64.so.1")),
            sha256_file(&s.path().join("usr/bin/busybox")),
        );
        fs::write(target.join("baseline.digests"), digests).unwrap();
    }
}

#[test]
fn ext4_and_xr_modes_match_contract_and_catch_writable_or_bad_fs() {
    let mut s = Scratch::new("ext4xr");
    populate_base_fixture(&s, true, true);
    s.write(
        OPTIONS_FILENAME,
        &encode_options(true, true, Some("steam_frame_ref")),
    );
    s.make_root_readonly();

    let ctx = default_ctx(s.path(), false, Some("normal"));
    let (outcome, transcript) = run_with_stdin(&ctx, b"FRICO_PING ext4-xr-ok\r\n");
    assert!(outcome.passed, "transcript:\n{transcript}");
    assert!(transcript.contains("FRICO_VM_EXT4_ROOT_MODE=1\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_FSTYPE=ext4\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_SOURCE=/dev/nvme0n1\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_DEV_MAJMIN=259:0\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_BLOCK_DEV=nvme0n1\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_OPTS=ro,relatime,ro,noload\n"));
    assert!(transcript.contains("FRICO_VM_ROOT_WRITE_RC=1\n"));
    assert!(transcript.contains("FRICO_VM_ASSEMBLY_INFO_PRESENT=1\n"));
    assert!(transcript.contains(&format!(
        "FRICO_VM_XR_LOADER_SHA256={}\n",
        sha256_file(&s.path().join("usr/lib/libopenxr_loader.so.1.1.53"))
    )));
    assert!(transcript.contains("FRICO_VM_XR_ENABLED=1\n"));
    assert!(transcript.contains("\"profile\":\"steam_frame_ref\""));
    assert!(transcript.contains("FRICO_VM_XR_POS_RC=0\n"));
    assert!(transcript.contains("FRICO_VM_XR_NEG_RC=1\n"));
    assert!(transcript.contains("FRICO_VM_HANDSHAKE_PONG=ext4-xr-ok\n"));
    assert!(transcript.contains("FRICO_VM_RESULT=PASS\n"));

    if let Ok(dir) = env::var("FRICO_BOOT_PROBE_TRANSCRIPT_DIR") {
        let target = PathBuf::from(dir);
        fs::write(target.join("ext4_xr.console"), &transcript).unwrap();
        let digests = format!(
            "usr/bin/bash={}\nusr/lib/libc.so.6={}\nusr/lib/ld-linux-aarch64.so.1={}\nusr/bin/busybox={}\nusr/lib/systemd/zram-generator.conf.d/50-pico4.conf={}\netc/sysctl.d/50-pico4-memory.conf={}\nusr/lib/systemd/system-preset/50-pico4-base.preset={}\nusr/lib/libopenxr_loader.so.1.1.53={}\nusr/lib/libjsoncpp.so.26={}\nusr/lib/libstdc++.so.6.0.34={}\nusr/lib/libgcc_s.so.1={}\nusr/lib/libm.so.6={}\nusr/lib/libdl.so.2={}\nusr/bin/frico-xr-probe={}\nusr/lib/libfrico_mock_openxr_runtime.so={}\n",
            sha256_file(&s.path().join("usr/bin/bash")),
            sha256_file(&s.path().join("usr/lib/libc.so.6")),
            sha256_file(&s.path().join("usr/lib/ld-linux-aarch64.so.1")),
            sha256_file(&s.path().join("usr/bin/busybox")),
            sha256_file(
                &s.path()
                    .join("usr/lib/systemd/zram-generator.conf.d/50-pico4.conf")
            ),
            sha256_file(&s.path().join("etc/sysctl.d/50-pico4-memory.conf")),
            sha256_file(
                &s.path()
                    .join("usr/lib/systemd/system-preset/50-pico4-base.preset")
            ),
            sha256_file(&s.path().join("usr/lib/libopenxr_loader.so.1.1.53")),
            sha256_file(&s.path().join("usr/lib/libjsoncpp.so.26")),
            sha256_file(&s.path().join("usr/lib/libstdc++.so.6.0.34")),
            sha256_file(&s.path().join("usr/lib/libgcc_s.so.1")),
            sha256_file(&s.path().join("usr/lib/libm.so.6")),
            sha256_file(&s.path().join("usr/lib/libdl.so.2")),
            sha256_file(&s.path().join("usr/bin/frico-xr-probe")),
            sha256_file(&s.path().join("usr/lib/libfrico_mock_openxr_runtime.so")),
        );
        fs::write(target.join("ext4_xr.digests"), digests).unwrap();
    }

    // Wrong root fstype (e.g., tmpfs when ext4 requested) must fail closed even if RO.
    fs::set_permissions(s.path(), fs::Permissions::from_mode(0o700)).unwrap();
    s.write(
        "proc/self/mountinfo",
        b"18 1 0:1 / / ro,relatime - tmpfs tmpfs ro\n",
    );
    s.make_root_readonly();
    let (badfs_outcome, badfs_tx) = run_with_stdin(&ctx, b"FRICO_PING ext4-badfs\n");
    assert!(!badfs_outcome.passed);
    assert!(badfs_tx.contains("FRICO_VM_ROOT_FSTYPE=tmpfs\n"));
    assert!(badfs_tx.contains("FRICO_VM_RESULT=FAIL\n"));

    // Restore valid ext4 mountinfo and test writable root refusal.
    fs::set_permissions(s.path(), fs::Permissions::from_mode(0o700)).unwrap();
    s.locked_root = false;
    s.write(
        "proc/self/mountinfo",
        b"18 1 259:0 / / ro,relatime - ext4 /dev/nvme0n1 ro,noload\n",
    );
    let (rw_outcome, rw_tx) = run_with_stdin(&ctx, b"FRICO_PING ext4-rw\n");
    assert!(!rw_outcome.passed);
    assert!(rw_tx.contains("FRICO_VM_ROOT_WRITE_RC=0\n"));
    assert!(rw_tx.contains("FRICO_VM_RESULT=FAIL\n"));
}

#[test]
fn handshake_errors_probe_modes_and_child_timeout_fail_closed() {
    let s = Scratch::new("errors");
    populate_base_fixture(&s, false, false);
    s.write(OPTIONS_FILENAME, &encode_options(false, false, None));

    // 1. Handshake protocol errors
    for (input, expected_err) in [
        (&b"FRICO_PING \n"[..], "empty_nonce"),
        (&b"FRICO_PING \r\n"[..], "empty_nonce"),
        (&b"WRONG_CMD abc\n"[..], "bad_command"),
        (&b"FRICO_PING bad space\n"[..], "bad_command"),
        (&b"FRICO_PING bad\x07bell\n"[..], "bad_command"),
        (&vec![b'A'; 300][..], "bad_command"),
        (&b""[..], "timeout"),
        (&b"FRICO_PING no-newline"[..], "timeout"),
    ] {
        let mut ctx = default_ctx(s.path(), true, Some("normal"));
        ctx.handshake_timeout = Duration::from_millis(100);
        let (outcome, tx) = run_with_stdin(&ctx, input);
        assert!(!outcome.passed, "input {input:?} unexpectedly passed");
        assert!(
            tx.contains(&format!("FRICO_VM_HANDSHAKE_ERROR={expected_err}\n")),
            "expected {expected_err} for {input:?}, got:\n{tx}"
        );
        assert!(tx.contains("FRICO_VM_RESULT=FAIL\n"));
    }

    // 2. Real timeout without EOF (open write pipe kept idle)
    {
        let (r_fd, _w_fd) = pipe_pair();
        let mut ctx = default_ctx(s.path(), true, Some("normal"));
        ctx.handshake_timeout = Duration::from_millis(80);
        let mut out = Vec::new();
        let outcome = run(&ctx, r_fd.as_raw_fd(), &mut out);
        let tx = String::from_utf8(out).unwrap();
        assert!(!outcome.passed);
        assert!(tx.contains("FRICO_VM_HANDSHAKE_ERROR=timeout\n"));
        assert!(tx.contains("FRICO_VM_RESULT=FAIL\n"));
    }

    // 3. force-fail via env and via /proc/cmdline fallback, plus malformed probe mode
    let ctx_force = default_ctx(s.path(), true, Some("force-fail"));
    let (force_out, force_tx) = run_with_stdin(&ctx_force, b"FRICO_PING force-1\n");
    assert!(!force_out.passed);
    assert!(force_tx.contains("FRICO_VM_PROBE_MODE=force-fail\n"));
    assert!(force_tx.contains("FRICO_VM_FORCED_FAILURE=1\n"));
    assert!(force_tx.contains("FRICO_VM_RESULT=FAIL\n"));

    s.write(
        "proc/cmdline",
        b"console=ttyAMA0,115200 FRICO_VM_PROBE_MODE=force-fail quiet\n",
    );
    let ctx_cmdline = default_ctx(s.path(), true, None);
    let (cmd_out, cmd_tx) = run_with_stdin(&ctx_cmdline, b"FRICO_PING cmdline-1\n");
    assert!(!cmd_out.passed);
    assert!(cmd_tx.contains("FRICO_VM_PROBE_MODE=force-fail\n"));
    assert!(cmd_tx.contains("FRICO_VM_FORCED_FAILURE=1\n"));
    assert!(cmd_tx.contains("FRICO_VM_RESULT=FAIL\n"));

    let ctx_bad_mode = default_ctx(s.path(), true, Some("bad\nFRICO_VM_RESULT=PASS"));
    let (bad_mode_out, bad_mode_tx) = run_with_stdin(&ctx_bad_mode, b"FRICO_PING badmode-1\n");
    assert!(!bad_mode_out.passed);
    assert!(bad_mode_tx.contains("FRICO_VM_PROBE_MODE=invalid\n"));
    assert!(bad_mode_tx.contains("FRICO_VM_RESULT=FAIL\n"));
    assert!(!bad_mode_tx.contains("FRICO_VM_RESULT=PASS\n"));

    // 4. Child timeout kills hanging child cleanly and fails closed
    s.write_exec("usr/bin/bash", "#!/bin/sh\nsleep 10\n");
    let mut ctx_hang = default_ctx(s.path(), true, Some("normal"));
    ctx_hang.child_timeout = Duration::from_millis(120);
    let (hang_out, hang_tx) = run_with_stdin(&ctx_hang, b"FRICO_PING hang-1\n");
    assert!(!hang_out.passed);
    assert!(hang_tx.contains("FRICO_VM_FAIL_EXIT_RC=127\n"));
    assert!(hang_tx.contains("FRICO_VM_RESULT=FAIL\n"));
}

#[test]
fn non_pid1_direct_invocation_refuses_silently() {
    if let Some(bin) = env::var_os("CARGO_BIN_EXE_boot-probe-init") {
        let mut cmd = if let Some(runner) = env::var_os("FRICO_BOOT_PROBE_RUNNER") {
            let mut c = Command::new(runner);
            c.arg(bin);
            c
        } else {
            Command::new(bin)
        };
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }
}
