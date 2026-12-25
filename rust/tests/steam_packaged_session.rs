// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Integration and negative tests for `frico-rs steam-packaged-session` plus
//! regression check confirming prior `steam-loader-preflight` behavior is unchanged.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use artifact_integrity::digest::Sha256Digest;
use serde_json::Value;
use tempfile::tempdir;

const SECRET_SENTINEL: &str = "private-user-sentinel-9f4e2a";

const PACKAGED_7_PATHS: [(&str, u32); 7] = [
    ("etc/sddm.conf.d/steamos.conf", 0o644),
    (
        "usr/share/wayland-sessions/gamescope-wayland.desktop",
        0o644,
    ),
    ("usr/bin/start-gamescope-session", 0o755),
    ("usr/lib/systemd/user/gamescope-session.target", 0o644),
    ("usr/lib/systemd/user/gamescope-session.service", 0o644),
    ("usr/lib/steamos/gamescope-session", 0o755),
    ("usr/lib/steamos/gamescope-onready", 0o755),
];

const HELPER_3_PATHS: [(&str, u32); 3] = [
    ("usr/share/deckard/mesavars.sh", 0o755),
    ("usr/lib/steamos/gamescope-cleanup", 0o755),
    ("usr/lib/steamos/gamescope-env-list", 0o755),
];

fn frico_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_frico-rs"))
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(frico_bin()).args(args).output().unwrap()
}

fn run_packaged(root: &Path, format: &str) -> Output {
    let out = Command::new(frico_bin())
        .args(["--format", format, "steam-packaged-session", "--root"])
        .arg(root)
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(SECRET_SENTINEL),
        "secret leaked in CLI output: {combined}"
    );
    if let Some(root_str) = root.to_str()
        && root_str != "/"
        && root_str.len() > 3
    {
        assert!(
            !combined.contains(root_str),
            "raw root path leaked in CLI output: {combined}"
        );
    }
    out
}

fn write_file(root: &Path, rel: &str, body: &[u8], mode: u32) -> PathBuf {
    let full = root.join(rel);
    fs::create_dir_all(full.parent().unwrap()).unwrap();
    fs::write(&full, body).unwrap();
    fs::set_permissions(&full, fs::Permissions::from_mode(mode)).unwrap();
    full
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): stdout={:?}, stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn help_lists_steam_packaged_session_and_rejects_missing_root_arg() {
    let help = run_cli(&["--help"]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("steam-packaged-session"));
    assert!(help_text.contains("steam-loader-preflight"));

    let sub_help = run_cli(&["steam-packaged-session", "--help"]);
    assert!(sub_help.status.success());
    let sub_text = String::from_utf8_lossy(&sub_help.stdout);
    assert!(sub_text.contains("--root"));
    assert!(sub_text.contains("deckard-steamvr-session"));

    let bad = run_cli(&["--format", "json", "steam-packaged-session"]);
    assert_eq!(bad.status.code(), Some(2));
    let payload = parse_json(&bad);
    assert_eq!(payload["status"], "SAFETY_STOP");
    assert_eq!(payload["stop_code"], "INVALID_CLI_OPTIONS");
}

#[test]
fn rejects_live_root_aliases_relative_links_homes_and_virtual_roots() {
    let temp = tempdir().unwrap();
    let real_root = temp.path().join("real-root");
    fs::create_dir(&real_root).unwrap();

    // Symlink to real isolated root and symlink to live '/'
    let link_root = temp.path().join("link-root");
    symlink(&real_root, &link_root).unwrap();
    let link_live = temp.path().join("link-live");
    symlink("/", &link_live).unwrap();

    // Nested directory under a symlink ancestor
    let nested_under_link = link_root.join("sub");
    fs::create_dir(real_root.join("sub")).unwrap();

    // Regular file instead of directory
    let regular_file = write_file(temp.path(), "not-a-dir", b"inert", 0o600);

    // Trailing slash on a symlink must still be refused (never follow link/.)
    let link_with_slash = PathBuf::from(format!("{}/", link_root.display()));

    // Traversal and double-slash variants
    let dot_segment = PathBuf::from(format!("{}/./real-root", temp.path().display()));
    let dotdot_segment = PathBuf::from(format!("{}/real-root/..", temp.path().display()));
    let double_slash = PathBuf::from(format!("{}//real-root", temp.path().display()));
    let missing_dir = temp.path().join("does-not-exist");

    let refused_roots: Vec<(&str, PathBuf, &str)> = vec![
        ("bare_live_root", PathBuf::from("/"), "unsafe_root"),
        ("triple_slash", PathBuf::from("///"), "unsafe_root"),
        ("root_dot", PathBuf::from("/."), "unsafe_root"),
        ("root_dotdot", PathBuf::from("/.."), "unsafe_root"),
        (
            "proc_self_root",
            PathBuf::from("/proc/self/root"),
            "unsafe_root",
        ),
        ("proc_1_root", PathBuf::from("/proc/1/root"), "unsafe_root"),
        ("sys_root", PathBuf::from("/sys"), "unsafe_root"),
        ("dev_root", PathBuf::from("/dev"), "unsafe_root"),
        ("home_root", PathBuf::from("/home"), "unsafe_root"),
        (
            "home_sub",
            PathBuf::from("/home/someuser/tree"),
            "unsafe_root",
        ),
        ("root_home", PathBuf::from("/root"), "unsafe_root"),
        ("var_home", PathBuf::from("/var/home"), "unsafe_root"),
        ("relative_dot", PathBuf::from("."), "unsafe_root"),
        (
            "relative_name",
            PathBuf::from("relative/isolated/root"),
            "unsafe_root",
        ),
        ("symlink_leaf", link_root, "unsafe_root"),
        (
            "symlink_leaf_trailing_slash",
            link_with_slash,
            "unsafe_root",
        ),
        ("symlink_to_live_root", link_live, "unsafe_root"),
        ("symlink_ancestor", nested_under_link, "unsafe_root"),
        ("dot_segment", dot_segment, "unsafe_root"),
        ("dotdot_segment", dotdot_segment, "unsafe_root"),
        ("double_slash", double_slash, "unsafe_root"),
        ("regular_file", regular_file, "unsafe_root"),
        ("missing_dir", missing_dir, "missing_root"),
    ];

    for (label, candidate, expected_code) in refused_roots {
        let out = run_packaged(&candidate, "json");
        assert_eq!(
            out.status.code(),
            Some(2),
            "case {label} should exit 2, got {:?}",
            out.status.code()
        );
        let payload = parse_json(&out);
        assert_eq!(payload["status"], "SAFETY_STOP", "case {label}: {payload}");
        assert_eq!(
            payload["stop_code"], expected_code,
            "case {label}: {payload}"
        );
    }
}

#[test]
fn empty_isolated_root_reports_all_seven_members_three_helpers_and_five_conflicts() {
    let temp = tempdir().unwrap();
    let root = temp.path().join(format!("tree-{SECRET_SENTINEL}"));
    fs::create_dir(&root).unwrap();

    // Trailing slash on a genuine non-symlink directory is accepted cleanly.
    let root_with_slash = PathBuf::from(format!("{}/", root.display()));
    let json_out = run_packaged(&root_with_slash, "json");
    assert_eq!(json_out.status.code(), Some(2));
    let payload = parse_json(&json_out);

    assert_eq!(payload["schema"], "frico.rs.steam_packaged_session.v1");
    assert_eq!(payload["policy"], "steam-frame-packaged-session-v1");
    assert_eq!(
        payload["package_pin"],
        "deckard-steamvr-session 1.6.1-8 (aarch64)"
    );
    assert_eq!(payload["status"], "missing_or_mismatch");
    assert_eq!(payload["passed"], false);
    assert_eq!(payload["packaged_files"], "absent");
    assert_eq!(payload["required_helpers"], "absent");
    assert_eq!(payload["conflicts_clear"], true);
    assert_eq!(payload["inputs_executed"], false);
    assert_eq!(payload["effective_startup_verified"], false);
    assert_eq!(payload["client_or_runtime_verified"], false);
    assert_eq!(payload["physical_hardware_verified"], false);

    for member in [
        "sddm_dropin",
        "wayland_desktop",
        "session_launcher",
        "session_target",
        "session_service",
        "gamescope_session",
        "gamescope_onready",
    ] {
        assert_eq!(payload["members"][member], "missing");
    }
    for helper in ["mesavars_env", "gamescope_cleanup", "gamescope_env_list"] {
        assert_eq!(payload["helpers"][helper], "missing");
    }
    for conflict in [
        "sddm_vendor_configs",
        "sddm_etc_configs",
        "desktop_duplicates",
        "systemd_unit_overrides",
        "systemd_broad_dropins",
    ] {
        assert_eq!(payload["conflicts"][conflict], "none");
    }

    let text_out = run_packaged(&root, "text");
    assert_eq!(text_out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("Packaged session policy: steam-frame-packaged-session-v1"));
    assert!(text.contains("Outcome: missing_or_mismatch (passed=false"));
    assert!(text.contains("sddm_dropin: missing"));
    assert!(text.contains("mesavars_env: missing"));
    assert!(text.contains("systemd_broad_dropins: none"));
    assert!(text.contains("inputs never executed"));
}

#[test]
fn detects_tampered_unsafe_conflicts_redacts_private_data_and_never_executes_or_mutates() {
    let temp = tempdir().unwrap();
    let root = temp.path().join(format!("fixture-{SECRET_SENTINEL}"));
    let exec_marker = temp.path().join("must-not-be-created");
    let script_body = format!(
        "#!/bin/sh\n# {SECRET_SENTINEL}\ntouch {}\nexit 0\n",
        exec_marker.display()
    );

    let mut before_digests = Vec::new();
    for (rel, mode) in PACKAGED_7_PATHS.iter().chain(HELPER_3_PATHS.iter()) {
        let p = write_file(&root, rel, script_body.as_bytes(), *mode);
        let bytes = fs::read(&p).unwrap();
        before_digests.push((p, Sha256Digest::of(&bytes).to_hex()));
    }

    // Add competing SDDM configs, duplicate desktop, masked steam.service, broad drop-ins,
    // and private /home content with the secret sentinel.
    write_file(
        &root,
        &format!("usr/lib/sddm/sddm.conf.d/10-{SECRET_SENTINEL}.conf"),
        format!("[Autologin]\nUser={SECRET_SENTINEL}\n").as_bytes(),
        0o644,
    );
    write_file(
        &root,
        "etc/sddm.conf",
        format!("[General]\nCommand={SECRET_SENTINEL}\n").as_bytes(),
        0o644,
    );
    write_file(
        &root,
        "usr/share/xsessions/gamescope-wayland.desktop",
        format!("[Desktop Entry]\nExec={SECRET_SENTINEL}\n").as_bytes(),
        0o644,
    );
    let mask_link = root.join("etc/systemd/user/steam.service");
    fs::create_dir_all(mask_link.parent().unwrap()).unwrap();
    symlink("/dev/null", &mask_link).unwrap();
    write_file(
        &root,
        "etc/systemd/user/gamescope-.service.d/99-override.conf",
        b"[Service]\n",
        0o644,
    );
    write_file(
        &root,
        "etc/systemd/user/target.d/99-override.conf",
        b"[Unit]\n",
        0o644,
    );
    write_file(
        &root,
        &format!("home/{SECRET_SENTINEL}/.config/systemd/user/gamescope-session.service"),
        SECRET_SENTINEL.as_bytes(),
        0o600,
    );

    let out = run_packaged(&root, "json");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !exec_marker.exists(),
        "CLI must never execute scripts from inspected root"
    );

    let payload = parse_json(&out);
    assert_eq!(payload["status"], "missing_or_mismatch");
    assert_eq!(payload["passed"], false);
    assert_eq!(payload["packaged_files"], "mismatch");
    assert_eq!(payload["required_helpers"], "mismatch");
    assert_eq!(payload["conflicts_clear"], false);
    assert_eq!(payload["conflicts"]["sddm_vendor_configs"], "present");
    assert_eq!(payload["conflicts"]["sddm_etc_configs"], "present");
    assert_eq!(payload["conflicts"]["desktop_duplicates"], "present");
    assert_eq!(payload["conflicts"]["systemd_unit_overrides"], "masked");
    assert_eq!(payload["conflicts"]["systemd_broad_dropins"], "both");

    // Verify zero mutation of all inspected files
    for (p, exp_sha) in before_digests {
        let got_sha = Sha256Digest::of(&fs::read(&p).unwrap()).to_hex();
        assert_eq!(got_sha, exp_sha, "inspected file mutated: {}", p.display());
    }

    // Now replace one helper with a symlink, one member with a FIFO, and one with a hardlink
    // -> must classify as unsafe_or_inconclusive!
    let sym_helper = root.join("usr/share/deckard/mesavars.sh");
    fs::remove_file(&sym_helper).unwrap();
    symlink("/etc/passwd", &sym_helper).unwrap();

    let fifo_member = root.join("etc/sddm.conf.d/steamos.conf");
    fs::remove_file(&fifo_member).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo_member,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();

    let hl_member = root.join("usr/lib/steamos/gamescope-onready");
    fs::hard_link(&hl_member, root.join("hardlink-copy")).unwrap();

    let unsafe_out = run_packaged(&root, "json");
    assert_eq!(unsafe_out.status.code(), Some(2));
    let unsafe_payload = parse_json(&unsafe_out);
    assert_eq!(unsafe_payload["status"], "unsafe_or_inconclusive");
    assert_eq!(unsafe_payload["passed"], false);
    assert_eq!(unsafe_payload["members"]["sddm_dropin"], "unsafe_path");
    assert_eq!(
        unsafe_payload["members"]["gamescope_onready"],
        "unsafe_path"
    );
    assert_eq!(unsafe_payload["helpers"]["mesavars_env"], "unsafe_path");
    assert!(!exec_marker.exists());
}

#[test]
fn prior_synthetic_steam_loader_preflight_cli_remains_unchanged() {
    let temp = tempdir().unwrap();
    let out = Command::new(frico_bin())
        .args([
            "--format",
            "json",
            "steam-loader-preflight",
            "--policy",
            "synthetic-arm64-v1",
            "--root",
        ])
        .arg(temp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let payload = parse_json(&out);
    assert_eq!(payload["policy"], "synthetic-arm64-v1");
    assert_eq!(payload["passed"], false);
    assert_eq!(payload["inputs_executed"], false);
    assert_eq!(payload["runtime_verified"], false);
    assert_eq!(payload["installed_system_verified"], false);

    // Refusal of live '/' remains unchanged in steam-loader-preflight
    let refused = run_cli(&[
        "--format",
        "json",
        "steam-loader-preflight",
        "--policy",
        "synthetic-arm64-v1",
        "--root",
        "/",
    ]);
    assert_eq!(refused.status.code(), Some(2));
    let ref_payload = parse_json(&refused);
    assert_eq!(ref_payload["status"], "SAFETY_STOP");
    assert_eq!(ref_payload["stop_code"], "unsafe_root");
}
