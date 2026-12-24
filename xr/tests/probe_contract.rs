// SPDX-License-Identifier: MIT

use std::{ffi::OsString, os::unix::ffi::OsStringExt, process::Command};

fn probe() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_frico-xr-probe"));
    command
        .env_clear()
        .env("XR_RUNTIME_JSON", "/dev/null/no-runtime");
    command
}

#[test]
fn cli_preserves_usage_precedence_and_non_utf8_diagnostics() {
    let help = probe().args(["--help", "--bad-option"]).output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(
        help.stdout
            .starts_with(b"Usage: frico-xr-probe [OPTIONS]\n")
    );
    assert!(help.stderr.is_empty());

    let invalid = probe()
        .args([
            OsString::from("--format"),
            OsString::from_vec(vec![0xff]),
            OsString::from("--help"),
        ])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert_eq!(
        invalid.stderr,
        b"error: invalid --format '\xff' (expected 'text' or 'json')\n"
    );
}

#[test]
fn loader_override_respects_link_mode_and_identity_failure() {
    let missing = probe()
        .args([
            "--loader",
            "/dev/null/no-loader",
            "--require-pico4",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    if cfg!(feature = "dlopen") {
        assert_eq!(missing.status.code(), Some(1));
        let report = String::from_utf8(missing.stdout).unwrap();
        assert!(report.contains("\"status\": \"open_failed\""));
        assert!(report.contains("\"status\": \"failed_no_runtime\""));
        assert!(!report.contains("/dev/null/no-loader"));
    } else {
        assert_eq!(missing.status.code(), Some(2));
        assert!(missing.stdout.is_empty());
        assert!(
            missing
                .stderr
                .starts_with(b"error: --loader is only supported")
        );
    }
}
