// SPDX-License-Identifier: MIT
//! Run independent byte parity checks using the unchanged Python reference fixtures.

use std::path::PathBuf;
use std::process::Command;

fn parity(group: &str) {
    let package = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let checkout = std::env::var_os("FRICO_REFERENCE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| package.join("../.."));
    let python = std::env::var_os("FRICO_REFERENCE_PYTHON").unwrap_or_else(|| "python3".into());
    let out = Command::new(python)
        .args(["-B", "-I"])
        .arg(package.join("tests/parity.py"))
        .arg(env!("CARGO_BIN_EXE_boot-image"))
        .arg(checkout)
        .arg(group)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run the explicitly selected Python reference");
    assert!(
        out.status.success(),
        "reference parity failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    print!("{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn python_and_aosp_golden() {
    parity("golden");
}

#[test]
fn refuses_malformed_and_unsafe_operands() {
    parity("negative");
}

#[test]
fn handoff_and_private_paths() {
    parity("handoff");
}
