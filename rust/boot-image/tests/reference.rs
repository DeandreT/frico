// SPDX-License-Identifier: MIT
//! Run the public Python adapter against this package's paired host executable.

use std::path::Path;
use std::process::Command;

fn run_python_suite(script: &str, test_case: &str) {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let checkout = package.join("../..");
    let python =
        std::env::var_os("FRICO_BOOT_IMAGE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .args(["-B", "-I"])
        .arg(checkout.join(script))
        .arg(test_case)
        .env("FRICO_BOOT_IMAGE_BIN", env!("CARGO_BIN_EXE_boot-image"))
        .output()
        .expect("launch the offline Python test interpreter");
    assert!(
        output.status.success(),
        "boot-image wrapper qualification ({test_case}) failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    print!("{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn offline_wrapper_and_independent_vectors() {
    run_python_suite("bringup/image/test_bootimg.py", "WrapperTests");
}

#[test]
fn offline_handoff_dtb_wrapper_controls() {
    run_python_suite(
        "bringup/image/test_handoff_dtb.py",
        "HandoffDtbWrapperTests",
    );
}
