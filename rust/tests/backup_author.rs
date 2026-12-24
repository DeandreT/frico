// SPDX-License-Identifier: MIT
//! Exercise the private author over the actual paired executable from the Python CLI.

use std::path::Path;
use std::process::Command;

#[test]
fn offline_backup_author_transaction() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let python =
        std::env::var_os("FRICO_BACKUP_AUTHOR_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let result = Command::new(python)
        .args(["-B", "-I"])
        .arg(root.join("tests/test_backup_author.py"))
        .env("FRICO_RS_BIN", env!("CARGO_BIN_EXE_frico-rs"))
        .output()
        .expect("run offline backup author integration tests");
    assert!(
        result.status.success(),
        "offline backup author tests failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    print!("{}", String::from_utf8_lossy(&result.stderr));
}
