// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use super::*;

mod python_fixture;

#[test]
fn cli_has_no_simulation_or_root_override() {
    assert!(parse(["--sandbox-root", "/tmp"].map(OsString::from).into_iter()).is_err());
    assert!(parse(["--root", "/tmp"].map(OsString::from).into_iter()).is_err());
    assert!(parse(["--format", "yaml"].map(OsString::from).into_iter()).is_err());
    let args = parse(
        ["--format=json", "--dry-run", "--", "--config", "fixture"]
            .map(OsString::from)
            .into_iter(),
    )
    .unwrap()
    .unwrap();
    assert!(args.json && args.dry_run);
    assert_eq!(args.forward, ["--config", "fixture"]);
}

#[test]
fn confined_resolution_refuses_escape_and_device_data_reads() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    std::fs::create_dir(base.join("dev")).unwrap();
    std::os::unix::fs::symlink("../../outside", base.join("dev/escape")).unwrap();
    std::os::unix::fs::symlink("loop", base.join("dev/loop")).unwrap();
    std::os::unix::fs::symlink("/dev", base.join("inside")).unwrap();
    let root = Root::open(base).unwrap();
    assert_eq!(
        root.lookup("/dev/escape", root::Links::Resolve)
            .unwrap_err()
            .0,
        root::Status::Escaping
    );
    assert_eq!(
        root.lookup("/dev/loop", root::Links::Resolve)
            .unwrap_err()
            .0,
        root::Status::Loop
    );
    assert!(root.lookup("/inside", root::Links::Reject).is_err());
    assert_eq!(
        root.lookup("/inside", root::Links::Resolve)
            .unwrap()
            .canonical,
        "/dev"
    );
    assert!(
        root.lookup("/dev", root::Links::Resolve)
            .unwrap()
            .read(64, false)
            .is_err()
    );
}
