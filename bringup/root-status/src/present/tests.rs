// SPDX-License-Identifier: MIT
use super::*;

pub(crate) fn paired() -> String {
    format!(
        "{} missing",
        classify(VERSION | FAILED | 1 << 48 | 1 << 14 | 2)
    )
}
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn exact_projection() {
    let failure = VERSION | FAILED | 1 << 48 | 1 << 14 | 2;
    let later = 0x3f00 | 1 << 14 | 1 << 18 | 1 << 19 | 1 << 5 | 1 << 21;
    assert_eq!(
        classify(failure | CLOSED | later << 24),
        "observed/truncated/rt/timeout-rt/equal-run8-run64-cpu1-cpu10-cpu50-cpu90-rt-rt50-rt90-nextequal"
    );
    assert_eq!(classify(failure | RACE | CLOSED), "phase-race/truncated");
    assert_eq!(classify(VERSION), "unknown/unknown");
    assert_eq!(classify(VERSION | CLOSED), "unknown/truncated");
    assert_eq!(classify(VERSION | 8), "observed/unknown/none/base/unknown");
    for bad in [
        0,
        VERSION | 1 << 23,
        VERSION | 1 << 47,
        VERSION | 1 << 51,
        VERSION | 1 << 52,
        VERSION | 1 << 24,
        VERSION | RACE,
        VERSION | FAILED,
        VERSION | 2,
        failure | 2 << 48,
        failure | 4,
        VERSION | 1 << 19,
        VERSION | 1 << 14,
        VERSION | 1 << 20,
        0xb1 << 56,
    ] {
        assert_eq!(classify(bad), "invalid");
    }
}

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn private_tmpfs_slots() {
    let path = std::env::temp_dir().join(format!("present-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let _cleanup = Scratch(path.clone());
    let root = File::open(&path).unwrap();
    let uid = root.metadata().unwrap().uid();
    let get = || read(&root, uid);
    let dir = path.join("frico-present-v1");
    assert_eq!(get(), Err("missing"));
    symlink(&path, &dir).unwrap();
    assert_eq!(get(), Err("invalid"));
    fs::remove_file(&dir).unwrap();
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(get(), Err("invalid"));
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(read(&root, uid + 1), Err("invalid"));
    assert_eq!(get().unwrap(), "missing missing");
    let a = dir.join("first");
    let b = dir.join("replacement");
    let word = (VERSION | 8).to_le_bytes();
    fs::write(&a, word).unwrap();
    fs::set_permissions(&a, Permissions::from_mode(0o600)).unwrap();
    symlink(&a, &b).unwrap();
    assert_eq!(get().unwrap(), "observed/unknown/none/base/unknown invalid");
    fs::remove_file(&b).unwrap();
    fs::hard_link(&a, &b).unwrap();
    assert_eq!(get().unwrap(), "invalid invalid");
    fs::remove_file(&b).unwrap();
    fs::write(&b, word).unwrap();
    fs::set_permissions(&b, Permissions::from_mode(0o640)).unwrap();
    assert!(get().unwrap().ends_with(" invalid"));
    fs::set_permissions(&b, Permissions::from_mode(0o600)).unwrap();
    for len in [0, 7, 9, 1024] {
        fs::write(&b, vec![0; len]).unwrap();
        assert!(get().unwrap().ends_with(" invalid"));
    }
    assert_eq!(fs::read(a).unwrap(), word);
}
