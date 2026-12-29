// SPDX-License-Identifier: MIT
use super::*;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

const TIME: u64 = CLOSED | 1 << 42;
const WAITS: u64 = CLOSED | 1 << 43;
const READS: u64 = CLOSED | 1 << 44;
const EQUAL: u64 = 3 << 11 | 1 << 17 | 1 << 20;
const POLL: u64 = 15 | 1 << 18 | 1 << 20;
const PARTIAL: &str = "observed/time/wait-zero/?/?/?/?/?/?";
const POLLED: &str = "observed/waits/wait-returned-zero-timeout-poll-other/?/?/10/?/?/?";

pub(crate) fn paired() -> String {
    format!(
        "{} {}",
        classify(VERSION | TIME | 5),
        classify(VERSION | WAITS | POLL | 1 << 30)
    )
}

#[test]
fn prefixes() {
    assert_eq!(paired(), format!("{PARTIAL} {POLLED}"));
    assert_eq!(classify(VERSION), "unknown/unknown");
    assert_eq!(classify(VERSION | TIME), "unknown/time");
    assert_eq!(
        classify(VERSION | 1 << 11),
        "observed/unknown/counter/?/?/?/?/?/?"
    );
    assert_eq!(
        classify(VERSION | 3 | 1 << 7 | 7 << 8),
        "observed/unknown/wait-returned-interrupted-cpu10-cpu50-cpu90/?/?/?/?/?/?"
    );
    assert_eq!(
        classify(VERSION | EQUAL | 7 << 24 | TIME),
        "observed/time/counter-read-equal-other/90/?/?/?/?/?"
    );
    assert_eq!(
        classify(VERSION | EQUAL | 5 | 3 << 24),
        "observed/unknown/wait-zero-counter-read-equal-other/50/?/?/?/?/?"
    );
    assert_eq!(
        classify(VERSION | READS | 3 << 11 | 1 << 13 | 1 << 14),
        "observed/reads/counter-read-changed-broken/?/?/?/?/?/?"
    );
    for (reason, status) in [(LOST, "lost"), (OVERLAP, "overlap")] {
        assert_eq!(classify(VERSION | CLOSED | reason | EQUAL), status);
        assert_eq!(
            classify(VERSION | CLOSED | reason | EQUAL | 1 << 24),
            "invalid"
        );
    }
}

#[test]
fn all_threshold_groups() {
    let all = VERSION | POLL | EQUAL | 1 << 19 | 1 << 15 | 1 << 16;
    for shift in [8, 24, 27, 30, 33, 36, 39] {
        for bits in 0..8u64 {
            let slot = classify(all | bits << shift);
            assert_eq!(slot != "invalid", matches!(bits, 0 | 1 | 3 | 7));
            if shift != 8 && slot != "invalid" {
                assert_eq!(slot.split('/').nth(3 + (shift - 24) / 3), threshold(bits));
            }
        }
    }
}

#[test]
fn contradictions() {
    for bit in [22, 23, 45, 46, 47, 48, 49, 50, 51, 52, 54] {
        assert_eq!(classify(VERSION | EQUAL | 1 << bit), "invalid");
    }
    for bits in [
        2,
        4,
        8,
        16,
        32,
        64,
        128,
        256,
        512,
        1024,
        3 | 5 << 8,
        3 | 2 << 8,
        27,
        15,
        1 << 12,
        1 << 13,
        1 << 14,
        1 << 15,
        1 << 16,
        1 << 17,
        1 << 18,
        1 << 19,
        1 << 20,
        1 | 1 << 11,
        EQUAL | 1 << 16,
        EQUAL | 1 << 27,
        EQUAL | 1 << 30,
        POLL | 1 << 36,
        POLL | 1 << 24,
        1 << 42,
        WAITS,
        READS,
        WAITS | POLL | 1 << 11,
        READS | EQUAL | 1,
        CLOSED,
        LOST,
        OVERLAP,
        TIME | WAITS | POLL,
        TIME | LOST,
        CLOSED | LOST | OVERLAP,
    ] {
        assert_eq!(classify(VERSION | bits), "invalid", "{bits:x}");
    }
    for word in [0, 0xa1 << 56, 0xa3 << 56, u64::MAX] {
        assert_eq!(classify(word), "invalid");
    }
}

#[test]
fn isolated_slots() {
    let root = std::env::temp_dir().join(format!("poll-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let _scratch = Scratch(root.clone());
    let run = File::open(&root).unwrap();
    let uid = run.metadata().unwrap().uid();
    let get = || super::super::read_slots(&run, uid, c"frico-present-v2", classify);
    fs::create_dir(root.join("frico-present-v1")).unwrap();
    assert_eq!(get(), Err("missing"));
    let dir = root.join("frico-present-v2");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    let a = dir.join("first");
    let b = dir.join("replacement");
    fs::write(&a, (VERSION | TIME | 5).to_le_bytes()).unwrap();
    fs::set_permissions(&a, Permissions::from_mode(0o600)).unwrap();
    symlink(&a, &b).unwrap();
    assert_eq!(get().unwrap(), format!("{PARTIAL} invalid"));
    fs::remove_file(&b).unwrap();
    fs::write(&b, (VERSION | WAITS | POLL | 1 << 30).to_le_bytes()).unwrap();
    fs::set_permissions(&b, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(get().unwrap(), paired());
    let changed = super::super::read_slots(&run, uid, c"frico-present-v2", |word| {
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        classify(word)
    });
    assert_eq!(changed, Err("unstable"));
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    fs::write(&a, [0; 7]).unwrap();
    assert_eq!(get().unwrap(), format!("invalid {POLLED}"));
}
