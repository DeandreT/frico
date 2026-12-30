// SPDX-License-Identifier: MIT
use super::evidence::{LIMIT, NAME, atom, bootstrap, rauc};
use super::*;
use serde_json::json;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::{fs, io::Write, os::unix::fs::symlink};

const OLD: &str = "[2030-01-01 00:00:00] Failed to load manifest\n";
const NEW: &str = "[2020-01-01 00:00:00] Installing update...\n";

#[test]
fn baseline_across_clock_step_rotation_and_incomplete_lines() {
    let path = std::env::temp_dir().join(format!("frico-update-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let home = || File::open(&path).unwrap();
    let uid = home().metadata().unwrap().uid();
    let capture = || {
        let (base, feed) = Baseline::capture(home(), uid).unwrap();
        (base, history(feed))
    };
    let finish = |base: Baseline| change(base.finish(home(), uid).unwrap());
    let (missing, history) = capture();
    assert_eq!(history, "absent");
    let dir = path.join("steamos/.local/share/Steam/logs");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(NAME);
    let append = |s: &str| {
        File::options()
            .append(true)
            .open(&file)
            .unwrap()
            .write_all(s.as_bytes())
            .unwrap();
    };
    fs::write(&file, OLD).unwrap();
    assert_eq!(finish(missing), "appeared/0/01000000");
    let (base, previous) = capture();
    assert_eq!(previous, "existing/0/01000000");
    assert_eq!(finish(capture().0), "appended/0/00000000");
    append(NEW);
    assert_eq!(finish(base), "appended/0/00010000");
    append(OLD.trim_end());
    let base = capture().0;
    append("\n");
    append(NEW.trim_end());
    assert_eq!(finish(base), "appended/1/00000000");
    append("\n");
    let base = capture().0;
    append(&"x".repeat(LIMIT as usize));
    append("\n");
    append(NEW);
    assert_eq!(finish(base), "appended/1/00010000");
    let base = capture().0;
    fs::write(&file, vec![b'x'; 100_000]).unwrap();
    assert_eq!(finish(base), "changed");
    let base = capture().0;
    let other = dir.join("other");
    fs::rename(&file, &other).unwrap();
    fs::write(&file, OLD).unwrap();
    assert_eq!(finish(base), "changed");
    fs::remove_file(&file).unwrap();
    symlink(&other, &file).unwrap();
    assert!(Baseline::capture(home(), uid).is_err());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn preserve_independent_reports_and_reject_wrong_provenance() {
    let boot = "a".repeat(32);
    let row = json!({
        "_BOOT_ID":boot,"_UID":"0","_SYSTEMD_UNIT":"atomupd.service",
        "_TRANSPORT":"stdout","MESSAGE":"WARNING:client.py:807: Unable to get JSON from server: private"
    });
    let atom = format!("{row}\n");
    let mut install = row.clone();
    install["_SYSTEMD_UNIT"] = json!("rauc.service");
    install["_TRANSPORT"] = json!("journal");
    install["MESSAGE_ID"] = json!("0163db5468ac4237b090d28490c301ed");
    install["MESSAGE"] = json!("private");
    let mixed = format!("{atom}{install}\n");
    assert_eq!(
        journal(mixed.as_bytes(), &boot),
        "tail/0/00000100 tail/0/00000010"
    );
    assert_eq!(journal(b"", &boot), "empty/0/00000000 empty/0/00000000");
    for bad in [
        atom.replace(&boot, "old"),
        atom.replace("atomupd", "steam"),
        atom.replace("\"0\"", "\"1000\""),
        atom.replace("stdout", "journal"),
        atom.replace('{', "{\"_UID\":\"0\","),
        atom.replace('{', "{\"_LINE_BREAK\":\"line-max\","),
        atom.trim_end().into(),
    ] {
        let bytes = format!("{mixed}{bad}");
        assert_eq!(
            journal(bytes.as_bytes(), &boot),
            "tail/1/00000100 tail/1/00000010"
        );
        assert_eq!(
            journal(bad.as_bytes(), &boot),
            "empty/1/00000000 empty/1/00000000"
        );
    }
    assert_eq!(
        journal(atom.repeat(128).as_bytes(), &boot),
        "tail/1/00000100 empty/1/00000000"
    );
}

#[test]
fn status_slot_discovery_is_not_an_install_event() {
    let boot = "a".repeat(32);
    let message = "Failed to determine slot states: Did not find booted slot (matching '')";
    let row = json!({"_BOOT_ID":boot, "_UID":"0", "_SYSTEMD_UNIT":"rauc.service",
        "_TRANSPORT":"stdout", "MESSAGE":message});
    let encode = |key: &str, value| {
        let mut changed = row.clone();
        changed[key] = value;
        format!("{changed}\n")
    };
    let status = format!("{row}\n");
    assert_eq!(
        journal(status.as_bytes(), &boot),
        "empty/0/00000000 tail/0/10000000"
    );
    for other in [
        encode("_TRANSPORT", json!("journal")),
        encode("MESSAGE_ID", json!(null)),
        encode("MESSAGE_ID", json!("")),
        encode("MESSAGE_ID", json!("a".repeat(32))),
        encode("MESSAGE", json!(message.replace("''", "'A'"))),
        encode("MESSAGE", json!(format!(" {message}"))),
        encode("MESSAGE", json!(format!("{message}."))),
    ] {
        assert_eq!(
            journal(other.as_bytes(), &boot),
            "empty/0/00000000 tail/0/00000000"
        );
    }
    for bad in [
        encode("_BOOT_ID", json!("b".repeat(32))),
        encode("_UID", json!("1000")),
        encode("_SYSTEMD_UNIT", json!("other.service")),
        encode("_TRANSPORT", json!("syslog")),
        encode("_LINE_BREAK", json!("line-max")),
        encode("MESSAGE", json!(format!("{message}\nmore"))),
        status.trim_end().into(),
    ] {
        assert_eq!(
            journal(bad.as_bytes(), &boot),
            "empty/1/00000000 empty/1/00000000"
        );
    }
    let failure = encode("MESSAGE_ID", json!("c48141f7fd49443aafff862b4809168f"));
    assert_eq!(
        journal(failure.as_bytes(), &boot),
        "empty/0/00000000 tail/0/10000100"
    );
}

#[test]
fn no_inference_from_status_or_generic_errors() {
    assert_eq!(atom("status 2"), 0);
    assert_eq!(
        atom("WARNING:client.py:804: All attempts failed due to an HTTP 400 error"),
        4
    );
    assert_eq!(
        atom("ERROR:client.py:897: Failed to install update file: private"),
        32
    );
    assert_eq!(rauc(None, "Failed"), 0);
    assert_eq!(
        rauc(None, "realpath: /dev/disk/by-partsets/A/rootfs: private"),
        32
    );
    assert_eq!(rauc(None, "Remote URI detected, streaming bundle..."), 16);
    assert_eq!(
        rauc(
            Some("c48141f7fd49443aafff862b4809168f"),
            "Installation failed: Did not find booted slot (matching 'private')"
        ),
        132
    );
    assert_eq!(bootstrap("Failed to load manifest"), None);
    assert_eq!(
        bootstrap("[2025-01-01 12:00:00] private Failed to load manifest"),
        Some(0)
    );
}
