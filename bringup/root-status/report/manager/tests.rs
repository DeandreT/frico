// SPDX-License-Identifier: MIT
use super::*;
use std::{cell::Cell, fs, os::unix::fs::symlink};

fn rows(lines: &[&str]) -> String {
    lines
        .iter()
        .map(|s| format!("[2000-01-01 00:00:00] {s}\n"))
        .collect()
}

const START: &str = "PeriodicUpdateCheck: starting periodic update check";
const BEGIN: &str = "CSystemManagerCheckForUpdateJob: starting";
const CLIENT_START: &str = "YieldingCheckForUpdateSteamClient: starting check";
const OFFER: &str = "YieldingCheckForUpdateSteamClient: update check success: available:1";
const NO_OFFER: &str = "YieldingCheckForUpdateSteamClient: update check success: available:0";
const OS_START: &str = "YieldingCheckForUpdateOS: starting check";
const ERROR: &str = "Error: YieldingCheckForUpdateOS: update check error";
const END: &str = "CSystemManagerCheckForUpdateJob: nAvailable=0 nRestartPendingCount=0";

fn periodic() -> String {
    rows(&[
        START,
        BEGIN,
        CLIENT_START,
        "YldCheckForClientUpdate: requesting update check",
        NO_OFFER,
        OS_START,
        "YieldingCheckForUpdateOS: Command 'private' returned: 1",
        ERROR,
        "CSystemManagerCheckForUpdateJob: up to date",
        END,
    ])
}

#[test]
fn aggregate_does_not_override_component_checks() {
    let expected = "Steam manager history (boot unknown): scope=periodic os-check=error client-check=none coverage=observed\nSteam apply history (boot unknown): os-check=unknown client-check=unknown os-apply=unknown client-apply=unknown coverage=unknown";
    assert_eq!(summarize(periodic().as_bytes()), expected);
    assert_eq!(
        summarize(periodic().replace('\n', "\r\n").as_bytes()),
        expected
    );
    let offer = rows(&[BEGIN, CLIENT_START, OFFER, OS_START, ERROR, END]);
    assert_eq!(
        summarize(offer.as_bytes()),
        expected
            .replace("periodic", "check")
            .replace("none", "available")
    );
    assert_eq!(
        summarize(
            rows(&[
                BEGIN,
                OS_START,
                "YieldingCheckForUpdateOS: Command 'private' returned: 1",
                END
            ])
            .as_bytes()
        ),
        line(
            "check",
            Check::Unknown,
            Check::Unknown,
            "partial",
            "unknown"
        )
    );
    assert_eq!(
        summarize(rows(&[BEGIN, CLIENT_START, NO_OFFER, END]).as_bytes()),
        line("check", Check::Unknown, Check::None, "partial", "unknown")
    );
}

#[test]
fn latest_closed_check_replaces_both_components_in_file_order() {
    let none = periodic();
    let offer = none
        .replace(NO_OFFER, OFFER)
        .replace("nAvailable=0", "nAvailable=1");
    for (first, last, expected) in [
        (&none, &offer, Check::Available),
        (&offer, &none, Check::None),
    ] {
        let history = format!("{}{first}{last}", rows(&[APPLY])).replace('\n', "\r\n");
        assert_eq!(
            summarize(history.as_bytes()),
            line("periodic", Check::Error, expected, "observed", "partial")
        );
    }
    let incomplete = rows(&[BEGIN, CLIENT_START, OFFER, END]);
    assert_eq!(
        summarize((none + &incomplete).as_bytes()),
        line(
            "check",
            Check::Unknown,
            Check::Available,
            "partial",
            "unknown"
        )
    );
}

#[test]
fn never_join_ambiguous_or_mixed_jobs() {
    for input in [
        rows(&[START, BEGIN, CLIENT_START, BEGIN, NO_OFFER, END]),
        rows(&[BEGIN, CLIENT_START, NO_OFFER, OFFER, END]),
        rows(&[BEGIN, OS_START, ERROR, ERROR, END]),
        rows(&[BEGIN, ERROR, END]),
        rows(&[BEGIN, CLIENT_START, OS_START, NO_OFFER, ERROR, END]),
        rows(&[START, "private", BEGIN, END]),
        rows(&[
            BEGIN,
            CLIENT_START,
            "YieldingApplyUpdateOS: OS update result: 2",
            NO_OFFER,
            END,
        ]),
        periodic().replace(BEGIN, "CSystemManagerCheckForUpdateJob: starting extra"),
        periodic().replace(
            END,
            "CSystemManagerCheckForUpdateJob: nAvailable=0 nRestartPendingCount=0 extra",
        ),
        periodic() + &rows(&[START, BEGIN, CLIENT_START, OFFER, OS_START]),
        periodic() + &rows(&[START, BEGIN, CLIENT_START, BEGIN, OFFER, END]),
        rows(&[BEGIN, CLIENT_START, "Client version: 0", OFFER, END]),
        periodic() + &rows(&[BEGIN]),
        periodic().replace(
            NO_OFFER,
            "YieldingCheckForUpdateSteamClient: update check success: available:10",
        ),
        periodic().replace("00:00:00", "00:00:0x"),
        periodic().replace("private", &"x".repeat(4097)),
        periodic().replace("private", "bad\0data"),
        periodic().trim_end().into(),
    ] {
        assert_eq!(summarize(input.as_bytes()), unknown("partial"));
    }
    assert_eq!(summarize(b"\xff\n"), unknown("partial"));
    assert_eq!(summarize(b""), unknown("unknown"));
}

#[test]
fn static_apply_strings_do_not_establish_outcomes() {
    let data = rows(&[
        APPLY,
        "YieldingApplyUpdateOS: OS update result: 2",
        "YieldingApplyUpdateSteamClient: client update result: 1",
        "CSystemManagerApplyUpdateJob: client restart required",
    ]);
    assert_eq!(
        summarize(data.as_bytes()),
        line(
            "unknown",
            Check::Unknown,
            Check::Unknown,
            "unknown",
            "partial"
        )
    );
    for mixed in [data.clone() + &periodic(), periodic() + &data] {
        assert_eq!(
            summarize(mixed.as_bytes()),
            line("periodic", Check::Error, Check::None, "observed", "partial")
        );
    }
}

#[test]
fn bounded_stable_owned_file_only() {
    let dir = std::env::temp_dir().join(format!("manager-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let home = || File::open(&dir);
    let uid = home().unwrap().metadata().unwrap().uid();
    let logs = dir.join("steamos/.local/share/Steam/logs");
    fs::create_dir_all(&logs).unwrap();
    let path = logs.join(NAME);
    let old = logs.join("systemmanager.previous.txt");
    fs::write(&old, periodic()).unwrap();
    assert_eq!(history(&home, uid), unknown("unknown"));
    symlink(&old, &path).unwrap();
    assert_eq!(history(&home, uid), unknown("unknown"));
    fs::remove_file(&path).unwrap();
    fs::hard_link(&old, &path).unwrap();
    assert_eq!(history(&home, uid), unknown("unknown"));
    fs::remove_file(&path).unwrap();
    fs::write(&path, "x".repeat(LIMIT as usize) + &periodic()).unwrap();
    assert_eq!(history(&home, uid), unknown("partial"));
    fs::write(&path, periodic()).unwrap();
    assert_eq!(history(&home, uid + 1), unknown("unknown"));
    assert_eq!(history(&home, uid), summarize(periodic().as_bytes()));
    let changed = Cell::new(false);
    let rotate = || {
        if changed.replace(true) {
            fs::rename(&old, &path)?;
        }
        home()
    };
    assert_eq!(history(&rotate, uid), unknown("partial"));
    changed.set(false);
    let truncate = || {
        if changed.replace(true) {
            fs::write(&path, b"")?;
        }
        home()
    };
    assert_eq!(history(&truncate, uid), unknown("partial"));
    fs::remove_dir_all(dir).unwrap();
}
