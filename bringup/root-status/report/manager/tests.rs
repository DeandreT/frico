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
const CLIENT_REQUEST: &str = "YldCheckForClientUpdate: requesting update check";
const OFFER: &str = "YieldingCheckForUpdateSteamClient: update check success: available:1";
const NO_OFFER: &str = "YieldingCheckForUpdateSteamClient: update check success: available:0";
const OS_START: &str = "YieldingCheckForUpdateOS: starting check";
const OS_OFFER: &str = "YieldingCheckForUpdateOS: update available to version 20000101.1";
const ERROR: &str = "Error: YieldingCheckForUpdateOS: update check error";
const END: &str = "CSystemManagerCheckForUpdateJob: nAvailable=0 nRestartPendingCount=0";
const END_AVAILABLE: &str = "CSystemManagerCheckForUpdateJob: nAvailable=1 nRestartPendingCount=0";
const SKIP: &str = "BYieldingRunAPIJob: skipping update type 1: no update is available";
const OS_APPLY: &str = "YieldingApplyUpdateOS: applying OS update";

fn periodic() -> String {
    rows(&[
        START,
        BEGIN,
        CLIENT_START,
        CLIENT_REQUEST,
        NO_OFFER,
        OS_START,
        "YieldingCheckForUpdateOS: Command 'placeholder' returned: 1",
        ERROR,
        "CSystemManagerCheckForUpdateJob: up to date",
        END,
    ])
}

fn periodic_os_offer() -> String {
    rows(&[
        START,
        BEGIN,
        CLIENT_START,
        CLIENT_REQUEST,
        NO_OFFER,
        OS_START,
        "YieldingCheckForUpdateOS: Command 'placeholder' returned: 0",
        OS_OFFER,
        "CSystemManagerCheckForUpdateJob: update available",
        END_AVAILABLE,
    ])
}

fn apply_started() -> String {
    rows(&[
        APPLY,
        OS_START,
        "YieldingCheckForUpdateOS: Command 'placeholder' returned: 0",
        OS_OFFER,
        CLIENT_START,
        CLIENT_REQUEST,
        NO_OFFER,
        SKIP,
        OS_APPLY,
    ])
}

fn helper_tail() -> String {
    rows(&[
        "steamos-update: ",
        "steamos-update: \x1b[K",
        "steamos-update: 0.00%  ",
        "steamos-update: The update failed!",
        "steamos-update: org.freedesktop.DBus.Error: Child process exited with code 1",
        "steamos-update returned: -1",
        "steamos-update-rauc: placeholder line",
        "udev: shutting down",
        "udev: shut down complete",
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
    assert_eq!(
        summarize(periodic_os_offer().as_bytes()),
        line(
            "periodic",
            Check::Available,
            Check::None,
            "observed",
            Apply::Unknown
        )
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
                "YieldingCheckForUpdateOS: Command 'placeholder' returned: 1",
                END
            ])
            .as_bytes()
        ),
        line(
            "check",
            Check::Unknown,
            Check::Unknown,
            "partial",
            Apply::Unknown
        )
    );
    assert_eq!(
        summarize(
            rows(&[
                BEGIN,
                CLIENT_START,
                NO_OFFER,
                OS_START,
                "YieldingCheckForUpdateOS: Command 'placeholder' returned: 0",
                "CSystemManagerCheckForUpdateJob: update available",
                END_AVAILABLE,
            ])
            .as_bytes()
        ),
        line(
            "check",
            Check::Unknown,
            Check::None,
            "partial",
            Apply::Unknown
        )
    );
    assert_eq!(
        summarize(rows(&[BEGIN, CLIENT_START, NO_OFFER, END]).as_bytes()),
        line(
            "check",
            Check::Unknown,
            Check::None,
            "partial",
            Apply::Unknown
        )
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
            line(
                "periodic",
                Check::Error,
                expected,
                "observed",
                Apply::Partial
            )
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
            Apply::Unknown
        )
    );
}

#[test]
fn evidenced_apply_started_stays_separate_from_periodic_checks() {
    let expected = "Steam manager history (boot unknown): scope=periodic os-check=available client-check=none coverage=observed\nSteam apply history (boot unknown): os-check=available client-check=none os-apply=started client-apply=unknown coverage=partial";
    let with_tail = format!(
        "\n\n{}{}{}",
        periodic_os_offer(),
        apply_started(),
        helper_tail()
    );
    assert_eq!(summarize(with_tail.as_bytes()), expected);
    assert_eq!(
        summarize(with_tail.replace('\n', "\r\n").as_bytes()),
        expected
    );
    // Standalone apply without any prior check keeps check unknown.
    assert_eq!(
        summarize((apply_started() + &helper_tail()).as_bytes()),
        line(
            "unknown",
            Check::Unknown,
            Check::Unknown,
            "unknown",
            Apply::OsStarted
        )
    );
    // Separate later session check replaces check without dropping started apply.
    let later_check = format!(
        "{}{}{}{}",
        apply_started(),
        helper_tail(),
        rows(&["Client version: 0", "udev: context initialized"]),
        periodic()
    );
    assert_eq!(
        summarize(later_check.as_bytes()),
        line(
            "periodic",
            Check::Error,
            Check::None,
            "observed",
            Apply::OsStarted
        )
    );
    // Repeated valid apply attempt after an earlier started attempt stays started.
    let repeated = format!(
        "{}{}{}{}",
        periodic_os_offer(),
        apply_started(),
        helper_tail(),
        apply_started()
    );
    assert_eq!(summarize(repeated.as_bytes()), expected);
    // Same-session retry after a started attempt also succeeds cleanly.
    let retry_same_session = format!(
        "{}{}{}",
        apply_started(),
        rows(&[
            "steamos-update: The update failed!",
            "steamos-update returned: -1",
            "steamos-update-rauc: placeholder",
        ]),
        apply_started()
    );
    assert_eq!(
        summarize(retry_same_session.as_bytes()),
        line(
            "unknown",
            Check::Unknown,
            Check::Unknown,
            "unknown",
            Apply::OsStarted
        )
    );
}

#[test]
fn apply_requires_exact_ordered_sequence_and_rejects_stale_or_forged_tails() {
    // Missing markers or skip/helper alone never establish os-apply=started.
    for incomplete in [
        rows(&[APPLY]),
        rows(&[APPLY, OS_START, OS_OFFER]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            CLIENT_REQUEST,
            NO_OFFER,
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            CLIENT_REQUEST,
            NO_OFFER,
            SKIP,
        ]),
        // Missing type-1 skip before OS apply start.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            CLIENT_REQUEST,
            NO_OFFER,
            OS_APPLY,
        ]),
        // Wrong skip type or extra suffix.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            "BYieldingRunAPIJob: skipping update type 2: no update is available",
            OS_APPLY,
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            "BYieldingRunAPIJob: skipping update type 1: no update is available extra",
            OS_APPLY,
        ]),
        // Forged milestone suffixes or terminal-progress escapes on milestones.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            "YieldingApplyUpdateOS: applying OS update extra",
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            "YieldingApplyUpdateOS: applying OS update\x1b[K",
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            "steamos-update: YieldingApplyUpdateOS: applying OS update",
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            "steamos-update-rauc: YieldingApplyUpdateOS: applying OS update",
        ]),
        // Skip alone or apply line alone without nested rechecks.
        rows(&[APPLY, SKIP, OS_APPLY]),
        rows(&[APPLY, OS_APPLY]),
        // Helper tail inside pre-apply recheck.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            "steamos-update: 0.00%",
            OS_APPLY,
        ]),
        // Newer incomplete or ambiguous activity after a valid started attempt clears stale state.
        apply_started() + &rows(&[APPLY]),
        apply_started() + &rows(&[APPLY, OS_START, OS_OFFER]),
        apply_started() + &rows(&[OS_APPLY]),
        apply_started() + &rows(&["YieldingApplyUpdateOS: OS update result: 2"]),
        apply_started() + &rows(&["CSystemManagerApplyUpdateJob: applied"]),
        apply_started()
            + &helper_tail()
            + &rows(&["Client version: 0", "steamos-update: The update failed!"]),
    ] {
        assert_eq!(
            summarize(incomplete.as_bytes()),
            line(
                "unknown",
                Check::Unknown,
                Check::Unknown,
                "unknown",
                Apply::Partial
            )
        );
        assert_eq!(
            summarize((periodic_os_offer() + &incomplete).as_bytes()),
            line(
                "periodic",
                Check::Available,
                Check::None,
                "observed",
                Apply::Partial
            )
        );
    }

    // Forwarded helper lines alone (without apply start) stay opaque and unknown.
    assert_eq!(
        summarize(helper_tail().as_bytes()),
        line(
            "unknown",
            Check::Unknown,
            Check::Unknown,
            "unknown",
            Apply::Unknown
        )
    );
    assert_eq!(
        summarize(
            rows(&[
                "steamos-update: YieldingApplyUpdateOS: applying OS update",
                "steamos-update-rauc: CSystemManagerApplyUpdateJob: starting",
            ])
            .as_bytes()
        ),
        line(
            "unknown",
            Check::Unknown,
            Check::Unknown,
            "unknown",
            Apply::Unknown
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
        rows(&[START, "placeholder", BEGIN, END]),
        rows(&[
            BEGIN,
            CLIENT_START,
            "YieldingApplyUpdateOS: OS update result: 2",
            NO_OFFER,
            END,
        ]),
        // Missing explicit OS offer (command returned 0 alone is not an OS offer).
        rows(&[
            APPLY,
            OS_START,
            "YieldingCheckForUpdateOS: Command 'placeholder' returned: 0",
            CLIENT_START,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        // Invalid/forged version suffixes on OS offer.
        rows(&[
            BEGIN,
            CLIENT_START,
            NO_OFFER,
            OS_START,
            "YieldingCheckForUpdateOS: update available to version ",
            END_AVAILABLE,
        ]),
        rows(&[
            BEGIN,
            CLIENT_START,
            NO_OFFER,
            OS_START,
            "YieldingCheckForUpdateOS: update available to version 1.0 extra",
            END_AVAILABLE,
        ]),
        rows(&[
            BEGIN,
            CLIENT_START,
            NO_OFFER,
            OS_START,
            "YieldingCheckForUpdateOS: update available to version 1.0\x1b[K",
            END_AVAILABLE,
        ]),
        // Reversed recheck order or unsupported recheck outcomes inside apply.
        rows(&[
            APPLY,
            CLIENT_START,
            NO_OFFER,
            OS_START,
            OS_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        rows(&[
            APPLY,
            OS_START,
            ERROR,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            OFFER,
            SKIP,
            OS_APPLY,
        ]),
        // Duplicate client request or malformed YldCheckForClientUpdate.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            CLIENT_REQUEST,
            CLIENT_REQUEST,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        // Orphan check lines with no job header, or after apply started.
        rows(&[OS_START, OS_OFFER]),
        apply_started() + &rows(&[OS_START, OS_OFFER]),
        // Overlapping check and apply jobs, or overlapping unfinished applies.
        rows(&[BEGIN, CLIENT_START, APPLY, OS_START, OS_OFFER, END]),
        rows(&[
            APPLY,
            OS_START,
            BEGIN,
            CLIENT_START,
            NO_OFFER,
            OS_START,
            ERROR,
            END,
        ]),
        rows(&[APPLY, OS_START, START, BEGIN, CLIENT_START, NO_OFFER, END]),
        rows(&[
            APPLY,
            OS_START,
            APPLY,
            OS_START,
            OS_OFFER,
            CLIENT_START,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        // Cannot splice an apply across shutdown or Client version.
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            "udev: shutting down",
            CLIENT_START,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        rows(&[
            APPLY,
            OS_START,
            OS_OFFER,
            "Client version: 0",
            CLIENT_START,
            NO_OFFER,
            SKIP,
            OS_APPLY,
        ]),
        // Truncated apply or helper tail (missing trailing newline).
        (apply_started() + &helper_tail()).trim_end().into(),
        apply_started().trim_end().into(),
        // Helper tail overlapping an open standalone check.
        rows(&[BEGIN, CLIENT_START, "steamos-update: 0.00%", NO_OFFER, END]),
        // Shutdown inside an open standalone check.
        rows(&[BEGIN, CLIENT_START, "udev: shutting down", NO_OFFER, END]),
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
        periodic().replace("placeholder", &"x".repeat(4097)),
        periodic().replace("placeholder", "bad\0data"),
        periodic().replace("placeholder", "bad\rdata"),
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
            Apply::Partial
        )
    );
    for mixed in [data.clone() + &periodic(), periodic() + &data] {
        assert_eq!(
            summarize(mixed.as_bytes()),
            line(
                "periodic",
                Check::Error,
                Check::None,
                "observed",
                Apply::Partial
            )
        );
    }
}

#[test]
fn started_apply_fits_within_longest_bound() {
    let started = line(
        "periodic",
        Check::Available,
        Check::Available,
        "observed",
        Apply::OsStarted,
    );
    assert!(started.is_ascii() && started.len() <= longest().len());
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
    let evidenced = periodic_os_offer() + &apply_started() + &helper_tail();
    fs::write(&path, &evidenced).unwrap();
    assert_eq!(history(&home, uid), summarize(evidenced.as_bytes()));
    fs::write(&path, "x".repeat(LIMIT as usize) + &evidenced).unwrap();
    assert_eq!(history(&home, uid), unknown("partial"));
    fs::write(&path, &evidenced).unwrap();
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
