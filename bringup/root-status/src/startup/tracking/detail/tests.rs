// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;

const HANDS: &str = " INFO [log_status] Controller tracking: 500 sets, 470 solved, 2 IMU timeouts; up in the body 0.000 -1.000 0.000; left tracked (IMU on), method 3, 7 LEDs (5 inliers, 0.92 px), at 0.25 -0.36 0.53 m, 3DoF up 4.5 deg from the accelerometer; right untracked (IMU off), method -1, 0 LEDs (0 inliers, 100.00 px), at nan nan nan m, 3DoF up nan deg from the accelerometer";
const DAEMON: &str = "pico4-slamd: 219 frame sets, 9000 IMU samples, 0 tracked poses, 7 skipped; IMU at 25.0 C (none reported, default); pose 1.1 ms after its sample, longest gap between poses 9.3 ms; CPU 56 % of one core";

fn row(text: &str, ms: u64) -> String {
    let mut v = json!({"_TRANSPORT":"stdout","_STREAM_ID":"a".repeat(32),"MESSAGE":text,"__MONOTONIC_TIMESTAMP":(ms*1000).to_string()});
    if text.starts_with("pico4-slamd:") {
        v["_UID"] = json!("0");
        v["_SYSTEMD_UNIT"] = json!("pico4-slamd.service");
        v["SYSLOG_IDENTIFIER"] = json!("pico4-slamd");
    } else {
        v["_UID"] = json!("1000");
        v["_SYSTEMD_USER_UNIT"] = json!("steamvr.service");
    }
    format!("{v}\n")
}

#[test]
fn projected_hands_and_continuity() {
    let mut history = History::default();
    let a = row(HANDS, 90);
    assert_eq!(
        history.sample(Some(a.as_bytes()), 0, 100, false),
        "10/baseline/500/470/2/tracked/on/7/5/untracked/off/0/0"
    );
    let b = row(&HANDS.replace("500 sets", "750 sets"), 100);
    assert_eq!(
        history.sample(Some(b.as_bytes()), 100, 200, false),
        "100/sample/750/470/2/unknown"
    );
    let c = row(HANDS, 230);
    assert_eq!(
        history.sample(Some(c.as_bytes()), 200, 300, false),
        "70/reset/500/470/2/unknown"
    );
    let d = row(HANDS, 310).replace(&"a".repeat(32), &"b".repeat(32));
    assert!(
        history
            .sample(Some(d.as_bytes()), 300, 400, false)
            .starts_with("90/reset/")
    );
    assert_eq!(
        history.sample(Some(a.as_bytes()), 0, 30100, false),
        "stale/30010"
    );
    assert_eq!(history.sample(None, 0, 10, false), "unknown");
}

#[test]
fn reject_partial_wrong_source_and_ambiguous() {
    let a = row(HANDS, 90);
    for data in [
        String::new(),
        a.trim_end().into(),
        a.repeat(2),
        a.replace("steamvr.service", "other.service"),
        a.replace("log_status", "other"),
        a.replace("5 inliers", "9 inliers"),
        a.replace("right untracked", ""),
        a.replace("500 sets", "501 sets"),
        a.replace("stdout", "journal"),
        a.replace("_STREAM_ID", "missing"),
        row(HANDS, 100),
        a.repeat(128),
    ] {
        assert_eq!(
            History::default().sample(Some(data.as_bytes()), 0, 100, false),
            "unknown"
        );
    }
}

#[test]
fn separate_daemon_consumption_and_loss_events() {
    let data = row(DAEMON, 75)
        + &row("pico4-slamd: tracking lost (error 0xf)", 80)
        + &row(
            "pico4-slamd: lost for over 5 s; restarting the tracker (restart 1)",
            85,
        )
        + &row(HANDS, 90);
    let mut history = History::default();
    assert_eq!(
        history.sample(Some(data.as_bytes()), 0, 100, true),
        "25/baseline/219/9000/0/7/93/1/1"
    );
    assert!(
        History::default()
            .sample(Some(data.as_bytes()), 0, 100, false)
            .contains("tracked/on")
    );
    for bad in [
        data.replace("9.3 ms", "bad ms"),
        data.replace("pico4-slamd.service", "unknown.service"),
        data.replace("0 tracked", "9999 tracked"),
    ] {
        assert!(
            history
                .sample(Some(bad.as_bytes()), 0, 100, true)
                .starts_with("unknown")
        );
    }
}
