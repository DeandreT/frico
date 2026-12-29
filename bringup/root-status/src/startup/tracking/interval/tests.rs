// SPDX-License-Identifier: MIT
use super::super::tests::{SET, record};
use super::*;

#[test]
fn hold_values_stay_with_one_warning() {
    let warning = "WARN [track_slam_pose] 6DoF: SLAM ran away (2.50 m/s, its velocity 0.01 m/s off the IMU's): holding the position";
    let other = warning.replace("2.50", "0.00").replace("0.01", "655.35");
    let rows = record(false, warning, 3)
        + &record(false, &other, 3)
        + &record(false, warning, 4)
        + &record(true, warning, 2)
        + &record(false, &format!("{warning} {other}"), 2)
        + &record(false, &warning.replace("track_slam_pose", "other"), 2);
    let detail = |s: &str| bounded_tail(s.as_bytes(), false, 0, 4, 16, true).unwrap();
    assert_eq!(detail(&rows), "ok/2 ph:250:1/3 ph:0:65535/3");
    assert_eq!(
        tail(rows.as_bytes(), false, 0, 4).unwrap(),
        "ok/2 ph/3 ph/3"
    );
    for invalid in ["655.36", "0.1", "-1.00", "01.22", "1.123"] {
        let row = record(false, &warning.replace("0.01", invalid), 2);
        assert_eq!(detail(&row), "ok/1 ph/2");
    }
    let many = record(false, warning, 1) + &record(false, &other, 2).repeat(16);
    assert_eq!(
        detail(&many),
        format!("ok/17{}", " ph:0:65535/2".repeat(16))
    );
}

#[test]
fn only_one_complete_emission() {
    let reset = "Failed to reset VIT tracker";
    for text in [reset, " WARN [t_slam_reset] Failed to reset VIT tracker"] {
        assert_eq!(
            tail(record(false, text, 3).as_bytes(), false, 0, 4).unwrap(),
            "ok/1 rf/3"
        );
    }
    for text in [
        "WARN [other] Failed to reset VIT tracker",
        "WARN [t_slam_reset] [t_slam_reset] Failed to reset VIT tracker",
        "WARN [t_slam_reset] WARN [t_slam_reset] Failed to reset VIT tracker",
        "6DoF: resetting the SLAM tracker Failed to reset VIT tracker",
        "Failed to reset VIT tracker 6DoF: resetting the SLAM tracker",
        "INFO [other] Wear sensor: worn (raw 1)",
        "INFO [handle_sample] [handle_sample] Wear sensor: worn (raw 1)",
    ] {
        assert_eq!(
            tail(record(false, text, 3).as_bytes(), false, 0, 4).unwrap(),
            "ok/0"
        );
    }
    for prefix in ["INFO [other]", "INFO [push_group] [push_group]", reset] {
        assert!(scene(&format!("{prefix} {SET}")).is_none());
    }
    for (text, expected) in [
        ("- monado: Headset worn", "ok/1 aw/3"),
        ("Headset taken off Headset worn", "ok/0"),
        ("monado: monado: Headset worn", "ok/0"),
    ] {
        assert_eq!(
            tail(record(true, text, 3).as_bytes(), false, 0, 4).unwrap(),
            expected
        );
    }
}

#[test]
fn channels_and_controlled_vocabulary() {
    let cameras = [
        (
            "WARN [handle_frame] frame set dropped: camera 2 exposed 8 lines at gain 1, camera 0 9 lines at gain 2 (1 so far)",
            "ex",
        ),
        (
            "WARN [handle_frame] frame set dropped: camera 1 frame 324 is at offset -2 from camera 0, not 4 (2 so far)",
            "co",
        ),
        (
            "INFO [handle_frame] camera 1 frame counter moved from offset -2 to 4, adopted",
            "ca",
        ),
        ("ERROR [camera_thread] No camera frames for 200 ms", "ct"),
        (
            "WARN [restart_capture] Restarting the camera capture (3 so far): no complete scene set for 3 s",
            "nc",
        ),
        (
            "Basalt: replaced 101 waiting frame sets (tracker behind)",
            "rp",
        ),
        (
            "Basalt: dropped 1001 old IMU samples (tracker behind)",
            "di",
        ),
    ];
    let life = [
        (
            "WARN [track_slam_pose] 6DoF: SLAM ran away (2.50 m/s, its velocity 3.00 m/s off the IMU's): holding the position",
            "ph",
        ),
        (
            "WARN [track_slam_pose] 6DoF: following SLAM after a gap, 0.003 m and 1.0 deg off",
            "fg",
        ),
        (
            "INFO [track_slam_pose] 6DoF: SLAM's world re-anchored (it jumped, or a new map after a reset)",
            "ra",
        ),
        (
            "WARN [track_slam_pose] 6DoF: resetting the SLAM tracker",
            "rr",
        ),
        ("WARN [t_slam_reset] Failed to reset VIT tracker", "rf"),
        (
            "WARN [track_slam_pose] 6DoF: resetting the SLAM tracker as a test (PICO4_SLAM_RESET_AFTER_S)",
            "rt",
        ),
    ];
    for (camera, entries) in [(true, &cameras[..]), (false, &life[..])] {
        for (text, code) in entries {
            let row = record(false, text, 33);
            assert_eq!(
                tail(row.as_bytes(), camera, 30, 40).unwrap(),
                format!("ok/1 {code}/33")
            );
            for bad in [
                record(true, text, 33),
                record(false, &format!("{text} more"), 33),
                row.replace("\"1000\"", "\"999\""),
                row.replace("stdout", "other"),
                row.replace("steamvr.service", "other.service"),
                record(false, &format!("WARN [wrong_source] {text}"), 33),
            ] {
                assert_eq!(tail(bad.as_bytes(), camera, 30, 40).unwrap(), "ok/0");
            }
        }
    }
    let cams = (0..4)
        .map(|i| format!("cam {i}: 0 frames, 0 late, 0 again, SOF +-1.00 ms, 0 lines gain 0"))
        .collect::<Vec<_>>()
        .join("; ");
    let stall = format!("WARN [scene_stall] no complete scene set for 1.1 s (12 started): {cams}");
    assert_eq!(
        tail(record(false, &stall, 30).as_bytes(), true, 30, 40).unwrap(),
        "ok/1 cs/30"
    );
    for bad in [
        stall.trim_end_matches('0').to_owned(),
        format!("{}-1", stall.trim_end_matches('0')),
        format!("{}2.5", stall.trim_end_matches('0')),
        format!("{}4294967296", stall.trim_end_matches('0')),
        format!("{stall} extra"),
    ] {
        assert_eq!(
            tail(record(false, &bad, 30).as_bytes(), true, 30, 40).unwrap(),
            "ok/0"
        );
    }
}

#[test]
fn scene_settings_are_categories_only() {
    let sample = SET
        .replace("4 lines gain 5", "400 lines gain 248")
        .replace("3.0 ms", "40.0 ms");
    for (body, code) in [
        (sample.clone(), "fbl"),
        (
            sample.replace("248", "16").replace("40.0 ms", "39.9 ms"),
            "fes",
        ),
        (
            sample
                .replace("set 1:", "set 251:")
                .replace("400 lines", "300 lines"),
            "mgl",
        ),
        (
            sample
                .replace("set 1:", "set 501:")
                .replace("40.0 ms", "-0.1 ms"),
            "mbu",
        ),
        (SET.to_string(), "fns"),
    ] {
        let row = record(false, &format!("INFO [push_group] {body}"), 7);
        assert_eq!(
            tail(row.as_bytes(), true, 0, 8).unwrap(),
            format!("ok/1 {code}/7")
        );
        for bad in [
            row.replace("push_group", "handle_led_frame"),
            row.replace("INFO", "WARN"),
            row.replace("stdout", "journal"),
            row.replace("lines gain", "private"),
            row.replace(": frame -", " to pico4-slamd: frame -"),
        ] {
            assert_eq!(tail(bad.as_bytes(), true, 0, 8).unwrap(), "ok/0");
        }
    }
    assert!(scene(&SET.replace("set 1:", "set 2:")).is_none());
}

#[test]
fn half_open_interval_ties_limits_and_failed_lane() {
    let life = record(true, "Headset worn", 50)
        + &record(false, "Wear sensor: worn (raw 1)", 50)
        + &record(true, "Headset taken off", 60);
    assert_eq!(
        project(50, 60, Some(life.as_bytes()), None),
        "50 60 ok/2 aw/50 sw/50 unavailable"
    );
    assert_eq!(
        project(60, 70, Some(life.as_bytes()), Some(b"")),
        "60 70 ok/1 ao/60 ok/0"
    );
    let row = record(true, "Headset worn", 50);
    let tied = row.repeat(128);
    assert_eq!(
        tail(tied.as_bytes(), false, 50, 60).unwrap(),
        format!("gap/128{}", " aw/50".repeat(KEEP))
    );
    assert_eq!(tail(tied.as_bytes(), false, 51, 60).unwrap(), "limited/0");
    for bad in [
        vec![b'a'; LIMIT + 1],
        b"bad\n".to_vec(),
        row.repeat(129).into_bytes(),
        row.trim().as_bytes().to_vec(),
    ] {
        assert_eq!(
            project(0, 60, Some(&bad), Some(b"")),
            "0 60 unavailable ok/0"
        );
    }
    let full = record(
        false,
        "6DoF: fusing SLAM poses with the IMU, the first 14 ms after its images",
        MAX_MS - 1,
    )
    .repeat(128);
    let cams = record(false, SET, MAX_MS - 1).repeat(128);
    let wire = project(
        MAX_MS - 2,
        MAX_MS,
        Some(full.as_bytes()),
        Some(cams.as_bytes()),
    );
    assert_eq!(wire.matches("fsu/").count(), KEEP);
    assert_eq!(wire.matches("fns/").count(), KEEP);
    assert!(wire.len() + 40 <= 1024);
}
