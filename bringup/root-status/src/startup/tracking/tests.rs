// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;

const IMU: &str = "IMU streaming at 1000 Hz requested, QTimer offset -78239 ns";
pub(super) const SET: &str = concat!(
    "frame set 1: frame - newest IMU -1.2 ms, latency 3.0 ms, exposure 4 lines gain 5, ",
    "digital gain 1.0; exposure middles within 0.03 ms; skipped 2 LED, 3 other, ",
    "4 undecodable frames; 5 incomplete and 6 inconsistent sets dropped"
);

pub(super) fn record(adapter: bool, text: &str, ms: u64) -> String {
    let (unit, transport) = if adapter {
        ("steamvr-logs.service", "journal")
    } else {
        ("steamvr.service", "stdout")
    };
    format!(
        "{}\n",
        json!({"_UID":"1000","_SYSTEMD_USER_UNIT":unit,"_TRANSPORT":transport,
        "SYSLOG_IDENTIFIER":"vrserver","__MONOTONIC_TIMESTAMP":(ms*1000).to_string(),"MESSAGE":text})
    )
}

#[test]
fn fixed_channels_and_body_shapes() {
    for (adapter, text, event) in [
        (false, IMU, "imu-request"),
        (
            false,
            " INFO [handle_sample] Wear sensor: worn (raw 1)",
            "sensor-worn",
        ),
        (
            false,
            "driver: Wear sensor: off the head (raw 0)",
            "sensor-off",
        ),
        (
            false,
            "ERROR [recover_imu] IMU stream lost (no samples for a second): head pose untracked until it is back",
            "imu-lost",
        ),
        (
            false,
            "IMU stream back after 1.3 s (attempt 2), QTimer offset 1289 ns",
            "imu-back",
        ),
        (
            false,
            " INFO [pico4_slam_create] SLAM tracking (Basalt) with 4 cameras at 25.0 Hz",
            "tracker-start",
        ),
        (false, SET, "first-set"),
        (
            false,
            " WARN [handle_frame] frame set dropped: camera 2 frame 3 is at offset -1 from camera 0, not 2 (7 so far)",
            "set-rejected",
        ),
        (
            false,
            "frame set dropped: camera 2 exposed 8 lines at gain 1, camera 0 9 lines at gain 2 (1 so far)",
            "set-rejected",
        ),
        (
            false,
            " INFO [track_slam_pose] 6DoF: fusing SLAM poses with the IMU, the first 14 ms after its images",
            "fusion-start",
        ),
        (
            false,
            "6DoF: following SLAM after a gap, 0.003 m and 1.0 deg off",
            "fusion-gap",
        ),
        (
            false,
            "6DoF: SLAM ran away (2.50 m/s, its velocity 3.00 m/s off the IMU's): holding the position",
            "position-hold",
        ),
        (false, "6DoF: resetting the SLAM tracker", "tracker-reset"),
        (
            false,
            "6DoF: resetting the SLAM tracker as a test (PICO4_SLAM_RESET_AFTER_S)",
            "test-reset",
        ),
        (true, "- Starting HMD pose update thread", "pose-thread"),
        (true, "monado: Headset worn", "adapter-worn"),
        (true, "Headset taken off", "adapter-off"),
    ] {
        let good = record(adapter, text, 40);
        assert_eq!(
            project(Some(good.as_bytes()), Some(b""), 50),
            format!("50 ok ok {event}/40/40")
        );
        for bad in [
            record(!adapter, text, 40),
            record(adapter, &format!("FIXTURE {text}"), 40),
            record(adapter, &format!("{text} private"), 40),
            good.replace("\"1000\"", "\"1001\""),
            good.replace("steamvr", "unrelated"),
            good.replace(if adapter { "journal" } else { "stdout" }, "other"),
        ] {
            assert_eq!(project(Some(bad.as_bytes()), Some(b""), 50), "50 ok ok");
        }
    }
    for text in [
        SET.replace("set 1:", "set 251:"),
        format!("WARN [pico4_hmd_create] {IMU}"),
        format!("INFO [handle_sample] {IMU}"),
        IMU.replace("-78239", "secret"),
        "6DoF: resetting the SLAM tracker as a test".to_owned(),
    ] {
        assert!(
            window(record(false, &text, 0).as_bytes())
                .unwrap()
                .1
                .is_empty()
        );
    }
    let wrong = record(true, "Headset worn", 1).replace("vrserver", "vrcompositor");
    assert!(window(wrong.as_bytes()).unwrap().1.is_empty());
}

#[test]
fn head_tail_truncation_and_redaction() {
    let head = record(false, IMU, 10) + &record(true, "Headset worn", 20).repeat(127);
    let tail = record(true, "Headset worn", 500) + &record(false, IMU, 450).repeat(127);
    assert_eq!(
        project(Some(head.as_bytes()), Some(tail.as_bytes()), 600),
        "600 limited limited adapter-worn/20/500 imu-request/10/450"
    );
    assert_eq!(
        project(Some(head.as_bytes()), None, 30),
        "30 limited unavailable adapter-worn/20/20 imu-request/10/10"
    );
    assert_eq!(project(Some(b""), Some(b""), 30), "30 ok ok");
    assert_eq!(project(None, None, 30), "unavailable");
    for bad in [
        vec![b'a'; LIMIT + 1],
        b"invalid\n".to_vec(),
        record(false, IMU, 90).repeat(129).into_bytes(),
        record(false, IMU, 601).into_bytes(),
        record(false, &"x".repeat(4097), 40).into_bytes(),
        record(false, &format!("{IMU}\nprivate"), 40).into_bytes(),
        record(false, IMU, 20).trim_end().as_bytes().to_vec(),
    ] {
        assert_eq!(project(Some(&bad), Some(b""), 600), "600 unavailable ok");
    }
}

#[test]
fn color_bytes_and_bounded_wire() {
    let mut row: Value = serde_json::from_str(&record(false, IMU, 1)).unwrap();
    row["MESSAGE"] = json!(format!("\x1b[32m INFO \x1b[0m[pico4_hmd_create] {IMU}").as_bytes());
    let line = format!("{row}\n");
    assert_eq!(
        project(Some(line.as_bytes()), Some(b""), 2),
        "2 ok ok imu-request/1/1"
    );
    let mut all = String::new();
    for &(_, pattern, _) in DRIVER {
        all += &record(false, &pattern.replace("{}", "1"), MAX_MS);
    }
    for text in [
        "Starting HMD pose update thread",
        "Headset worn",
        "Headset taken off",
    ] {
        all += &record(true, text, MAX_MS);
    }
    let result = project(Some(all.as_bytes()), None, MAX_MS);
    assert_eq!(result.split_whitespace().count(), 19);
    assert!(result.len() + 40 < 1024);
}
