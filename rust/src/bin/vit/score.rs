// SPDX-License-Identifier: MIT

use super::fixture::{self, Motion};
use crate::protocol::{self as wire, Result, require, stamp};
use serde::Serialize;

pub const REPORT_LIMIT: usize = 65_536;
const ANCHOR: usize = 20;
const FIRST: usize = 26;
const LAST: usize = 86;

#[derive(Serialize)]
pub struct Criteria {
    timestamp_ns: u64,
    relative_timestamp_ns: u64,
    max_m: f64,
    rms_m: f64,
    max_deg: f64,
    rms_deg: f64,
    min_separation_m: f64,
}

pub const CRITERIA: Criteria = Criteria {
    timestamp_ns: wire::TOLERANCE,
    relative_timestamp_ns: wire::TOLERANCE,
    max_m: 0.05,
    rms_m: 0.025,
    max_deg: 3.,
    rms_deg: 1.5,
    min_separation_m: 0.22,
};

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct L8Query {
    pub rc: i32,
    pub supported: bool,
}

#[derive(Debug)]
pub struct Pose {
    stamp: i64,
    position: [f64; 3],
    rotation: [f64; 4],
}

pub struct Evidence {
    pub poses: Vec<Pose>,
    pub l8: L8Query,
}

const STARTUP: [&str; 11] = [
    "VIT 2.0.1",
    "CALL vit_tracker_create",
    "EXT camera_calibration=1 imu_calibration=1",
    "CALL vit_tracker_add_camera_calibration 0",
    "CAMERA 0",
    "CALL vit_tracker_add_camera_calibration 1",
    "CAMERA 1",
    "CALL vit_tracker_add_imu_calibration",
    "IMU 0",
    wire::START,
    wire::RUNNING,
];
const SHUTDOWN: [&str; 4] = [wire::STOP, wire::STOPPED, wire::DESTROY, wire::DESTROYED];

pub fn parse_report(bytes: &[u8], frames: usize) -> Result<Evidence> {
    require(
        !bytes.is_empty()
            && bytes.len() <= REPORT_LIMIT
            && bytes.ends_with(b"\n")
            && bytes.is_ascii(),
        "missing, non-ASCII or oversized VIT report",
    )?;
    let mut lines = std::str::from_utf8(bytes)?.lines();
    for marker in &STARTUP[..3] {
        require(lines.next() == Some(marker), "missing VIT startup evidence")?;
    }
    let (code, supported) = lines
        .next()
        .and_then(|line| line.strip_prefix("FORMAT L8 rc="))
        .and_then(|line| line.split_once(" supported="))
        .ok_or("missing L8 capability result")?;
    let l8 = L8Query {
        rc: code.parse()?,
        supported: match supported {
            "0" => false,
            "1" => true,
            _ => return Err("malformed L8 capability result".into()),
        },
    };
    for marker in &STARTUP[3..] {
        require(
            lines.next() == Some(marker),
            "missing calibrated start evidence",
        )?;
    }
    let mut poses = Vec::with_capacity(frames);
    let mut last = 0;
    for frame in 0..frames {
        let mut fields = lines.next().ok_or("missing pose")?.split_ascii_whitespace();
        require(fields.next() == Some("POSE"), "missing pose evidence")?;
        let actual = fields
            .next()
            .ok_or("missing pose timestamp")?
            .parse::<i64>()?;
        require(
            actual > last && actual.abs_diff(stamp(frame)) <= CRITERIA.timestamp_ns,
            "duplicate, stale or mistimed pose",
        )?;
        let mut values = [0_f64; 7];
        for value in &mut values {
            *value = fields.next().ok_or("incomplete pose")?.parse()?;
        }
        require(
            fields.next().is_none() && values.iter().all(|v| v.is_finite()),
            "malformed or nonfinite pose",
        )?;
        let [x, y, z, qx, qy, qz, qw] = values;
        let rotation = [qx, qy, qz, qw];
        let norm = dot(rotation, rotation).sqrt();
        require((0.99..=1.01).contains(&norm), "invalid unit quaternion")?;
        poses.push(Pose {
            stamp: actual,
            position: [x, y, z],
            rotation: rotation.map(|v| v / norm),
        });
        last = actual;
    }
    let totals = format!(
        "INPUT frames={} imu={} poses_released={frames} wait_limits=0",
        2 * frames,
        8 * frames + 1
    );
    require(
        lines.next() == Some(totals.as_str()),
        "missing or inconsistent VIT input totals",
    )?;
    for marker in SHUTDOWN {
        require(
            lines.next() == Some(marker),
            "missing or out-of-order stop/destroy evidence",
        )?;
    }
    require(lines.next().is_none(), "unexpected trailing VIT evidence")?;
    Ok(Evidence { poses, l8 })
}

fn qmul([x, y, z, w]: [f64; 4], [a, b, c, d]: [f64; 4]) -> [f64; 4] {
    [
        w * a + x * d + y * c - z * b,
        w * b - x * c + y * d + z * a,
        w * c + x * b - y * a + z * d,
        w * d - x * a - y * b - z * c,
    ]
}

fn inverse([x, y, z, w]: [f64; 4]) -> [f64; 4] {
    [-x, -y, -z, w]
}

fn dot<const N: usize>(a: [f64; N], b: [f64; N]) -> f64 {
    a.into_iter().zip(b).map(|(x, y)| x * y).sum()
}

fn subtract<const N: usize>(a: [f64; N], b: [f64; N]) -> [f64; N] {
    std::array::from_fn(|i| a[i] - b[i])
}

fn distance(a: [f64; 3], b: [f64; 3]) -> f64 {
    let delta = subtract(a, b);
    dot(delta, delta).sqrt()
}

#[derive(Debug, Serialize)]
pub struct Score {
    pub passed: bool,
    pose_count: usize,
    scored_count: usize,
    anchor_ns: i64,
    expected_anchor_ns: i64,
    first_scored_ns: i64,
    last_scored_ns: i64,
    max_timestamp_error_ns: u64,
    max_relative_timestamp_error_ns: u64,
    position_rms_m: f64,
    position_max_m: f64,
    orientation_rms_deg: f64,
    orientation_max_deg: f64,
    endpoint_m: [f64; 3],
    expected_endpoint_m: [f64; 3],
    endpoint_yaw_deg: f64,
    expected_endpoint_yaw_deg: f64,
}

pub fn score_run(poses: &[Pose], motion: Motion) -> Result<Score> {
    require(poses.len() == wire::FRAMES, "incomplete scoring stream")?;
    let origin = &poses[ANCHOR];
    let iq0 = inverse(origin.rotation);
    let (x0, yaw0) = fixture::reference(motion, ANCHOR);
    let mut score = Score {
        passed: false,
        pose_count: poses.len(),
        scored_count: LAST - FIRST + 1,
        anchor_ns: origin.stamp,
        expected_anchor_ns: stamp(ANCHOR),
        first_scored_ns: poses[FIRST].stamp,
        last_scored_ns: poses[LAST].stamp,
        max_timestamp_error_ns: 0,
        max_relative_timestamp_error_ns: 0,
        position_rms_m: 0.,
        position_max_m: 0.,
        orientation_rms_deg: 0.,
        orientation_max_deg: 0.,
        endpoint_m: [0.; 3],
        expected_endpoint_m: [0.; 3],
        endpoint_yaw_deg: 0.,
        expected_endpoint_yaw_deg: 0.,
    };
    for (index, pose) in poses.iter().enumerate() {
        score.max_timestamp_error_ns = score
            .max_timestamp_error_ns
            .max(pose.stamp.abs_diff(stamp(index)));
        if !(FIRST..=LAST).contains(&index) {
            continue;
        }
        let interval = pose.stamp - origin.stamp;
        score.max_relative_timestamp_error_ns = score
            .max_relative_timestamp_error_ns
            .max(interval.abs_diff(stamp(index) - stamp(ANCHOR)));
        let [x, y, z] = subtract(pose.position, origin.position);
        let [x, y, z, _] = qmul(qmul(iq0, [x, y, z, 0.]), origin.rotation);
        let [qx, qy, qz, qw] = qmul(iq0, pose.rotation);
        let (x_ref, yaw) = fixture::reference(motion, index);
        let dx = x_ref - x0;
        let dyaw = yaw - yaw0;
        let expected = [yaw0.cos() * dx, -yaw0.sin() * dx, 0.];
        let expected_q = [0., 0., (dyaw / 2.).sin(), (dyaw / 2.).cos()];
        let error_m = distance([x, y, z], expected);
        let angle = (2. * dot([qx, qy, qz, qw], expected_q).abs().min(1.).acos()).to_degrees();
        require(
            error_m.is_finite() && angle.is_finite(),
            "nonfinite scoring result",
        )?;
        score.position_rms_m += error_m * error_m;
        score.orientation_rms_deg += angle * angle;
        score.position_max_m = score.position_max_m.max(error_m);
        score.orientation_max_deg = score.orientation_max_deg.max(angle);
        if index == LAST {
            score.endpoint_m = [x, y, z];
            score.expected_endpoint_m = expected;
            score.endpoint_yaw_deg =
                ((2. * qz.atan2(qw)).to_degrees() + 180.).rem_euclid(360.) - 180.;
            score.expected_endpoint_yaw_deg = dyaw.to_degrees();
        }
    }
    score.position_rms_m = (score.position_rms_m / score.scored_count as f64).sqrt();
    score.orientation_rms_deg = (score.orientation_rms_deg / score.scored_count as f64).sqrt();
    score.passed = score.position_rms_m <= CRITERIA.rms_m
        && score.position_max_m <= CRITERIA.max_m
        && score.orientation_rms_deg <= CRITERIA.rms_deg
        && score.orientation_max_deg <= CRITERIA.max_deg
        && score.max_timestamp_error_ns <= CRITERIA.timestamp_ns
        && score.max_relative_timestamp_error_ns <= CRITERIA.relative_timestamp_ns
        && score.expected_endpoint_yaw_deg >= 10.;
    Ok(score)
}

#[derive(Serialize)]
pub struct Report {
    pub passed: bool,
    motion: Score,
    control: Score,
    endpoint_separation_m: f64,
    criteria: Criteria,
    guest_executed: bool,
    hardware_verified: bool,
    vit_version: &'static str,
    l8_query: L8Query,
    l8_submission_passed: bool,
    calibrated_lifecycle_passed: bool,
    identical_imu_samples: usize,
    imu_sha256: String,
}

pub fn report(motion: Score, control: Score, l8_query: L8Query, imu_sha256: String) -> Report {
    let separation = distance(motion.endpoint_m, control.endpoint_m);
    Report {
        passed: motion.passed && control.passed && separation >= CRITERIA.min_separation_m,
        motion,
        control,
        endpoint_separation_m: separation,
        criteria: CRITERIA,
        guest_executed: true,
        hardware_verified: false,
        vit_version: "2.0.1",
        l8_query,
        l8_submission_passed: true,
        calibrated_lifecycle_passed: true,
        identical_imu_samples: wire::IMU_COUNT,
        imu_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    fn transcript(motion: Motion, timestamps: impl Fn(usize) -> i64) -> String {
        let mut output = STARTUP[..3].join("\n");
        output.push_str("\nFORMAT L8 rc=-2 supported=0\n");
        output.push_str(&STARTUP[3..].join("\n"));
        output.push('\n');
        for frame in 0..wire::FRAMES {
            let (x, yaw) = fixture::reference(motion, frame);
            writeln!(
                output,
                "POSE {} {x} 0 0 0 0 {} {}",
                timestamps(frame),
                (yaw / 2.).sin(),
                (yaw / 2.).cos()
            )
            .unwrap();
        }
        output.push_str("INPUT frames=180 imu=721 poses_released=90 wait_limits=0\n");
        output.push_str(&SHUTDOWN.join("\n"));
        output.push('\n');
        output
    }

    #[test]
    fn visual_translation_and_l8_separate_from_inertial_only_or_replayed_control() {
        let moving = Motion::TranslateAndYaw;
        let control = Motion::YawOnly;
        let m = parse_report(transcript(moving, stamp).as_bytes(), wire::FRAMES).unwrap();
        let c = parse_report(transcript(control, stamp).as_bytes(), wire::FRAMES).unwrap();
        assert_eq!(
            m.l8,
            L8Query {
                rc: -2,
                supported: false
            }
        );
        let paired = |positive: &[Pose], negative: &[Pose]| {
            report(
                score_run(positive, moving).unwrap(),
                score_run(negative, control).unwrap(),
                L8Query {
                    rc: -2,
                    supported: false,
                },
                String::new(),
            )
        };
        let good = paired(&m.poses, &c.poses);
        assert!(good.passed);
        assert!((good.endpoint_separation_m - 0.3036).abs() < 1e-9);
        assert!(!paired(&c.poses, &c.poses).passed);
        assert!(!paired(&m.poses, &m.poses).passed);
        let same_endpoint = report(
            score_run(&m.poses, moving).unwrap(),
            score_run(&m.poses, moving).unwrap(),
            m.l8,
            String::new(),
        );
        assert!(same_endpoint.motion.passed && same_endpoint.control.passed);
        assert!(!same_endpoint.passed);
    }

    #[test]
    fn opposite_absolute_offsets_fail_relative_interval() {
        let text = transcript(Motion::TranslateAndYaw, |i| {
            stamp(i)
                + match i {
                    ANCHOR => -1_000_000,
                    FIRST => 1_000_000,
                    _ => 0,
                }
        });
        let evidence = parse_report(text.as_bytes(), wire::FRAMES).unwrap();
        let score = score_run(&evidence.poses, Motion::TranslateAndYaw).unwrap();
        assert!(!score.passed);
        assert_eq!(score.anchor_ns, stamp(ANCHOR) - 1_000_000);
        assert_eq!(score.max_timestamp_error_ns, 1_000_000);
        assert_eq!(score.max_relative_timestamp_error_ns, 2_000_000);
    }

    #[test]
    fn incomplete_faulted_or_fabricated_progress_is_refused() {
        let text = transcript(Motion::YawOnly, stamp);
        for (from, to) in [
            ("CAMERA 1\n", ""),
            ("FORMAT L8 rc=-2 supported=0\n", ""),
            ("DESTROYED 1\n", ""),
            ("RUNNING 0", "Finished VIOFilter RUNNING 0"),
            ("wait_limits=0", "wait_limits=1"),
            ("poses_released=90", "poses_released=91"),
            ("POSE 10040000000", "POSE 10000000000"),
            ("POSE 10040000000", "POSE 10042000000"),
            ("POSE 10000000000 0", "POSE 10000000000 NaN"),
            ("POSE 10000000000 0", "POSE 10000000000 bogus"),
        ] {
            assert!(
                parse_report(text.replacen(from, to, 1).as_bytes(), wire::FRAMES).is_err(),
                "{from}"
            );
        }
    }
}
