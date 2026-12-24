// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::{abi::*, controller, pose, types::*};
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};

fn packet(records: &[u8]) -> std::vec::Vec<u8> {
    let mut bytes = vec![0; controller::HEADER_SIZE];
    bytes[0] = 0x5a;
    bytes[4..12].copy_from_slice(&0x0102_0304_0506_0708_u64.to_le_bytes());
    bytes[12] = u8::try_from(records.len()).unwrap();
    bytes.extend(records);
    bytes
}

fn parse(bytes: &[u8]) -> (bool, BlePacket) {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Output is writable; the C ABI initializes it even on failure.
    unsafe {
        let ok = frico_pico4_blemcu_parse(bytes.as_ptr(), bytes.len(), output.as_mut_ptr());
        (ok, output.assume_init())
    }
}

#[test]
fn malformed_frames_clear_output_but_bad_records_preserve_decoded_prefix() {
    let keys = [9, 1, 1, 255, 255, 0, 128, 4, 1];
    let valid = packet(&keys);
    for size in 0..valid.len() {
        let (ok, output) = parse(&valid[..size]);
        assert!(!ok, "accepted short frame of {size} bytes");
        assert_eq!((output.station_time_us, output.key_count), (0, 0));
    }
    let mut bad_magic = valid.clone();
    bad_magic[0] = 0;
    assert!(!parse(&bad_magic).0);
    let mut long = valid;
    long.extend([9, 1, 2, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        parse(&long).1.key_count,
        1,
        "bytes beyond framing are ignored"
    );

    for bad in [
        &[0, 1, 2][..],
        &[2, 1, 2],
        &[9, 1, 2],
        &[3, 0, 0x81],
        &[6, 0, 0xc1, 0, 0, 0],
    ] {
        let records = [keys.as_slice(), bad, keys.as_slice()].concat();
        let (ok, output) = parse(&packet(&records[..keys.len() + bad.len()]));
        assert!(ok, "record errors do not invalidate already framed data");
        assert_eq!(output.key_count, 1);
        assert_eq!(output.keys[0].stick_y, 255);
        assert_eq!(output.keys[0].stick_x, 0);
    }
}

#[test]
fn packet_offsets_counts_and_timestamp_filtering_keep_wire_order() {
    let payload = [
        0, 128, 255, 127, 255, 255, 1, 0, 2, 0, 3, 0, 0x02, 0x01, 0xff, 0xff,
    ];
    let plain = [&[19, 0, 1][..], &payload].concat();
    let narrow = [&[21, 0, 0x82, 0x0a, 0][..], &payload].concat();
    let wide = [&[23, 0, 0xc1, 0x14, 0, 0, 0][..], &payload].concat();
    let records = [plain.as_slice(), &narrow, &wide, &plain.repeat(7)].concat();
    let (ok, mut decoded) = parse(&packet(&records));
    assert!(ok);
    assert_eq!(decoded.station_time_us, 0x0102_0304_0506_0708);
    assert_eq!(decoded.imu_count, 8);
    assert_eq!(decoded.imu[0].gyro, [i16::MIN, i16::MAX, -1]);
    assert_eq!(decoded.imu[0].accel, [1, 2, 3]);
    assert_eq!(decoded.imu[0].temperature, 0x102);
    assert_eq!(decoded.imu[0].counter, u16::MAX);
    assert_eq!(decoded.imu[1].offset_us, 10);
    assert_eq!(decoded.imu[2].offset_us, 20);
    // SAFETY: The decoded packet has valid storage and initialized IMUs.
    let dropped = unsafe { frico_pico4_blemcu_drop_future(&mut decoded, 100_000, 100_000) };
    assert_eq!((dropped, decoded.imu_count), (6, 2));
    assert_eq!(
        (decoded.imu[0].offset_us, decoded.imu[1].offset_us),
        (10, 20)
    );

    let mut order = SampleOrder::default();
    assert!(!order.fresh(0));
    assert!(order.accept(10));
    assert!(!order.accept(10) && !order.accept(9));
    assert_eq!(order.rejected, 2);
    assert!(
        order.fresh(9),
        "preserve signed freshness for a query before the last sample"
    );
    assert!(order.fresh(200_000_009));
    assert!(!order.fresh(200_000_010));
    assert!(order.accept(11));
}

#[test]
fn mappings_distinguish_hands_and_inactive_inputs() {
    let (_, decoded) = parse(&packet(&[9, 1, 1, 255, 255, 0, 64, 0xff, 0xff]));
    let left = controller::map_keys(true, Some(&decoded.keys[0]));
    assert!(left.x_click && left.y_click && left.menu_click && left.system_click);
    assert!(!left.a_click && !left.b_click);
    let right = controller::map_keys(false, Some(&decoded.keys[0]));
    assert!(right.a_click && right.b_click && right.pico_click && right.system_click);
    assert!(!right.x_click && !right.y_click);
    assert_eq!((right.joystick_x, right.joystick_y), (-1.0, 1.0));
    let inactive = controller::map_keys(true, None);
    assert!(inactive.is_left && !inactive.system_click);
    assert_eq!(
        (
            inactive.trigger_value,
            inactive.grip_value,
            inactive.joystick_x,
            inactive.joystick_y
        ),
        (0.0, 0.0, 0.0, 0.0)
    );
    assert_eq!(controller::battery_fraction(5), Some(1.0));
    assert_eq!(controller::battery_fraction(3), Some(0.6));
    assert_eq!(controller::battery_fraction(-1), None);
    assert_eq!(controller::battery_fraction(6), None);
}

fn fixture_pose() -> SlamPose {
    SlamPose {
        ts_ns: 1_000_000_000,
        position: [1.25, -0.3, 0.5],
        orientation: [1.0, 0.0, 0.0, 0.0],
        velocity: [0.0, -2.0, 0.0],
        angular: [0.0, 0.0, 2.0],
        confidence: 1,
        ..SlamPose::default()
    }
}

#[test]
fn head_pose_freshness_finiteness_and_prediction_match_the_pinned_contract() {
    let fixture = fixture_pose();
    let mut output = PoseRelation::invalid();
    assert!(pose::to_xr(
        &fixture,
        || None,
        fixture.ts_ns,
        500_000_000,
        250_000_000,
        &mut output
    ));
    assert!(output.orientation_tracked && output.position_tracked && output.velocity_valid);
    assert_eq!(output.applied_predict_ns, 100_000_000);
    assert!((output.position.x - 0.5).abs() < 1e-12);
    assert!((output.position.y - 1.25).abs() < 1e-12);
    assert!((output.orientation.z - 0.1_f64.sin()).abs() < 1e-12);
    for now in [fixture.ts_ns - 1, fixture.ts_ns + 500_000_000] {
        let mut output = PoseRelation::invalid();
        assert!(!pose::to_xr(
            &fixture,
            || None,
            now,
            500_000_000,
            0,
            &mut output
        ));
        assert!(!output.orientation_valid && !output.velocity_valid);
        assert_eq!(output.ts_ns, fixture.ts_ns);
        assert_eq!(output.orientation, Quat::IDENTITY);
    }
    for invalid in [
        SlamPose {
            confidence: 0,
            ..fixture
        },
        SlamPose {
            orientation: [0.0; 4],
            ..fixture
        },
        SlamPose {
            position: [f64::INFINITY; 3],
            ..fixture
        },
        SlamPose {
            velocity: [f64::NAN; 3],
            ..fixture
        },
        SlamPose {
            angular: [f64::NEG_INFINITY; 3],
            ..fixture
        },
    ] {
        assert!(!pose::to_xr(
            &invalid,
            || None,
            fixture.ts_ns,
            0,
            0,
            &mut PoseRelation::invalid()
        ));
    }
}

#[test]
fn feed_reads_only_published_pose_and_matches_the_room_generation() {
    use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
    let layout = Layout::new::<SlamFeed>();
    // SAFETY: Allocate the large, zero-initializable fixture feed off-stack.
    unsafe {
        let allocation = alloc_zeroed(layout);
        if allocation.is_null() {
            handle_alloc_error(layout);
        }
        let feed = allocation.cast::<SlamFeed>();
        let mut output = SlamPose::default();
        assert!(!frico_pico4_slam_read_latest(feed, &mut output));
        (&raw mut (*feed).magic).write(SLAM_MAGIC);
        assert!(!frico_pico4_slam_read_latest(feed, &mut output));
        (&raw mut (*feed).poses_written).write(FEED_POSES as u64 + 1);
        let first = (&raw mut (*feed).poses).cast::<SlamPose>();
        first.write(fixture_pose());
        (&raw mut (*feed).generation).write(2);
        (&raw mut (*feed).room_generation).write(1);
        (&raw mut (*feed).room_state).write(1);
        (&raw mut (*feed).room_t).write([1.0, 2.0, 3.0]);
        assert!(frico_pico4_slam_read_latest(feed, &mut output));
        assert_eq!(output, fixture_pose());
        (&raw mut (*feed).room_generation).write(2);
        assert!(frico_pico4_slam_read_latest(feed, &mut output));
        assert_eq!(output.position, [2.25, 1.7, 3.5]);
        (&raw mut (*feed).room_yaw).write(f64::NAN);
        assert!(frico_pico4_slam_read_latest(feed, &mut output));
        assert_eq!(output, fixture_pose());
        dealloc(allocation, layout);
    }
}

#[test]
fn aimgrip_respects_strict_offset_and_in_place_c_calls() {
    let valid = RigidTransform {
        position: [0.1, 0.0, 0.0].into(),
        orientation: Quat::IDENTITY,
    };
    let invalid = RigidTransform {
        position: [0.2, 0.0, 0.0].into(),
        ..valid
    };
    assert!(pose::validate_aimgrip(invalid).is_none());
    assert!(
        pose::validate_aimgrip(RigidTransform {
            orientation: Quat::default(),
            ..valid
        })
        .is_none()
    );
    assert!(pose::validate_aimgrip(valid).is_some());

    let mut aim = PoseRelation::invalid();
    aim.angular_velocity = [0.0, 0.0, 2.0].into();
    aim.velocity_valid = true;
    let relation = &raw mut aim;
    // SAFETY: The fixture provides initialized objects, including in-place IO.
    unsafe {
        frico_pico4_apply_aimgrip(&valid, relation, relation);
        assert_eq!(aim.position, Vec3::from([0.1, 0.0, 0.0]));
        assert_eq!(aim.linear_velocity, Vec3::from([0.0, 0.2, 0.0]));
        assert!(!frico_pico4_battery_fraction(0, null_mut()));
        assert!(!frico_pico4_order_fresh(null(), 0));
    }
}
