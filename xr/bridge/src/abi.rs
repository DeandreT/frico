// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! The ABI in `frico_pico4_contract.h`. Non-null C pointers must be aligned,
//! valid for the documented input/output object, and stable for the call.

use crate::controller::{self, HEADER_SIZE};
use crate::pose;
use crate::types::{
    BleImu, BleKeys, BlePacket, ControllerInput, FEED_POSES, MAX_IMUS, PoseRelation,
    RigidTransform, SLAM_MAGIC, SampleOrder, SlamFeed, SlamPose, Vec3,
};
use core::ffi::c_int;
use core::slice;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Acquire};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_slam_read_latest(
    feed: *const SlamFeed,
    out_pose: *mut SlamPose,
) -> bool {
    if feed.is_null() || out_pose.is_null() {
        return false;
    }
    // SAFETY: The caller supplies the aligned mapped feed and output. Counter
    // fields match C's atomic acquire reads. Snapshot only the published pose
    // and room fields as raw values; do not borrow the mapping or read camera,
    // mesh or UUID data. The external producer must keep the slot readable
    // during a copy; the second counter read detects laps and counter resets.
    unsafe {
        let magic = AtomicU64::from_ptr((&raw const (*feed).magic).cast_mut());
        if magic.load(Acquire) != SLAM_MAGIC {
            return false;
        }
        let counter = AtomicU64::from_ptr((&raw const (*feed).poses_written).cast_mut());
        let written = counter.load(Acquire);
        if written == 0 {
            return false;
        }
        let slot = ((written - 1) % FEED_POSES as u64) as usize;
        let mut sample = (&raw const (*feed).poses)
            .cast::<SlamPose>()
            .add(slot)
            .read_volatile();
        let generation =
            AtomicU32::from_ptr((&raw const (*feed).generation).cast_mut()).load(Acquire);
        let room_state =
            AtomicU32::from_ptr((&raw const (*feed).room_state).cast_mut()).load(Acquire);
        let room_gen =
            AtomicU32::from_ptr((&raw const (*feed).room_generation).cast_mut()).load(Acquire);
        let yaw = (&raw const (*feed).room_yaw).read_volatile();
        let translation = (&raw const (*feed).room_t).read_volatile();
        let after = counter.load(Acquire);
        if after < written || after - written >= FEED_POSES as u64 {
            return false;
        }
        if room_state == 1
            && room_gen == generation
            && yaw.is_finite()
            && Vec3::from(translation).finite()
        {
            pose::apply_room(&mut sample, yaw, translation);
        }
        out_pose.write(sample);
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_slam_apply_room(
    target: *mut SlamPose,
    room_yaw: f64,
    room_t: *const f64,
) {
    if target.is_null() || room_t.is_null() {
        return;
    }
    // SAFETY: Both pointers were checked and the C ABI requires the complete
    // pose and three translation components. Copy before borrowing the pose.
    unsafe {
        let translation = room_t.cast::<[f64; 3]>().read();
        pose::apply_room(&mut *target, room_yaw, translation);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_slam_to_xr_pose(
    in_pose: *const SlamPose,
    lever_body_m: *const f64,
    now_ns: i64,
    stale_ns: i64,
    predict_dt_ns: i64,
    out_rel: *mut PoseRelation,
) -> bool {
    if out_rel.is_null() {
        return false;
    }
    let mut output = PoseRelation::invalid();
    // SAFETY: Non-null inputs are valid for one pose or three doubles.
    let ok = unsafe { in_pose.as_ref() }.is_some_and(|input| {
        // Like the C contract, ignore the lever for rejected head samples.
        let lever = || {
            // SAFETY: A non-null lever points to three readable doubles.
            unsafe { lever_body_m.cast::<[f64; 3]>().as_ref() }
                .copied()
                .map(Vec3::from)
        };
        pose::to_xr(input, lever, now_ns, stale_ns, predict_dt_ns, &mut output)
    });
    // SAFETY: Contract requires a writable output, which may be uninitialized.
    unsafe { out_rel.write(output) };
    ok
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_blemcu_parse(
    data: *const u8,
    size: usize,
    out_packet: *mut BlePacket,
) -> bool {
    if out_packet.is_null() {
        return false;
    }
    let decoded = if !data.is_null() && size >= HEADER_SIZE {
        // SAFETY: The size is at least the pinned header width. Only form a
        // slice for the validated (at most 255-byte) record section.
        unsafe {
            let header = &*data.cast::<[u8; HEADER_SIZE]>();
            controller::records_len(header)
                .filter(|length| *length <= size - HEADER_SIZE)
                .map(|length| {
                    controller::parse(header, slice::from_raw_parts(data.add(HEADER_SIZE), length))
                })
        }
    } else {
        None
    };
    let ok = decoded.is_some();
    // SAFETY: Contract requires writable packet storage; malformed input clears it.
    unsafe { out_packet.write(decoded.unwrap_or_default()) };
    ok
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_blemcu_drop_future(
    packet: *mut BlePacket,
    packet_ns: i64,
    now_ns: i64,
) -> c_int {
    if packet.is_null() {
        return 0;
    }
    // SAFETY: Only the initialized IMU prefix is accessed, even when the
    // rest of this C packet is unused. Reject an out-of-bounds count.
    unsafe {
        let count_field = &raw mut (*packet).imu_count;
        let count = count_field.read();
        if count > MAX_IMUS as c_int {
            return 0;
        }
        let start = (&raw mut (*packet).imu).cast::<BleImu>();
        let samples = slice::from_raw_parts_mut(start, count.max(0) as usize);
        let kept = controller::retain_past(samples, packet_ns, now_ns);
        count_field.write(kept);
        count - kept
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_order_accept(order: *mut SampleOrder, ts_ns: i64) -> bool {
    // SAFETY: The C ABI permits null; otherwise the single order state is writable.
    unsafe { order.as_mut() }.is_some_and(|state| state.accept(ts_ns))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_order_fresh(order: *const SampleOrder, at_ns: i64) -> bool {
    // SAFETY: The C ABI permits null; otherwise the single order state is readable.
    unsafe { order.as_ref() }.is_some_and(|state| state.fresh(at_ns))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_keys_to_steamvr(
    is_left: bool,
    has_keys: bool,
    keys: *const BleKeys,
    out_state: *mut ControllerInput,
) {
    if out_state.is_null() {
        return;
    }
    // SAFETY: A non-null keys object is readable when selected by has_keys.
    let keys = if has_keys {
        unsafe { keys.as_ref() }
    } else {
        None
    };
    let state = controller::map_keys(is_left, keys);
    // SAFETY: Contract requires writable output storage.
    unsafe { out_state.write(state) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_battery_fraction(
    raw_level: c_int,
    out_fraction: *mut f32,
) -> bool {
    if out_fraction.is_null() {
        return false;
    }
    let Some(fraction) = controller::battery_fraction(raw_level) else {
        return false;
    };
    // SAFETY: Contract requires one writable float.
    unsafe { out_fraction.write(fraction) };
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_validate_aimgrip(
    in_tf: *const RigidTransform,
    out_normalized: *mut RigidTransform,
) -> bool {
    if in_tf.is_null() || out_normalized.is_null() {
        return false;
    }
    // SAFETY: The transform is readable. Copy it to permit in-place normalization.
    let Some(normalized) = pose::validate_aimgrip(unsafe { in_tf.read() }) else {
        return false;
    };
    // SAFETY: Contract requires writable output storage.
    unsafe { out_normalized.write(normalized) };
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_pico4_apply_aimgrip(
    aim_to_grip: *const RigidTransform,
    aim: *const PoseRelation,
    out_grip: *mut PoseRelation,
) {
    if aim.is_null() || out_grip.is_null() {
        return;
    }
    // SAFETY: Both required pointers are valid. Copy all inputs before writing
    // output, so the C caller can use the same object for aim and grip.
    unsafe {
        let source = aim.read();
        let grip = aim_to_grip
            .as_ref()
            .map_or(source, |transform| pose::apply_aimgrip(*transform, source));
        out_grip.write(grip);
    }
}
