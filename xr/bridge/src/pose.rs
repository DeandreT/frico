// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::math::{cos, mul_add, sin, sqrt};
use crate::types::{PoseRelation, Quat, RigidTransform, SlamPose, Vec3};
use core::f64::consts::FRAC_1_SQRT_2;

const MAX_PREDICT_NS: i64 = 100_000_000;
const AIMGRIP_MAX_OFFSET_M: f64 = 0.2;
const AIMGRIP_UNIT_TOLERANCE: f64 = 0.001;

// HMD (+X right, +Y up, +Z back) to factory body (+X up, +Y left, +Z back).
const BODY_FROM_HMD: Quat = Quat {
    x: 0.0,
    y: 0.0,
    z: -FRAC_1_SQRT_2,
    w: FRAC_1_SQRT_2,
};
const HMD_FROM_BODY: Quat = Quat {
    x: 0.0,
    y: 0.0,
    z: FRAC_1_SQRT_2,
    w: FRAC_1_SQRT_2,
};

pub fn apply_room(pose: &mut SlamPose, yaw: f64, translation: [f64; 3]) {
    let c = cos(yaw);
    let s = sin(yaw);
    let [x, y, z] = pose.position;
    let [tx, ty, tz] = translation;
    pose.position = [
        x + tx,
        mul_add(c, y, -(s * z)) + ty,
        mul_add(s, y, c * z) + tz,
    ];
    let [vx, vy, vz] = pose.velocity;
    pose.velocity = [vx, mul_add(c, vy, -(s * vz)), mul_add(s, vy, c * vz)];

    // Turn about body up (+X) on the world side of the [w, x, y, z] rotation.
    let (rw, rx) = (cos(0.5 * yaw), sin(0.5 * yaw));
    let [w, x, y, z] = pose.orientation;
    pose.orientation = [
        mul_add(rw, w, -(rx * x)),
        mul_add(rw, x, rx * w),
        mul_add(rw, y, -(rx * z)),
        mul_add(rw, z, rx * y),
    ];
}

pub fn to_xr(
    pose: &SlamPose,
    lever_body: impl FnOnce() -> Option<Vec3>,
    now_ns: i64,
    stale_ns: i64,
    predict_ns: i64,
    output: &mut PoseRelation,
) -> bool {
    output.ts_ns = pose.ts_ns;
    if pose.confidence == 0 {
        return false;
    }

    let age = if now_ns > 0 {
        if pose.ts_ns <= 0 || pose.ts_ns > now_ns {
            return false;
        }
        let age = now_ns - pose.ts_ns;
        if stale_ns > 0 && age >= stale_ns {
            return false;
        }
        age
    } else {
        0
    };

    let mut position = Vec3::from(pose.position);
    let velocity = Vec3::from(pose.velocity);
    let angular_body = Vec3::from(pose.angular);
    let [w, x, y, z] = pose.orientation;
    let orientation = Quat { x, y, z, w };
    if !position.finite() || !velocity.finite() || !angular_body.finite() || !orientation.finite() {
        return false;
    }
    let Some(world_from_body) = orientation.normalized() else {
        return false;
    };

    if let Some(lever) = lever_body().filter(|lever| lever.finite()) {
        position = position + world_from_body.rotate(lever);
    }
    let mut position = HMD_FROM_BODY.rotate(position);
    let velocity = HMD_FROM_BODY.rotate(velocity);
    let angular = HMD_FROM_BODY.rotate(world_from_body.rotate(angular_body));
    let mut orientation = HMD_FROM_BODY * world_from_body * BODY_FROM_HMD;

    let bounded_predict_ns = predict_ns.clamp(0, MAX_PREDICT_NS);
    if bounded_predict_ns > 0 {
        let seconds = bounded_predict_ns as f64 * 1e-9;
        let speed = angular.length();
        if speed * seconds > 1e-6 {
            let half_turn = 0.5 * speed * seconds;
            let imaginary = angular * (sin(half_turn) / speed);
            let turn = Quat {
                x: imaginary.x,
                y: imaginary.y,
                z: imaginary.z,
                w: cos(half_turn),
            };
            orientation = turn * orientation;
        }
        position = Vec3 {
            x: mul_add(velocity.x, seconds, position.x),
            y: mul_add(velocity.y, seconds, position.y),
            z: mul_add(velocity.z, seconds, position.z),
        };
    }
    let Some(orientation) = orientation.normalized() else {
        return false;
    };

    output.sample_age_ns = age;
    output.applied_predict_ns = bounded_predict_ns;
    output.position = position;
    output.orientation = orientation;
    output.linear_velocity = velocity;
    output.angular_velocity = angular;
    output.orientation_valid = true;
    output.orientation_tracked = true;
    output.position_valid = true;
    output.position_tracked = true;
    output.velocity_valid = true;
    true
}

pub fn validate_aimgrip(transform: RigidTransform) -> Option<RigidTransform> {
    let q = transform.orientation;
    if !transform.position.finite()
        || !q.finite()
        || transform.position.length() >= AIMGRIP_MAX_OFFSET_M
    {
        return None;
    }
    let norm = sqrt(q.norm_squared());
    if (norm - 1.0).abs() > AIMGRIP_UNIT_TOLERANCE {
        return None;
    }
    Some(RigidTransform {
        position: transform.position,
        orientation: Quat {
            x: q.x / norm,
            y: q.y / norm,
            z: q.z / norm,
            w: q.w / norm,
        },
    })
}

pub fn apply_aimgrip(transform: RigidTransform, mut aim: PoseRelation) -> PoseRelation {
    let offset = aim.orientation.rotate(transform.position);
    aim.position = aim.position + offset;
    if let Some(rotation) = (aim.orientation * transform.orientation).normalized() {
        aim.orientation = rotation;
    }
    if aim.velocity_valid {
        aim.linear_velocity = aim.linear_velocity + aim.angular_velocity.cross(offset);
    }
    aim
}
