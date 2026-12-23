// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Pure C11 implementation of PICO 4 upstream tracking/controller data contracts.

#include "frico_pico4_contract.h"

#include <math.h>
#include <string.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(FricoPico4SlamFeedImu) == 40u, "pico4_slam_feed_imu ABI must be 40 bytes");
_Static_assert(sizeof(FricoPico4SlamFeedPose) == 136u, "pico4_slam_feed_pose ABI must be 136 bytes");
#endif

// HMD axes (+X right, +Y up, +Z back) inside PICO factory body frame (+X up, +Y left, +Z back).
// Matches Q_B_H in overpressure/packages/phoenix/pico4-monado/pico4_slam.c.
static const double k_sqrt2_over_2 = 0.70710678118654752440;

static FricoXrQuat quat_mul(FricoXrQuat a, FricoXrQuat b) {
    FricoXrQuat r;
    r.x = a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y;
    r.y = a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x;
    r.z = a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w;
    r.w = a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z;
    return r;
}

static bool quat_normalize(FricoXrQuat *q) {
    double n2 = q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
    if (!isfinite(n2) || n2 <= 1e-18) {
        return false;
    }
    double inv = 1.0 / sqrt(n2);
    q->x *= inv;
    q->y *= inv;
    q->z *= inv;
    q->w *= inv;
    return true;
}

static FricoXrVec3 vec3_cross(FricoXrVec3 a, FricoXrVec3 b) {
    FricoXrVec3 r;
    r.x = a.y * b.z - a.z * b.y;
    r.y = a.z * b.x - a.x * b.z;
    r.z = a.x * b.y - a.y * b.x;
    return r;
}

static FricoXrVec3 quat_rotate_vec3(FricoXrQuat q, FricoXrVec3 v) {
    FricoXrVec3 u = {q.x, q.y, q.z};
    FricoXrVec3 c = vec3_cross(u, v);
    FricoXrVec3 cc = vec3_cross(u, c);
    FricoXrVec3 out;
    out.x = v.x + 2.0 * (q.w * c.x + cc.x);
    out.y = v.y + 2.0 * (q.w * c.y + cc.y);
    out.z = v.z + 2.0 * (q.w * c.z + cc.z);
    return out;
}

static bool vec3_finite(const double v[3]) {
    return isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

bool frico_pico4_slam_read_latest(
    const FricoPico4SlamFeed *feed,
    FricoPico4SlamFeedPose *out_pose
) {
    if (feed == NULL || out_pose == NULL) {
        return false;
    }
    if (__atomic_load_n(&feed->magic, __ATOMIC_ACQUIRE) != FRICO_PICO4_SLAM_FEED_MAGIC) {
        return false;
    }

    uint64_t written = __atomic_load_n(&feed->poses_written, __ATOMIC_ACQUIRE);
    if (written == 0u) {
        return false;
    }

    uint64_t slot = (written - 1u) % FRICO_PICO4_SLAM_FEED_POSES;
    FricoPico4SlamFeedPose copy = feed->poses[slot];
    uint32_t gen = __atomic_load_n(&feed->generation, __ATOMIC_ACQUIRE);
    uint32_t room_state = __atomic_load_n(&feed->room_state, __ATOMIC_ACQUIRE);
    uint32_t room_gen = __atomic_load_n(&feed->room_generation, __ATOMIC_ACQUIRE);
    double room_yaw = feed->room_yaw;
    double room_t[3] = {feed->room_t[0], feed->room_t[1], feed->room_t[2]};

    // Verify writer did not wrap the ring while we copied.
    uint64_t after = __atomic_load_n(&feed->poses_written, __ATOMIC_ACQUIRE);
    if (after < written || (after - written) >= FRICO_PICO4_SLAM_FEED_POSES) {
        return false;
    }

    if (room_state == 1u && room_gen == gen && isfinite(room_yaw) && vec3_finite(room_t)) {
        frico_pico4_slam_apply_room(&copy, room_yaw, room_t);
    }

    *out_pose = copy;
    return true;
}

void frico_pico4_slam_apply_room(
    FricoPico4SlamFeedPose *pose,
    double room_yaw,
    const double room_t[3]
) {
    if (pose == NULL || room_t == NULL) {
        return;
    }
    double c = cos(room_yaw);
    double sn = sin(room_yaw);

    double y = pose->position[1];
    double z = pose->position[2];
    pose->position[0] += room_t[0];
    pose->position[1] = c * y - sn * z + room_t[1];
    pose->position[2] = sn * y + c * z + room_t[2];

    double vy = pose->velocity[1];
    double vz = pose->velocity[2];
    pose->velocity[1] = c * vy - sn * vz;
    pose->velocity[2] = sn * vy + c * vz;

    // Quaternion turn about body up-axis (+X) on the world side: q = r * q.
    double rw = cos(0.5 * room_yaw);
    double rx = sin(0.5 * room_yaw);
    double w = pose->orientation[0];
    double qx = pose->orientation[1];
    double qy = pose->orientation[2];
    double qz = pose->orientation[3];
    pose->orientation[0] = rw * w - rx * qx;
    pose->orientation[1] = rw * qx + rx * w;
    pose->orientation[2] = rw * qy - rx * qz;
    pose->orientation[3] = rw * qz + rx * qy;
}

bool frico_pico4_slam_to_xr_pose(
    const FricoPico4SlamFeedPose *in_pose,
    const double lever_body_m[3],
    int64_t now_ns,
    int64_t stale_ns,
    int64_t predict_dt_ns,
    FricoXrPoseRelation *out_rel
) {
    if (out_rel == NULL) {
        return false;
    }
    memset(out_rel, 0, sizeof(*out_rel));
    out_rel->orientation.w = 1.0;

    if (in_pose == NULL) {
        return false;
    }
    out_rel->ts_ns = in_pose->ts_ns;

    if (in_pose->confidence == 0u) {
        return false;
    }
    int64_t sample_age_ns = 0;
    if (now_ns > 0) {
        // Reject non-positive, future, and stale head pose samples.
        if (in_pose->ts_ns <= 0 || in_pose->ts_ns > now_ns) {
            return false;
        }
        sample_age_ns = now_ns - in_pose->ts_ns;
        if (stale_ns > 0 && sample_age_ns >= stale_ns) {
            return false;
        }
    }
    if (!vec3_finite(in_pose->position) ||
        !vec3_finite(in_pose->velocity) ||
        !vec3_finite(in_pose->angular) ||
        !isfinite(in_pose->orientation[0]) ||
        !isfinite(in_pose->orientation[1]) ||
        !isfinite(in_pose->orientation[2]) ||
        !isfinite(in_pose->orientation[3])) {
        return false;
    }

    FricoXrQuat q_s = {
        in_pose->orientation[1],
        in_pose->orientation[2],
        in_pose->orientation[3],
        in_pose->orientation[0]
    };
    if (!quat_normalize(&q_s)) {
        return false;
    }

    const FricoXrQuat q_b_h = {0.0, 0.0, -k_sqrt2_over_2, k_sqrt2_over_2};
    const FricoXrQuat q_h_b = {0.0, 0.0, k_sqrt2_over_2, k_sqrt2_over_2};

    FricoXrQuat q = quat_mul(quat_mul(q_h_b, q_s), q_b_h);

    FricoXrVec3 pos_s = {in_pose->position[0], in_pose->position[1], in_pose->position[2]};
    if (lever_body_m != NULL && vec3_finite(lever_body_m)) {
        FricoXrVec3 lever_b = {lever_body_m[0], lever_body_m[1], lever_body_m[2]};
        FricoXrVec3 lever_w = quat_rotate_vec3(q_s, lever_b);
        pos_s.x += lever_w.x;
        pos_s.y += lever_w.y;
        pos_s.z += lever_w.z;
    }

    FricoXrVec3 vel_s = {in_pose->velocity[0], in_pose->velocity[1], in_pose->velocity[2]};
    FricoXrVec3 rate_b = {in_pose->angular[0], in_pose->angular[1], in_pose->angular[2]};

    FricoXrVec3 hmd = quat_rotate_vec3(q_h_b, pos_s);
    FricoXrVec3 vel = quat_rotate_vec3(q_h_b, vel_s);
    FricoXrVec3 rate_s = quat_rotate_vec3(q_s, rate_b);
    FricoXrVec3 rate = quat_rotate_vec3(q_h_b, rate_s);

    int64_t clamped_dt_ns = predict_dt_ns;
    if (clamped_dt_ns < 0) {
        clamped_dt_ns = 0;
    } else if (clamped_dt_ns > FRICO_PICO4_MAX_PREDICT_NS) {
        clamped_dt_ns = FRICO_PICO4_MAX_PREDICT_NS;
    }

    if (clamped_dt_ns > 0) {
        double dt = (double)clamped_dt_ns * 1e-9;
        double speed = sqrt(rate.x * rate.x + rate.y * rate.y + rate.z * rate.z);
        if (speed * dt > 1e-6) {
            double half = 0.5 * speed * dt;
            double k = sin(half) / speed;
            FricoXrQuat dq = {rate.x * k, rate.y * k, rate.z * k, cos(half)};
            q = quat_mul(dq, q); // World angular velocity turns from the left
        }
        hmd.x += vel.x * dt;
        hmd.y += vel.y * dt;
        hmd.z += vel.z * dt;
    }

    if (!quat_normalize(&q)) {
        return false;
    }

    out_rel->sample_age_ns = sample_age_ns;
    out_rel->applied_predict_ns = clamped_dt_ns;
    out_rel->position = hmd;
    out_rel->orientation = q;
    out_rel->linear_velocity = vel;
    out_rel->angular_velocity = rate;
    out_rel->orientation_valid = true;
    out_rel->orientation_tracked = true;
    out_rel->position_valid = true;
    out_rel->position_tracked = true;
    out_rel->velocity_valid = true;
    return true;
}

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool frico_pico4_blemcu_parse(
    const uint8_t *data,
    size_t size,
    FricoPico4BlePacket *out_packet
) {
    if (out_packet == NULL) {
        return false;
    }
    memset(out_packet, 0, sizeof(*out_packet));

    const size_t k_header_len = 13u;
    if (data == NULL || size < k_header_len || data[0] != FRICO_PICO4_BLEMCU_MAGIC) {
        return false;
    }
    size_t records_len = (size_t)data[12];
    if (k_header_len + records_len > size) {
        return false;
    }

    out_packet->station_time_us =
        (uint64_t)read_le32(data + 4) | ((uint64_t)read_le32(data + 8) << 32);

    const uint8_t *p = data + k_header_len;
    const uint8_t *end = p + records_len;
    while (p + 3 <= end) {
        size_t len = (size_t)p[0];
        if (len < 3u || p + len > end) {
            break;
        }
        uint8_t rec_type = p[1];
        int device = (int)(p[2] & 0x3fu);
        size_t start = 3u;
        uint32_t offset_us = 0u;
        if ((p[2] & 0x80u) != 0u) {
            bool wide = (p[2] & 0x40u) != 0u;
            start = wide ? 7u : 5u;
            if (start > len) {
                break;
            }
            offset_us = wide ? read_le32(p + 3) : (uint32_t)read_le16(p + 3);
        }

        const uint8_t *d = p + start;
        size_t n = len - start;
        bool is_controller = (device == FRICO_PICO4_BLEMCU_LEFT || device == FRICO_PICO4_BLEMCU_RIGHT);

        if (is_controller && rec_type == 0u && n >= 16u &&
            out_packet->imu_count < FRICO_PICO4_BLEMCU_MAX_IMU) {
            FricoPico4BleImu *imu = &out_packet->imu[out_packet->imu_count++];
            imu->device = device;
            imu->offset_us = offset_us;
            for (int i = 0; i < 3; ++i) {
                imu->gyro[i] = (int16_t)read_le16(d + (size_t)(2 * i));
                imu->accel[i] = (int16_t)read_le16(d + (size_t)(6 + 2 * i));
            }
            imu->temperature = (int16_t)read_le16(d + 12);
            imu->counter = read_le16(d + 14);
        } else if (is_controller && rec_type == 1u && n >= 6u && out_packet->key_count < 2) {
            FricoPico4BleKeys *k = &out_packet->keys[out_packet->key_count++];
            k->device = device;
            k->trigger = d[0];
            k->stick_y = d[1]; // Y precedes X on the wire (verified in pico4_blemcu.c)
            k->stick_x = d[2];
            k->grip = d[3];
            k->buttons = d[4];
            k->touch = d[5];
        } else if (is_controller && rec_type == 2u && n >= 1u && out_packet->battery_count < 2) {
            FricoPico4BleBattery *b = &out_packet->battery[out_packet->battery_count++];
            b->device = device;
            b->level = d[0];
        }

        p += len;
    }

    return true;
}

int frico_pico4_blemcu_drop_future(
    FricoPico4BlePacket *packet,
    int64_t packet_ns,
    int64_t now_ns
) {
    if (packet == NULL) {
        return 0;
    }
    int kept = 0;
    for (int i = 0; i < packet->imu_count; ++i) {
        int64_t sample_ns = packet_ns - (int64_t)packet->imu[i].offset_us * 1000LL;
        if (sample_ns < now_ns) {
            packet->imu[kept++] = packet->imu[i];
        }
    }
    int dropped = packet->imu_count - kept;
    packet->imu_count = kept;
    return dropped;
}

bool frico_pico4_order_accept(FricoPico4SampleOrder *order, int64_t ts_ns) {
    if (order == NULL) {
        return false;
    }
    if (order->newest_ns != 0 && ts_ns <= order->newest_ns) {
        order->rejected++;
        return false;
    }
    order->newest_ns = ts_ns;
    return true;
}

bool frico_pico4_order_fresh(const FricoPico4SampleOrder *order, int64_t at_ns) {
    if (order == NULL || order->newest_ns == 0) {
        return false;
    }
    return (at_ns - order->newest_ns) < FRICO_PICO4_BLEMCU_STALE_NS;
}

static float clamp_unit(float v) {
    if (v < -1.0f) {
        return -1.0f;
    }
    if (v > 1.0f) {
        return 1.0f;
    }
    return v;
}

void frico_pico4_keys_to_steamvr(
    bool is_left,
    bool has_keys,
    const FricoPico4BleKeys *keys,
    FricoPico4ControllerInputState *out_state
) {
    if (out_state == NULL) {
        return;
    }
    memset(out_state, 0, sizeof(*out_state));
    out_state->is_left = is_left;
    if (!has_keys || keys == NULL) {
        return;
    }

    out_state->trigger_value = (float)keys->trigger / 255.0f;
    out_state->trigger_click = (keys->buttons & FRICO_PICO4_BTN_TRIGGER) != 0u;
    out_state->trigger_touch = (keys->touch & FRICO_PICO4_TOUCH_TRIGGER) != 0u;

    out_state->grip_value = (float)keys->grip / 255.0f;
    out_state->grip_click = (keys->buttons & FRICO_PICO4_BTN_GRIP) != 0u;

    out_state->joystick_x = clamp_unit(((float)((int)keys->stick_x - 128)) / 127.0f);
    out_state->joystick_y = clamp_unit(((float)((int)keys->stick_y - 128)) / 127.0f);
    out_state->joystick_click = (keys->buttons & FRICO_PICO4_BTN_STICK) != 0u;
    out_state->joystick_touch = (keys->touch & FRICO_PICO4_TOUCH_STICK) != 0u;

    bool ax_click = (keys->buttons & FRICO_PICO4_BTN_AX) != 0u;
    bool ax_touch = (keys->touch & FRICO_PICO4_TOUCH_AX) != 0u;
    bool by_click = (keys->buttons & FRICO_PICO4_BTN_BY) != 0u;
    bool by_touch = (keys->touch & FRICO_PICO4_TOUCH_BY) != 0u;
    bool app_click = (keys->buttons & FRICO_PICO4_BTN_APP) != 0u;
    bool home_click = (keys->buttons & FRICO_PICO4_BTN_HOME) != 0u;

    out_state->menu_click = app_click;
    out_state->pico_click = home_click;

    if (is_left) {
        out_state->x_click = ax_click;
        out_state->x_touch = ax_touch;
        out_state->y_click = by_click;
        out_state->y_touch = by_touch;
        out_state->system_click = app_click; // Left system button = Menu (monado-steamvr-pico-controller.patch)
    } else {
        out_state->a_click = ax_click;
        out_state->a_touch = ax_touch;
        out_state->b_click = by_click;
        out_state->b_touch = by_touch;
        out_state->system_click = home_click; // Right system button = Home/PICO
    }
}

bool frico_pico4_battery_fraction(int raw_level, float *out_fraction) {
    if (out_fraction == NULL || raw_level < 0 || raw_level > (int)FRICO_PICO4_BATTERY_MAX_LEVEL) {
        return false;
    }
    *out_fraction = (float)raw_level / (float)FRICO_PICO4_BATTERY_MAX_LEVEL;
    return true;
}

bool frico_pico4_validate_aimgrip(
    const FricoPico4RigidTransform *in_tf,
    FricoPico4RigidTransform *out_normalized
) {
    if (in_tf == NULL || out_normalized == NULL) {
        return false;
    }
    double p[3] = {in_tf->position.x, in_tf->position.y, in_tf->position.z};
    if (!vec3_finite(p) ||
        !isfinite(in_tf->orientation.x) ||
        !isfinite(in_tf->orientation.y) ||
        !isfinite(in_tf->orientation.z) ||
        !isfinite(in_tf->orientation.w)) {
        return false;
    }
    double offset = sqrt(p[0] * p[0] + p[1] * p[1] + p[2] * p[2]);
    if (offset >= FRICO_PICO4_AIMGRIP_MAX_OFFSET_M) {
        return false;
    }
    double norm = sqrt(
        in_tf->orientation.x * in_tf->orientation.x +
        in_tf->orientation.y * in_tf->orientation.y +
        in_tf->orientation.z * in_tf->orientation.z +
        in_tf->orientation.w * in_tf->orientation.w
    );
    if (fabs(norm - 1.0) > FRICO_PICO4_AIMGRIP_UNIT_TOLERANCE) {
        return false;
    }
    out_normalized->position = in_tf->position;
    out_normalized->orientation.x = in_tf->orientation.x / norm;
    out_normalized->orientation.y = in_tf->orientation.y / norm;
    out_normalized->orientation.z = in_tf->orientation.z / norm;
    out_normalized->orientation.w = in_tf->orientation.w / norm;
    return true;
}

void frico_pico4_apply_aimgrip(
    const FricoPico4RigidTransform *aim_to_grip,
    const FricoXrPoseRelation *aim,
    FricoXrPoseRelation *out_grip
) {
    if (aim == NULL || out_grip == NULL) {
        return;
    }
    *out_grip = *aim;
    if (aim_to_grip == NULL) {
        return;
    }

    FricoXrVec3 r = quat_rotate_vec3(aim->orientation, aim_to_grip->position);
    out_grip->position.x = aim->position.x + r.x;
    out_grip->position.y = aim->position.y + r.y;
    out_grip->position.z = aim->position.z + r.z;

    FricoXrQuat q = quat_mul(aim->orientation, aim_to_grip->orientation);
    if (quat_normalize(&q)) {
        out_grip->orientation = q;
    }

    if (aim->velocity_valid) {
        FricoXrVec3 lever = vec3_cross(aim->angular_velocity, r);
        out_grip->linear_velocity.x += lever.x;
        out_grip->linear_velocity.y += lever.y;
        out_grip->linear_velocity.z += lever.z;
    }
}
