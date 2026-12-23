// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Upstream PICO 4 userspace tracking & controller data contracts for native Linux XR.
// Implements the public ABI layouts and coordinate/input mappings documented by
// overpressure/packages (phoenix/pico4-monado: pico4_slam_feed.h, pico4_slam.c,
// pico4_blemcu.h, pico4_controller.c, pico4_aimgrip.h, monado-steamvr-pico-controller.patch).
//
// Contains no proprietary vendor code, no firmware blobs, no factory calibration
// extracts, and no direct hardware bus access.

#ifndef FRICO_PICO4_CONTRACT_H
#define FRICO_PICO4_CONTRACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// 1. Head 6DoF Tracking SHM Contract (pico4_slam_feed.h ABI)
// ---------------------------------------------------------------------------

#define FRICO_PICO4_SLAM_FEED_MAGIC 0x37444546344f4350ULL // "PCO4FED7"
#define FRICO_PICO4_SLAM_FEED_W 640u
#define FRICO_PICO4_SLAM_FEED_H 480u
#define FRICO_PICO4_SLAM_FEED_CAMS 4u
#define FRICO_PICO4_SLAM_FEED_IMU 8192u
#define FRICO_PICO4_SLAM_FEED_SETS 4u
#define FRICO_PICO4_SLAM_FEED_POSES 4096u
#define FRICO_PICO4_SLAM_FEED_MESHES 2u
#define FRICO_PICO4_SLAM_FEED_MESH_VERTICES 16384u
#define FRICO_PICO4_SLAM_FEED_MESH_INDICES (6u * 127u * 127u)

// Default staleness & bounded prediction ceilings (nanoseconds).
#define FRICO_PICO4_SLAM_STALE_NS 500000000LL      // 500 ms
#define FRICO_PICO4_MAX_PREDICT_NS 100000000LL     // 100 ms

typedef struct FricoPico4SlamFeedImu {
    int64_t ts_ns;
    float gyro[3];
    float accel[3];
    float temperature;
    uint32_t pad;
} FricoPico4SlamFeedImu;

typedef struct FricoPico4SlamFeedSet {
    int64_t ts_ns;
    int64_t sof_ns[FRICO_PICO4_SLAM_FEED_CAMS];
    uint32_t exposure_lines[FRICO_PICO4_SLAM_FEED_CAMS];
    uint32_t gain[FRICO_PICO4_SLAM_FEED_CAMS];
    uint64_t frame_id[FRICO_PICO4_SLAM_FEED_CAMS];
    uint16_t pixels[FRICO_PICO4_SLAM_FEED_CAMS][FRICO_PICO4_SLAM_FEED_W * FRICO_PICO4_SLAM_FEED_H];
} FricoPico4SlamFeedSet;

typedef struct FricoPico4SlamFeedPose {
    int64_t ts_ns;
    double position[3];      // PICO body-world frame (X up, Y left, Z back), metres
    double orientation[4];   // World from body, [w, x, y, z]
    double velocity[3];      // World frame, m/s
    double angular[3];       // Body frame angular rate without bias, rad/s
    uint32_t confidence;     // 0: lost/unstarted; >0: tracked
    int32_t error;
    uint32_t type;
    uint32_t floor_status;
    double floor_height;
} FricoPico4SlamFeedPose;

typedef struct FricoPico4SlamFeedMesh {
    int64_t ts_ns;
    uint32_t vertex_count;
    uint32_t index_count;
    float vertices[FRICO_PICO4_SLAM_FEED_MESH_VERTICES][3];
    uint32_t indices[FRICO_PICO4_SLAM_FEED_MESH_INDICES];
} FricoPico4SlamFeedMesh;

// Byte-compatible layout with overpressure's struct pico4_slam_feed.
// This bridge NEVER reads or logs camera pixels, depth meshes, or room_uuid.
typedef struct FricoPico4SlamFeed {
    uint64_t magic;
    uint32_t version;
    uint32_t generation;
    uint64_t imu_written;
    uint64_t sets_written;
    uint64_t poses_written;
    uint64_t slamd_heartbeat_ns;
    uint32_t room_state;
    uint32_t room_generation;
    double room_yaw;
    double room_t[3];
    char room_uuid[40]; // Never logged or emitted by Frico
    uint32_t ae_generation;
    uint32_t ae_lines[FRICO_PICO4_SLAM_FEED_CAMS];
    uint32_t ae_gain[FRICO_PICO4_SLAM_FEED_CAMS];
    uint64_t ae_written;
    uint8_t otp_saved[FRICO_PICO4_SLAM_FEED_CAMS];
    uint8_t otp_read[FRICO_PICO4_SLAM_FEED_CAMS];
    uint32_t otp_state;
    uint32_t otp_generation;
    FricoPico4SlamFeedImu imu[FRICO_PICO4_SLAM_FEED_IMU];
    FricoPico4SlamFeedPose poses[FRICO_PICO4_SLAM_FEED_POSES];
    FricoPico4SlamFeedSet sets[FRICO_PICO4_SLAM_FEED_SETS];
    uint64_t mesh_wanted_ns;
    uint64_t meshes_written;
    FricoPico4SlamFeedMesh meshes[FRICO_PICO4_SLAM_FEED_MESHES];
    uint64_t floor_requests;
} FricoPico4SlamFeed;

// Right-handed OpenXR / OpenVR pose (+X right, +Y up, -Z forward).
typedef struct FricoXrVec3 {
    double x, y, z;
} FricoXrVec3;

typedef struct FricoXrQuat {
    double x, y, z, w;
} FricoXrQuat;

typedef struct FricoXrPoseRelation {
    int64_t ts_ns;
    int64_t sample_age_ns;       // now_ns - ts_ns when now_ns > 0 (0 otherwise)
    int64_t applied_predict_ns;  // Actual clamped prediction applied [0, FRICO_PICO4_MAX_PREDICT_NS]
    FricoXrVec3 position;
    FricoXrQuat orientation;
    FricoXrVec3 linear_velocity;
    FricoXrVec3 angular_velocity;
    bool orientation_valid;
    bool orientation_tracked;
    bool position_valid;
    bool position_tracked;
    bool velocity_valid;
} FricoXrPoseRelation;

// Reads the newest pose entry atomically from a mapped pico4_slam_feed ring.
// Validates magic and ring wraparound; applies room relocalization transform when
// room_state == 1 && room_generation == generation (never reads/logs room_uuid).
// Returns false if magic mismatches, no pose is written, or the ring lapped.
bool frico_pico4_slam_read_latest(
    const FricoPico4SlamFeed *feed,
    FricoPico4SlamFeedPose *out_pose
);

// Applies room relocalization transform (rotation about body up-axis +X, then translation)
// in-place to *pose, matching pico4_slam.c:stock_in_room.
void frico_pico4_slam_apply_room(
    FricoPico4SlamFeedPose *pose,
    double room_yaw,
    const double room_t[3]
);

// Converts a PICO 4 body-world pose into right-handed OpenXR / OpenVR coordinates
// (+X right, +Y up, +Z back), applying optional body->HMD lever arm (NULL = zero)
// and bounded forward prediction dt_ns (clamped to [0, FRICO_PICO4_MAX_PREDICT_NS]).
// Marks relation invalid/untracked if confidence == 0, non-finite inputs, or stale.
bool frico_pico4_slam_to_xr_pose(
    const FricoPico4SlamFeedPose *in_pose,
    const double lever_body_m[3],
    int64_t now_ns,
    int64_t stale_ns,
    int64_t predict_dt_ns,
    FricoXrPoseRelation *out_rel
);

// ---------------------------------------------------------------------------
// 2. Controller ble_mcu Radio Packet Contract (pico4_blemcu.h / pico4_controller.c)
// ---------------------------------------------------------------------------

#define FRICO_PICO4_BLEMCU_MAGIC 0x5Au
#define FRICO_PICO4_BLEMCU_LEFT 1
#define FRICO_PICO4_BLEMCU_RIGHT 2
#define FRICO_PICO4_BLEMCU_MAX_IMU 8
#define FRICO_PICO4_BLEMCU_STALE_NS 200000000LL // 200 ms
#define FRICO_PICO4_BATTERY_MAX_LEVEL 5u

#define FRICO_PICO4_ACCEL_LSB_PER_G 1024.0
#define FRICO_PICO4_GYRO_LSB_PER_DPS 8.192

typedef enum FricoPico4ButtonBits {
    FRICO_PICO4_BTN_HOME = (1u << 0),
    FRICO_PICO4_BTN_APP = (1u << 1),
    FRICO_PICO4_BTN_AX = (1u << 2),
    FRICO_PICO4_BTN_BY = (1u << 3),
    FRICO_PICO4_BTN_GRIP = (1u << 4),
    FRICO_PICO4_BTN_STICK = (1u << 5),
    FRICO_PICO4_BTN_TRIGGER = (1u << 7)
} FricoPico4ButtonBits;

typedef enum FricoPico4TouchBits {
    FRICO_PICO4_TOUCH_AX = (1u << 0),
    FRICO_PICO4_TOUCH_BY = (1u << 1),
    FRICO_PICO4_TOUCH_STICK = (1u << 2),
    FRICO_PICO4_TOUCH_THUMBREST = (1u << 3),
    FRICO_PICO4_TOUCH_TRIGGER = (1u << 4)
} FricoPico4TouchBits;

typedef struct FricoPico4BleImu {
    int device;
    uint32_t offset_us;
    int16_t gyro[3];
    int16_t accel[3];
    int16_t temperature;
    uint16_t counter;
} FricoPico4BleImu;

typedef struct FricoPico4BleKeys {
    int device;
    uint8_t trigger;
    uint8_t grip;
    uint8_t stick_x;
    uint8_t stick_y;
    uint8_t buttons;
    uint8_t touch;
} FricoPico4BleKeys;

typedef struct FricoPico4BleBattery {
    int device;
    uint8_t level; // 0..5 (1/5 charge per step)
} FricoPico4BleBattery;

typedef struct FricoPico4BlePacket {
    uint64_t station_time_us;
    int imu_count;
    FricoPico4BleImu imu[FRICO_PICO4_BLEMCU_MAX_IMU];
    int key_count;
    FricoPico4BleKeys keys[2];
    int battery_count;
    FricoPico4BleBattery battery[2];
} FricoPico4BlePacket;

typedef struct FricoPico4SampleOrder {
    int64_t newest_ns;
    uint64_t rejected;
} FricoPico4SampleOrder;

// Normalized SteamVR pico_controller input state (matches monado-steamvr-pico-controller.patch).
typedef struct FricoPico4ControllerInputState {
    bool is_left;
    float trigger_value;
    bool trigger_click;
    bool trigger_touch;
    float grip_value;
    bool grip_click;
    float joystick_x;
    float joystick_y;
    bool joystick_click;
    bool joystick_touch;
    // Left hand: X/Y/menu, system=menu; Right hand: A/B/pico, system=home
    bool x_click;
    bool x_touch;
    bool y_click;
    bool y_touch;
    bool a_click;
    bool a_touch;
    bool b_click;
    bool b_touch;
    bool menu_click;
    bool pico_click;
    bool system_click;
} FricoPico4ControllerInputState;

// Parses one ble_mcu payload (typically 200 bytes). Returns false if magic/framing invalid.
bool frico_pico4_blemcu_parse(
    const uint8_t *data,
    size_t size,
    FricoPico4BlePacket *out_packet
);

// Drops IMU samples stamped at or after now_ns (packet_ns - offset_us*1000 >= now_ns).
int frico_pico4_blemcu_drop_future(
    FricoPico4BlePacket *packet,
    int64_t packet_ns,
    int64_t now_ns
);

// Accepts strictly increasing timestamps; rejects duplicates and backward steps.
bool frico_pico4_order_accept(FricoPico4SampleOrder *order, int64_t ts_ns);

// True if newest_ns is non-zero and within FRICO_PICO4_BLEMCU_STALE_NS of at_ns.
bool frico_pico4_order_fresh(const FricoPico4SampleOrder *order, int64_t at_ns);

// Maps raw ble_mcu key fields to normalized SteamVR pico_controller inputs.
// If has_keys == false, all axes/buttons default cleanly to centered/released (0 / false).
void frico_pico4_keys_to_steamvr(
    bool is_left,
    bool has_keys,
    const FricoPico4BleKeys *keys,
    FricoPico4ControllerInputState *out_state
);

// Converts PICO battery level (0..5) to normalized SteamVR fraction [0.0, 1.0].
bool frico_pico4_battery_fraction(int raw_level, float *out_fraction);

// ---------------------------------------------------------------------------
// 3. Aim-to-Grip Rigid Transform Contract (pico4_aimgrip.h)
// ---------------------------------------------------------------------------

#define FRICO_PICO4_AIMGRIP_MAX_OFFSET_M 0.2
#define FRICO_PICO4_AIMGRIP_UNIT_TOLERANCE 1e-3

typedef struct FricoPico4RigidTransform {
    FricoXrVec3 position;
    FricoXrQuat orientation;
} FricoPico4RigidTransform;

// Validates unit quaternion and offset < 0.2 m, then normalizes orientation.
bool frico_pico4_validate_aimgrip(
    const FricoPico4RigidTransform *in_tf,
    FricoPico4RigidTransform *out_normalized
);

// Computes grip pose & velocity from aim pose & aim_to_grip transform:
//   q_grip = normalize(q_aim * q_T)
//   p_grip = p_aim + R(q_aim) * p_T
//   v_grip = v_aim + (omega_aim x R(q_aim) * p_T)  [if velocity_valid]
void frico_pico4_apply_aimgrip(
    const FricoPico4RigidTransform *aim_to_grip,
    const FricoXrPoseRelation *aim,
    FricoXrPoseRelation *out_grip
);

#ifdef __cplusplus
}
#endif

#endif // FRICO_PICO4_CONTRACT_H
