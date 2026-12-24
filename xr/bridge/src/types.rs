// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! The Linux LP64 layouts in `frico_pico4_contract.h`.

use core::ffi::{c_char, c_int};
use core::mem::MaybeUninit;

pub const SLAM_MAGIC: u64 = 0x3744_4546_344f_4350;
const CAMERAS: usize = 4;
const PIXELS_PER_CAMERA: usize = 640 * 480;
const FEED_IMUS: usize = 8192;
pub const FEED_POSES: usize = 4096;
const FEED_SETS: usize = 4;
const FEED_MESHES: usize = 2;
const MESH_VERTICES: usize = 16384;
const MESH_INDICES: usize = 6 * 127 * 127;
pub const MAX_IMUS: usize = 8;

// Some C entry points zero the whole output, including padding. Explicit byte
// slots preserve that behavior while permitting uninitialized C input padding.
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
struct Padding<const N: usize>([MaybeUninit<u8>; N]);

impl<const N: usize> Default for Padding<N> {
    fn default() -> Self {
        Self([MaybeUninit::new(0); N])
    }
}

#[repr(C)]
struct SlamFeedImu {
    ts_ns: i64,
    gyro: [f32; 3],
    accel: [f32; 3],
    temperature: f32,
    pad: u32,
}

#[repr(C)]
struct SlamFeedSet {
    ts_ns: i64,
    sof_ns: [i64; CAMERAS],
    exposure_lines: [u32; CAMERAS],
    gain: [u32; CAMERAS],
    frame_id: [u64; CAMERAS],
    pixels: [[u16; PIXELS_PER_CAMERA]; CAMERAS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SlamPose {
    pub ts_ns: i64,
    pub position: [f64; 3],
    pub orientation: [f64; 4],
    pub velocity: [f64; 3],
    pub angular: [f64; 3],
    pub confidence: u32,
    pub error: i32,
    pub kind: u32,
    pub floor_status: u32,
    pub floor_height: f64,
}

#[repr(C)]
struct SlamFeedMesh {
    ts_ns: i64,
    vertex_count: u32,
    index_count: u32,
    vertices: [[f32; 3]; MESH_VERTICES],
    indices: [u32; MESH_INDICES],
}

#[repr(C)]
pub struct SlamFeed {
    pub magic: u64,
    version: u32,
    pub generation: u32,
    imu_written: u64,
    sets_written: u64,
    pub poses_written: u64,
    slamd_heartbeat_ns: u64,
    pub room_state: u32,
    pub room_generation: u32,
    pub room_yaw: f64,
    pub room_t: [f64; 3],
    room_uuid: [c_char; 40],
    ae_generation: u32,
    ae_lines: [u32; CAMERAS],
    ae_gain: [u32; CAMERAS],
    ae_written: u64,
    otp_saved: [u8; CAMERAS],
    otp_read: [u8; CAMERAS],
    otp_state: u32,
    otp_generation: u32,
    imu: [SlamFeedImu; FEED_IMUS],
    pub poses: [SlamPose; FEED_POSES],
    sets: [SlamFeedSet; FEED_SETS],
    mesh_wanted_ns: u64,
    meshes_written: u64,
    meshes: [SlamFeedMesh; FEED_MESHES],
    floor_requests: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Quat {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub w: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PoseRelation {
    pub ts_ns: i64,
    pub sample_age_ns: i64,
    pub applied_predict_ns: i64,
    pub position: Vec3,
    pub orientation: Quat,
    pub linear_velocity: Vec3,
    pub angular_velocity: Vec3,
    pub orientation_valid: bool,
    pub orientation_tracked: bool,
    pub position_valid: bool,
    pub position_tracked: bool,
    pub velocity_valid: bool,
    padding: Padding<3>,
}

impl PoseRelation {
    pub fn invalid() -> Self {
        Self {
            orientation: Quat::IDENTITY,
            ..Self::default()
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BleImu {
    pub device: c_int,
    pub offset_us: u32,
    pub gyro: [i16; 3],
    pub accel: [i16; 3],
    pub temperature: i16,
    pub counter: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BleKeys {
    pub device: c_int,
    pub trigger: u8,
    pub grip: u8,
    pub stick_x: u8,
    pub stick_y: u8,
    pub buttons: u8,
    pub touch: u8,
    padding: Padding<2>,
}

impl BleKeys {
    pub fn from_wire(
        device: c_int,
        [trigger, stick_y, stick_x, grip, buttons, touch]: [u8; 6],
    ) -> Self {
        Self {
            device,
            trigger,
            grip,
            stick_x,
            stick_y,
            buttons,
            touch,
            padding: Padding::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BleBattery {
    pub device: c_int,
    pub level: u8,
    padding: Padding<3>,
}

impl BleBattery {
    pub fn new(device: c_int, level: u8) -> Self {
        Self {
            device,
            level,
            padding: Padding::default(),
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct BlePacket {
    pub station_time_us: u64,
    pub imu_count: c_int,
    pub imu: [BleImu; MAX_IMUS],
    pub key_count: c_int,
    pub keys: [BleKeys; 2],
    pub battery_count: c_int,
    pub battery: [BleBattery; 2],
    padding: Padding<4>,
}

impl BlePacket {
    pub fn with_station_time(station_time_us: u64) -> Self {
        Self {
            station_time_us,
            ..Self::default()
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SampleOrder {
    pub newest_ns: i64,
    pub rejected: u64,
}

#[repr(C)]
#[derive(Default)]
pub struct ControllerInput {
    pub is_left: bool,
    before_trigger: Padding<3>,
    pub trigger_value: f32,
    pub trigger_click: bool,
    pub trigger_touch: bool,
    before_grip: Padding<2>,
    pub grip_value: f32,
    pub grip_click: bool,
    before_joystick: Padding<3>,
    pub joystick_x: f32,
    pub joystick_y: f32,
    pub joystick_click: bool,
    pub joystick_touch: bool,
    pub x_click: bool,
    pub x_touch: bool,
    pub y_click: bool,
    pub y_touch: bool,
    pub a_click: bool,
    pub a_touch: bool,
    pub b_click: bool,
    pub b_touch: bool,
    pub menu_click: bool,
    pub pico_click: bool,
    pub system_click: bool,
    padding: Padding<3>,
}

impl ControllerInput {
    pub fn centered(is_left: bool) -> Self {
        Self {
            is_left,
            ..Self::default()
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RigidTransform {
    pub position: Vec3,
    pub orientation: Quat,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SlamFeedImu>() == 40);
    assert!(size_of::<SlamPose>() == 136);
    assert!(offset_of!(SlamFeed, poses_written) == 32);
    assert!(offset_of!(SlamFeed, room_state) == 48);
    assert!(size_of::<PoseRelation>() == 136);
    assert!(size_of::<BlePacket>() == 256);
    assert!(size_of::<ControllerInput>() == 44);
};
