// SPDX-License-Identifier: MIT

use std::io::Read;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub const WIDTH: usize = 640;
pub const HEIGHT: usize = 480;
pub const PIXELS: usize = WIDTH * HEIGHT;
pub const FRAMES: usize = 90;
pub const PREFLIGHT_FRAMES: usize = 8;
pub const EPOCH: i64 = 10_000_000_000;
pub const CAMERA_PERIOD: i64 = 40_000_000;
pub const IMU_PERIOD: i64 = 5_000_000;
pub const TOLERANCE: u64 = 1_000_000;
#[cfg(target_arch = "x86_64")]
pub const IMU_BYTES: usize = 32;
#[cfg(target_arch = "x86_64")]
pub const IMU_COUNT: usize = 1 + 8 * FRAMES;
pub const FIXTURE_HEADER: [u8; 12] = [128, 2, 0, 0, 224, 1, 0, 0, 90, 0, 0, 0];

pub fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if !ok {
        return Err(message.into().into());
    }
    Ok(())
}

pub const fn stamp(index: usize) -> i64 {
    EPOCH + index as i64 * CAMERA_PERIOD
}

pub fn read<const N: usize>(input: &mut impl Read) -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn imu_at(frame: usize, index: usize) -> i64 {
    if frame == 0 {
        EPOCH + (index as i64 - 4) * IMU_PERIOD
    } else {
        stamp(frame) + (index as i64 - 3) * IMU_PERIOD
    }
}

pub const START: &str = "CALL vit_tracker_start";
pub const STOP: &str = "CALL vit_tracker_stop";
pub const DESTROY: &str = "CALL vit_tracker_destroy";
pub const RUNNING: &str = "RUNNING 1";
pub const STOPPED: &str = "RUNNING 0";
pub const DESTROYED: &str = "DESTROYED 1";
