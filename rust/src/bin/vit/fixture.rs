// SPDX-License-Identifier: MIT
//! Geometric stereo scene; ground truth stays in the host's memory.

use crate::protocol::{self as wire, Result, read, require};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};

#[derive(Clone, Copy)]
pub enum Motion {
    TranslateAndYaw,
    YawOnly,
}

pub fn reference(motion: Motion, frame: usize) -> (f64, f64) {
    let t = (wire::stamp(frame) - wire::EPOCH) as f64 * 1e-9;
    let speed = match motion {
        Motion::TranslateAndYaw => 0.115,
        Motion::YawOnly => 0.0,
    };
    (speed * t, yaw(t).0)
}

fn yaw(t: f64) -> (f64, f64) {
    let u = (t - 0.6) / 2.2;
    if u >= 1. {
        (0.22, 0.)
    } else if u <= 0. {
        (0., 0.)
    } else {
        let pi = std::f64::consts::PI;
        (
            0.11 * (1. - (pi * u).cos()),
            0.11 * pi / 2.2 * (pi * u).sin(),
        )
    }
}

#[path = "scene.rs"]
mod scene;

pub fn generate(path: &Path, motion: Motion) -> Result<()> {
    let mut output = BufWriter::new(File::create_new(path)?);
    let mut pixels = vec![0; wire::PIXELS];
    output.write_all(&wire::FIXTURE_HEADER)?;
    for frame in 0..wire::FRAMES {
        output.write_all(&wire::stamp(frame).to_le_bytes())?;
        let count = if frame == 0 { 9_u32 } else { 8 };
        output.write_all(&count.to_le_bytes())?;
        for index in 0..count as usize {
            let timestamp = wire::imu_at(frame, index);
            let rate = yaw((timestamp - wire::EPOCH) as f64 * 1e-9).1 as f32;
            output.write_all(&timestamp.to_le_bytes())?;
            // Constant velocity in one arm changes only the images, not linear acceleration.
            for value in [0., 0., 9.81_f32, 0., 0., rate] {
                output.write_all(&value.to_le_bytes())?;
            }
        }
        let (x, angle) = reference(motion, frame);
        for camera in 0..2 {
            let offset = if camera == 0 { -0.065 } else { 0.065 };
            scene::render(&mut pixels, x, angle, offset);
            output.write_all(&pixels)?;
        }
    }
    output.flush()?;
    Ok(())
}

pub fn verify_pair(motion: &Path, control: &Path) -> Result<String> {
    let mut a = BufReader::new(File::open(motion)?);
    let mut b = BufReader::new(File::open(control)?);
    require(
        read::<12>(&mut a)? == wire::FIXTURE_HEADER && read::<12>(&mut b)? == wire::FIXTURE_HEADER,
        "wrong fixture headers",
    )?;
    let mut images: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0; wire::PIXELS]);
    let mut imu = Sha256::new();
    for frame in 0..wire::FRAMES {
        let count = if frame == 0 { 9_u32 } else { 8 };
        require(
            i64::from_le_bytes(read(&mut a)?) == wire::stamp(frame)
                && i64::from_le_bytes(read(&mut b)?) == wire::stamp(frame)
                && u32::from_le_bytes(read(&mut a)?) == count
                && u32::from_le_bytes(read(&mut b)?) == count,
            "wrong synthetic camera timing",
        )?;
        for index in 0..count as usize {
            let samples = read::<{ wire::IMU_BYTES }>(&mut a)?;
            let matching = read::<{ wire::IMU_BYTES }>(&mut b)?;
            require(
                samples == matching && samples[..8] == wire::imu_at(frame, index).to_le_bytes(),
                "different or mistimed control IMU",
            )?;
            imu.update(samples);
        }
        let [a0, a1, b0, b1] = &mut images;
        a.read_exact(a0)?;
        a.read_exact(a1)?;
        b.read_exact(b0)?;
        b.read_exact(b1)?;
        require(
            a0 != a1 && b0 != b1 && ((a0 == b0 && a1 == b1) == (frame == 0)),
            "identical stereo views or stale visual control",
        )?;
    }
    require(
        a.read(&mut [0])? == 0 && b.read(&mut [0])? == 0,
        "trailing fixture bytes",
    )?;
    Ok(hex::encode(imu.finalize()))
}
