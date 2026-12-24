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

fn noise(x: i32, y: i32, seed: u32) -> f64 {
    let mut n = (x as u32).wrapping_mul(0x9e3779b1) ^ (y as u32).wrapping_mul(0x85ebca77) ^ seed;
    n ^= n >> 16;
    n = n.wrapping_mul(0x7feb352d);
    n ^= n >> 15;
    n = n.wrapping_mul(0x846ca68b);
    n ^= n >> 16;
    f64::from(n & 255)
}

fn texture(x: f64, y: f64, scale: f64, seed: u32) -> f64 {
    let (x, y) = (x * scale, y * scale);
    let (ix, iy) = (x.floor() as i32, y.floor() as i32);
    let (dx, dy) = (x - f64::from(ix), y - f64::from(iy));
    let dx = dx * (dx * (3. - 2. * dx));
    let dy = dy * (dy * (3. - 2. * dy));
    let a = (1. - dx) * noise(ix, iy, seed) + dx * noise(ix + 1, iy, seed);
    let b = (1. - dx) * noise(ix, iy + 1, seed) + dx * noise(ix + 1, iy + 1, seed);
    (1. - dy) * a + dy * b
}

fn render(pixels: &mut [u8], body_x: f64, angle: f64, camera: usize) {
    // Camera +z looks along body +y; camera +y points along body -z.
    let (cos_yaw, sin_yaw) = (angle.cos(), angle.sin());
    let offset = if camera == 0 { -0.065 } else { 0.065 };
    let (ox, oy) = (body_x + cos_yaw * offset, sin_yaw * offset);
    let (rows, _) = pixels.as_chunks_mut::<{ wire::WIDTH }>();
    for (v, row) in rows.iter_mut().enumerate() {
        let rz = -(v as f64 - 239.5) / 375.0;
        for (u, pixel) in row.iter_mut().enumerate() {
            let r = (u as f64 - 319.5) / 375.0;
            let (rx, ry) = (cos_yaw * r - sin_yaw, sin_yaw * r + cos_yaw);
            let near = (1.55 - oy) / ry;
            let mid = (2.18 - oy) / ry;
            let (nx, nz) = (ox + near * rx, near * rz);
            let (mx, mz) = (ox + mid * rx, mid * rz);
            let (depth, seed) = if nx > -0.92 && nx < -0.18 && nz > -0.65 && nz < 0.65 {
                (near, 4571)
            } else if mx > 0.30 && mx < 1.25 && mz > -0.45 && mz < 0.8 {
                (mid, 9827)
            } else {
                ((3.35 - oy) / ry, 7169)
            };
            let (px, pz) = (ox + depth * rx, depth * rz);
            let a = texture(px, pz, 22.0, seed);
            let b = texture(px, pz, 43.0, seed + 3141);
            *pixel = (20. + 0.68 * a + 0.17 * b) as u8;
        }
    }
}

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
            render(&mut pixels, x, angle, camera);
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
