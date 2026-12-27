// SPDX-License-Identifier: MIT
//! Shared pinhole view of the synthetic three-depth scene.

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

pub fn render(pixels: &mut [u8], body_x: f64, angle: f64, offset: f64) {
    // Camera +z looks along body +y; camera +y points along body -z.
    let (cos_yaw, sin_yaw) = (angle.cos(), angle.sin());
    let (ox, oy) = (body_x + cos_yaw * offset, sin_yaw * offset);
    let (rows, _) = pixels.as_chunks_mut::<640>();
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
