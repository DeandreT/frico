// SPDX-License-Identifier: MIT
//! Render on the host. The guest gets only pixels and camera extrinsics.
#[path = "../../../rust/src/bin/vit/scene.rs"]
mod scene;

use std::fs::{File, write};
use std::io::{Result, Write};

fn main() -> Result<()> {
    // +X right in the scene is -Y in the raw body; camera down is -X,
    // forward is -Z. xi=0 reduces the omni projection to the renderer's pinhole.
    let offsets = [-0.065, 0.065, -0.04, 0.04];
    for (i, x) in offsets.iter().enumerate() {
        write(
            format!("tree/invented/mav0/cam{i}/sensor.yaml"),
            format!(
                "camera_model: omni
distortion_model: radtan
resolution: [640,480]
intrinsics: [0,375,375,319.5,239.5]
distortion_coefficients: [0,0,0,0]
T_BS:
  data: [0,-1,0,0, -1,0,0,{}, 0,0,-1,0, 0,0,0,1]\n",
                -x
            ),
        )?;
    }
    let mut file = File::create_new("tree/views")?;
    let aligned = std::env::args().nth(1).as_deref() == Some("aligned");
    let border = if aligned { 180 } else { 110 };
    let mut pixels = vec![0; 640 * 480];
    for frame in 0..24 {
        // Constant velocity changes the images without changing acceleration.
        for x in offsets {
            // Identical 10.8 mm steps: 0.09 m/s at 120 ms or 0.0225 m/s at 480 ms.
            scene::render(&mut pixels, frame as f64 * 0.0108, 0., x);
            // Narrow textured band on an otherwise plain wall.
            pixels[..640 * border].fill(120);
            pixels[640 * (480 - border)..].fill(120);
            file.write_all(&pixels)?;
        }
    }
    Ok(())
}
