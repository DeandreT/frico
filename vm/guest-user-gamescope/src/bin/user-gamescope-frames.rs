// SPDX-License-Identifier: MIT
//! Verify exactly two RGBA frames decoded by the bounded host PNG transport.

use guest_user_gamescope::{RGBA_BYTES, verify_repaint};
use std::{
    io::{self, Read},
    process::ExitCode,
};

fn main() -> ExitCode {
    let mut frames = vec![0; 2 * RGBA_BYTES];
    let mut input = io::stdin().lock();
    if input.read_exact(&mut frames).is_err() || input.read(&mut [0]).ok() != Some(0) {
        println!("graphics_frame_size");
        return ExitCode::FAILURE;
    }
    let (first, second) = frames.split_at(RGBA_BYTES);
    match verify_repaint(first, second) {
        Ok(result) => {
            println!("{} {}", result.background_pixels, result.repainted_pixels);
            ExitCode::SUCCESS
        }
        Err(reason) => {
            println!("{reason}");
            ExitCode::FAILURE
        }
    }
}
