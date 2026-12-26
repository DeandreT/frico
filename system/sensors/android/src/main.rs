// SPDX-License-Identifier: MIT
//! Aggregate-only timing check. Never retain motion vectors or print clock origins.

#[cfg(target_os = "android")]
mod android;

#[cfg(any(test, target_os = "android"))]
mod timing;

use std::process::ExitCode;

#[cfg(not(target_os = "android"))]
fn main() -> ExitCode {
    eprintln!("requires Android; use nextest for synthetic controls");
    ExitCode::FAILURE
}

#[cfg(target_os = "android")]
fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        return ExitCode::from(2);
    }
    let mut stats = timing::Stats::default();
    let outcome = android::sample(&mut stats);
    println!("diagnostic=android-imu requested_hz=200");
    for (name, stream) in [("accel", &stats.accel), ("gyro", &stats.gyro)] {
        println!(
            "{name} count={} hz={:.2} max_gap_us={} nonmonotonic={} nonfinite={}",
            stream.count,
            stream.hz(),
            stream.max_gap / 1000,
            stream.nonmonotonic,
            stream.nonfinite
        );
    }
    println!(
        "pairs={} before_accel={} accel_newer={} max_skew_us={} max_silence_ms={} overlap_ms={}",
        stats.pairs,
        stats.before_accel,
        stats.accel_newer,
        stats.max_skew / 1000,
        stats.max_silence.as_millis(),
        stats.overlap_ns() / 1_000_000
    );
    match outcome {
        Err(stage) => {
            println!("result=unavailable stage={stage}");
            ExitCode::FAILURE
        }
        Ok(()) if stats.passes() => {
            println!("result=pass");
            ExitCode::SUCCESS
        }
        Ok(()) => {
            println!("result=invalid");
            ExitCode::from(3)
        }
    }
}
