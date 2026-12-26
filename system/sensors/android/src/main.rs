// SPDX-License-Identifier: MIT
//! Aggregate-only timing check. Never retain motion vectors or print clock origins.

#[cfg(target_os = "android")]
mod android;

#[cfg(any(test, target_os = "android"))]
mod timing;

use std::process::ExitCode;

#[cfg(any(test, target_os = "android"))]
const ACCEL: i32 = 1;
#[cfg(any(test, target_os = "android"))]
const GYRO: i32 = 4;

#[cfg(any(test, target_os = "android"))]
fn defaults<T>(mut lookup: impl FnMut(i32) -> Option<T>) -> Result<[T; 2], &'static str> {
    let accel = lookup(ACCEL);
    let gyro = lookup(GYRO);
    println!(
        "default_accel={} default_gyro={}",
        accel.is_some(),
        gyro.is_some()
    );
    match (accel, gyro) {
        (Some(a), Some(g)) => Ok([a, g]),
        (None, Some(_)) => Err("accel"),
        (Some(_), None) => Err("gyro"),
        (None, None) => Err("both"),
    }
}

#[test]
fn independent_defaults_require_both_before_registration() {
    for (available, expected) in [
        ([false, false], Err("both")),
        ([false, true], Err("accel")),
        ([true, false], Err("gyro")),
        ([true, true], Ok([1, 4])),
    ] {
        let mut calls = Vec::new();
        let result = defaults(|kind| {
            calls.push(kind);
            available[calls.len() - 1].then_some(kind)
        });
        assert_eq!(calls, [1, 4]);
        assert_eq!(result, expected);
    }
}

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
