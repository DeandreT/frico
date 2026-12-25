// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Static ARM64 guest supervisor for visible stereo XR verification.
//!
//! Replaces the five visible-XR guest shell scripts (`init`, `gamescope`,
//! `display`, `monado`, `wire`) with one locked, static ARM64 Rust binary.

mod checksum;
mod display;
mod gamescope;
mod init;
mod isolation;
mod monado;
mod process;
mod wire;

#[cfg(test)]
mod tests;

use std::{env, fs, path::Path, process::ExitCode, thread, time::Duration};

fn basename(arg0: Option<&str>) -> &str {
    arg0.and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("")
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = basename(args.first().map(String::as_str));

    match (
        prog,
        args.get(1).map(String::as_str),
        args.get(2).map(String::as_str),
    ) {
        (_, Some("gamescope"), None) | ("guest-run", None, None) => exit_from(gamescope::run()),
        (_, Some("display"), None) | ("guest-display", None, None) => exit_from(display::run()),
        (_, Some("monado"), Some(display)) if args.len() == 3 => exit_from(monado::run(display)),
        ("xr-run", Some(display), None) if args.len() == 2 => exit_from(monado::run(display)),
        ("init", None, None) => {
            // Refuse accidental non-PID-1, non-root, or non-ARM64 host invocation
            // with zero side effects.
            if !init::check_path_is_pid1_safe(Path::new("/")) {
                return ExitCode::FAILURE;
            }
            init::run_pid1();
            poweroff_guest()
        }
        _ => ExitCode::FAILURE,
    }
}

fn exit_from(result: std::io::Result<()>) -> ExitCode {
    if let Some(sig) = process::interrupted_by() {
        return ExitCode::from(128u8.saturating_add(sig as u8));
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn poweroff_guest() -> ! {
    // SAFETY: PID 1, root, and ARM64 guest guard passed before entering run_pid1.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    let _ = fs::write("/proc/sysrq-trigger", b"o");
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
