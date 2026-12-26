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
#[cfg(any(test, not(feature = "fex-visible")))]
#[cfg_attr(all(test, feature = "fex-visible"), allow(dead_code))]
// Native lifecycle fixtures share the test binary.
mod monado;
#[cfg(feature = "fex-visible")]
#[cfg_attr(feature = "wine-visible", allow(dead_code))] // Linux-only probe checkpoints.
#[path = "../../guest-fex-openxr-stereo/supervisor.rs"]
mod observer;
#[cfg(feature = "fex-visible")]
mod renew;
#[cfg(feature = "fex-visible")]
use fex_visible as worker;
#[cfg(not(feature = "fex-visible"))]
use monado as worker;
#[cfg(feature = "fex-visible")]
use observer::fex_visible;
mod process;
mod wire;
#[cfg(feature = "fex-visible")]
mod x11;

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
    #[cfg(feature = "fex-visible")]
    if prog == "Xwayland" {
        return renew::exec_xwayland(&args);
    } else if args == ["/guest-run", "shm-lifetime"] {
        return renew::worker();
    }

    match (
        prog,
        args.get(1).map(String::as_str),
        args.get(2).map(String::as_str),
    ) {
        (_, Some("gamescope"), None) | ("guest-run", None, None) => exit_from(gamescope::run()),
        (_, Some("display"), None) | ("guest-display", None, None) => exit_from(display::run()),
        (_, Some("monado"), Some(display)) if args.len() == 3 => exit_from(worker::run(display)),
        ("xr-run", Some(display), None) if args.len() == 2 => exit_from(worker::run(display)),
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
        Err(error) => {
            if cfg!(feature = "wine-visible") {
                eprintln!("XR worker: {error}");
            }
            ExitCode::FAILURE
        }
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
