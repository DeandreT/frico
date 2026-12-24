// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#![cfg_attr(target_os = "linux", deny(unsafe_code))]

// Share the lookup source directly so host verifier changes cannot move the release pin.
#[cfg(target_os = "linux")]
#[path = "../../artifact-integrity/src/confined/lookup.rs"]
mod lookup;

#[cfg(target_os = "linux")]
mod session;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    session::installed_main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Standalone Monado requires native AArch64 PICO 4 Linux.");
    std::process::ExitCode::from(2)
}
