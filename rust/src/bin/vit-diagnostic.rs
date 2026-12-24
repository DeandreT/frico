// SPDX-License-Identifier: MIT
//! Isolated, direct ARM64 Basalt VIT diagnostic.

#![deny(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_env = "gnu")
    )
))]
#[path = "vit/protocol.rs"]
mod protocol;

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_env = "gnu")
    )
))]
#[allow(unsafe_code)]
#[path = "vit/abi.rs"]
mod abi;

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    target_arch = "aarch64",
    target_env = "gnu"
))]
#[allow(unsafe_code)]
#[path = "vit/guest.rs"]
mod guest;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(unsafe_code)]
#[path = "vit/host.rs"]
mod host;

fn main() -> std::process::ExitCode {
    let outcome = run();
    match outcome {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(error) => {
            eprintln!("Basalt VIT diagnostic failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    target_arch = "aarch64",
    target_env = "gnu"
))]
fn run() -> protocol::Result<bool> {
    guest::main()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run() -> protocol::Result<bool> {
    host::main()
}

#[cfg(not(all(
    target_os = "linux",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_env = "gnu")
    )
)))]
fn run() -> Result<bool, &'static str> {
    Err(
        "requires x86-64 Linux for the host or little-endian ARM64 GNU/Linux for the isolated guest",
    )
}
