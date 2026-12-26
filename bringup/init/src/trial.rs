// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
const BOOTLOADER_TRIAL: bool = true;
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod gadget;
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod physical;

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    physical::run("FRICO_PHOENIX_BOOTLOADER_TRIAL_V1");
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    std::process::exit(126);
}
