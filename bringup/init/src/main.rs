// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod gadget;
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod physical;

const MARKER: &str = "FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1";
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
const BOOTLOADER_TRIAL: bool = false;

fn main() {
    std::hint::black_box(MARKER);
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    physical::run(MARKER);
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    std::process::exit(126);
}
