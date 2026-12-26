// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

const MARKER: &str = "FRICO_ARM64_DIAG_INIT_USB_LOOPBACK_V1";

fn main() {
    std::hint::black_box(MARKER);
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    physical::run();
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    std::process::exit(126);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod gadget;

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod usb_host;

// The production gadget module takes these two callbacks from its caller.
// This binary supplies them independently; it never links the physical sampler.
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
#[path = "usb_loopback.rs"]
mod physical;
