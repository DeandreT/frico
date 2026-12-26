// SPDX-License-Identifier: MIT
#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
const BOOTLOADER_TRIAL: bool = false;
include!("acm_guest.rs");
