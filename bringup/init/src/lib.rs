// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#![deny(unsafe_op_in_unsafe_fn)]

pub mod policy;

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
pub mod early;

#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "aarch64", target_endian = "little"))
))]
pub mod sensors;
#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "aarch64", target_endian = "little"))
))]
mod sysfs;
