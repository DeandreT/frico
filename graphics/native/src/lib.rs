// SPDX-License-Identifier: MIT

#[allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code
)]
pub mod abi {
    include!(concat!(env!("OUT_DIR"), "/gfx_abi.rs"));
}

#[cfg(feature = "stereo-diagnostic")]
pub mod diagnostic;
#[cfg(not(target_os = "android"))]
pub mod display;
#[cfg(not(target_os = "android"))]
mod exports;
pub mod pixels;
#[cfg(not(target_os = "android"))]
pub mod policy;
mod render;
#[cfg(not(target_os = "android"))]
pub mod report;
#[cfg(not(target_os = "android"))]
pub mod vulkan;

use std::ffi::c_char;

fn text(value: &[c_char]) -> std::borrow::Cow<'_, str> {
    let len = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    // c_char is a one-byte integer on both supported Linux architectures.
    String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(value.as_ptr().cast(), len) })
}

fn put(out: &mut [c_char], value: &str) {
    if out.is_empty() {
        return;
    }
    let value = prefix(value, out.len() - 1);
    out.fill(0);
    for (dest, byte) in out.iter_mut().zip(value.bytes()) {
        *dest = byte as c_char;
    }
}

fn prefix(value: &str, bytes: usize) -> &str {
    let mut end = bytes.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}
