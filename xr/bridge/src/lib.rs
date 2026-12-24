// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Offline PICO 4 replay math and packet decoding for the C/C++ fixture.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

mod abi;
mod controller;
mod math;
mod pose;
mod replay;
mod types;

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: Abort does not return or unwind through the C ABI.
    unsafe { abort() }
}

#[cfg(test)]
mod tests;
