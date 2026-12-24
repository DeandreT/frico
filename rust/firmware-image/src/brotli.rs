// SPDX-License-Identifier: MIT
//! Bounded streaming boundary for the host's Brotli decoder ABI.
#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::ptr::{NonNull, null_mut};

use crate::{Error, Result, check};

#[link(name = "libbrotlidec.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn BrotliDecoderCreateInstance(
        allocate: Option<unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void>,
        free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
        opaque: *mut c_void,
    ) -> *mut c_void;
    fn BrotliDecoderDestroyInstance(state: *mut c_void);
    fn BrotliDecoderDecompressStream(
        state: *mut c_void,
        available_in: *mut usize,
        next_in: *mut *const u8,
        available_out: *mut usize,
        next_out: *mut *mut u8,
        total_out: *mut usize,
    ) -> c_int;
}

pub(crate) struct Decoder {
    state: NonNull<c_void>,
    output: Vec<u8>,
    complete: bool,
}

impl Decoder {
    pub fn new() -> Result<Self> {
        // SAFETY: both callbacks are absent together, selecting the system allocator.
        let state = unsafe { BrotliDecoderCreateInstance(None, None, null_mut()) };
        Ok(Self {
            state: NonNull::new(state).ok_or(Error("Could not initialize Brotli decoder"))?,
            output: vec![0; 64 * 1024],
            complete: false,
        })
    }

    pub fn push(
        &mut self,
        mut bytes: &[u8],
        mut consume: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        check(!self.complete, "Trailing data after vendor Brotli stream")?;
        loop {
            let mut input = bytes.as_ptr();
            let mut remaining = bytes.len();
            let mut output = self.output.as_mut_ptr();
            let mut space = self.output.len();
            // SAFETY: state is uniquely owned and live; buffer pointers and lengths belong to
            // the two nonoverlapping slices for this call. Only returned counters are used.
            let status = unsafe {
                BrotliDecoderDecompressStream(
                    self.state.as_ptr(),
                    &mut remaining,
                    &mut input,
                    &mut space,
                    &mut output,
                    null_mut(),
                )
            };
            check(
                remaining <= bytes.len() && space <= self.output.len() && (1..=3).contains(&status),
                "Invalid vendor Brotli stream",
            )?;
            let consumed = bytes.len() - remaining;
            let produced = self.output.len() - space;
            consume(&self.output[..produced])?;
            bytes = &bytes[consumed..];
            match status {
                1 => {
                    check(bytes.is_empty(), "Trailing data after vendor Brotli stream")?;
                    self.complete = true;
                    return Ok(());
                }
                2 => return check(bytes.is_empty(), "Invalid vendor Brotli input count"),
                3 => check(
                    consumed != 0 || produced != 0,
                    "Stalled vendor Brotli stream",
                )?,
                _ => return Err(Error("Invalid vendor Brotli result")),
            }
        }
    }

    pub fn finish(&self) -> Result<()> {
        check(self.complete, "Truncated vendor Brotli stream")
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: this is the one destroy of the decoder allocated by `new`.
        unsafe { BrotliDecoderDestroyInstance(self.state.as_ptr()) };
    }
}
