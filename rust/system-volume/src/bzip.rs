// SPDX-License-Identifier: MIT
//! Single-member bzip2 reader using the installed libbz2 streaming ABI.

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::io::{self, Read};
use std::ptr;

use crate::invalid;

#[derive(Default)]
#[repr(C)]
struct Stream {
    next_in: *mut c_char,
    avail_in: c_uint,
    total_in_lo32: c_uint,
    total_in_hi32: c_uint,
    next_out: *mut c_char,
    avail_out: c_uint,
    total_out_lo32: c_uint,
    total_out_hi32: c_uint,
    state: *mut c_void,
    alloc: Option<unsafe extern "C" fn(*mut c_void, c_int, c_int) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    opaque: *mut c_void,
}

#[link(name = "bz2")]
unsafe extern "C" {
    fn BZ2_bzDecompressInit(stream: *mut Stream, verbosity: c_int, small: c_int) -> c_int;
    fn BZ2_bzDecompress(stream: *mut Stream) -> c_int;
    fn BZ2_bzDecompressEnd(stream: *mut Stream) -> c_int;
}

pub struct Decoder<R> {
    source: R,
    stream: Box<Stream>,
    input: Box<[u8]>,
    done: bool,
}

impl<R: Read> Decoder<R> {
    pub fn new(source: R) -> io::Result<Self> {
        let mut stream = Box::<Stream>::default();
        // libbz2 retains the bz_stream address. The Box keeps it fixed until Drop.
        if unsafe { BZ2_bzDecompressInit(&mut *stream, 0, 0) } != 0 {
            return Err(io::Error::other("could not initialize bzip2"));
        }
        Ok(Self {
            source,
            stream,
            input: vec![0; 128 * 1024].into_boxed_slice(),
            done: false,
        })
    }
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        let capacity = out.len().min(c_uint::MAX as usize) as c_uint;
        loop {
            let mut eof = false;
            if self.stream.avail_in == 0 {
                let length = self.source.read(&mut self.input)?;
                eof = length == 0;
                self.stream.next_in = self.input.as_mut_ptr().cast();
                self.stream.avail_in = length as c_uint;
            }
            self.stream.next_out = out.as_mut_ptr().cast();
            self.stream.avail_out = capacity;
            // The non-overlapping input and output allocations are live for the indicated lengths.
            let status = unsafe { BZ2_bzDecompress(&mut *self.stream) };
            self.stream.next_out = ptr::null_mut();
            let written = (capacity - self.stream.avail_out) as usize;
            match status {
                4 => {
                    if self.stream.avail_in != 0 || self.source.read(&mut [0])? != 0 {
                        return Err(invalid("trailing bzip2 data"));
                    }
                    self.done = true;
                    return Ok(written);
                }
                0 if written > 0 => return Ok(written),
                0 if eof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated bzip2",
                    ));
                }
                0 => {}
                _ => return Err(invalid("invalid bzip2")),
            }
        }
    }
}

impl<R> Drop for Decoder<R> {
    fn drop(&mut self) {
        // Initialization succeeded, and both the pinned stream and input buffer are still live.
        unsafe { BZ2_bzDecompressEnd(&mut *self.stream) };
    }
}
