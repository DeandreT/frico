// SPDX-License-Identifier: MIT
//! Host-only verification and deterministic packaging for the offline diagnostics image.

#![forbid(unsafe_code)]

use std::fmt;

mod arm64;
mod binary;
mod bridge;
mod container;
mod engine;
mod fdt;
mod filesystem;
mod layout;
mod payload;

pub use bridge::python_v1;
pub use engine::{Action, KernelFormat, Options, Report, run};
pub use payload::DEFAULT_ARGS;

const MIB: usize = 1024 * 1024;
const PAGE: usize = 4096;
const M2: u64 = 2 * MIB as u64;
const PHYS_LIMIT: u64 = 1 << 48;
const MAX_IMAGE: usize = 96 * MIB;
const MAX_DTB: usize = 2 * MIB;
const MAX_INIT: usize = 2 * MIB;
const MAX_CONFIG: usize = 2 * MIB;
const MAX_CPIO: usize = MAX_INIT + PAGE;
const MAX_RAMDISK: usize = MAX_CPIO + PAGE;
const DTB_NAME: &str = "sm8250-pico4-phoenix.dtb";

/// A refusal message independent of untrusted input values and filesystem paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(&'static str);

impl fmt::Display for Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.0)
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error(message))
    }
}
