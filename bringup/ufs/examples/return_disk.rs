// SPDX-License-Identifier: MIT
//! Scaled six-LUN QEMU PID 1 only.
#![allow(dead_code)]
const TOTAL: u64 = (64 << 20) + 69_017_600;
const BOOT: usize = 2 << 20;
const WRITE_MIB: u64 = 12;
fn watchdog(_: &str) -> u64 {
    7200 + 60
}
include!("lun/return_main.rs");
