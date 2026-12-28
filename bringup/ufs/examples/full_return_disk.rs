// SPDX-License-Identifier: MIT
//! Generated full-capacity QEMU PID 1. No physical controller selection.
#![allow(dead_code)]
const TOTAL: u64 = 113_885_650_944;
const BOOT: usize = 96 << 20;
const WRITE_MIB: u64 = 256;

// Several full scans per RAM boot. Individual wire deadlines stay independent.
fn watchdog(phase: &str) -> u64 {
    match phase {
        "data" => 6 * 7200 + 60,
        "stage" | "cold" | "final" => 2 * 7200 + 60,
        _ => 7200 + 60,
    }
}
include!("lun/return_main.rs");
