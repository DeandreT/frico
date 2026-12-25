// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Static ARM64 guest probe for isolated joint Steam Frame ext4 verification.
//!
//! Fixed role only: rejects all command-line arguments, reads its fixed binary
//! options file, runs the real guest tools under test, emits the FRICO_VM_*
//! serial contract, and never triggers shutdown or remounts /run.

mod command;
mod options;
mod probe;

#[cfg(test)]
mod tests;

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        return ExitCode::from(2);
    }
    let ctx = probe::ProbeContext {
        root: PathBuf::from("/"),
        invocation_id: std::env::var("INVOCATION_ID").ok(),
        probe_mode_env: std::env::var("FRICO_VM_PROBE_MODE").ok(),
        handshake_timeout: Duration::from_secs(10),
        child_timeout: Duration::from_secs(30),
    };
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let outcome = probe::run(&ctx, libc::STDIN_FILENO, &mut handle);
    ExitCode::from(outcome.exit_code.clamp(0, 255) as u8)
}
