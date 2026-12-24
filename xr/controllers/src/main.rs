// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

mod abi;
mod client;
mod openxr;
mod report;

use report::Mode;
use std::ffi::CString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: frico-xr-controller-actions [OPTIONS]

Read-only OpenXR controller action pipeline verifier for PICO 4.
Never activates haptics or emits raw poses, serials, or paths.

Options:
  --mode <pico4-only|pico4-simulated-fallback|negative-no-bd-ext|negative-profiles|negative-sequences>
                                 Execution mode (default: pico4-only)
  --allow-simulated-fallback-profile
                                 Explicit opt-in required for pico4-simulated-fallback
  --loader <path>                Override libopenxr_loader.so path (never emitted)
  -h, --help                     Show this help and exit
";

fn main() -> ExitCode {
    let mut mode = Mode::Pico4Only;
    let mut allow_fallback = false;
    let mut loader = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"-h" | b"--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            b"--mode" => {
                let Some(value) = args.next() else {
                    eprintln!("error: --mode requires an argument");
                    return ExitCode::from(2);
                };
                let Some(selected) = Mode::parse(&value) else {
                    eprintln!("error: unknown mode '{}'", value.to_string_lossy());
                    return ExitCode::from(2);
                };
                mode = selected;
            }
            b"--allow-simulated-fallback-profile" => allow_fallback = true,
            b"--loader" => {
                let Some(value) = args.next() else {
                    eprintln!("error: --loader requires a path");
                    return ExitCode::from(2);
                };
                // OS arguments cannot contain NUL; preserve non-UTF-8 paths.
                loader = CString::new(value.as_bytes()).ok();
            }
            _ => {
                eprintln!("error: unknown option '{}'", arg.to_string_lossy());
                return ExitCode::from(2);
            }
        }
    }
    if mode == Mode::Pico4SimulatedFallback && !allow_fallback {
        eprintln!(
            "error: --mode pico4-simulated-fallback requires explicit --allow-simulated-fallback-profile"
        );
        return ExitCode::from(2);
    }

    let report = client::run(mode, allow_fallback, loader.as_deref());
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer_pretty(&mut stdout, &report).is_err()
        || writeln!(stdout).is_err()
        || stdout.flush().is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::from(u8::from(!report.overall_ok))
}
