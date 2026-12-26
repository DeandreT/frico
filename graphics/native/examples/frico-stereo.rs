// SPDX-License-Identifier: MIT
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (stale, compat) = match args.as_slice() {
        [] => (false, false),
        [flag] if flag == "--stale" => (true, false),
        [flag] if flag == "--compat" => (false, true),
        _ => {
            eprintln!("usage: frico-stereo [--stale | --compat]");
            return ExitCode::from(2);
        }
    };
    match graphics_check::diagnostic::measure(stale, compat) {
        Ok(true) => {
            println!("stereo_readback=pass");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("stereo_readback=mismatch");
            ExitCode::from(3)
        }
        Err(reason) => {
            eprintln!("stereo_readback=error: {reason}");
            ExitCode::FAILURE
        }
    }
}
