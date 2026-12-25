// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Static ARM64 guest smoke helper for Steam Frame FOSS systemd PID 1 verification.
//!
//! Accepts only the three fixed modes `ok`, `fail`, and `report`. No general
//! command or path arguments are supported.

mod command;
mod probe;
mod report;

use std::env;
use std::io;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Ok,
    Fail,
    Report,
}

impl Mode {
    fn parse(args: &[&str]) -> Option<Self> {
        match args {
            ["ok"] => Some(Self::Ok),
            ["fail"] => Some(Self::Fail),
            ["report"] => Some(Self::Report),
            _ => None,
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<_> = env::args_os().skip(1).take(2).collect();
    let Some(args) = raw_args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>()
    else {
        return ExitCode::FAILURE;
    };
    let Some(mode) = Mode::parse(&args) else {
        return ExitCode::FAILURE;
    };

    let mut out = io::stdout().lock();
    match mode {
        Mode::Ok => match probe::run_ok(&mut out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Mode::Fail => {
            let _ = probe::write_fail(&mut out);
            ExitCode::from(probe::DELIBERATE_FAIL_EXIT_CODE)
        }
        Mode::Report => match report::run_report(&mut out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_only_fixed_modes() {
        assert_eq!(Mode::parse(&["ok"]), Some(Mode::Ok));
        assert_eq!(Mode::parse(&["fail"]), Some(Mode::Fail));
        assert_eq!(Mode::parse(&["report"]), Some(Mode::Report));
        assert_eq!(Mode::parse(&[]), None);
        assert_eq!(Mode::parse(&["ok", "extra"]), None);
        assert_eq!(Mode::parse(&["--help"]), None);
        assert_eq!(Mode::parse(&["/bin/sh"]), None);
    }
}
