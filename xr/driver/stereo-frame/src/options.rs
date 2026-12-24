// SPDX-License-Identifier: MIT

use alloc::{format, string::String};
use serde::Serialize;

pub(crate) const MAX_FRAMES: u32 = if cfg!(feature = "visible-capture") {
    96
} else {
    10
};
const MAX_WAIT_FRAMES: u32 = if cfg!(feature = "visible-capture") {
    128
} else {
    64
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    Render,
    NegativeMissingGraphicsReq,
    NegativeLifecycleOrder,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    pub mode: Mode,
    pub frames: u32,
    pub wait_frames: u32,
    pub allow_software: bool,
}

impl Options {
    pub(crate) fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut options = Self {
            mode: Mode::Render,
            frames: 2,
            wait_frames: 16,
            allow_software: false,
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--allow-software-gpu" => options.allow_software = true,
                "--require-hardware-gpu" => options.allow_software = false,
                "--mode" | "--frames" | "--max-wait-frames" => {
                    let value = args
                        .next()
                        .ok_or_else(|| format!("invalid argument: {arg}"))?;
                    match arg.as_str() {
                        "--mode" => {
                            options.mode = match value.as_str() {
                                "render" => Mode::Render,
                                "negative-missing-graphics-req" => Mode::NegativeMissingGraphicsReq,
                                "negative-lifecycle-order" => Mode::NegativeLifecycleOrder,
                                _ => return Err(format!("unknown --mode: {value}")),
                            };
                        }
                        "--frames" => options.frames = bounded_number(&arg, &value, MAX_FRAMES)?,
                        _ => options.wait_frames = bounded_number(&arg, &value, MAX_WAIT_FRAMES)?,
                    }
                }
                _ => return Err(format!("invalid argument: {arg}")),
            }
        }
        Ok(options)
    }
}

fn bounded_number(arg: &str, value: &str, max: u32) -> Result<u32, String> {
    // Match the decimal prefix parsed by the previous CLI's strtol.
    let digits = value.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let digits = digits.strip_prefix('+').unwrap_or(digits);
    let prefix = digits.trim_end_matches('\0');
    let end = prefix
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(prefix.len());
    prefix[..end]
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or_else(|| format!("{arg} must be 1..{max}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(args: &[&str]) -> Result<Options, String> {
        Options::parse(args.iter().map(|arg| (*arg).into()))
    }

    #[test]
    fn software_rendering_requires_opt_in_and_hardware_flag_overrides_it() {
        assert!(!options(&[]).unwrap().allow_software);
        assert!(options(&["--allow-software-gpu"]).unwrap().allow_software);
        assert!(
            !options(&["--allow-software-gpu", "--require-hardware-gpu"])
                .unwrap()
                .allow_software
        );
    }

    #[test]
    fn bounds_and_modes_match_the_selected_capture_protocol() {
        assert_eq!(
            options(&["--mode", "negative-lifecycle-order"])
                .unwrap()
                .mode,
            Mode::NegativeLifecycleOrder
        );
        assert_eq!(
            options(&["--mode", "negative-missing-graphics-req"])
                .unwrap()
                .mode,
            Mode::NegativeMissingGraphicsReq
        );
        assert!(options(&["--frames", "0"]).is_err());
        assert!(options(&["--frames", "96"]).is_ok() == cfg!(feature = "visible-capture"));
        assert!(
            options(&["--max-wait-frames", "128"]).is_ok() == cfg!(feature = "visible-capture")
        );
        assert!(options(&["--mode", "headless"]).is_err());
    }
}
