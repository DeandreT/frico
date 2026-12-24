// SPDX-License-Identifier: MIT
//! Pinned PipeWire/ALSA diagnostic for Frico's device-free ARM64 sandbox.

mod abi;
mod alsa;
mod context;
mod spa;

use std::ffi::{CStr, CString, OsString, c_char};
use std::fmt::Arguments;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

use abi::{Library, symbol};

const PIPEWIRE_VERSION: &CStr = c"1.6.8";
const SPA_ALSA: &CStr = c"/usr/lib/overpressure-spa-alsa/libspa-alsa.so";
const WIREPLUMBER_CONFIG: &CStr = c"wireplumber.conf";

struct Options {
    context: bool,
    expected_version: CString,
    provider: CString,
}

impl Options {
    fn parse(args: impl IntoIterator<Item = OsString>) -> Self {
        let mut args = args.into_iter();
        let first = args.next();
        let context = first.as_ref().is_some_and(|arg| arg == "--context-resolve");
        let version = if context { args.next() } else { first };
        Self {
            context,
            expected_version: argument(version, PIPEWIRE_VERSION),
            provider: argument(
                args.next(),
                if context {
                    WIREPLUMBER_CONFIG
                } else {
                    SPA_ALSA
                },
            ),
        }
    }
}

fn argument(value: Option<OsString>, default: &CStr) -> CString {
    // Unix argv cannot carry embedded NULs. Keep its byte representation for C.
    value.map_or_else(
        || default.to_owned(),
        |arg| CString::new(arg.as_bytes()).expect("argv contains no embedded NUL"),
    )
}

fn refusal(code: u8, message: Arguments<'_>) -> u8 {
    eprintln!("{message}");
    code
}

fn run(options: &Options) -> Result<(), u8> {
    let pipewire = Library::open(c"libpipewire-0.3.so.0")
        .ok_or_else(|| refusal(10, format_args!("dlopen libpipewire-0.3.so.0 failed")))?;
    let version = symbol!(
        pipewire,
        c"pw_get_library_version",
        unsafe extern "C" fn() -> *const c_char
    )
    .ok_or_else(|| refusal(11, format_args!("dlsym pw_get_library_version failed")))?;
    // SAFETY: the pinned library exports this ABI and owns the returned string.
    let actual = unsafe { abi::string(version()) };
    println!(
        "pipewire_library_version={}",
        actual.unwrap_or(c"").to_string_lossy()
    );
    if actual != Some(options.expected_version.as_c_str()) {
        return Err(refusal(20, format_args!("VERSION_MISMATCH")));
    }

    if options.context {
        context::resolve(&pipewire, &options.provider)
    } else {
        spa::probe_null_endpoints(&options.provider)?;
        alsa::probe()
    }
}

fn main() -> ExitCode {
    ExitCode::from(
        run(&Options::parse(std::env::args_os().skip(1)))
            .err()
            .unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_explicit_provider_arguments() {
        let options = Options::parse([]);
        assert!(!options.context);
        assert_eq!(options.expected_version.as_c_str(), PIPEWIRE_VERSION);
        assert_eq!(options.provider.as_c_str(), SPA_ALSA);
        let explicit = Options::parse(["1.4.9".into(), "/missing.so".into()]);
        assert_eq!(explicit.expected_version.as_c_str(), c"1.4.9");
        assert_eq!(explicit.provider.as_c_str(), c"/missing.so");
    }

    #[test]
    fn context_mode_uses_wireplumber_configuration() {
        let options = Options::parse(["--context-resolve".into()]);
        assert!(options.context);
        assert_eq!(options.expected_version.as_c_str(), PIPEWIRE_VERSION);
        assert_eq!(options.provider.as_c_str(), WIREPLUMBER_CONFIG);
        let explicit = Options::parse([
            "--context-resolve".into(),
            "1.6.8".into(),
            "test.conf".into(),
        ]);
        assert!(explicit.context);
        assert_eq!(explicit.provider.as_c_str(), c"test.conf");
    }
}
