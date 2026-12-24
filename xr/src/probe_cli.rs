// SPDX-License-Identifier: MIT

#![cfg_attr(feature = "gnu-cli", no_std)]
#![cfg_attr(feature = "gnu-cli", no_main)]

extern crate alloc;

use alloc::ffi::CString;
use xr_capability::{Api, DYNAMIC_LOADER, run_cli_probe};

fn usage(out: &mut impl FnMut(&[u8])) {
    out(concat!(
        "Usage: frico-xr-probe [OPTIONS]\n\n",
        "Read-only userspace OpenXR capability test (no graphics session).\n",
        "Queries HMD availability, runtime version, stereo view recommendations,\n",
        "reported tracking capability flags, and controller/refresh extensions.\n\n",
        "Options:\n",
        "  --format <text|json>      Output format (default: text)\n",
        "  --api-version <auto|1.0|1.1>\n",
        "                            Requested OpenXR API version (default: auto)\n",
        "  --no-headless-refresh     Skip optional XR_MND_headless refresh-rate query\n",
        "  --require-pico4           Opt-in fail-closed PICO 4 OpenXR identity check\n",
        "                            (exact pinned pico4-monado runtime/system match;\n",
        "                            rejects simulated HMDs; omits raw names)\n",
    )
    .as_bytes());
    if DYNAMIC_LOADER {
        out(b"  --loader <path>           Override libopenxr_loader.so path for dlopen\n");
    }
    out(concat!(
        "  -h, --help                Show this help and exit\n\n",
        "Runtime selection follows the Khronos OpenXR Loader specification\n",
        "(XR_RUNTIME_JSON or XDG active_runtime.json). This tool never modifies\n",
        "active runtime files, system settings, or display refresh rates.\n",
    )
    .as_bytes());
}

fn error(stderr: &mut impl FnMut(&[u8]), prefix: &[u8], argument: &[u8], suffix: &[u8]) {
    stderr(prefix);
    stderr(argument);
    stderr(suffix);
}

fn run(
    mut args: impl Iterator<Item = impl AsRef<[u8]>>,
    mut stdout: impl FnMut(&[u8]),
    mut stderr: impl FnMut(&[u8]),
) -> u8 {
    let mut json = false;
    let mut api = Api::Auto;
    let mut refresh = true;
    let mut require_pico4 = false;
    let mut loader = None;
    while let Some(arg) = args.next() {
        match arg.as_ref() {
            b"-h" | b"--help" => {
                usage(&mut stdout);
                return 0;
            }
            b"--format" => {
                let Some(value) = args.next() else {
                    stderr(b"error: --format requires 'text' or 'json'\n");
                    return 2;
                };
                json = match value.as_ref() {
                    b"json" => true,
                    b"text" => false,
                    other => {
                        error(
                            &mut stderr,
                            b"error: invalid --format '",
                            other,
                            b"' (expected 'text' or 'json')\n",
                        );
                        return 2;
                    }
                };
            }
            b"--api-version" => {
                let Some(value) = args.next() else {
                    stderr(b"error: --api-version requires 'auto', '1.0', or '1.1'\n");
                    return 2;
                };
                api = match value.as_ref() {
                    b"auto" => Api::Auto,
                    b"1.0" => Api::V1_0,
                    b"1.1" => Api::V1_1,
                    other => {
                        error(
                            &mut stderr,
                            b"error: invalid --api-version '",
                            other,
                            b"'\n",
                        );
                        return 2;
                    }
                };
            }
            b"--no-headless-refresh" => refresh = false,
            b"--require-pico4" => require_pico4 = true,
            b"--loader" if DYNAMIC_LOADER => {
                loader = args
                    .next()
                    .and_then(|value| CString::new(value.as_ref()).ok());
                if loader.is_none() {
                    stderr(b"error: --loader requires a shared library path\n");
                    return 2;
                }
            }
            b"--loader" => {
                stderr(
                    b"error: --loader is only supported when built with -DFRICO_XR_DLOPEN_LOADER\n",
                );
                return 2;
            }
            other => {
                error(&mut stderr, b"error: unknown option '", other, b"'\n");
                usage(&mut stderr);
                return 2;
            }
        }
    }
    let (result, report) = run_cli_probe(api, refresh, require_pico4, loader.as_deref(), json);
    stdout(&report);
    result as u8
}

#[cfg(not(feature = "gnu-cli"))]
fn main() -> std::process::ExitCode {
    use std::{
        env,
        io::{self, Write},
    };

    std::process::ExitCode::from(run(
        env::args_os().skip(1).map(|arg| arg.into_encoded_bytes()),
        |bytes| {
            let _ = io::stdout().lock().write_all(bytes);
        },
        |bytes| {
            let _ = io::stderr().lock().write_all(bytes);
        },
    ))
}

#[cfg(feature = "gnu-cli")]
mod gnu_entry {
    use core::{
        ffi::{CStr, c_char, c_int, c_void},
        slice,
    };

    unsafe extern "C" {
        static stdout: *mut c_void;
        static stderr: *mut c_void;
        fn fwrite(data: *const c_void, size: usize, count: usize, stream: *mut c_void) -> usize;
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
        // The GNU CRT supplies argc readable, non-null argv entries and owns
        // flushing the stdio streams. No Rust hosted runtime is needed here.
        let args = unsafe { slice::from_raw_parts(argv, argc as usize) };
        let args = args
            .iter()
            .skip(1)
            .map(|&arg| unsafe { CStr::from_ptr(arg) }.to_bytes());
        c_int::from(super::run(
            args,
            |bytes| {
                unsafe { fwrite(bytes.as_ptr().cast(), 1, bytes.len(), stdout) };
            },
            |bytes| {
                unsafe { fwrite(bytes.as_ptr().cast(), 1, bytes.len(), stderr) };
            },
        ))
    }
}
