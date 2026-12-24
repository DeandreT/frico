// SPDX-License-Identifier: MIT

mod egl;
mod gles;
mod pixels;
mod report;

use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};
use report::{Report, Surface};
use std::{
    env,
    ffi::{CStr, c_int, c_void},
    io,
    mem::ManuallyDrop,
    process::ExitCode,
};

#[allow(
    clippy::upper_case_acronyms,
    dead_code,
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals
)]
mod abi {
    include!(concat!(env!("OUT_DIR"), "/abi.rs"));
}

/// The EGL and GLES dispatch tables are bound to these libraries for the
/// lifetime of the process. Do not dlclose Mesa/LLVM on teardown.
fn open(name: &str) -> Result<ManuallyDrop<Library>, String> {
    unsafe { Library::open(Some(name), RTLD_NOW | RTLD_LOCAL) }
        .map(ManuallyDrop::new)
        .map_err(|error| match error {
            libloading::Error::DlOpenUnknown => format!("dlopen {name} failed: unknown dlerror"),
            _ => format!("dlopen {name} failed: {error}"),
        })
}

pub(crate) unsafe fn optional<T: Copy>(library: &Library, name: &CStr) -> Option<T> {
    unsafe { library.get::<Option<T>>(name.to_bytes_with_nul()) }
        .ok()
        .and_then(|symbol| *symbol)
}

fn probe(report: &mut Report) -> Result<(), String> {
    let egl = open("libEGL.so.1")?;
    report.egl_loaded = true;
    report.stage = "dlopen_gles";
    let gles = open("libGLESv2.so.2")?;
    report.gles_loaded = true;
    egl::probe(&egl, &gles, report)
}

unsafe extern "C" {
    fn write(fd: c_int, buffer: *const c_void, size: usize) -> isize;
}

fn emit(fd: c_int, mut bytes: &[u8]) -> io::Result<()> {
    // The short-lived probe writes directly to the inherited console streams.
    while !bytes.is_empty() {
        let written = unsafe { write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
        } else if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut mode = Surface::SurfacelessFbo;
    for arg in env::args_os().skip(1) {
        if arg == "--pbuffer" {
            mode = Surface::Pbuffer;
        } else {
            let _ = emit(2, b"unknown argument: ")
                .and_then(|()| emit(2, arg.as_encoded_bytes()))
                .and_then(|()| emit(2, b"\n"));
            return ExitCode::from(2);
        }
    }

    let mut report = Report::new(mode);
    if let Err(mut error) = probe(&mut report) {
        error.truncate(error.floor_char_boundary(error.len().min(511)));
        report.error = error;
    }
    let Ok(line) = report.json_line() else {
        return ExitCode::FAILURE;
    };
    if emit(1, &line).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(u8::from(!report.pixels.render_ok))
}
