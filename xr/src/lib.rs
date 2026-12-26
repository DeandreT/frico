// SPDX-License-Identifier: MIT

#![cfg_attr(feature = "gnu-cli", no_std)]

extern crate alloc;

#[cfg(not(any(feature = "dlopen", feature = "linked-loader")))]
compile_error!("enable dlopen or linked-loader");

#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

mod labels;
mod loader;
mod probe;
#[cfg(feature = "identity")]
pub use probe::standalone_identity;
mod queries;
mod report;

use alloc::vec::Vec;
use core::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};
use ffi::*;

#[cfg(feature = "gnu-cli")]
mod gnu_runtime;

pub const DYNAMIC_LOADER: bool = loader::DYNAMIC;

pub fn run_cli_probe(
    api: Api,
    refresh: bool,
    require_pico4: bool,
    path: Option<&CStr>,
    json: bool,
) -> (i32, Vec<u8>) {
    let opts = FricoXrProbeOptions {
        api_preference: match api {
            Api::Auto => FRICO_XR_API_AUTO,
            Api::V1_0 => FRICO_XR_API_1_0,
            Api::V1_1 => FRICO_XR_API_1_1,
        },
        query_headless_refresh_rates: refresh,
        require_pico4,
        loader_library_path: path.map_or(ptr::null(), CStr::as_ptr),
        ..options()
    };
    let report = unsafe { probe::run(&opts) };
    (report.exit_code(), report.render(json))
}

pub enum Api {
    Auto,
    V1_0,
    V1_1,
}

fn options() -> FricoXrProbeOptions {
    FricoXrProbeOptions {
        query_headless_refresh_rates: true,
        ..Default::default()
    }
}

// These allocations cross the public C boundary and must be releasable with
// the platform's free(), including JSON returned to the Android JNI bridge.
unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_default_options(out: *mut FricoXrProbeOptions) {
    if !out.is_null() {
        unsafe { out.write(options()) };
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_run_probe(
    opts: *const FricoXrProbeOptions,
    out: *mut FricoXrReport,
) -> c_int {
    if out.is_null() {
        return 2;
    }
    let defaults = options();
    let report = unsafe { probe::run(opts.as_ref().unwrap_or(&defaults)) };
    let mut raw = report.raw;
    if !report.extensions.is_empty() {
        let count = report.extensions.len();
        let pointer = unsafe { malloc(count * core::mem::size_of::<FricoXrExtensionEntry>()) }
            .cast::<FricoXrExtensionEntry>();
        if pointer.is_null() {
            let mut empty = probe::report_defaults(raw.pico4_identity_requested);
            empty.loader_mode = raw.loader_mode;
            empty.loader_status = raw.loader_status;
            empty.loader_available = raw.loader_available;
            empty.has_enumerate_extensions_result = raw.has_enumerate_extensions_result;
            empty.enumerate_extensions_result = raw.enumerate_extensions_result;
            if raw.pico4_identity_requested {
                empty.pico4_identity_status = FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME;
            }
            unsafe { out.write(empty) };
            return 1;
        }
        unsafe { ptr::copy_nonoverlapping(report.extensions.as_ptr(), pointer, count) };
        raw.extensions = pointer;
    }
    unsafe { out.write(raw) };
    report.exit_code()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_report_free(report: *mut FricoXrReport) {
    if let Some(report) = unsafe { report.as_mut() } {
        unsafe { free(report.extensions.cast()) };
        report.extensions = ptr::null_mut();
        report.extension_count = 0;
    }
}

unsafe fn c_extensions(report: &FricoXrReport) -> &[FricoXrExtensionEntry] {
    if report.extensions.is_null() {
        return &[];
    }
    unsafe { core::slice::from_raw_parts(report.extensions, report.extension_count as usize) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_find_extension(
    report: *const FricoXrReport,
    name: *const c_char,
) -> *const FricoXrExtensionEntry {
    let Some(report) = (unsafe { report.as_ref() }) else {
        return ptr::null();
    };
    if name.is_null() {
        return ptr::null();
    }
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    probe::find_extension(unsafe { c_extensions(report) }, name).map_or(ptr::null(), ptr::from_ref)
}

unsafe fn render_c(out: *const FricoXrReport, json: bool) -> *mut c_char {
    let Some(out) = (unsafe { out.as_ref() }) else {
        return ptr::null_mut();
    };
    let rendered = report::render(out, unsafe { c_extensions(out) }, json);
    let result = unsafe { malloc(rendered.len() + 1) }.cast::<c_char>();
    if !result.is_null() {
        unsafe {
            ptr::copy_nonoverlapping(rendered.as_ptr(), result.cast(), rendered.len());
            result.add(rendered.len()).write(0);
        }
    }
    result
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_format_json(out: *const FricoXrReport) -> *mut c_char {
    unsafe { render_c(out, true) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn frico_xr_format_text(out: *const FricoXrReport) -> *mut c_char {
    unsafe { render_c(out, false) }
}
