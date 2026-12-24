// SPDX-License-Identifier: MIT

//! Adapts the existing C ABI to the checked Rust core. Non-null pointers at
//! this boundary must designate aligned, initialized objects of the C types.

use crate::{abi::*, display, pixels, policy, put, report};
use std::{
    ffi::{CStr, OsStr, c_char, c_void},
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
    slice,
};

macro_rules! export_label {
    ($function:ident, $label:ident, $kind:ty) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $function(value: $kind) -> *const c_char {
            policy::$label(value).as_ptr()
        }
    };
}
export_label!(frico_gfx_mode_name, mode_name, FricoRunMode);
export_label!(frico_gfx_path_class_name, path_name, FricoPathClass);
export_label!(frico_gfx_verdict_name, verdict_name, FricoVerdict);
export_label!(frico_gfx_device_type_name, device_name, u32);
export_label!(frico_gfx_driver_id_name, driver_name, u32);
export_label!(
    frico_gfx_gamescope_ext_status_name,
    extensions_status,
    FricoGamescopeExtStatus
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_compute_stereo_layout(
    w: u32,
    h: u32,
    out: *mut FricoStereoLayout,
) -> bool {
    if out.is_null() {
        return false;
    }
    let layout = pixels::layout(w, h);
    unsafe { out.write(layout.unwrap_or_default()) };
    layout.is_some()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_expected_pixel(
    x: u32,
    y: u32,
    layout: *const FricoStereoLayout,
    out: *mut [u8; 4],
) {
    if let Some(layout) = unsafe { layout.as_ref() } {
        if !out.is_null() {
            unsafe { out.write(pixels::expected(x, y, &layout.left)) };
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_verify_stereo_rgba8(
    rgba: *const u8,
    layout: *const FricoStereoLayout,
    out: *mut FricoRenderResult,
) -> bool {
    let (Some(layout), Some(out)) = (unsafe { layout.as_ref() }, unsafe { out.as_mut() }) else {
        return false;
    };
    if rgba.is_null() || pixels::layout(layout.surface_width, layout.surface_height).is_none() {
        return false;
    }
    // The ABI requires a contiguous RGBA8 buffer for this extent.
    let count = layout.surface_width as usize * layout.surface_height as usize * 4;
    pixels::verify(unsafe { slice::from_raw_parts(rgba, count) }, layout, out)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_classify_device(
    dev: *const FricoVkDeviceInfo,
) -> FricoPathClass {
    unsafe { dev.as_ref() }.map_or(FRICO_PATH_NONE, policy::classify)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_direct_display_ext_ready(
    ext: *const FricoVkExtensionFlags,
) -> bool {
    unsafe { ext.as_ref() }.is_some_and(policy::direct_display)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_evaluate_gamescope_extensions(
    ext: *const FricoVkExtensionFlags,
    index: i32,
    out: *mut FricoGamescopeExtReport,
) {
    if !out.is_null() {
        unsafe { out.write(policy::gamescope(ext.as_ref(), index)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_compute_refresh_mhz(clock: u32, h: u32, v: u32) -> u32 {
    policy::refresh(clock, h, v)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_mode_matches_pico4_timing(
    mode: *const FricoDisplayMode,
    hz: u32,
    exact: *mut bool,
) -> bool {
    let (matches, exact_match) =
        unsafe { mode.as_ref() }.map_or((false, false), |mode| policy::mode_matches(mode, hz));
    if !exact.is_null() {
        unsafe { exact.write(exact_match) };
    }
    matches
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_select_display_mode(
    list: *const FricoDisplayModeList,
    hz: u32,
    out: *mut FricoDisplaySelection,
) {
    if !out.is_null() {
        unsafe { out.write(policy::select_display(list.as_ref(), hz)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_evaluate_report(
    cfg: *const FricoGfxConfig,
    report: *mut FricoGfxReport,
) {
    if let (Some(cfg), Some(report)) = (unsafe { cfg.as_ref() }, unsafe { report.as_mut() }) {
        policy::evaluate(cfg, report);
    }
}

macro_rules! export_display {
    ($function:ident, $reader:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $function(
            path: *const c_char,
            out: *mut FricoDisplayModeList,
            error: *mut c_char,
            cap: usize,
        ) -> bool {
            let result = if let Some(out) = unsafe { out.as_mut() }.filter(|_| !path.is_null()) {
                let path = Path::new(OsStr::from_bytes(
                    unsafe { CStr::from_ptr(path) }.to_bytes(),
                ));
                display::$reader(path, out)
            } else {
                Err(concat!("invalid arguments to ", stringify!($function)).to_owned())
            };
            if let Err(message) = result {
                if !error.is_null() && cap > 0 {
                    put(unsafe { slice::from_raw_parts_mut(error, cap) }, &message);
                }
                return false;
            }
            true
        }
    };
}
export_display!(frico_gfx_read_drm_sysfs, sysfs);
export_display!(frico_gfx_read_modes_file, modes);
export_display!(frico_gfx_read_drm_card_readonly, card);

unsafe extern "C" {
    fn fwrite(data: *const c_void, size: usize, count: usize, file: *mut c_void) -> usize;
}

struct CFile(*mut c_void);

impl Write for CFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // A borrowed C FILE*, including open_memstream, must use stdio itself.
        Ok(unsafe { fwrite(data.as_ptr().cast(), 1, data.len(), self.0) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

macro_rules! export_report {
    ($function:ident, $writer:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $function(file: *mut c_void, report: *const FricoGfxReport) {
            if let Some(report) = unsafe { report.as_ref() }.filter(|_| !file.is_null()) {
                let _ = report::$writer(CFile(file), report);
            }
        }
    };
}
export_report!(frico_gfx_print_json, write_json);
export_report!(frico_gfx_print_text, write_text);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn frico_gfx_run_vulkan(
    cfg: *const FricoGfxConfig,
    report: *mut FricoGfxReport,
) -> bool {
    if let (Some(cfg), Some(report)) = (unsafe { cfg.as_ref() }, unsafe { report.as_mut() }) {
        crate::vulkan::run(cfg, report)
    } else {
        false
    }
}
