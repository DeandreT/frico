// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Read-only ABI smoke queries against a caller-staged driver or Basalt DSO.

mod loader;

use std::ffi::{CStr, CString, OsString, c_char, c_int, c_void};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::ExitCode;
use std::{env, mem, ptr};

use serde_json::{Value, json};

use loader::Library;

unsafe extern "C" {
    fn frico_openvr_server_interface() -> *const c_char;
    fn frico_openvr_watchdog_interface() -> *const c_char;
    fn frico_openvr_interface_versions(provider: *mut c_void) -> *const *const c_char;
}

type Factory = unsafe extern "C" fn(*const c_char, *mut c_int) -> *mut c_void;
type VitVersion = unsafe extern "C" fn(*mut u32, *mut u32, *mut u32) -> c_int;
const UNSUPPORTED: &CStr = c"IVRDriver_FricoUnsupported_999";
const INTERFACE_NOT_FOUND: c_int = 105;
const VIT_EXPORTS: &[&CStr] = &[
    c"vit_api_get_version",
    c"vit_tracker_create",
    c"vit_tracker_destroy",
    c"vit_tracker_start",
    c"vit_tracker_stop",
    c"vit_tracker_get_supported_extensions",
    c"vit_tracker_push_imu_sample",
    c"vit_tracker_push_img_sample",
    c"vit_tracker_pop_pose",
];

struct Options {
    target: CString,
    require_watchdog: bool,
    vit: bool,
}

fn options(args: impl IntoIterator<Item = OsString>) -> Option<Options> {
    let mut require_watchdog = true;
    let mut vit = false;
    let mut target = None;
    for arg in args {
        match arg.as_bytes() {
            b"--no-watchdog" => require_watchdog = false,
            b"--vit" => vit = true,
            path if !path.starts_with(b"-") && target.is_none() => {
                target = Some(CString::new(path).ok()?);
            }
            _ => return None,
        }
    }
    Some(Options {
        target: target?,
        require_watchdog,
        vit,
    })
}

fn dir_count(path: impl AsRef<Path>) -> i64 {
    std::fs::read_dir(path)
        .ok()
        .map_or(-1, |entries| entries.count() as i64)
}

fn platform_facts() -> (String, libc::c_long, Value) {
    // SAFETY: a zero-initialized utsname is valid output storage for uname.
    let mut uts: libc::utsname = unsafe { mem::zeroed() };
    let machine = if unsafe { libc::uname(&mut uts) } == 0 {
        // SAFETY: successful uname fills machine with a NUL-terminated field.
        unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    } else {
        "unknown".into()
    };
    let exists = |path| std::fs::symlink_metadata(path).is_ok();
    let mnt = exists("/mnt");
    let isolation = json!({
        "home_entry_count": env::var_os("HOME").filter(|p| !p.is_empty()).map_or(-1, dir_count),
        "has_dev_dri": exists("/dev/dri"),
        "has_dev_usb": exists("/dev/bus/usb"),
        "has_host_mnt": mnt,
        "mnt_entry_count": if mnt { dir_count("/mnt") } else { -1 },
    });
    (
        machine,
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) },
        isolation,
    )
}

fn error_fields(report: &mut Value, stage: &str, error: String) -> bool {
    report["stage"] = json!(stage);
    report["error"] = json!(error);
    false
}

fn driver(library: &Library, opts: &Options, report: &mut Value) -> bool {
    let symbol = match library.symbol(c"HmdDriverFactory") {
        Ok(symbol) => symbol,
        Err(error) => {
            return error_fields(
                report,
                "dlsym",
                error.unwrap_or_else(|| "HmdDriverFactory resolved to NULL".into()),
            );
        }
    };
    // SAFETY: the verified DSO uses the OpenVR C factory signature for this named symbol,
    // and both interface strings come from the C++ header used for the virtual boundary.
    let (factory, server_name, watchdog_name) = unsafe {
        (
            mem::transmute::<*mut c_void, Factory>(symbol.as_ptr()),
            CStr::from_ptr(frico_openvr_server_interface()),
            CStr::from_ptr(frico_openvr_watchdog_interface()),
        )
    };
    let (mut server_rc, mut watchdog_rc, mut unsupported_rc) = (0, 0, -1);
    // SAFETY: each C string and return-code pointer is valid through the synchronous call.
    let (server, watchdog, unsupported) = unsafe {
        (
            factory(server_name.as_ptr(), &mut server_rc),
            factory(watchdog_name.as_ptr(), &mut watchdog_rc),
            factory(UNSUPPORTED.as_ptr(), &mut unsupported_rc),
        )
    };
    let server_ok = !server.is_null() && server_rc == 0;
    let watchdog_ok = !opts.require_watchdog || (!watchdog.is_null() && watchdog_rc == 0);
    let unsupported_ok = unsupported.is_null() && unsupported_rc == INTERFACE_NOT_FOUND;
    let mut names = Vec::new();
    if server_ok && unsupported_ok {
        // SAFETY: the verified factory returned a provider for the exact version.
        // The only virtual call returns the provider's borrowed NULL-terminated name list.
        let versions = unsafe { frico_openvr_interface_versions(server) };
        if !versions.is_null() {
            for index in 0..64 {
                let name = unsafe { ptr::read(versions.add(index)) };
                if name.is_null() {
                    break;
                }
                names.push(
                    unsafe { CStr::from_ptr(name) }
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    report["server_interface"] = json!(server_name.to_string_lossy());
    report["server_non_null"] = json!(!server.is_null());
    report["server_rc"] = json!(server_rc);
    report["watchdog_interface"] = json!(watchdog_name.to_string_lossy());
    report["watchdog_required"] = json!(opts.require_watchdog);
    report["watchdog_non_null"] = json!(!watchdog.is_null());
    report["watchdog_rc"] = json!(watchdog_rc);
    report["unsupported_interface"] = json!(UNSUPPORTED.to_string_lossy());
    report["unsupported_null"] = json!(unsupported.is_null());
    report["unsupported_rc"] = json!(unsupported_rc);
    report["expected_interface_not_found_rc"] = json!(INTERFACE_NOT_FOUND);
    let ok = server_ok && watchdog_ok && unsupported_ok && !names.is_empty();
    report["reported_interface_versions"] = json!(names);
    ok
}

fn vit(library: &Library, report: &mut Value) -> bool {
    let symbol = match library.symbol(c"vit_api_get_version") {
        Ok(symbol) => symbol,
        Err(error) => {
            return error_fields(
                report,
                "dlsym",
                error.unwrap_or_else(|| "vit_api_get_version resolved to NULL".into()),
            );
        }
    };
    let (mut major, mut minor, mut patch) = (0, 0, 0);
    // SAFETY: the verified DSO exports this VIT C signature; all three outputs are valid.
    let version = unsafe { mem::transmute::<*mut c_void, VitVersion>(symbol.as_ptr()) };
    let rc = unsafe { version(&mut major, &mut minor, &mut patch) };
    // The remaining symbols are presence checks, never calls.
    let found: Vec<_> = VIT_EXPORTS
        .iter()
        .filter(|name| library.symbol(name).is_ok())
        .map(|name| name.to_string_lossy())
        .collect();
    report["vit_version_rc"] = json!(rc);
    report["vit_version"] = json!([major, minor, patch]);
    report["found_vit_exports"] = json!(found);
    rc == 0 && found.len() == VIT_EXPORTS.len()
}

fn emit(report: &Value) -> bool {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, report).is_ok()
        && out.write_all(b"\n").is_ok()
        && out.flush().is_ok()
}

fn run(opts: Options) -> u8 {
    let (machine, page, isolation) = platform_facts();
    let mut report = json!({"ok": false, "machine": machine, "page_size": page,
                            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL"});
    let (path, activation) = if opts.vit {
        report["mode"] = json!("vit");
        ("library_path", "tracking_api_called")
    } else {
        ("driver_path", "init_called")
    };
    report[path] = json!(opts.target.to_string_lossy());
    report[activation] = json!(false);
    let library = match Library::open(&opts.target) {
        Ok(library) => library,
        Err(error) => {
            error_fields(&mut report, "dlopen", error);
            emit(&report);
            return 1;
        }
    };
    let ok = if opts.vit {
        vit(&library, &mut report)
    } else {
        driver(&library, &opts, &mut report)
    };
    let complete = report.get("error").is_none();
    if complete {
        let loaded = loader::loaded_objects();
        report["stage"] = json!(if ok { "complete" } else { "abi_check" });
        report["ok"] = json!(ok);
        report["isolation"] = isolation;
        report["loaded_objects_count"] = json!(loaded.len());
        report["loaded_objects"] = json!(loaded);
    }
    let emitted = emit(&report);
    if let Err(error) = library.close() {
        if complete {
            eprintln!("dlclose failed: {error}");
        }
        return 1;
    }
    u8::from(!ok || !emitted)
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let program = args.next().unwrap_or_else(|| "frico-driver-smoke".into());
    let Some(opts) = options(args) else {
        eprintln!(
            "usage: {} [--no-watchdog | --vit] <shared_object_path>",
            program.to_string_lossy()
        );
        return ExitCode::from(2);
    };
    ExitCode::from(run(opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_flags_can_follow_the_path_and_vit_takes_priority() {
        let parse = |values: &[&str]| options(values.iter().map(OsString::from));
        let opts = parse(&["driver.so", "--no-watchdog", "--vit"]).unwrap();
        assert!(opts.vit);
        assert!(!opts.require_watchdog);
        assert_eq!(opts.target.as_c_str(), c"driver.so");
        for args in [&[][..], &["--bad"], &["driver.so", "other.so"]] {
            assert!(parse(args).is_none());
        }
    }
}
