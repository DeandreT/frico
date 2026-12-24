// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! PID 1 for the disposable ARM64 standalone-session proof, never installed.

use std::ffi::{c_char, c_int, c_ulong, c_void};
use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{self, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const HELPER: &str = "/usr/libexec/frico/pico4-monado-standalone";
const HEARTBEAT: &str = "/run/pico4-fan/state.json";
const STUB: &str = "Synthetic wrapper observed fixed argv and sanitized environment.";
const UID: u32 = 1000;
const MOUNT_FLAGS: c_ulong = 2 | 4 | 8; // NOSUID | NODEV | NOEXEC
const POWER_OFF: c_int = 0x4321fedc;

unsafe extern "C" {
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fs_type: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn reboot(command: c_int) -> c_int;
}

fn call(args: &[&str]) -> Output {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    fs::write(
        HEARTBEAT,
        format!("{{\"time\":{now},\"pid\":201,\"duty\":30,\"rpm\":5120,\"error\":null,\"boost\":false,\"sleep\":false}}\n"),
    )
    .unwrap();
    Command::new(HELPER)
        .env_clear()
        .env("HOME", "/absent-home")
        .env("PATH", "/usr/bin")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .gid(UID)
        .uid(UID)
        .stdin(Stdio::null())
        .args(args)
        .output()
        .unwrap()
}

fn assert_case(output: &Output, code: i32, stdout: &[&str], stderr: &[&str], no_wrapper: bool) {
    let out = std::str::from_utf8(&output.stdout).unwrap();
    let err = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout:\n{out}\nstderr:\n{err}"
    );
    for text in stdout {
        assert!(out.contains(text), "missing {text:?} in stdout:\n{out}");
    }
    for text in stderr {
        assert!(err.contains(text), "missing {text:?} in stderr:\n{err}");
    }
    if no_wrapper {
        assert!(
            !out.contains(STUB) && !err.contains(STUB),
            "unexpected wrapper exec"
        );
    }
}

fn ready() {
    let args = ["--check", "--format", "json"];
    let output = call(&args);
    assert_case(
        &output,
        0,
        &[
            "\"ready\": true",
            "euid=1000",
            "\"proves_runtime_rendering_or_tracking\": false",
            "\"proves_physical_thermal_or_battery_safety\": false",
            "Caller read/write access verified for DPU primary card0 (226:0) and render renderD128 (226:128)",
        ],
        &[],
        true,
    );
    let out = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(out.matches("\"ok\": true").count(), 13, "{out}");
}

fn blocked(reason: &str) {
    for flag in ["--check", "--dry-run"] {
        assert_case(
            &call(&[flag, "--format", "json", "--", "--fixture", "forwarded"]),
            2,
            &["\"ready\": false", reason],
            &[],
            true,
        );
    }
    assert_case(
        &call(&["--", "--fixture", "forwarded"]),
        2,
        &[],
        &[reason],
        true,
    );
    println!("FRICO_GUEST_REFUSED {reason}");
}

fn replace_text(path: &str, bytes: &[u8], reason: &str) {
    let original = fs::read(path).unwrap();
    fs::write(path, bytes).unwrap();
    blocked(reason);
    fs::write(path, original).unwrap();
}

fn verify() {
    // Only the guest mounts its private procfs. All DRM nodes came from the
    // initramfs headers; this process never data-opens them.
    let mounted = unsafe {
        mount(
            c"proc".as_ptr(),
            c"/kernel-proc".as_ptr(),
            c"proc".as_ptr(),
            MOUNT_FLAGS,
            std::ptr::null(),
        )
    };
    assert_eq!(
        mounted,
        0,
        "mount proc: {}",
        std::io::Error::last_os_error()
    );
    for path in [
        "/run/user/1000",
        "/dev/dri/card0",
        "/dev/dri/renderD128",
        "/dev/spidev0.0",
        "/dev/ttyHS1",
        "/dev/video0",
        "/dev/video1",
        "/dev/video2",
        "/dev/video3",
        "/dev/media0",
        "/fixture-wrong-render",
    ] {
        chown(path, Some(UID), Some(UID)).unwrap();
    }
    ready();
    assert_case(
        &call(&[
            "--dry-run",
            "--format",
            "json",
            "--",
            "--fixture",
            "forwarded",
        ]),
        0,
        &[
            "\"ready\": true",
            "\"forwarded_args\"",
            "\"--fixture\"",
            "\"forwarded\"",
        ],
        &[],
        true,
    );
    assert_case(
        &call(&["--", "--fixture", "forwarded"]),
        73,
        &[STUB],
        &[],
        false,
    );

    replace_text(
        "/sys/class/power_supply/battery/temp",
        b"-502\n",
        "below the plausible minimum",
    );
    replace_text(
        "/proc/device-tree/compatible",
        b"linux,dummy-virt\0",
        "missing required DT compatible",
    );
    replace_text(
        "/sys/class/drm/card0-DSI-1/modes",
        b"1024x768\n",
        "card0-DSI-1 does not advertise 4320x2160",
    );

    let primary = "/dev/dri/card0";
    fs::rename(primary, "/fixture-original-card").unwrap();
    fs::write(primary, b"").unwrap();
    fs::set_permissions(primary, fs::Permissions::from_mode(0o666)).unwrap();
    blocked("/dev/dri/card0 is not a character device");
    fs::rename("/fixture-original-card", primary).unwrap();

    let render = "/dev/dri/renderD128";
    fs::rename(render, "/fixture-original-render").unwrap();
    fs::rename("/fixture-wrong-render", render).unwrap();
    blocked("/dev/dri/renderD128: device number does not match");
    fs::rename("/fixture-original-render", render).unwrap();

    assert_case(
        &call(&["--sandbox-root", "/"]),
        2,
        &[],
        &["unrecognized arguments: --sandbox-root"],
        true,
    );
    ready();
}

fn main() {
    assert!(process::id() == 1 && Path::new("/frico-standalone-guest").is_file());
    verify();
    println!("FRICO_STANDALONE_GUEST_PASS");
    let result = unsafe { reboot(POWER_OFF) };
    panic!("guest poweroff returned {result}");
}
