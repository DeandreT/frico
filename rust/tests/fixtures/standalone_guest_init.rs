// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! PID 1 for the disposable ARM64 standalone-session proof, never installed.
#![feature(peer_credentials_unix_socket, unix_socket_ancillary_data)]

mod readiness;

use std::ffi::{c_char, c_int, c_ulong, c_void};
use std::fs;
use std::os::unix::fs::{PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{self, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

fn heartbeat() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    fs::write(
        "/run/pico4-fan/state.tmp",
        format!("{{\"time\":{now},\"pid\":201,\"duty\":30,\"rpm\":5120,\"error\":null,\"boost\":false,\"sleep\":false}}\n"),
    )
    .unwrap();
    fs::rename("/run/pico4-fan/state.tmp", HEARTBEAT).unwrap();
}

fn launcher(args: &[&str]) -> Command {
    heartbeat();
    let mut command = Command::new(HELPER);
    command
        .env_clear()
        .env("HOME", "/absent-home")
        .env("PATH", "/usr/bin")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .gid(UID)
        .uid(UID)
        .stdin(Stdio::null())
        .args(args);
    command
}

fn call(args: &[&str]) -> Output {
    launcher(args).output().unwrap()
}

fn mount_groups() -> &'static Path {
    fs::create_dir("/groups").unwrap();
    let result = unsafe {
        mount(
            c"none".as_ptr(),
            c"/groups".as_ptr(),
            c"cgroup2".as_ptr(),
            MOUNT_FLAGS,
            std::ptr::null(),
        )
    };
    assert_eq!(
        result,
        0,
        "mount cgroup2: {}",
        std::io::Error::last_os_error()
    );
    let group = Path::new("/groups/frico-pico4-monado.service");
    fs::create_dir(group).unwrap();
    group
}

fn guarded_launch() {
    // PID 1 briefly joins the group so the launcher inherits it before exec.
    let group = mount_groups();
    fs::write(group.join("cgroup.procs"), "0").unwrap();
    let mut helper = launcher(&["--", "--fixture", "guarded"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fs::write("/groups/cgroup.procs", "0").unwrap();

    let started = Instant::now();
    let marker = Path::new("/run/user/1000/stub.pid");
    while !marker.exists() {
        assert!(
            helper.try_wait().unwrap().is_none(),
            "launcher exited early"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "stub not ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid: u32 = fs::read_to_string(marker).unwrap().parse().unwrap();
    let child = Path::new("/kernel-proc").join(pid.to_string());
    let status = fs::read_to_string(child.join("status")).unwrap();
    assert!(status.contains("State:\tS") || status.contains("State:\tR"));
    assert!(status.contains(&format!("PPid:\t{}\n", helper.id())));
    assert!(status.contains("Uid:\t1000\t1000\t1000\t1000\n"));
    for id in [helper.id(), pid] {
        assert_eq!(
            fs::read_to_string(format!("/kernel-proc/{id}/cgroup")).unwrap(),
            "0::/frico-pico4-monado.service\n"
        );
    }
    println!(
        "FRICO_GUEST_GUARD_RUNNING launcher={} child={pid}",
        helper.id()
    );
    let fault = Instant::now();
    fs::write("/sys/class/power_supply/battery/temp", "600\n").unwrap();
    while helper.try_wait().unwrap().is_none() {
        assert!(fault.elapsed() < Duration::from_secs(18), "guard timeout");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_case(
        &helper.wait_with_output().unwrap(),
        2,
        &[],
        &["Standalone session stopped: battery empty or above 59 C"],
        false,
    );
    assert!(!child.try_exists().unwrap());
    assert!(
        fs::read_to_string(group.join("cgroup.procs"))
            .unwrap()
            .is_empty()
    );
    println!(
        "FRICO_GUEST_GUARD_STOPPED exit=2 child=gone elapsed={:?}",
        fault.elapsed()
    );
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
            "5c00000.remoteproc (remoteproc0) reports state='running' and recovery='enabled', and FastRPC SDSP channel matches /dev/fastrpc-sdsp (10:122)",
            "spidev0.0 (153:0), ttyHS1 (240:1), 4 CAMSS video nodes, media0 (241:0), and 4 bound OV7251 tracking sensors verified",
            "bound GD32 UART1 /dev/ttyHS1 (240:1) without opening serial node",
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
        "/dev/video32",
        "/dev/video33",
        "/dev/video34",
        "/dev/video35",
        "/dev/media0",
        "/fixture-wrong-render",
        "/fixture-wrong-spi",
        "/fixture-tty-fifo",
    ] {
        chown(path, Some(UID), Some(UID)).unwrap();
    }
    if Path::new("/readiness-proof").exists() {
        readiness::verify();
        return;
    }
    // Deliberately keep /dev/fastrpc-sdsp root-only (0600) to prove ordinary users need no RW access.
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
    replace_text(
        "/sys/class/remoteproc/remoteproc0/recovery",
        b"disabled\n",
        "SLPI remoteproc recovery is 'disabled'",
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

    // Real kernel FIFO at /dev/ttyHS1 must be refused immediately without data-opening it.
    let tty = "/dev/ttyHS1";
    fs::rename(tty, "/fixture-original-tty").unwrap();
    fs::rename("/fixture-tty-fifo", tty).unwrap();
    blocked("/dev/ttyHS1 is not a character device");
    fs::rename("/fixture-original-tty", tty).unwrap();

    // Wrong spidev minor must be refused.
    let spi = "/dev/spidev0.0";
    fs::rename(spi, "/fixture-original-spi").unwrap();
    fs::rename("/fixture-wrong-spi", spi).unwrap();
    blocked("/dev/spidev0.0: device number does not match");
    fs::rename("/fixture-original-spi", spi).unwrap();

    // Wrong FastRPC SDSP minor must be refused.
    let fastrpc = "/dev/fastrpc-sdsp";
    fs::rename(fastrpc, "/fixture-original-fastrpc").unwrap();
    fs::rename("/fixture-wrong-fastrpc", fastrpc).unwrap();
    blocked("/dev/fastrpc-sdsp: device number does not match");
    fs::rename("/fixture-original-fastrpc", fastrpc).unwrap();

    // Removing one CAMSS video node must fail even though 4 Venus video32..35 nodes exist.
    let camss_v3 = "/dev/video3";
    fs::rename(camss_v3, "/fixture-original-video3").unwrap();
    blocked("need >=4 readable/writable CAMSS /dev/video* tracking camera nodes (found 3)");
    fs::rename("/fixture-original-video3", camss_v3).unwrap();

    // Unbinding one OV7251 sensor must fail basalt_6dof_hardware.
    let cam3_drv = "/sys/devices/platform/camera-3/driver";
    let cam3_target = fs::read_link(cam3_drv).unwrap();
    fs::remove_file(cam3_drv).unwrap();
    blocked("camera-3 binding");
    symlink(&cam3_target, cam3_drv).unwrap();

    assert_case(
        &call(&["--sandbox-root", "/"]),
        2,
        &[],
        &["unrecognized arguments: --sandbox-root"],
        true,
    );
    ready();
    guarded_launch();
}

fn main() {
    if std::env::args_os().next().as_deref()
        == Some(std::ffi::OsStr::new("/usr/bin/monado-service"))
    {
        readiness::service();
        return;
    }
    assert!(process::id() == 1 && Path::new("/frico-standalone-guest").is_file());
    verify();
    println!("FRICO_STANDALONE_GUEST_PASS");
    let result = unsafe { reboot(POWER_OFF) };
    panic!("guest poweroff returned {result}");
}
