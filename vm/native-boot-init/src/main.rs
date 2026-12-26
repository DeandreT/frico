// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! PID 1 for the external, QEMU-only native boot initramfs.

use std::ffi::{CStr, OsStr};
use std::fs;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "android-user")]
mod android;
mod payload;
mod probe;
mod report;
mod standalone_check;
#[cfg(feature = "stock-user")]
mod stock_user;
#[cfg(feature = "stock-wifi")]
mod stock_wifi;
#[cfg(feature = "usb-root")]
mod usb;
#[cfg(feature = "stock-user")]
use compose_boot_init::Check;
#[cfg(all(test, feature = "stock-user"))]
use compose_boot_init::{SERVICES_POLICY, digest, read_services_flag, services_digest};

type BootResult<T = ()> = Result<T, &'static str>;

use payload::RootDevice;

const SYSTEMD: &str = "/usr/lib/systemd/systemd";
const RAMFS_MAGIC: u64 = 0x8584_58f6; // Linux UAPI linux/magic.h
const RUN_TMPFS: &CStr = c"mode=0755,size=32m";
const OVERLAY_TMPFS: &CStr = c"mode=0755,size=128m";
const TMPFS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;

fn main() -> ExitCode {
    if !cfg!(target_arch = "aarch64") {
        return ExitCode::FAILURE;
    }
    // SAFETY: geteuid takes no arguments.
    let euid = unsafe { libc::geteuid() };
    if std::process::id() != 1 {
        if euid != 0 {
            return standalone_check::run();
        }
        let report_path = format!("/run/{}", payload::REPORT);
        let probe_path = format!("/run/{}", payload::PROBE);
        return match std::env::current_exe().ok().as_deref() {
            Some(path) if path == Path::new(&report_path) => report::run(),
            Some(path) if path == Path::new(&probe_path) => probe::run(),
            _ => ExitCode::FAILURE,
        };
    }
    if euid != 0 {
        return ExitCode::FAILURE;
    }
    if let Err(reason) = check_guest() {
        stop(reason, false);
    }
    let Err(reason) = boot();
    stop(reason, true)
}

fn emit(key: &str, value: &str) {
    let mut console = io::stdout().lock();
    let _ = writeln!(console, "{key}={value}");
    let _ = console.flush();
}

fn stop(reason: &str, guest_verified: bool) -> ! {
    emit("FRICO_NATIVE_BOOTSTRAP_ERROR", reason);
    if guest_verified {
        // SAFETY: the root/PID 1 and QEMU virt checks passed.
        unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) };
    }
    // Never exit PID 1 or attempt a handoff after a failed prerequisite.
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn check_guest() -> BootResult {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is NUL-terminated and statfs initializes info on success.
    if unsafe { libc::statfs(c"/".as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("not_initramfs");
    }
    // SAFETY: statfs succeeded.
    let root_fs = unsafe { info.assume_init() }.f_type;
    if root_fs as u64 != RAMFS_MAGIC && root_fs as u64 != libc::TMPFS_MAGIC as u64 {
        return Err("not_initramfs");
    }

    mount(c"sysfs", c"/sys", c"sysfs", 0, c"").map_err(|_| "mount_sys_failed")?;
    let compatible = payload::read_bounded("/sys/firmware/devicetree/base/compatible", 256)
        .map_err(|_| "not_qemu_virt")?;
    if !compatible
        .split(|byte| *byte == 0)
        .any(|id| id == b"linux,dummy-virt")
    {
        return Err("not_qemu_virt");
    }
    Ok(())
}

fn boot() -> BootResult<std::convert::Infallible> {
    emit("FRICO_NATIVE_BOOTSTRAP_START", "1");
    mount(c"proc", c"/proc", c"proc", 0, c"").map_err(|_| "mount_proc_failed")?;
    mount(c"devtmpfs", c"/dev", c"devtmpfs", 0, c"").map_err(|_| "mount_dev_failed")?;
    mount(c"tmpfs", c"/run", c"tmpfs", TMPFS_FLAGS, RUN_TMPFS).map_err(|_| "mount_run_failed")?;
    let options = payload::Options::read()?;
    #[cfg(feature = "stock-wifi")]
    if !options.stock_wifi {
        return Err("wifi_profile_required");
    }
    let device = options.root_device()?;
    #[cfg(feature = "android-user")]
    if !options.stock_user || cfg!(feature = "stock-wifi") || device == RootDevice::Gpt {
        return Err("android_profile_required");
    }
    let device_id = wait_for_root(device)?;
    mount_root(device, device_id, options.overlay)?;
    if options.vendor_default {
        verify_init(Path::new("/sysroot"))?;
        emit("FRICO_NATIVE_BOOTSTRAP_INIT", "/sbin/init");
    }
    if !real_dir("/sysroot/run") {
        return Err("invalid_native_run_mountpoint");
    }
    payload::stage(options)?;
    #[cfg(feature = "stock-user")]
    if options.stock_user {
        stock_user::stage()?;
    }

    mount(c"/run", c"/sysroot/run", c"", libc::MS_MOVE, c"").map_err(|_| "move_run_failed")?;
    emit("FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT", "1");
    // BusyBox supplies the established initramfs cleanup and root switch; exec keeps PID 1.
    // No option, payload, or disk data can supply the command line or the target.
    let mut switch = Command::new("/usr/bin/busybox");
    switch
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["switch_root", "/sysroot"]);
    if options.vendor_default {
        switch.arg("/sbin/init");
    } else {
        switch
            .arg(SYSTEMD)
            .arg(format!("systemd.unit={}", payload::TARGET));
    }
    let _error = switch
        .args([
            "systemd.log_target=console",
            "systemd.log_level=info",
            "systemd.show_status=true",
            "systemd.crash_reboot=no",
        ])
        .exec();
    Err("switch_root_exec_failed")
}

// mount_root has checked /usr and the complete systemd executable path.
fn verify_init(root: &Path) -> BootResult {
    if !fs::symlink_metadata(root.join("usr/bin")).is_ok_and(|meta| meta.is_dir())
        || !fs::read_link(root.join("sbin")).is_ok_and(|p| p == Path::new("usr/bin"))
        || !fs::read_link(root.join("usr/bin/init"))
            .is_ok_and(|p| p == Path::new("../lib/systemd/systemd"))
    {
        return Err("invalid_native_init");
    }
    Ok(())
}

fn mount(
    source: &CStr,
    to: &CStr,
    kind: &CStr,
    flags: libc::c_ulong,
    data: &CStr,
) -> io::Result<()> {
    // SAFETY: all strings are live and NUL-terminated for this syscall.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            to.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn wait_for_root(device: RootDevice) -> BootResult<u64> {
    let path = OsStr::from_bytes(device.source().to_bytes());
    let (invalid, inspect_failed, missing) = match device {
        #[cfg(feature = "usb-root")]
        RootDevice::Usb => return usb::wait(),
        RootDevice::Whole => ("invalid_nvme0n1", "inspect_nvme0n1_failed", "no_nvme0n1"),
        RootDevice::Gpt => (
            "invalid_nvme0n1p2",
            "inspect_nvme0n1p2_failed",
            "no_nvme0n1p2",
        ),
    };
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_block_device() => return Ok(meta.rdev()),
            Ok(_) => return Err(invalid),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(inspect_failed),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(missing);
        }
        thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn real_dir(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn verify_gpt_mount(device_id: u64) -> BootResult {
    if !fs::metadata("/sysroot").is_ok_and(|meta| meta.dev() == device_id) {
        return Err("invalid_gpt_root_device");
    }
    let mut info = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the path is NUL-terminated and statvfs initializes info on success.
    if unsafe { libc::statvfs(c"/sysroot".as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("inspect_gpt_root_mount_failed");
    }
    // SAFETY: statvfs succeeded.
    if unsafe { info.assume_init() }.f_flag & libc::ST_RDONLY == 0 {
        return Err("gpt_root_not_read_only");
    }
    Ok(())
}

fn mount_root(device: RootDevice, device_id: u64, overlay: bool) -> BootResult {
    let lower = if overlay {
        fs::create_dir("/run/frico-native-lower").map_err(|_| "create_lower_mountpoint_failed")?;
        c"/run/frico-native-lower"
    } else {
        c"/sysroot"
    };
    mount(device.source(), lower, c"ext4", libc::MS_RDONLY, c"noload")
        .map_err(|_| "mount_ro_ext4_failed")?;
    #[cfg(feature = "usb-root")]
    usb::mounted(device_id)?;
    if device == RootDevice::Gpt {
        verify_gpt_mount(device_id)?;
    }

    let lower = lower.to_str().map_err(|_| "invalid_lower_mountpoint")?;
    // The stock usr-merged tree has real /usr and /usr/lib/systemd directories.
    // Check ancestors before inspecting the executable, without following lower links.
    if ["/usr", "/usr/lib", "/usr/lib/systemd"]
        .iter()
        .any(|part| !real_dir(&format!("{lower}{part}")))
        || !fs::symlink_metadata(format!("{lower}{SYSTEMD}"))
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    {
        return Err("missing_native_systemd_on_disk");
    }
    if overlay {
        mount(
            c"tmpfs",
            c"/ephemeral-state",
            c"tmpfs",
            TMPFS_FLAGS,
            OVERLAY_TMPFS,
        )
        .map_err(|_| "mount_ephemeral_tmpfs_failed")?;
        fs::create_dir("/ephemeral-state/upper").map_err(|_| "create_overlay_upper_failed")?;
        fs::create_dir("/ephemeral-state/work").map_err(|_| "create_overlay_work_failed")?;
        match fs::read_dir("/ephemeral-state/upper")
            .map_err(|_| "inspect_overlay_upper_failed")?
            .next()
        {
            None => emit("FRICO_NATIVE_OVERLAY_UPPER_EMPTY", "1"),
            Some(Err(_)) => return Err("inspect_overlay_upper_failed"),
            Some(Ok(_)) => {
                emit("FRICO_NATIVE_OVERLAY_UPPER_EMPTY", "0");
                return Err("overlay_upper_not_empty");
            }
        }
        mount(
            c"overlay",
            c"/sysroot",
            c"overlay",
            0,
            c"lowerdir=/run/frico-native-lower,upperdir=/ephemeral-state/upper,workdir=/ephemeral-state/work",
        )
        .map_err(|_| "mount_overlay_failed")?;
        emit("FRICO_NATIVE_BOOTSTRAP_OVERLAY", "1");
    }
    Ok(())
}
