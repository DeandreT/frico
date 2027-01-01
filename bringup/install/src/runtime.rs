// SPDX-License-Identifier: MIT
//! Shared temporary PID 1 lifecycle. Each binary supplies just one operation.
#[path = "../../full/src/battery.rs"]
mod battery;
#[cfg(feature = "wire-fixture")]
#[path = "battery_fixture.rs"]
pub(crate) mod battery_fixture;
#[cfg(feature = "wire-fixture")]
#[path = "fan_fixture.rs"]
mod fan_fixture;

use phoenix_ram_cooling::{Worker, consume_reports, open_phoenix_uart};
use std::ffi::CString;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{fs, io};

pub(crate) static EMERGENCY: AtomicBool = AtomicBool::new(false);

pub(crate) fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

pub(crate) fn exclude(paths: &[&str]) -> io::Result<()> {
    for path in paths {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(io::Error::other("mixed installer inputs")),
        }
    }
    Ok(())
}

pub(crate) fn mount(
    src: &str,
    dst: &str,
    kind: &str,
    flags: libc::c_ulong,
    opts: &str,
) -> io::Result<()> {
    let [s, d, k, o] = [src, dst, kind, opts].map(|v| CString::new(v).unwrap());
    // SAFETY: all four strings live across the mount call.
    if unsafe { libc::mount(s.as_ptr(), d.as_ptr(), k.as_ptr(), flags, o.as_ptr().cast()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cooling() -> io::Result<Worker> {
    #[cfg(feature = "wire-fixture")]
    let observe = fan_fixture::observe;
    #[cfg(not(feature = "wire-fixture"))]
    let observe = |_, _| {};
    #[cfg(not(feature = "guest-fixture"))]
    let (sys, node) = (Path::new("/sys"), Path::new("/dev/ttyHS1"));
    #[cfg(feature = "guest-fixture")]
    let (sys, node) = (Path::new("/fan"), Path::new("/dev/pts/0"));
    Worker::discover(
        move || open_phoenix_uart(sys, node),
        &sys.join("class/thermal"),
        consume_reports(|_| power_off(Err(io::ErrorKind::Other.into())), observe),
    )
}

pub(crate) fn start(run: impl FnOnce() -> io::Result<()>) -> ! {
    assert_eq!(std::process::id(), 1, "installer PID 1 only");
    let result = (|| {
        for (kind, path) in [("devtmpfs", "/dev"), ("sysfs", "/sys"), ("proc", "/proc")] {
            mount(kind, path, kind, 0, "")?;
        }
        let dt = fs::read("/sys/firmware/devicetree/base/compatible")?;
        #[cfg(not(feature = "guest-fixture"))]
        let supply = {
            require(
                dt.starts_with(b"pico,phoenix\0qcom,sm8250\0"),
                "expected Phoenix",
            )?;
            Path::new("/sys/class/power_supply/battery")
        };
        #[cfg(feature = "guest-fixture")]
        let supply = {
            require(dt.starts_with(b"linux,dummy-virt\0"), "not QEMU virt")?;
            Path::new("/battery")
        };
        let monitor = battery::Monitor::try_start(supply)?;
        #[cfg(feature = "wire-fixture")]
        fan_fixture::prepare()?;
        // Recovery must still work without the fan UART or a cooling thread.
        let fan = cooling().ok();
        let result = run();
        let _joined = fan.map(Worker::stop);
        #[cfg(feature = "wire-fixture")]
        if matches!(_joined, Some(Ok(()))) {
            fan_fixture::retired();
        }
        battery::finish(Some(monitor));
        #[cfg(feature = "guest-fixture")]
        eprintln!("installer services retired");
        result
    })();
    if let Err(error) = result {
        eprintln!("phoenix-install: stopped: {error}");
    }
    power_off(Ok(()))
}

fn power_off(result: io::Result<()>) -> ! {
    if result.is_err() {
        EMERGENCY.store(true, Ordering::Release);
        #[cfg(feature = "wire-fixture")]
        if EMERGENCY.load(Ordering::Acquire) {
            battery_fixture::emergency();
        }
    }
    // SAFETY: installer PID 1 or either emergency worker. Never wait for
    // the transfer, a storage flush, or the peer before emergency poweroff.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}
