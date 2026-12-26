// SPDX-License-Identifier: MIT
//! Native worker inside the diskless /xr chroot.
use super::*;
use crate::{
    checksum::verify_manifest,
    isolation::{check_udmabuf_rw, verify_process_identity, verify_unprivileged_self},
    process::{BoundedLog, enable_subreaper, reap_adopted},
    wire::{atomic_write, is_valid_display, read_u64_file},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) fn identities(service: u32, app: u32) -> io::Result<()> {
    for (pid, path) in [(service, SERVICE), (app, FEX)] {
        if !verify_process_identity(pid, 12345, 992, Path::new(path)) {
            return Err(io::Error::other("wrong native process identity"));
        }
        maps(pid, &["/usr/lib/libLLVM.so.21.1", VK, ICD])?;
    }
    Ok(())
}

#[cfg(feature = "wine-visible")]
#[path = "../../guest-wine-openxr/visible.rs"]
mod windows;
#[cfg(feature = "wine-visible")]
use windows::exercise;

fn ready_service(service: &mut Child) -> io::Result<()> {
    until(after(40), || {
        if service.try_wait()?.is_some() {
            return Err(io::Error::other("service exited"));
        }
        Ok(Path::new(SOCKET).try_exists()?
            && maps(service.id(), &[])?
                .lines()
                .any(|l| l.split_whitespace().nth(5) == Some(ICD)))
    })?;
    healthy(service)?;
    Ok(())
}

#[cfg(not(feature = "wine-visible"))]
fn exercise(service: &mut Child, display: &str, xcb: &AtomicBool) -> io::Result<()> {
    ready_service(service)?;
    let mut control = client("withheld")?;
    finish(&mut control, "withheld", after(35), 1)?;
    healthy(service)?;
    println!("SX ENOEXEC healthy {} {}", service.id(), control.id());
    std::os::unix::fs::symlink("/usr/share/frico-bridge", BRIDGE)?;
    let mut app = client("render")?;
    let deadline = after(145);
    for step in 0..4 {
        observe(step, &mut app, service, deadline)?;
    }
    until(after(30), || {
        if app.try_wait()?.is_some() || service.try_wait()?.is_some() {
            return Err(io::Error::other("exited before window inspection"));
        }
        let n = read_u64_file(Path::new("/run/xr/count")).unwrap_or(0);
        if n < 8
            || !xcb.load(Ordering::Acquire)
            || !crate::x11::ready(display, None).unwrap_or(false)
        {
            return Ok(false);
        }
        identities(service.id(), app.id())?;
        maps(service.id(), &["/usr/lib/libxcb.so.1.1.0"])?;
        println!("FRICO_VISIBLE_XCB verified");
        atomic_write(
            Path::new("/run/xr/inspect-ready"),
            format!("{n}\n").as_bytes(),
        )?;
        Ok(true)
    })?;
    until(deadline, || {
        if service.try_wait()?.is_some() {
            return Err(io::Error::other("service exited during capture"));
        }
        let exited = app.try_wait()?.is_some();
        if Path::new("/run/xr/captured").try_exists()? {
            return Ok(true);
        }
        if exited {
            return Err(io::Error::other("client exited before acknowledgement"));
        }
        Ok(false)
    })?;
    finish(&mut app, "render", deadline, 0)?;
    healthy(service)?;
    Ok(())
}

pub fn run(display: &str) -> io::Result<()> {
    if !is_valid_display(display)
        || !verify_unprivileged_self(12345, 992)
        || !check_udmabuf_rw()
        || Path::new("/dev/dri").try_exists()?
        || Path::new("/dev/kvm").try_exists()?
    {
        return Err(io::Error::other("display worker isolation"));
    }
    enable_subreaper()?;
    // SAFETY: sysconf takes a defined constant and no pointers.
    assert_eq!(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }, 4096);
    let dir = fs::symlink_metadata(RUN)?;
    assert!(dir.is_dir() && dir.uid() == 12345 && dir.mode() & 0o777 == 0o700);
    verify_manifest(Path::new("/opt/xr-sha256"))?;
    #[cfg(not(feature = "wine-visible"))]
    assert_eq!(
        command("/probe").spawn().unwrap_err().raw_os_error(),
        Some(libc::ENOEXEC)
    );
    assert!(!Path::new(SOCKET).try_exists()? && !Path::new(BRIDGE).try_exists()?);
    #[cfg(feature = "wine-visible")]
    windows::absent()?;
    let (mut log, writer) = BoundedLog::open(2 << 20)?;
    let mut cmd = command(SERVICE);
    #[cfg(feature = "wine-visible")]
    // Give the TCG guest a software-rendering budget instead of desktop timing.
    cmd.env("XRT_COMPOSITOR_DEFAULT_FRAMERATE", "3")
        .env("U_PACING_APP_MIN_TIME_MS", "200");
    #[cfg(not(feature = "wine-visible"))]
    cmd.env("P_OVERRIDE_ACTIVE_CONFIG", "simulated");
    let mut service = cmd
        .env("DISPLAY", display)
        .env("XRT_COMPOSITOR_FORCE_XCB", "1")
        .env("XRT_COMPOSITOR_COMPUTE", "0")
        .env("XRT_COMPOSITOR_NULL", "0")
        .env("XRT_COMPOSITOR_XCB_FULLSCREEN", "1")
        .env("XRT_COMPOSITOR_LOG", "debug")
        .env("XRT_NO_STDIN", "1")
        .env("SIMULATED_ENABLE", "1")
        .env("SIMULATED_LEFT", "simple")
        .env("SIMULATED_RIGHT", "simple")
        .env("DISABLE_GAMESCOPE_WSI", "1")
        .env("LP_NUM_THREADS", "2")
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn()?;
    let xcb = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&xcb);
    let done = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&done);
    let drain = thread::spawn(move || -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            log.drain()?;
            seen.store(log.saw_xcb_init(), Ordering::Release);
            thread::sleep(Duration::from_millis(25));
        }
        log.drain()?;
        #[cfg(feature = "wine-visible")]
        {
            let [missed, dropped, inactive] = log.xr_warnings;
            println!("Monado frame diagnostics {missed} {dropped} {inactive}");
        }
        Ok(())
    });
    let result = exercise(&mut service, display, &xcb);
    if service.try_wait()?.is_none() {
        // SAFETY: service is the not-yet-reaped child.
        unsafe {
            libc::kill(service.id() as i32, libc::SIGTERM);
        }
    }
    until(after(10), || Ok(service.try_wait()?.is_some()))?;
    let status = service.wait()?;
    done.store(true, Ordering::Release);
    drain
        .join()
        .map_err(|_| io::Error::other("log drainer"))??;
    let forced = reap_adopted(Duration::from_secs(8))?;
    result?;
    if forced || !status.success() {
        return Err(io::Error::other("service teardown"));
    }
    println!("SX reaped");
    Ok(())
}
