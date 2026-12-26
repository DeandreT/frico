// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Physical PID 1 reports startup independently of the supervised test fixture.

use std::io::Write;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use diag_init::early::{
    ROOT_COMPATIBLE, Terminal, boot_environment, console, mount_sys, read_sys, refuse_environment,
};
use diag_init::policy::{DT_MAX, Stop, is_phoenix};

use crate::gadget;

pub const PRODUCT: &str = "Frico Phoenix PID1";
pub const LOG_USB: bool = false;
pub const RECEIPT: &str =
    "FRICO_DIAG PID1 board=phoenix pid=1 udc=configured telemetry=unmeasured\n";
pub const UDC_ATTEMPTS: usize = 300;
static TERMINAL: Terminal = Terminal::new();
static OBSERVER_STOP: OnceLock<Stop> = OnceLock::new();
static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn stop(signal: libc::c_int) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

pub fn allowed_gadget_window() -> bool {
    SIGNAL.load(Ordering::Relaxed) == 0 && OBSERVER_STOP.get().is_none()
}

fn startup() -> Result<(), Stop> {
    let sys = mount_sys()?;
    let board = read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).map_err(|_| Stop::IncompatibleBoard)?;
    report_on_phoenix(&board, || gadget::report(&sys, &TERMINAL, &OBSERVER_STOP))
}

fn report_on_phoenix(board: &[u8], report: impl FnOnce() -> Result<(), Stop>) -> Result<(), Stop> {
    if !is_phoenix(board) {
        return Err(Stop::IncompatibleBoard);
    }
    report()
}

pub fn run(marker: &'static str) -> ! {
    if !boot_environment() {
        refuse_environment();
    }
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGPWR] {
        // SAFETY: the handler has the C signal ABI and only sets a lock-free atomic.
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            shutdown(0);
        }
    }
    // Keep console and gadget I/O off PID 1's shutdown path.
    let _ = std::thread::Builder::new().spawn(move || {
        if let Ok(mut output) = console() {
            let _ = writeln!(output, "FRICO_DIAG IMAGE={marker}");
            let _ = writeln!(output, "FRICO_DIAG STOP={}", TERMINAL.reason().code());
        }
    });
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new().spawn(move || {
        let _ = tx.send(startup());
    });
    let reason = if worker.is_err() {
        Stop::Gadget
    } else {
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Err(reason)) => break reason,
                Ok(Ok(())) | Err(mpsc::RecvTimeoutError::Disconnected) => break Stop::Gadget,
                Err(mpsc::RecvTimeoutError::Timeout) if allowed_gadget_window() => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    TERMINAL.wake_reporter();
                    // Allow best-effort unbind, without joining a stuck USB driver.
                    let _ = rx.recv_timeout(Duration::from_millis(250));
                    break OBSERVER_STOP.get().copied().unwrap_or(Stop::Gadget);
                }
            }
        }
    };
    let signal = SIGNAL.load(Ordering::Relaxed);
    TERMINAL.set(if signal == 0 { reason } else { Stop::Requested });
    std::thread::sleep(Duration::from_millis(25));
    shutdown(signal)
}

fn shutdown(signal: i32) -> ! {
    // SAFETY: only the guarded physical PID 1 calls reboot. Ctrl-Alt-Del
    // delivers SIGINT; faults, termination and power failure request poweroff.
    unsafe {
        if signal == libc::SIGINT {
            libc::reboot(libc::RB_AUTOBOOT);
        }
        libc::reboot(libc::RB_POWER_OFF);
        libc::reboot(libc::RB_HALT_SYSTEM);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phoenix_starts_without_sensor_or_worker_permission() {
        let board = b"pico,phoenix\0qcom,sm8250\0";
        assert_eq!(
            report_on_phoenix(board, || {
                assert!(allowed_gadget_window());
                assert_eq!(PRODUCT, "Frico Phoenix PID1");
                assert_eq!(
                    RECEIPT,
                    "FRICO_DIAG PID1 board=phoenix pid=1 udc=configured telemetry=unmeasured\n"
                );
                Err(Stop::NoUdc)
            }),
            Err(Stop::NoUdc)
        );
        assert_eq!(
            report_on_phoenix(b"linux,dummy-virt\0", || panic!("unexpected bind")),
            Err(Stop::IncompatibleBoard)
        );
    }
}
