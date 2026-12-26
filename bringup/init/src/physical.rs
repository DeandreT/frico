// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Physical PID 1 reports startup independently of the supervised test fixture.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use diag_init::early::{
    ROOT_COMPATIBLE, Terminal, boot_environment, console, mount_sys, read_sys, refuse_environment,
};
use diag_init::policy::{DT_MAX, Stop, is_phoenix};

use crate::{BOOTLOADER_TRIAL, gadget};

pub const PRODUCT: &str = if BOOTLOADER_TRIAL {
    "Frico Phoenix bootloader trial"
} else {
    "Frico Phoenix PID1"
};
pub const LOG_USB: bool = false;
pub const RECEIPT: &str = if BOOTLOADER_TRIAL {
    "FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader\n"
} else {
    "FRICO_DIAG PID1 board=phoenix pid=1 udc=configured telemetry=unmeasured\n"
};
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

const REBOOT: &[u8] = if BOOTLOADER_TRIAL {
    b"FRICO_PID1_REBOOT_BOOTLOADER"
} else {
    b"FRICO_PID1_REBOOT_NORMAL"
};
// Internal event only. Never treat a signal or a normal reboot request as
// authorization for a bootloader restart.
pub(crate) const BOOTLOADER_REQUEST: i32 = -1;

pub(crate) struct AcmInput {
    armed: bool,
    matched: usize,
}

impl AcmInput {
    pub const READ: bool = true;

    pub fn new() -> Self {
        Self {
            armed: false,
            matched: 0,
        }
    }

    pub fn beacon_sent(&mut self) {
        self.armed = true;
    }

    pub fn before_report(&mut self, acm: &mut File, link: &str) -> Result<(), Stop> {
        self.receive(acm, link, stop)
    }

    fn receive(
        &mut self,
        acm: &mut File,
        link: &str,
        request: extern "C" fn(i32),
    ) -> Result<(), Stop> {
        if link != "configured" {
            *self = Self::new();
            return Ok(());
        }
        if !self.armed {
            // Drop queued input before the first beacon of this configuration.
            // SAFETY: acm is the open gadget tty; discard input only.
            if unsafe { libc::tcflush(acm.as_raw_fd(), libc::TCIFLUSH) } != 0 {
                return Err(Stop::Gadget);
            }
            return Ok(());
        }
        // One bounded, nonblocking read per tick, even for a noisy peer.
        let mut buf = [0; 256];
        match acm.read(&mut buf) {
            Ok(0) => *self = Self::new(),
            Ok(n) => {
                if self.accept(&buf[..n]) {
                    *self = Self::new();
                    request(if BOOTLOADER_TRIAL {
                        BOOTLOADER_REQUEST
                    } else {
                        libc::SIGINT
                    });
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::EIO | libc::ENXIO)) => {
                *self = Self::new()
            }
            Err(_) => return Err(Stop::Gadget),
        }
        Ok(())
    }

    fn accept(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if byte == b'\n' {
                let exact = self.matched == REBOOT.len();
                self.matched = 0;
                if exact {
                    return true;
                }
            } else if REBOOT.get(self.matched) == Some(&byte) {
                self.matched += 1;
            } else {
                // Reject the entire malformed line, including any valid suffix.
                self.matched = REBOOT.len() + 1;
            }
        }
        false
    }
}

fn startup() -> Result<(), Stop> {
    let sys = mount_sys()?;
    let board = read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).map_err(|_| Stop::IncompatibleBoard)?;
    report_on_phoenix(&board, || {
        if BOOTLOADER_TRIAL {
            let modes = read_sys(&sys, "class/reboot-mode/qcom-pon/reboot_modes", 256)
                .map_err(|_| Stop::IncompatibleBoard)?;
            if !has_bootloader(&modes) {
                return Err(Stop::IncompatibleBoard);
            }
        }
        gadget::report(&sys, &TERMINAL, &OBSERVER_STOP)
    })
}

fn has_bootloader(modes: &[u8]) -> bool {
    // The pinned reboot_modes_show includes the trailing NUL in its size.
    modes
        .strip_suffix(b"\0")
        .unwrap_or(modes)
        .split(u8::is_ascii_whitespace)
        .any(|mode| mode == b"bootloader")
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
    let signal = requested_signal();
    TERMINAL.set(if signal == 0 { reason } else { Stop::Requested });
    std::thread::sleep(Duration::from_millis(25));
    shutdown(signal)
}

pub(crate) fn requested_signal() -> i32 {
    SIGNAL.load(Ordering::Relaxed)
}

pub(crate) fn shutdown(signal: i32) -> ! {
    // SAFETY: guarded PID 1 only. The trial uses the Linux reboot ABI with a
    // fixed, NUL-terminated platform reason. Never retry as a plain reboot.
    unsafe {
        if BOOTLOADER_TRIAL && signal == BOOTLOADER_REQUEST {
            libc::syscall(
                libc::SYS_reboot,
                libc::LINUX_REBOOT_MAGIC1,
                libc::LINUX_REBOOT_MAGIC2,
                libc::LINUX_REBOOT_CMD_RESTART2,
                c"bootloader".as_ptr(),
            );
        } else if !BOOTLOADER_TRIAL && signal == libc::SIGINT {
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
    fn require_exact_registered_bootloader_mode() {
        assert!(has_bootloader(b"recovery bootloader\n\0"));
        assert!(has_bootloader(b"bootloader recovery\n"));
        assert!(!has_bootloader(b"recovery bootloader-extra\n"));
        assert!(!has_bootloader(b""));
    }

    #[test]
    fn reboot_requires_one_exact_line() {
        let mut input = AcmInput::new();
        for bad in [
            b"\x03\n".as_slice(),
            b"FRICO_PID1_REBOOT_NORMAL\r\n",
            b" FRICO_PID1_REBOOT_NORMAL\n",
            b"FRICO_PID1_REBOOT_NORMAL\0\n",
            RECEIPT.as_bytes(),
        ] {
            assert!(!input.accept(bad));
        }
        assert!(!input.accept(&[b'x'; 4096]));
        assert!(!input.accept(b"FRICO_PID1_REBOOT_NORMAL\n"));
        assert!(!input.accept(REBOOT));
        assert!(input.accept(b"\n"));
    }

    #[test]
    fn raw_pty_requires_a_beacon_and_resets_on_disconnect() {
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty fills both descriptors on success; transfer ownership once.
        let (mut host, mut tty) = unsafe {
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null()
                ),
                0
            );
            assert_eq!(libc::fcntl(slave, libc::F_SETFL, libc::O_NONBLOCK), 0);
            (File::from_raw_fd(master), File::from_raw_fd(slave))
        };
        gadget::raw_acm(&tty).unwrap();
        let mut input = AcmInput::new();
        let mut last = None;
        static REQUEST: AtomicI32 = AtomicI32::new(0);
        extern "C" fn record(signal: i32) {
            REQUEST.store(signal, Ordering::Relaxed);
        }
        let mut tick = |link, expected| {
            input.receive(&mut tty, link, record).unwrap();
            assert_eq!(
                REQUEST.swap(0, Ordering::Relaxed),
                if expected { libc::SIGINT } else { 0 }
            );
            if gadget::report_link(&mut tty, None, &mut last, link, "registered_down").unwrap() {
                input.beacon_sent();
            }
        };
        let send = |host: &mut File, bytes: &[u8]| {
            host.write_all(bytes).unwrap();
            let mut event = libc::pollfd {
                fd: slave,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: event points to one live pollfd for the open slave.
            assert_eq!(unsafe { libc::poll(&mut event, 1, 1000) }, 1);
        };
        send(&mut host, b"FRICO_PID1_REBOOT_NORMAL\n");
        tick("configured", false);
        tick("configured", false);
        let mut lines = [0; 512];
        let n = host.read(&mut lines).unwrap();
        assert!(lines[..n].starts_with(b"FRICO_DIAG USB "));
        send(&mut host, b"FRICO_PID1_");
        tick("configured", false);
        tick("not_attached", false);
        tick("configured", false);
        send(&mut host, b"REBOOT_NORMAL\nFRICO_PID1_REBOOT_NORMAL\r\n");
        tick("configured", false);
        send(&mut host, b"FRICO_PID1_");
        tick("configured", false);
        tick("configured", false);
        send(&mut host, b"REBOOT_NORMAL\nFRICO_PID1_REBOOT_NORMAL\n");
        tick("configured", true);
    }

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
