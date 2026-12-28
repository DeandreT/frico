// SPDX-License-Identifier: MIT
//! Generated virt guest only. No physical reporter, USB input or boot image.

#[cfg(any(test, all(target_os = "linux", target_arch = "aarch64")))]
mod policy {
    use diag_init::policy::Stop;
    use std::time::Duration;

    pub const LIMIT: Duration = Duration::from_secs(2);

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Event {
        Waiting,
        Ordinary,
        PermittedReturn,
    }

    pub fn decision(elapsed: Option<Duration>, event: Event) -> Option<Stop> {
        match elapsed {
            None => Some(Stop::Clock),
            Some(t) if t >= LIMIT => Some(Stop::Deadline),
            Some(_) if event == Event::PermittedReturn => Some(Stop::Requested),
            Some(_) => None,
        }
    }

    // A successful restart does not return. Never fall back to a plain reboot.
    pub fn finish<T>(reason: Stop, bootloader: impl FnOnce(), off: impl FnOnce() -> T) -> T {
        if reason == Stop::Requested {
            bootloader();
        }
        off()
    }
}

#[cfg(test)]
mod tests {
    use super::policy::{Event, LIMIT, decision, finish};
    use diag_init::policy::Stop;
    use std::cell::RefCell;
    use std::time::Duration;

    #[test]
    fn activity_and_ordinary_reboot_cannot_extend_the_window() {
        for event in [Event::Waiting, Event::Ordinary] {
            for ms in 0..2000 {
                assert_eq!(decision(Some(Duration::from_millis(ms)), event), None);
            }
            assert_eq!(decision(Some(LIMIT), event), Some(Stop::Deadline));
        }
    }

    #[test]
    fn expiry_and_clock_failure_win_over_return() {
        let event = Event::PermittedReturn;
        assert_eq!(
            decision(Some(LIMIT - Duration::from_nanos(1)), event),
            Some(Stop::Requested)
        );
        for elapsed in [Some(LIMIT), Some(LIMIT * 2), None] {
            let stop = decision(elapsed, event).unwrap();
            assert_eq!(
                stop,
                if elapsed.is_some() {
                    Stop::Deadline
                } else {
                    Stop::Clock
                }
            );
            assert_eq!(
                finish(stop, || panic!("unexpected restart"), || "off"),
                "off"
            );
        }
    }

    #[test]
    fn returned_restart_falls_through_once() {
        let calls = RefCell::new(Vec::new());
        finish(
            Stop::Requested,
            || calls.borrow_mut().push("bootloader"),
            || calls.borrow_mut().push("off"),
        );
        assert_eq!(*calls.borrow(), ["bootloader", "off"]);
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn main() {
    std::process::exit(126);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn main() {
    use diag_init::early::{
        ROOT_COMPATIBLE, Terminal, boot_environment, boottime, mount_sys, read_sys,
        refuse_environment,
    };
    use diag_init::policy::{DT_MAX, Stop};
    use policy::{Event, decision, finish};
    use std::{sync::mpsc, thread, time::Duration};

    static TERMINAL: Terminal = Terminal::new();
    if !boot_environment() {
        refuse_environment();
    }
    let sys = mount_sys().unwrap();
    let dt = read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).unwrap();
    assert_eq!(dt, b"linux,dummy-virt\0");
    assert!(!std::fs::exists("/sys/class/block").unwrap());
    let case = std::fs::read_to_string("/frico-fixture-case").unwrap();
    let case = case.trim_end();
    let failed = case == "failed";
    let start = boottime().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = case.to_owned();
    thread::spawn(move || {
        let case = worker.as_str();
        println!("FRICO_UNATTENDED_V1 {case} start_us={}", start.as_micros());
        println!("WORK discovery");
        if case != "discovery" {
            println!("WORK reporting");
            match case {
                "return" | "failed" => tx.send(Event::PermittedReturn).unwrap(),
                "ordinary" => tx.send(Event::Ordinary).unwrap(),
                "unattended" => {
                    while !TERMINAL.stopping() {
                        println!(
                            "WORK report_us={}",
                            (boottime().unwrap() - start).as_micros()
                        );
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                "stalled" => (),
                _ => unreachable!(),
            }
        }
        // No progress, including after a wake. PID 1 must never join us.
        loop {
            thread::park();
        }
    });
    let mut ordinary_seen = false;
    loop {
        let event = rx.try_recv().unwrap_or(Event::Waiting);
        ordinary_seen |= event == Event::Ordinary;
        let elapsed = boottime().ok().and_then(|now| now.checked_sub(start));
        if let Some(reason) = decision(elapsed, event) {
            TERMINAL.set(reason);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ordinary_seen, case == "ordinary");
    assert_eq!(
        TERMINAL.reason(),
        if failed || case == "return" {
            Stop::Requested
        } else {
            Stop::Deadline
        }
    );
    let returned = std::cell::Cell::new(false);
    // Keep all console I/O off the terminal path. The host times the kernel
    // shutdown message against the initial CLOCK_BOOTTIME reading.
    finish(
        TERMINAL.reason(),
        || {
            if failed {
                // Inject a returned restart call, without a second restart attempt.
                returned.set(true);
            } else {
                // SAFETY: fixed Linux ABI and static NUL-terminated argument, virt PID 1 only.
                unsafe {
                    libc::syscall(
                        libc::SYS_reboot,
                        libc::LINUX_REBOOT_MAGIC1,
                        libc::LINUX_REBOOT_MAGIC2,
                        libc::LINUX_REBOOT_CMD_RESTART2,
                        c"bootloader".as_ptr(),
                    );
                }
            }
        },
        || {
            assert_eq!(returned.get(), failed);
            // SAFETY: only the diskless virt PID 1 reaches this call.
            unsafe { libc::reboot(libc::RB_POWER_OFF) };
            panic!("poweroff returned");
        },
    );
}
