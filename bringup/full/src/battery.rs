// SPDX-License-Identifier: MIT
//! Emergency subset of pico4-battery-guard for the temporary USB root.
//! The kernel owns charging. A missing channel never substitutes for a reading.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const POLL: Duration = Duration::from_secs(5);

fn emergency(temp: Option<&str>, capacity: Option<&str>) -> Option<&'static str> {
    // Match #416 even on a weak supply reporting Charging. The isolated
    // initramfs crate does not link the device-tools runtime.
    if temp.is_some_and(|s| s.trim().parse::<i64>().is_ok_and(|t| t > 590)) {
        Some("battery above 59 C")
    } else if capacity.is_some_and(|s| s.trim().parse::<u8>() == Ok(0)) {
        Some("empty battery")
    } else {
        None
    }
}

fn check(supply: &Path) {
    let temp = fs::read_to_string(supply.join("temp")).ok();
    let capacity = fs::read_to_string(supply.join("capacity")).ok();
    if let Some(reason) = emergency(temp.as_deref(), capacity.as_deref()) {
        // Never turn battery danger into a recoverable stream error.
        super::power_off(Err(io::Error::other(reason)));
    }
}

pub(crate) struct Monitor {
    supply: &'static Path,
    worker: Option<(Sender<()>, JoinHandle<()>)>,
}

impl Monitor {
    #[allow(dead_code)] // The dedicated backup init requires checked startup.
    pub(crate) fn start(supply: &'static Path) -> Self {
        Self::try_start(supply).unwrap_or_else(|error| {
            eprintln!("phoenix-root: battery polling unavailable: {error}");
            Self {
                supply,
                worker: None,
            }
        })
    }

    pub(crate) fn try_start(supply: &'static Path) -> io::Result<Self> {
        Self::with_spawn(supply, |task| thread::Builder::new().spawn(task))
    }

    fn with_spawn(
        supply: &'static Path,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<JoinHandle<()>>,
    ) -> io::Result<Self> {
        check(supply);
        let (stop, receiver) = mpsc::channel();
        let handle = spawn(Box::new(move || {
            while receiver.recv_timeout(POLL) == Err(RecvTimeoutError::Timeout) {
                check(supply);
            }
        }))?;
        Ok(Self {
            supply,
            worker: Some((stop, handle)),
        })
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some((stop, handle)) = self.worker.take() {
            drop(stop);
            if handle.join().is_err() {
                eprintln!("phoenix-root: battery polling stopped unexpectedly");
            }
        }
    }
}

pub(crate) fn finish(monitor: Option<Monitor>) {
    if let Some(monitor) = monitor {
        let supply = monitor.supply;
        drop(monitor);
        // Check after joining, before bootloader recovery or systemd exec.
        // This also covers sysfs moving to the new root between polls.
        check(supply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_worker_refusal_and_join() {
        let absent = Path::new("/dev/null/no-supply");
        let result = Monitor::with_spawn(absent, |_| Err(io::ErrorKind::WouldBlock.into()));
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::WouldBlock);
        let monitor = Monitor::try_start(absent).unwrap();
        assert!(monitor.worker.is_some());
        finish(Some(monitor));
    }

    #[test]
    fn independent_readings() {
        for invalid in [
            None,
            Some(""),
            Some("unknown"),
            Some("-1"),
            Some("99999999999999999999"),
        ] {
            assert_eq!(emergency(invalid, invalid), None);
            assert_eq!(
                emergency(Some("591\n"), invalid),
                Some("battery above 59 C")
            );
            assert_eq!(emergency(invalid, Some("0\n")), Some("empty battery"));
        }
        assert_eq!(emergency(Some("590"), Some("1")), None);
        assert_eq!(emergency(Some("580"), Some("4")), None);
    }
}
