// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Strict ARM64 Linux PID 1 entry and independently timed shutdown.

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use crate::policy::{
    HARD_DEADLINE, OUTPUT_BUDGET, Stop, clock_stop, gadget_window, sample_is_fresh,
};
pub use crate::sysfs::{open_sys, read_small, read_sys};

pub const ROOT_COMPATIBLE: &str = "firmware/devicetree/base/compatible";
const SUPERVISOR_PERIOD: Duration = Duration::from_millis(5);
const RAMFS_MAGIC: u64 = 0x8584_58f6; // Linux UAPI linux/magic.h

pub fn boot_environment() -> bool {
    // SAFETY: geteuid takes no arguments and has no side effects.
    if std::process::id() != 1 || unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the kernel writes the statfs struct for this fixed NUL-terminated path.
    if unsafe { libc::statfs(c"/".as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statfs succeeded.
    let kind = unsafe { stat.assume_init() }.f_type;
    // Linux x86_64 uses a signed f_type in the host test build.
    #[cfg(all(test, not(target_arch = "aarch64")))]
    let kind = kind as u64;
    (kind == RAMFS_MAGIC || kind == libc::TMPFS_MAGIC as u64)
        && ["/dev", "/proc", "/sys"]
            .iter()
            .all(|path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()))
}

pub fn refuse_environment() -> ! {
    if std::process::id() != 1 {
        std::process::exit(126);
    }
    loop {
        std::thread::park();
    }
}

pub fn boottime() -> io::Result<Duration> {
    let mut time = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: the kernel initializes the struct on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: clock_gettime succeeded and reports a normalized nonnegative boot time.
    let time = unsafe { time.assume_init() };
    Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

pub fn mount_virtual(kind: &CStr, target: &CStr, flags: libc::c_ulong) -> io::Result<()> {
    // SAFETY: the strings and null options are valid for the duration of the syscall.
    let result = unsafe {
        libc::mount(
            kind.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags | libc::MS_NOSUID | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn mount_sys() -> Result<File, Stop> {
    mount_virtual(c"sysfs", c"/sys", libc::MS_RDONLY | libc::MS_NODEV).map_err(|_| Stop::Mount)?;
    File::open("/sys").map_err(|_| Stop::Mount)
}

pub fn console() -> io::Result<File> {
    let path = "/dev/console";
    let metadata = fs::symlink_metadata(path)?;
    let is_console = |m: fs::Metadata| {
        m.file_type().is_char_device() && libc::major(m.rdev()) == 5 && libc::minor(m.rdev()) == 1
    };
    if !is_console(metadata) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(path)?;
    if !is_console(file.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

pub struct Sampler<'a> {
    sender: mpsc::SyncSender<Result<Duration, Stop>>,
    accepted: mpsc::Receiver<()>,
    terminal: &'a Terminal,
}

impl Drop for Sampler<'_> {
    fn drop(&mut self) {
        self.terminal.worker_gone.store(true, Ordering::Release);
        self.terminal.wake_reporter();
    }
}

impl Sampler<'_> {
    pub fn heartbeat(&self, sweep_start: Duration) -> Result<(), Stop> {
        self.heartbeat_at(sweep_start, boottime().map_err(|_| Stop::Clock)?)
    }

    fn heartbeat_at(&self, sweep_start: Duration, now: Duration) -> Result<(), Stop> {
        if !sample_is_fresh(sweep_start, now) {
            return Err(Stop::SampleStalled);
        }
        self.sender
            .send(Ok(sweep_start))
            .map_err(|_| Stop::SamplerLost)?;
        // Only the worker waits. In particular, neither reporter can start
        // before PID 1 has accepted and published the first complete sweep.
        self.accepted.recv().map_err(|_| Stop::SamplerLost)
    }
}

pub struct Terminal {
    accepted_ns: AtomicU64,
    worker_gone: AtomicBool,
    reason: OnceLock<Stop>,
    reporter: OnceLock<std::thread::Thread>,
}

impl Terminal {
    pub const fn new() -> Self {
        Self {
            accepted_ns: AtomicU64::new(0),
            worker_gone: AtomicBool::new(false),
            reason: OnceLock::new(),
            reporter: OnceLock::new(),
        }
    }

    pub fn stopping(&self) -> bool {
        self.reason.get().is_some() || self.worker_gone.load(Ordering::Acquire)
    }

    pub fn allowed(
        &self,
        observer: &OnceLock<Stop>,
        clock: impl FnOnce() -> io::Result<Duration>,
    ) -> bool {
        let stamp = self.accepted_ns.load(Ordering::Acquire);
        clock().is_ok_and(|now| {
            gadget_window(
                now,
                stamp.checked_sub(1).map(Duration::from_nanos),
                self.stopping() || observer.get().is_some(),
            )
        })
    }

    pub fn register_reporter(&self) {
        let _ = self.reporter.set(std::thread::current());
    }

    pub fn wake_reporter(&self) {
        if let Some(reporter) = self.reporter.get() {
            reporter.unpark();
        }
    }

    pub fn reason(&self) -> Stop {
        *self.reason.wait()
    }

    pub fn set(&self, reason: Stop) {
        let _ = self.reason.set(reason);
        self.wake_reporter();
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

/// Called only after the ARM64 root/PID 1 guard. No mount, sensor, or USB I/O
/// runs on this thread. A wedged worker cannot defer the power-off request.
pub fn supervise(
    run: impl FnOnce(&Sampler) -> Result<(), Stop> + Send + 'static,
    image: &'static str,
    terminal: &'static Terminal,
    observer_stop: &'static OnceLock<Stop>,
) -> ! {
    std::panic::set_hook(Box::new(|_| {}));
    let Ok(started) = boottime() else {
        power_off();
    };
    if started >= HARD_DEADLINE - OUTPUT_BUDGET {
        power_off();
    }
    let _ = std::thread::Builder::new().spawn(move || {
        let Ok(mut output) = console() else {
            return;
        };
        let _ = writeln!(output, "FRICO_DIAG IMAGE={image}");
        let stop = terminal.reason.wait();
        let _ = writeln!(output, "FRICO_DIAG STOP={}", stop.code());
    });
    let (sender, receiver) = mpsc::sync_channel(1);
    let (ack, accepted) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new().spawn(move || {
        let sampler = Sampler {
            sender,
            accepted,
            terminal,
        };
        let result = run(&sampler).and(Err(Stop::SamplerLost));
        terminal.worker_gone.store(true, Ordering::Release);
        let _ = sampler.sender.send(result);
    });
    let reason = if worker.is_ok() {
        supervise_samples(receiver, started, observer_stop, terminal, ack, boottime)
    } else {
        Stop::SamplerLost
    };
    terminal.set(reason);
    // Give independent, best-effort reporting at most 25 ms, never past the
    // hard cutoff. No joins, cleanup I/O or console writes on PID 1.
    if let Ok(now) = boottime() {
        std::thread::sleep(OUTPUT_BUDGET.min(HARD_DEADLINE.saturating_sub(now)));
    }
    power_off();
}

fn supervise_samples(
    receiver: mpsc::Receiver<Result<Duration, Stop>>,
    started: Duration,
    observer_stop: &OnceLock<Stop>,
    terminal: &Terminal,
    ack: mpsc::SyncSender<()>,
    mut clock: impl FnMut() -> io::Result<Duration>,
) -> Stop {
    let mut last_sample = None;
    loop {
        let Ok(now) = clock() else {
            return Stop::Clock;
        };
        if let Some(stop) = clock_stop(now, started, last_sample) {
            return stop;
        }
        if let Some(stop) = observer_stop.get() {
            return *stop;
        }
        match receiver.recv_timeout(SUPERVISOR_PERIOD) {
            Ok(Ok(at)) => {
                // The wait can straddle the previous (or initial) deadline.
                let Ok(now) = clock() else {
                    return Stop::Clock;
                };
                if let Some(stop) = clock_stop(now, started, last_sample) {
                    return stop;
                }
                if let Some(stop) = observer_stop.get().or_else(|| terminal.reason.get()) {
                    return *stop;
                }
                if terminal.worker_gone.load(Ordering::Acquire) {
                    return Stop::SamplerLost;
                }
                if !sample_is_fresh(at, now) {
                    return Stop::SampleStalled;
                }
                last_sample = Some(at);
                // Zero means no acceptance. Boot time is bounded by 15 s.
                terminal
                    .accepted_ns
                    .store(at.as_nanos() as u64 + 1, Ordering::Release);
                if ack.try_send(()).is_err() {
                    terminal.worker_gone.store(true, Ordering::Release);
                    return Stop::SamplerLost;
                }
            }
            Ok(Err(stop)) => return stop,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Stop::SamplerLost,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

fn power_off() -> ! {
    // SAFETY: only the guarded PID 1 supervisor reaches this path. These Linux
    // reboot(2) commands request power-off or halt, never restart.
    unsafe {
        libc::reboot(libc::RB_POWER_OFF);
        libc::reboot(libc::RB_HALT_SYSTEM);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests;
