// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Strict ARM64 Linux PID 1 entry and independently timed shutdown.

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use crate::policy::{HARD_DEADLINE, OUTPUT_BUDGET, Stop, clock_stop, sample_is_fresh};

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

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Follow ordinary relative sysfs links within the mounted tree; never resolve magic
/// links or descend into a different mount (such as writable configfs).
pub fn open_sys(root: &File, path: &Path, directory: bool) -> io::Result<File> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let how = OpenHow {
        flags: (flags | if directory { libc::O_DIRECTORY } else { 0 }) as u64,
        mode: 0,
        // RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH from linux/openat2.h.
        resolve: 0x01 | 0x02 | 0x08,
    };
    // SAFETY: valid root descriptor, path, and Linux UAPI open_how layout.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a successful syscall returned an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
    }
}

pub fn read_small(file: File, max: usize) -> io::Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::new();
    file.take((max + 1) as u64).read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

pub fn read_sys(root: &File, path: impl AsRef<Path>, max: usize) -> io::Result<Vec<u8>> {
    read_small(open_sys(root, path.as_ref(), false)?, max)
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

pub struct Sampler(mpsc::SyncSender<Result<Duration, Stop>>);

impl Sampler {
    pub fn heartbeat(&self, sweep_start: Duration) -> Result<(), Stop> {
        if !sample_is_fresh(sweep_start, boottime().map_err(|_| Stop::Clock)?) {
            return Err(Stop::SampleStalled);
        }
        self.0.send(Ok(sweep_start)).map_err(|_| Stop::SamplerLost)
    }
}

pub struct Terminal {
    reason: OnceLock<Stop>,
    reporter: OnceLock<std::thread::Thread>,
}

impl Terminal {
    pub const fn new() -> Self {
        Self {
            reason: OnceLock::new(),
            reporter: OnceLock::new(),
        }
    }

    pub fn stopping(&self) -> bool {
        self.reason.get().is_some()
    }

    pub fn register_reporter(&self) {
        let _ = self.reporter.set(std::thread::current());
    }

    pub fn wake_reporter(&self) {
        if let Some(reporter) = self.reporter.get() {
            reporter.unpark();
        }
    }

    fn set(&self, reason: Stop) {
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
    let worker = std::thread::Builder::new().spawn(move || {
        let sampler = Sampler(sender);
        let result = run(&sampler).and(Err(Stop::SamplerLost));
        let _ = sampler.0.send(result);
    });
    let reason = if worker.is_ok() {
        supervise_samples(receiver, started, observer_stop)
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
) -> Stop {
    let mut last_sample = None;
    loop {
        let Ok(now) = boottime() else {
            return Stop::Clock;
        };
        if let Some(stop) = clock_stop(now, started, last_sample) {
            return stop;
        }
        if let Some(stop) = observer_stop.get() {
            return *stop;
        }
        match receiver.recv_timeout(SUPERVISOR_PERIOD) {
            Ok(Ok(at)) => last_sample = Some(at),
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
