// SPDX-License-Identifier: MIT AND Unlicense
// Frico worker and adapters: MIT. UART and zone behavior follows pico4-fan
// (overpressure/packages a78867170d00, Unlicense).
use crate::{CHANNELS, Controller, Link, PERIOD, Report, channel};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Call after Phoenix identification. Check ancestry and dev_t before opening
/// the node and recheck the owned descriptor before any configuration or I/O.
pub fn open_phoenix_uart(sys: &Path, node: &Path) -> io::Result<OwnedFd> {
    let controller = sys
        .join("bus/platform/devices/984000.serial")
        .canonicalize()?;
    let tty = sys.join("class/tty/ttyHS1").canonicalize()?;
    if !tty.starts_with(controller) {
        return Err(io::Error::other("wrong fan UART"));
    }
    let expected = fs::read_to_string(tty.join("dev"))?;
    let check = |meta: fs::Metadata| {
        let id = meta.rdev();
        if meta.file_type().is_char_device()
            && expected.trim() == format!("{}:{}", libc::major(id), libc::minor(id))
        {
            Ok(())
        } else {
            Err(io::Error::other("wrong fan device"))
        }
    };
    check(node.symlink_metadata()?)?;
    let file = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(node)?;
    check(file.metadata()?)?;
    Ok(file.into())
}

/// Dedicated awake controller. Dropping the handle signals cancellation;
/// use `stop` for a synchronous join. No final duty or power command.
pub struct Worker {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Worker {
    /// Supply an exclusively owned open file description and thermal class
    /// directory. F1-only replies invoke the pinned brightness-63 wake.
    /// `report` runs on this thread and must never block.
    pub fn start(
        tty: OwnedFd,
        thermal: &Path,
        report: impl FnMut(Report) + Send + 'static,
    ) -> io::Result<Self> {
        let (stop, cancel) = mpsc::channel();
        let port = Port::new(tty, cancel)?;
        let zones = Zones::new(thermal);
        let thread = thread::Builder::new().spawn(move || Self::run(port, zones, report))?;
        Ok(Self { stop, thread })
    }

    /// For callers that must keep working without a UART. Retry independently
    /// until acquired or stopped. A handle only confirms thread startup.
    pub fn discover(
        mut open: impl FnMut() -> io::Result<OwnedFd> + Send + 'static,
        thermal: &Path,
        report: impl FnMut(Report) + Send + 'static,
    ) -> io::Result<Self> {
        let (stop, cancel) = mpsc::channel();
        let zones = Zones::new(thermal);
        let thread = thread::Builder::new().spawn(move || {
            loop {
                if let Ok(tty) = open() {
                    if let Ok(port) = Port::new(tty, cancel) {
                        Self::run(port, zones, report);
                    }
                    break;
                }
                if cancel.recv_timeout(Duration::from_millis(250)) != Err(RecvTimeoutError::Timeout)
                {
                    break;
                }
            }
        })?;
        Ok(Self { stop, thread })
    }

    fn run(mut port: Port, mut zones: Zones, mut report: impl FnMut(Report)) {
        let mut controller = Controller::default();
        let mut next = Instant::now();
        while !port.stopping() {
            zones.refresh(&mut controller, port.elapsed());
            let sample = controller.cycle(port.elapsed(), |id| zones.read(id), &mut port);
            if port.stopping() {
                break;
            }
            report(sample);
            next = (next + PERIOD).max(Instant::now());
            port.wait(next.saturating_duration_since(Instant::now()));
        }
    }

    pub fn stop(self) -> thread::Result<()> {
        drop(self.stop);
        self.thread.join()
    }
}

struct Zones {
    root: PathBuf,
    known: [bool; CHANNELS.len()],
    scan: Option<fs::ReadDir>,
    next_scan: Duration,
    files: HashMap<usize, File>,
}

impl Zones {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            known: [false; CHANNELS.len()],
            scan: None,
            next_scan: Duration::ZERO,
            files: HashMap::new(),
        }
    }

    fn refresh(&mut self, controller: &mut Controller, now: Duration) {
        if controller.zones.len() == CHANNELS.len() {
            return;
        }
        if self.scan.is_none() {
            if now < self.next_scan {
                return;
            }
            self.next_scan = now + Duration::from_secs(1);
            self.scan = fs::read_dir(&self.root).ok();
        }
        // Keep the cursor across ticks so a large class cannot hide later IDs.
        for _ in 0..64 {
            let Some(entry) = self.scan.as_mut().and_then(Iterator::next) else {
                self.scan = None;
                return;
            };
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix("thermal_zone"))
                .and_then(|n| n.parse::<usize>().ok())
            else {
                continue;
            };
            if name != format!("thermal_zone{id}").as_str()
                || controller.zones.iter().any(|(known, _)| *known == id)
            {
                continue;
            }
            let mut kind = [0; 64];
            if let Ok(n) = File::open(entry.path().join("type")).and_then(|mut f| f.read(&mut kind))
                && n < kind.len()
                && let Ok(name) = std::str::from_utf8(&kind[..n])
                && let Some(slot) = channel(name)
                && !self.known[slot]
            {
                self.known[slot] = true;
                controller
                    .zones
                    .push((id, std::collections::VecDeque::with_capacity(50)));
                if controller.zones.len() == CHANNELS.len() {
                    self.scan = None;
                    return;
                }
            }
        }
    }

    fn read(&mut self, id: usize) -> Option<i32> {
        let result = (|| {
            let file = match self.files.entry(id) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(File::open(self.root.join(format!("thermal_zone{id}/temp"))).ok()?)
                }
            };
            file.rewind().ok()?;
            let mut buf = [0; 32];
            let n = file.read(&mut buf).ok()?;
            std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok()
        })();
        if result.is_none() {
            self.files.remove(&id);
        }
        result
    }
}

struct Port {
    file: File,
    clock: Instant,
    cancel: Receiver<()>,
    stopped: bool,
}

fn checked(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

impl Port {
    fn new(tty: OwnedFd, cancel: Receiver<()>) -> io::Result<Self> {
        let fd = tty.as_raw_fd();
        // SAFETY: the owned fd stays live; F_SETFL takes an integer.
        unsafe {
            let flags = checked(libc::fcntl(fd, libc::F_GETFL))?;
            checked(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK))?;
        }
        Ok(Self {
            file: File::from(tty),
            clock: Instant::now(),
            cancel,
            stopped: false,
        })
    }

    fn stopping(&self) -> bool {
        self.stopped || self.cancel.try_recv() != Err(mpsc::TryRecvError::Empty)
    }

    fn configure(&self) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        // SAFETY: tcgetattr initializes the live tty's termios before use.
        unsafe {
            let mut t = std::mem::zeroed();
            checked(libc::tcgetattr(fd, &mut t))?;
            libc::cfmakeraw(&mut t);
            t.c_cflag &= !(libc::CSTOPB | libc::CRTSCTS);
            t.c_cflag |= libc::CLOCAL | libc::CREAD;
            t.c_cc[libc::VMIN] = 0;
            t.c_cc[libc::VTIME] = 0;
            checked(libc::cfsetispeed(&mut t, libc::B115200))?;
            checked(libc::cfsetospeed(&mut t, libc::B115200))?;
            checked(libc::tcsetattr(fd, libc::TCSANOW, &t))?;
            checked(libc::tcflush(fd, libc::TCIOFLUSH))?;
        }
        Ok(())
    }
}

impl Link for Port {
    fn begin(&mut self, request: [u8; 6]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.stopping() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => self.wait(Duration::from_millis(5)),
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
        }
        let result = self.configure().and_then(|_| {
            if self.file.write(&request)? != request.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        });
        if result.is_err() {
            self.finish();
        }
        result
    }
    fn receive(&mut self, buf: &mut [u8; 64]) -> io::Result<usize> {
        if self.stopping() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.file.read(buf)
    }
    fn finish(&mut self) {
        let _ = self.file.unlock();
    }
    fn elapsed(&self) -> Duration {
        self.clock.elapsed()
    }
    fn wait(&mut self, d: Duration) {
        if !self.stopped {
            self.stopped = self.cancel.recv_timeout(d) != Err(RecvTimeoutError::Timeout);
        }
    }
}
