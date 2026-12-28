// SPDX-License-Identifier: MIT
//! One dedicated duplex descriptor. No port selection or storage access.
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

pub const START: &[u8; 17] = b"FRICO_PRESERVE_1\n";

#[derive(Clone, Copy, Debug)]
pub enum Phase {
    Greeting,
    Stream,
    Receipt,
}

pub struct Limits {
    pub greeting: Duration,
    pub total: Duration,
    pub idle: Duration,
    pub receipt: Duration,
}

#[derive(Clone, Copy)]
pub struct Port<'a> {
    file: &'a File,
    phase: Phase,
    end: Instant,
    idle: Duration,
    watch: &'a SyncSender<(Phase, Instant)>,
}

impl AsRawFd for Port<'_> {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl Port<'_> {
    fn progress(&self) -> io::Result<()> {
        let until = self.end.min(Instant::now() + self.idle);
        self.watch
            .send((self.phase, until))
            .map_err(io::Error::other)
    }

    fn transfer(
        &self,
        events: i16,
        mut op: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        let mut fd = libc::pollfd {
            fd: self.as_raw_fd(),
            events: events | libc::POLLIN,
            revents: 0,
        };
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let ms = left.as_millis().clamp(1, i32::MAX as u128) as i32;
            // SAFETY: one live descriptor borrowed throughout the call.
            let ready = unsafe { libc::poll(&mut fd, 1, ms) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 || Instant::now() >= self.end {
                continue;
            }
            // The pacer consumes credit before calling write again.
            if events == libc::POLLOUT && fd.revents & libc::POLLIN != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if fd.revents & events == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            match op() {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.progress()?;
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Read for Port<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut file = self.file;
        self.transfer(libc::POLLIN, || file.read(buf))
    }
}

impl Write for Port<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut file = self.file;
        self.transfer(libc::POLLOUT, || file.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // No userspace buffer. Only the terminal receipt confirms delivery.
    }
}

/// The supervisor can terminate even during a blocked credit poll or syscall.
/// The battery monitor remains independent of both threads.
pub fn session(
    file: &File,
    limits: Limits,
    stop: fn(Phase) -> !,
    send: impl FnOnce(Port<'_>) -> io::Result<()>,
) -> Result<(), (Phase, io::Error)> {
    session_with_start(file, limits, stop, START, send)
}

pub(crate) fn session_with_start<const N: usize>(
    file: &File,
    limits: Limits,
    stop: fn(Phase) -> !,
    start: &[u8; N],
    send: impl FnOnce(Port<'_>) -> io::Result<()>,
) -> Result<(), (Phase, io::Error)> {
    use Phase::*;
    let fd = file.as_raw_fd();
    // SAFETY: caller owns the dedicated raw tty until this session ends.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err((Greeting, io::Error::last_os_error()));
    }
    let (tx, rx) = mpsc::sync_channel(16);
    let total = Instant::now() + limits.total;
    let mut port = Port {
        file,
        phase: Greeting,
        end: total.min(Instant::now() + limits.greeting),
        idle: limits.greeting,
        watch: &tx,
    };
    let mut deadline = port.end;
    let watcher = std::thread::Builder::new()
        .spawn(move || {
            let mut phase = Greeting;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(left) {
                    Ok((next, until)) => (phase, deadline) = (next, until),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => stop(phase),
                }
            }
        })
        .map_err(|e| (Greeting, e))?;
    let result = (|| {
        let mut hello = [0; N];
        port.read_exact(&mut hello)?;
        if &hello != start {
            return Err(io::ErrorKind::InvalidData.into());
        }
        port.phase = Stream;
        port.end = total;
        port.idle = limits.idle;
        port.progress()?;
        send(port)?;
        port.phase = Receipt;
        port.end = total.min(Instant::now() + limits.receipt);
        port.idle = limits.receipt;
        port.progress()?;
        let mut receipt = [0];
        port.read_exact(&mut receipt)?;
        if receipt != *b"." {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    })()
    .map_err(|error| (port.phase, error));
    drop(tx);
    watcher.join().expect("transport supervisor");
    result
}
