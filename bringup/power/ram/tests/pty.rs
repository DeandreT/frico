// SPDX-License-Identifier: Unlicense
//! #616-style private PTY. Both ends belong to this process. No device path.
use phoenix_ram_cooling::{Controller, Link, PERIOD};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::mpsc;
use std::time::Duration;

struct Pair {
    master: File,
    slave: File,
    now: Duration,
    commands: Vec<u8>,
}

impl Pair {
    fn new() -> Self {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty returns two new owned descriptors. No name or
        // caller-supplied terminal is accepted. Configure only this new pair.
        unsafe {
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
            let mut t = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(slave, &mut t), 0);
            libc::cfmakeraw(&mut t);
            assert_eq!(libc::tcsetattr(slave, libc::TCSANOW, &t), 0);
            for fd in [master, slave] {
                assert_eq!(libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK), 0);
            }
            Self {
                master: File::from_raw_fd(master),
                slave: File::from_raw_fd(slave),
                now: Duration::ZERO,
                commands: vec![],
            }
        }
    }
}

fn readable(file: &File) -> io::Result<()> {
    let mut p = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live descriptor and one writable pollfd.
    match unsafe { libc::poll(&mut p, 1, 100) } {
        1 => Ok(()),
        0 => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

impl Link for Pair {
    fn begin(&mut self, tx: [u8; 6]) -> io::Result<()> {
        self.slave.write_all(&tx)?;
        let mut bytes = [0; 6];
        readable(&self.master)?;
        self.master.read_exact(&mut bytes)?;
        assert_eq!(tx, bytes);
        self.commands.push(bytes[1]);
        match bytes {
            [0xa0, 14, 0, d, 0, x] if d <= 100 && x == 0xae ^ d => self.master.write_all(&[0x79]),
            [0xa0, 16, 0, 0, 0, 0xb0] => {
                // Noise, malformed checksum, then the #616 2317 RPM reply.
                self.master
                    .write_all(&[0, 0x79, 1, 2, 3, 0x79, 13, 9, 0x79 ^ 13 ^ 9])
            }
            _ => panic!("unexpected GD32 command {bytes:?}"),
        }
    }
    fn receive(&mut self, buf: &mut [u8; 64]) -> io::Result<usize> {
        readable(&self.slave)?;
        self.slave.read(&mut buf[..1])
    }
    fn elapsed(&self) -> Duration {
        self.now
    }
    fn wait(&mut self, d: Duration) {
        self.now += d;
        std::thread::yield_now();
    }
}

#[test]
fn pty_while_sender_waits_for_credit() {
    let mut pair = Pair::new();
    let (credit, waiting) = mpsc::sync_channel(0);
    let (ready, started) = mpsc::sync_channel(1);
    let limit = Duration::from_secs(5);
    std::thread::scope(|scope| {
        let sender = scope.spawn(move || {
            ready.send(()).unwrap();
            waiting.recv_timeout(limit).unwrap();
        });
        started.recv_timeout(limit).unwrap();
        let mut fan = Controller::discover([(1, "cpu0-thermal")]);
        for i in 0..=600 {
            let r = fan.cycle(
                PERIOD * i,
                |_| Some(if i < 100 { 62_000 } else { 96_000 }),
                &mut pair,
            );
            assert_eq!(r.rpm.unwrap().0, 2317);
            assert_eq!(r.acknowledged.unwrap().0, if i < 100 { 30 } else { 100 });
            assert!(!r.request_power_off);
        }
        assert_eq!(pair.commands, [14, 16].repeat(13));
        assert!(!sender.is_finished());
        credit.send(()).unwrap();
        sender.join().unwrap();
    });
}
