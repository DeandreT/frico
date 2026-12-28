// SPDX-License-Identifier: MIT
#![cfg(target_os = "linux")]
//! Private PTYs and generated inputs only. No shutdown implementation.
#[path = "../../../full/src/battery.rs"]
mod battery;
use phoenix_ram_cooling::{Fault, Report, Worker};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::{
    OnceLock,
    mpsc::{self, Receiver, Sender},
};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(3);
const DUTY: u8 = 14;
const RPM: u8 = 16;
const WAKE: u8 = 5;
const SPEED: [u8; 4] = [0x79, 13, 9, 0x79 ^ 13 ^ 9];

struct Fixture {
    root: PathBuf,
    master: File,
    slave: File,
    peer: File,
}

impl Fixture {
    fn new() -> Self {
        let mut root = std::env::var_os("RAM_COOLING_SCRATCH")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        root.push(format!(
            "ram-cooling-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        for (id, kind, t) in [
            (12, "gpu-bottom-thermal", 62000),
            (2, "cpu1-thermal", 52000),
            (1, "pm8150-thermal", 99000),
        ] {
            let zone = root.join(format!("thermal_zone{id}"));
            fs::create_dir(&zone).unwrap();
            fs::write(zone.join("type"), format!("{kind}\n")).unwrap();
            fs::write(zone.join("temp"), format!("{t}\n")).unwrap();
        }
        let (mut m, mut s) = (-1, -1);
        // SAFETY: openpty initializes both descriptors; take ownership once.
        let (master, slave) = unsafe {
            assert_eq!(
                libc::openpty(
                    &mut m,
                    &mut s,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null()
                ),
                0
            );
            assert_eq!(libc::fcntl(m, libc::F_SETFL, libc::O_NONBLOCK), 0);
            (File::from_raw_fd(m), File::from_raw_fd(s))
        };
        // Distinct open description of this private slave for flock contention.
        let peer = File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{s}"))
            .unwrap();
        Self {
            root,
            master,
            slave,
            peer,
        }
    }

    fn start(&self) -> (Worker, Receiver<Report>) {
        let (tx, rx) = mpsc::channel();
        let worker = Worker::start(
            self.slave.try_clone().unwrap().into(),
            &self.root,
            move |r| {
                let _ = tx.send(r);
            },
        )
        .unwrap();
        (worker, rx)
    }

    fn request(&mut self, cmd: u8, value: u8) {
        let mut frame = [0; 6];
        let mut offset = 0;
        let end = Instant::now() + Duration::from_secs(13);
        while offset < 6 {
            let mut p = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let remaining = end.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero());
            // SAFETY: one writable pollfd for the live private master.
            assert_eq!(
                unsafe { libc::poll(&mut p, 1, remaining.as_millis() as i32) },
                1
            );
            let n = self.master.read(&mut frame[offset..]).unwrap();
            assert!(n > 0);
            offset += n;
        }
        assert_eq!(frame, [0xa0, cmd, 0, value, 0, 0xa0 ^ cmd ^ value]);
    }

    fn answer(&mut self, cmd: u8, value: u8, reply: &[u8]) {
        self.request(cmd, value);
        self.master.write_all(reply).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn stop(worker: Worker) {
    let start = Instant::now();
    worker.stop().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn refresh_and_sensor_recovery() {
    let mut f = Fixture::new();
    let temp = f.root.join("thermal_zone12/temp");
    let (worker, reports) = f.start();
    f.answer(DUTY, 30, &[0x79]);
    f.answer(RPM, 0, &SPEED);
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!(
        (r.current_zones, r.hottest_mean_mc, r.rpm.unwrap().0),
        (2, Some(62000), 2317)
    );
    let fd = f.slave.as_raw_fd();
    // SAFETY: inspect the private slave after the first completed exchange.
    unsafe {
        let mut t = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd, &mut t), 0);
        assert_eq!(libc::cfgetispeed(&t), libc::B115200);
        assert_eq!(libc::cfgetospeed(&t), libc::B115200);
        assert_eq!(
            t.c_cflag & (libc::CSIZE | libc::PARENB | libc::CSTOPB),
            libc::CS8
        );
        assert_eq!(t.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG), 0);
        assert_eq!((t.c_cc[libc::VMIN], t.c_cc[libc::VTIME]), (0, 0));
        assert_ne!(libc::fcntl(fd, libc::F_GETFL) & libc::O_NONBLOCK, 0);
    }
    f.peer.try_lock().unwrap();
    f.peer.unlock().unwrap();
    fs::write(&temp, "invalid").unwrap();
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!((r.current_zones, r.hottest_mean_mc), (1, Some(62000)));
    fs::remove_file(&temp).unwrap();
    fs::write(&temp, "96000").unwrap();
    f.answer(DUTY, 100, &[0x79]);
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!(r.acknowledged.unwrap().0, 100);
    assert_eq!(r.current_zones, 2);
    // Hold high across the real ten-second RPM and duty refresh.
    let rpm_at = r.rpm.unwrap().1;
    let duty_at = r.acknowledged.unwrap().1;
    let end = Instant::now() + Duration::from_secs(14);
    f.answer(RPM, 0, &SPEED);
    f.answer(DUTY, 100, &[0x79]);
    while Instant::now() < end {
        let r = reports.recv_timeout(LIMIT).unwrap();
        assert_eq!(r.fault, None);
        if r.acknowledged.unwrap().1 >= duty_at + Duration::from_secs(10) {
            assert!(r.rpm.unwrap().1 >= rpm_at + Duration::from_secs(10));
            stop(worker);
            return;
        }
    }
    panic!("refresh missing");
}

#[test]
fn sustained_noise_cannot_extend_deadline() {
    let mut f = Fixture::new();
    let (worker, reports) = f.start();
    f.request(DUTY, 30);
    let start = Instant::now();
    let mut sent = 0;
    while start.elapsed() < Duration::from_millis(150) {
        match f.master.write(&[0x55; 256]) {
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => panic!("{e}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(sent > 64);
    f.request(RPM, 0);
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!(
        (r.fault, r.acknowledged, r.rpm),
        (Some(Fault::Silent), None, None)
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    stop(worker);
}

#[test]
fn lock_timeout_and_stop_during_contention() {
    let f = Fixture::new();
    f.peer.try_lock().unwrap();
    let start = Instant::now();
    let (worker, reports) = f.start();
    let r = reports.recv_timeout(Duration::from_secs(7)).unwrap();
    assert!(start.elapsed() >= Duration::from_secs(4));
    assert_eq!(
        (r.fault, r.acknowledged, r.rpm),
        (Some(Fault::Silent), None, None)
    );
    stop(worker);
}

#[test]
fn malformed_and_hung_up() {
    let mut f = Fixture::new();
    let (worker, reports) = f.start();
    f.answer(DUTY, 30, &[0xf1, 0]);
    f.answer(RPM, 0, &[0x79, 13, 9, 0]);
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!(
        (r.fault, r.acknowledged, r.rpm),
        (Some(Fault::Silent), None, None)
    );
    drop(std::mem::replace(
        &mut f.master,
        f.peer.try_clone().unwrap(),
    ));
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        let r = reports.recv_timeout(LIMIT).unwrap();
        assert_eq!(r.fault, Some(Fault::Silent));
        assert_eq!(r.acknowledged, None);
    }
    stop(worker);
}

#[test]
fn f1_only_wakes_and_retries_once() {
    let mut f = Fixture::new();
    let (worker, reports) = f.start();
    f.answer(DUTY, 30, &[0xf1, 0xf1]);
    f.answer(WAKE, 63, &[0x79]);
    f.answer(DUTY, 30, &[0x79]);
    f.answer(RPM, 0, &SPEED);
    let r = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!((r.acknowledged.unwrap().0, r.rpm.unwrap().0), (30, 2317));
    stop(worker);
}

static ACTION: OnceLock<Sender<(&'static str, Instant)>> = OnceLock::new();

fn power_off(result: io::Result<()>) {
    assert_eq!(result.unwrap_err().to_string(), "battery above 59 C");
    ACTION
        .get()
        .unwrap()
        .send(("battery", Instant::now()))
        .unwrap();
}

#[test]
fn battery_poll_during_pending_wake_and_blocked_sender() {
    let mut f = Fixture::new();
    let supply = Box::leak(f.root.clone().into_boxed_path());
    fs::write(supply.join("temp"), "590").unwrap();
    fs::write(supply.join("capacity"), "75").unwrap();
    let (action, events) = mpsc::channel();
    ACTION.set(action).unwrap();
    let (credit, waiting) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let sender = std::thread::spawn(move || {
        ready.send(()).unwrap();
        waiting.recv_timeout(Duration::from_secs(12)).unwrap();
    });
    started.recv_timeout(LIMIT).unwrap();
    let start = Instant::now();
    let monitor = battery::Monitor::start(supply);
    let (worker, reports) = f.start();
    f.answer(DUTY, 30, &[0xf1]);
    f.request(WAKE, 63);
    fs::write(supply.join("temp"), "591").unwrap();
    // Leave wake unanswered. Capture the lock between two attempts so
    // the next transaction is still pending when the battery callback runs.
    while start.elapsed() < Duration::from_millis(3700) {
        f.request(WAKE, 63);
    }
    let deadline = start + Duration::from_millis(4500);
    loop {
        assert!(Instant::now() < deadline);
        match f.peer.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            Err(e) => panic!("{e}"),
        }
    }
    let (reason, when) = events.recv_timeout(LIMIT).unwrap();
    assert_eq!(reason, "battery");
    assert!(when.duration_since(start) >= Duration::from_secs(5));
    assert!(!sender.is_finished());
    assert!(matches!(reports.try_recv(), Err(mpsc::TryRecvError::Empty)));
    f.peer.unlock().unwrap();
    f.request(WAKE, 63);
    stop(worker);
    f.peer.try_lock().unwrap();
    credit.send(()).unwrap();
    sender.join().unwrap();
    fs::write(supply.join("temp"), "590").unwrap();
    battery::finish(Some(monitor));
    assert!(events.try_recv().is_err());
}
