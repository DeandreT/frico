// SPDX-License-Identifier: MIT
//! QEMU only. A private GD32 peer, independent of the PL011 installer wire.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

static WRITING: AtomicBool = AtomicBool::new(false);
static BLOCK: AtomicBool = AtomicBool::new(false);
static REFRESHED: AtomicBool = AtomicBool::new(false);
static BOOSTED: AtomicBool = AtomicBool::new(false);
static WAKE: AtomicUsize = AtomicUsize::new(0);
static STALL: AtomicUsize = AtomicUsize::new(0);
static UNEXPECTED: AtomicBool = AtomicBool::new(false);
static ACKED: AtomicBool = AtomicBool::new(false);

pub fn observe(r: phoenix_ram_cooling::Report, _: Option<io::Result<()>>) {
    if let (Some((30, at)), Some((2317, rpm_at))) = (r.acknowledged, r.rpm)
        && at >= Duration::from_secs(10)
        && rpm_at >= Duration::from_secs(10)
    {
        REFRESHED.store(true, SeqCst);
    }
    if r.boosting && r.current_zones == 2 && matches!(r.acknowledged, Some((100, _))) {
        ACKED.store(true, SeqCst);
    }
}

fn zone(id: u8, name: &str, temp: &str) -> io::Result<()> {
    let path = format!("/fan/class/thermal/thermal_zone{id}");
    fs::create_dir_all(&path)?;
    fs::write(format!("{path}/temp"), temp)?;
    fs::write(format!("{path}/type"), name)
}

pub fn prepare() -> io::Result<()> {
    if !Path::new("/fan-case").exists() {
        return Ok(());
    }
    fs::create_dir_all("/dev/pts")?;
    super::mount("devpts", "/dev/pts", "devpts", 0, "")?;
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty initializes two descriptors. This guest has no other PTYs.
    let (mut peer, slave) = unsafe {
        if libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    let id = slave.metadata()?.rdev();
    let case = fs::read_to_string("/fan-case")?;
    let hot = case == "hot";
    BLOCK.store(hot || case == "wake", SeqCst);
    zone(1, "cpu1-thermal", if hot { "96000" } else { "52000" })?;
    let tty = "/fan/bus/platform/devices/984000.serial/tty/ttyHS1";
    fs::create_dir_all(tty)?;
    fs::create_dir_all("/fan/class/tty")?;
    fs::write(
        format!("{tty}/dev"),
        format!(
            "{}:{}",
            libc::major(id),
            libc::minor(id) + u32::from(case == "wrong")
        ),
    )?;
    if case != "late" {
        symlink(tty, "/fan/class/tty/ttyHS1")?;
    }
    std::thread::spawn(move || {
        let _keep_open = slave;
        if case == "late" {
            std::thread::sleep(Duration::from_secs(1));
            symlink(tty, "/fan/class/tty/ttyHS1").unwrap();
        }
        let start = Instant::now();
        let mut frame = [0; 6];
        while peer.read_exact(&mut frame).is_ok() {
            let [_, cmd, _, value, _, _] = frame;
            if frame != [0xa0, cmd, 0, value, 0, 0xa0 ^ cmd ^ value] || case == "wrong" {
                UNEXPECTED.store(true, SeqCst);
                break;
            }
            match (cmd, value) {
                (14, 30) if case == "wake" => peer.write_all(&[0xf1]).unwrap(),
                (5, 63) if case == "wake" => {
                    WAKE.fetch_add(1, SeqCst);
                    if WRITING.load(SeqCst) && !Path::new("/battery").exists() {
                        fs::create_dir("/battery").unwrap();
                        fs::write("/battery/capacity", "0").unwrap();
                    }
                }
                (14, 30) if !hot => {
                    peer.write_all(&[0x79]).unwrap();
                    if start.elapsed() >= Duration::from_secs(10) {
                        zone(2, "gpu-bottom-thermal", "96000").unwrap();
                    }
                }
                (14, 100) => {
                    peer.write_all(&[0x79]).unwrap();
                    BOOSTED.store(true, SeqCst);
                }
                (16, 0) if hot => {
                    peer.write_all(&[0x79, 0, 0, 0x79]).unwrap();
                    STALL.fetch_add(1, SeqCst);
                }
                (16, 0) => peer.write_all(&[0x79, 13, 9, 0x7d]).unwrap(),
                _ => UNEXPECTED.store(true, SeqCst),
            }
        }
    });
    Ok(())
}

pub fn during_write() {
    if BLOCK.load(SeqCst) {
        WRITING.store(true, SeqCst);
        std::thread::sleep(Duration::from_secs(145));
        WRITING.store(false, SeqCst);
    }
}

fn signal(bytes: &[u8]) {
    if !UNEXPECTED.load(SeqCst)
        && let Ok(mut port) = File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/dev/ttyAMA0")
    {
        let _ = port.write(bytes);
    }
}

pub fn emergency() -> bool {
    if !WRITING.load(SeqCst) {
        return false;
    }
    if STALL.load(SeqCst) >= 3 && BOOSTED.load(SeqCst) {
        signal(b"HOT\n");
    } else if (1..50).contains(&WAKE.load(SeqCst)) {
        signal(b"WAKE\n");
    }
    true
}

pub fn retired() {
    match fs::read_to_string("/fan-case").as_deref() {
        Ok("late") if REFRESHED.load(SeqCst) && ACKED.load(SeqCst) => signal(b"BOOST JOIN\n"),
        Ok("wrong") => signal(b"UNAVAILABLE JOIN\n"),
        _ => (),
    }
}
