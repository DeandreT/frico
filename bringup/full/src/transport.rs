// SPDX-License-Identifier: MIT
use crate::{mount, require};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::time::{Duration, Instant};

pub fn open(pin: &str, monitor: &mut Option<super::battery::Monitor>) -> io::Result<File> {
    let dt = fs::read("/sys/firmware/devicetree/base/compatible")?;
    let compatible = |name: &[u8]| dt.split(|b| *b == 0).any(|v| v == name);
    let start = Instant::now();
    if compatible(b"linux,dummy-virt") {
        // Fixture transports the same gzip stream, not a mountable root.
        while !std::path::Path::new("/dev/sda").exists() && start.elapsed().as_secs() < 15 {
            std::thread::sleep(Duration::from_millis(100));
        }
        require(
            fs::read_to_string("/sys/block/sda/ro")?.trim() == "1",
            "writable fixture",
        )?;
        return File::open("/dev/sda");
    }
    require(
        compatible(b"pico,phoenix") && compatible(b"qcom,sm8250"),
        "wrong board",
    )?;
    *monitor = Some(super::battery::Monitor::start(std::path::Path::new(
        "/sys/class/power_supply/battery",
    )));
    acm(start, pin)
}

pub fn acm(start: Instant, pin: &str) -> io::Result<File> {
    let mut tty = gadget(start)?;
    let mut hello = [0; 1];
    tty.read_exact(&mut hello)?;
    require(hello == *b"?", "host greeting")?;
    writeln!(tty, "FRICO_ROOT_V1 {pin}")?;
    Ok(tty)
}

pub fn gadget(start: Instant) -> io::Result<File> {
    mount(
        "configfs",
        "/sys/kernel/config",
        "configfs",
        libc::MS_NODEV,
        "",
    )?;
    let gadget = std::path::Path::new("/sys/kernel/config/usb_gadget/frico-root");
    fs::create_dir(gadget)?;
    fs::write(gadget.join("idVendor"), "0x1d6b")?;
    fs::write(gadget.join("idProduct"), "0x0104")?;
    fs::create_dir(gadget.join("strings/0x409"))?;
    fs::write(gadget.join("strings/0x409/product"), "Frico Phoenix root")?;
    fs::create_dir(gadget.join("configs/c.1"))?;
    let func = gadget.join("functions/acm.root");
    fs::create_dir(&func)?;
    symlink(&func, gadget.join("configs/c.1/acm.root"))?;
    let port = fs::read_to_string(func.join("port_num"))?
        .trim()
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let tty = raw_tty(&format!("/dev/ttyGS{port}"))?;
    let udc = loop {
        let mut controllers = fs::read_dir("/sys/class/udc")?;
        if let Some(entry) = controllers.next() {
            require(controllers.next().is_none(), "ambiguous UDC")?;
            break entry?.file_name();
        }
        require(start.elapsed().as_secs() < 60, "no USB controller")?;
        std::thread::sleep(Duration::from_millis(200));
    };
    fs::write(gadget.join("UDC"), udc.as_encoded_bytes())?;
    Ok(tty)
}

pub fn raw_tty(path: &str) -> io::Result<File> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)?;
    let fd = tty.as_raw_fd();
    // SAFETY: live tty fd, initialized termios after successful tcgetattr.
    unsafe {
        let mut term = std::mem::MaybeUninit::uninit();
        if libc::tcgetattr(fd, term.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut term = term.assume_init();
        libc::cfmakeraw(&mut term);
        // A missing host or an interrupted transfer must not strand PID 1.
        term.c_cc[libc::VMIN] = 0;
        term.c_cc[libc::VTIME] = 250;
        if libc::tcsetattr(fd, libc::TCSANOW, &term) != 0 || libc::fcntl(fd, libc::F_SETFL, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(tty)
}
