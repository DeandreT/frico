// SPDX-License-Identifier: MIT
//! Diskless dummy_hcd only. Both USB ends run here; vport connects the verifier.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[path = "../src/preservation_transport.rs"]
mod acm;
#[path = "../../full/src/battery.rs"]
mod battery;
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod gadget;

const GEOMETRY: &[u8] = b"sda 1 2048 264 userdata\n";
const SIZE: usize = 2 * 65536 + 4096;
const WIRE: usize = 13 + 384 + GEOMETRY.len() + 8 + SIZE + 32 + 8 + 5 * 20;

#[allow(dead_code)]
mod fixture {
    include!("../src/main.rs");

    pub fn emit(port: super::acm::Port<'_>) -> io::Result<()> {
        let key = RsaPublicKey::from_public_key_der(&fs::read("/recipient.der")?)
            .map_err(|_| invalid())?;
        let mut send = records(
            Link {
                out: port,
                input: port,
                credit: Some(WINDOW),
            },
            &key,
        )?;
        send(super::GEOMETRY)?;
        send(b"userdata")?;
        let mut data = vec![0x71; super::SIZE];
        data[2 * WINDOW..].fill(0x93);
        image(&data[..], data.len() as u64, &mut vec![0; CHUNK], &mut send)?;
        send(b"complete")
    }
}

fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn mount(src: &str, dst: &str, kind: &str, flags: libc::c_ulong, opts: &str) -> io::Result<()> {
    require(
        src == "configfs"
            && dst == "/sys/kernel/config"
            && kind == src
            && flags == libc::MS_NODEV
            && opts.is_empty(),
        "configfs only",
    )?;
    require(
        std::process::Command::new("/busybox")
            .args(["mount", "-t", kind, "-o", "nodev", src, dst])
            .status()?
            .success(),
        "configfs mount",
    )
}

fn relay(case: &str, emitted: mpsc::Receiver<()>) -> io::Result<()> {
    let mut pipe = File::options()
        .read(true)
        .write(true)
        .open("/dev/vport0p1")?;
    let mut hello = [0; acm::START.len()];
    pipe.read_exact(&mut hello)?;
    let start = Instant::now();
    while !Path::new("/dev/ttyACM0").exists() {
        require(start.elapsed() < Duration::from_secs(10), "enumeration")?;
        std::thread::sleep(Duration::from_millis(20));
    }
    require(
        fs::canonicalize("/sys/class/tty/ttyACM0")?
            .starts_with("/sys/devices/platform/dummy_hcd.0"),
        "dummy host only",
    )?;
    if case == "unopened" {
        println!("ACM unopened");
        loop {
            std::thread::park();
        }
    }
    let mut host = gadget::raw_tty("/dev/ttyACM0")?;
    if case == "malformed" {
        hello[0] ^= 1;
    }
    host.write_all(&hello)?;
    if case == "malformed" {
        loop {
            std::thread::park();
        }
    }
    for i in 1..=2 {
        let mut window = vec![0; 65536];
        host.read_exact(&mut window)?;
        pipe.write_all(&window)?;
        let mut ack = [0];
        pipe.read_exact(&mut ack)?;
        require(ack == [6], "credit")?;
        if case == "withheld" {
            println!("ACM withheld {i}");
            loop {
                std::thread::park();
            }
        }
        host.write_all(&ack)?;
    }
    // Do not even read the last short record from ttyACM until the sender
    // returned locally. No sleep or tty drain stands in for delivery.
    let mut tail = vec![0; WIRE - 2 * 65536 - 28];
    host.read_exact(&mut tail)?;
    pipe.write_all(&tail)?;
    emitted.recv().map_err(io::Error::other)?;
    let mut complete = [0; 28];
    host.read_exact(&mut complete)?;
    if case == "corrupt" {
        complete[27] ^= 1;
    }
    pipe.write_all(&complete)?;
    println!("ACM forwarded {WIRE} credits=2");
    if case == "disconnect" {
        // Let the verifier finish consuming the last frame before detach.
        let mut signal = [0];
        pipe.read_exact(&mut signal)?;
        require(signal == *b"x", "disconnect stimulus")?;
        fs::write("/sys/kernel/config/usb_gadget/frico-root/UDC", "\n")?;
    } else if case != "corrupt" {
        let mut receipt = [0];
        pipe.read_exact(&mut receipt)?;
        require(receipt == *b".", "terminal byte")?;
        println!("ACM relay receipt");
        match case {
            "absent" => (),
            "emergency" => fs::rename("/hot", "/battery/temp")?,
            "bad" => host.write_all(b"!")?,
            "success" => host.write_all(&receipt)?,
            _ => return Err(io::Error::other("case")),
        }
    }
    loop {
        std::thread::park();
    }
}

fn power_off(result: io::Result<()>) -> ! {
    if result.is_err() {
        println!("ACM battery emergency");
    }
    // SAFETY: only the guarded diskless guest PID 1 calls this.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::park();
    }
}

fn expired(phase: acm::Phase) -> ! {
    println!("ACM timeout {phase:?}");
    power_off(Ok(()))
}

fn main() -> io::Result<()> {
    require(
        std::process::id() == 1
            && fs::read("/sys/firmware/devicetree/base/compatible")?
                .starts_with(b"linux,dummy-virt\0")
            && fs::canonicalize("/sys/class/udc/dummy_udc.0")?
                .starts_with("/sys/devices/platform/dummy_udc.0")
            && fs::canonicalize("/sys/devices/platform/dummy_hcd.0/driver")?.ends_with("dummy_hcd"),
        "requires dummy guest",
    )?;
    let case = fs::read_to_string("/case")?;
    let monitor = battery::Monitor::start(Path::new("/battery"));
    let port = gadget::gadget(Instant::now())?;
    let (tx, rx) = mpsc::channel();
    let late = case == "emergency";
    std::thread::spawn(move || {
        if relay(&case, rx).is_err() {
            println!("ACM relay failed");
        }
    });
    let limits = acm::Limits {
        greeting: Duration::from_secs(5),
        total: Duration::from_secs(30),
        idle: Duration::from_secs(5),
        receipt: Duration::from_secs(if late { 12 } else { 3 }),
    };
    let result = acm::session(&port, limits, expired, |link| {
        fixture::emit(link)?;
        println!("ACM emitted");
        tx.send(()).map_err(io::Error::other)
    });
    match result {
        Ok(()) => println!("ACM confirmed"),
        Err((phase, error)) => println!("ACM failed {phase:?} {:?}", error.kind()),
    }
    battery::finish(Some(monitor));
    power_off(Ok(()))
}
