// SPDX-License-Identifier: MIT
//! Diskless QEMU PID 1 only. No fixture inputs are linked into phoenix-root.
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod root;
use flate2::{Compression, write::GzEncoder};
use root::{hex, mount, require};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

const PAYLOAD: [u8; 4096] = [0x45; 4096];

fn sender(pin: &str, good: bool, case: &str) -> io::Result<fs::File> {
    let start = Instant::now();
    while !std::path::Path::new("/dev/ttyACM0").exists() {
        require(start.elapsed().as_secs() < 15, "no guest ACM")?;
        std::thread::sleep(Duration::from_millis(20));
    }
    require(
        fs::canonicalize("/sys/class/tty/ttyACM0")?
            .starts_with("/sys/devices/platform/dummy_hcd.0"),
        "unexpected host tty",
    )?;
    let mut tty = root::transport::raw_tty("/dev/ttyACM0")?;
    tty.write_all(b"?")?;
    let hello = format!("FRICO_ROOT_V1 {pin}\n");
    let mut got = vec![0; hello.len()];
    tty.read_exact(&mut got)?;
    require(got == hello.as_bytes(), "bad greeting")?;
    if matches!(case, "hot" | "empty") {
        // Keep the ACM endpoint open and withhold the gzip stream. Only the
        // independent monitor can respond before the first read times out.
        std::thread::sleep(Duration::from_millis(250));
        fs::create_dir("/battery")?;
        eprintln!("ACM withholding stream");
        if case == "hot" {
            fs::write("/battery/temp", "591\n")?;
        } else {
            fs::write("/battery/capacity", "0\n")?;
        }
        std::thread::sleep(Duration::from_secs(12));
        eprintln!("ACM missed emergency");
        return Err(io::Error::other("poll timeout"));
    }
    if case == "collision" {
        fs::create_dir("/battery")?;
        fs::write("/battery/temp", "591\n")?;
    }
    let mut data = PAYLOAD;
    if !good {
        data[0] ^= 1;
    }
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&data)?;
    tty.write_all(&gzip.finish()?)?;
    if good {
        let mut reply = [0; b"FRICO_ROOT_VERIFIED\n".len()];
        tty.read_exact(&mut reply)?;
        require(&reply == b"FRICO_ROOT_VERIFIED\n", "missing ACK")?;
    }
    // Retain the host endpoint until the receiver has consumed the stream.
    Ok(tty)
}

fn run() -> io::Result<()> {
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            && fs::canonicalize("/sys/class/udc/dummy_udc.0")?
                .starts_with("/sys/devices/platform/dummy_udc.0")
            && fs::canonicalize("/sys/devices/platform/dummy_hcd.0/driver")?.ends_with("dummy_hcd"),
        "dummy guest required",
    )?;
    let case = fs::read_to_string("/case")?;
    let good = matches!(case.as_str(), "good" | "boundary" | "handoff");
    if case == "boundary" {
        fs::create_dir("/battery")?;
        fs::write("/battery/temp", "590\n")?;
        fs::write("/battery/capacity", "1\n")?;
    }
    // Exercise the physical transport branch only inside the verified dummy
    // guest. Leave the real virt compatibility check intact for recovery.
    let test_monitor = case != "virt";
    if test_monitor {
        fs::write("/compatible", b"pico,phoenix\0qcom,sm8250\0")?;
        mount(
            "/compatible",
            "/sys/firmware/devicetree/base/compatible",
            "",
            libc::MS_BIND,
            "",
        )?;
    }
    let mut monitor = None;
    let pin = hex(&Sha256::digest(PAYLOAD));
    let expected = pin.clone();
    let scenario = case.clone();
    let host = std::thread::spawn(move || sender(&expected, good, &scenario));
    let result = root::stream_root(PAYLOAD.len() as u64, &pin, |pin| {
        if test_monitor {
            root::transport::open(pin, || {
                monitor = Some(root::battery::Monitor::start(std::path::Path::new(
                    "/battery",
                )));
            })
        } else {
            root::transport::acm(Instant::now(), pin)
        }
    });
    host.join().unwrap()?;
    let disk = match result {
        Ok(disk) => disk,
        Err(error) => {
            eprintln!("ACM failure: {error}");
            return Err(root::stream_failure(error, monitor, || {
                match case.as_str() {
                    "unsupported" => root::has_bootloader(b"bootloader-extra recovery\n\0"),
                    "virt" => root::phoenix_return_supported(),
                    _ => root::has_bootloader(b"recovery bootloader\n\0"),
                }
            }));
        }
    };
    require(
        good && fs::read(disk)? == PAYLOAD,
        "unexpected stream result",
    )?;
    eprintln!("ACM verified ACK and zram readback");
    if case == "handoff" {
        fs::create_dir("/battery")?;
        fs::write("/battery/capacity", "0\n")?;
    }
    root::battery::finish(monitor);
    Ok(())
}

fn main() {
    assert_eq!(std::process::id(), 1);
    root::power_off(run())
}
