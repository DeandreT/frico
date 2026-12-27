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

fn sender(pin: &str, good: bool) -> io::Result<fs::File> {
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
    let good = case == "good";
    let pin = hex(&Sha256::digest(PAYLOAD));
    let expected = pin.clone();
    let host = std::thread::spawn(move || sender(&expected, good));
    let result = root::stream_root(PAYLOAD.len() as u64, &pin, |pin| {
        root::transport::acm(Instant::now(), pin)
    });
    host.join().unwrap()?;
    let disk = result.map_err(|error| {
        root::stream_failure(error, || match case.as_str() {
            "unsupported" => root::has_bootloader(b"bootloader-extra recovery\n\0"),
            "virt" => root::phoenix_return_supported(),
            _ => root::has_bootloader(b"recovery bootloader\n\0"),
        })
    })?;
    require(
        good && fs::read(disk)? == PAYLOAD,
        "unexpected stream result",
    )?;
    eprintln!("ACM verified ACK and zram readback");
    Ok(())
}

fn main() {
    assert_eq!(std::process::id(), 1);
    root::power_off(run())
}
