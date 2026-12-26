// SPDX-License-Identifier: MIT
//! Separate guest executable. No board identity overrides in phoenix-root.
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod root;
use root::{hex, mount, require};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Instant;

fn main() -> io::Result<()> {
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            && fs::canonicalize("/sys/class/udc/dummy_udc.0")?
                .starts_with("/sys/devices/platform/dummy_udc.0")
            && fs::canonicalize("/sys/devices/platform/dummy_hcd.0/driver")?.ends_with("dummy_hcd"),
        "guest dummy controller required",
    )?;
    let pin = fs::read_to_string("/pin")?;
    let start = Instant::now();
    let mut port = root::transport::acm(start, &pin)?;
    eprintln!("ACM greeting after {:?}", start.elapsed());
    let disk = root::receive(&mut port, 2 << 20, &pin)?;
    drop(port);
    let data = fs::read(&disk)?;
    require(hex(&Sha256::digest(data)) == pin, "zram readback")?;
    eprintln!("ACM verified zram readback");
    Err(Command::new("/frico-root-status").exec())
}
