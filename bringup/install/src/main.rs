// SPDX-License-Identifier: MIT
//! A separate temporary PID 1. The wire cannot name a disk, length or offset.
mod runtime;
#[cfg(feature = "wire-fixture")]
use runtime::battery_fixture;
#[cfg(any(not(feature = "guest-fixture"), feature = "wire-fixture"))]
use runtime::mount;
use runtime::{EMERGENCY, require};
#[path = "../../ufs/src/inventory.rs"]
#[cfg_attr(feature = "guest-fixture", allow(dead_code))]
mod inventory;
mod plan;
#[cfg(any(test, not(feature = "guest-fixture"), feature = "wire-fixture"))]
mod protocol;
#[cfg(any(not(feature = "guest-fixture"), feature = "wire-fixture"))]
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;

use inventory::{Partition, open_checked};
use plan::Plan;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(not(feature = "guest-fixture"))]
fn scan() -> io::Result<Vec<Partition>> {
    inventory::inventory(Path::new("/sys"))
}

#[cfg(feature = "guest-fixture")]
fn scan() -> io::Result<Vec<Partition>> {
    let sys = Path::new("/sys");
    let host = sys.join("class/block/nvme0n1").canonicalize()?;
    let mut rows = inventory::partitions(sys, &host)?;
    // Normalize the synthetic disk letter to the #429 test inventory only.
    for row in &mut rows {
        row.disk = "sda".into();
    }
    Ok(rows)
}

fn install(plan: &Plan, receive: impl FnMut(u64, &mut [u8]) -> io::Result<()>) -> io::Result<()> {
    let start = Instant::now();
    let rows = loop {
        match scan() {
            Ok(rows) if plan.select(&rows).is_ok() => break rows,
            _ if start.elapsed() < Duration::from_secs(45) => {
                std::thread::sleep(Duration::from_millis(250))
            }
            _ => return Err(io::Error::other("no matching inventory")),
        }
    };
    let (target, state) = plan.select(&rows)?;
    let staged = if plan.boot {
        Some(open_checked(state, File::options().read(true))?)
    } else {
        None
    };
    let disk = open_checked(target, File::options().read(true).write(true))?;
    #[cfg(feature = "wire-fixture")]
    let disk = battery_fixture::Io::Disk(disk);
    let mut disk = disk;
    if let Some(data) = &staged {
        plan.admit_boot(&rows, &disk, data)?;
    }
    require(scan()? == rows, "inventory changed")?;
    eprintln!("phoenix-install: writing paired {}", target.role);
    let delivered = plan.deliver_checked(&mut disk, receive, |disk| {
        if plan.guarded() {
            require(scan()? == rows, "inventory changed before boot commit")?;
            plan.admit_boot(&rows, disk, staged.as_ref().ok_or_else(inventory::invalid)?)?;
            require(!EMERGENCY.load(Ordering::Acquire), "emergency shutdown")?;
        }
        Ok(())
    });
    // Also flush a partially completed state transfer before poweroff.
    disk.sync_all()?;
    delivered?;
    // SAFETY: Linux BLKFLSBUF takes no pointer, on this exclusive partition
    // only. Drop cached pages so readback reaches the block layer.
    if unsafe { libc::ioctl(disk.as_raw_fd(), 0x1261, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    eprintln!("phoenix-install: verifying written extent");
    plan.verify(&mut disk)?;
    if plan.guarded() {
        inventory::check_file(target, &disk)?;
        if !plan.boot {
            plan.check_state(&disk)?;
        }
    }
    require(scan()? == rows, "inventory changed during transfer")?;
    // A worker requesting shutdown must not wait for a blocked disk. If
    // the syscall stalls or returns, don't report the interrupted install.
    require(!EMERGENCY.load(Ordering::Acquire), "emergency shutdown")?;
    eprintln!("phoenix-install: verified {} {}", target.role, plan.bytes);
    Ok(())
}

#[cfg(any(not(feature = "guest-fixture"), feature = "wire-fixture"))]
fn run() -> io::Result<()> {
    eprintln!("FRICO_GUARDED_INSTALL_V2");
    let raw = fs::read("/install.plan")?;
    let plan = Plan::parse(&raw)?;
    let key = fs::read("/install.key")?
        .try_into()
        .map_err(|_| io::Error::other("key length"))?;
    #[cfg(not(feature = "guest-fixture"))]
    let mut tty = transport::gadget(Instant::now())?;
    #[cfg(feature = "wire-fixture")]
    let mut tty = {
        use std::io::Write;
        // The full-size fixture uses a bulk virtual console instead of
        // emulating a UART interrupt for every few bytes.
        let mut port = transport::raw_tty(if Path::new("/bulk-wire").exists() {
            "/dev/hvc0"
        } else {
            "/dev/ttyAMA0"
        })?;
        port.write_all(b"READY\n")?;
        battery_fixture::Io::Wire(port)
    };
    let result = protocol::session(&mut tty, &key, &raw, |stream| {
        install(&plan, |_, data| stream.read_exact(data))
    });
    #[cfg(feature = "wire-fixture")]
    {
        use std::io::Write;
        match &result {
            Ok(()) => tty.write_all(b"ACKED\n")?,
            Err(e) => writeln!(tty, "FAILED: {:?}", e.kind())?,
        }
        // SAFETY: live tty descriptor; drain fixture diagnostics before poweroff.
        unsafe {
            libc::tcdrain(tty.as_raw_fd());
        }
    }
    result
}

#[cfg(all(feature = "guest-fixture", not(feature = "wire-fixture")))]
fn run() -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let plan = Plan::parse(&fs::read("/install.plan")?)?;
    let start = Instant::now();
    while !Path::new("/dev/sda").exists() {
        require(start.elapsed().as_secs() < 30, "missing fixture source")?;
        std::thread::sleep(Duration::from_millis(100));
    }
    require(
        fs::read_to_string("/sys/block/sda/ro")?.trim() == "1",
        "fixture input must be read-only",
    )?;
    let source = File::open("/dev/sda")?;
    install(&plan, |offset, data| source.read_exact_at(data, offset))
}

fn main() {
    runtime::start(|| {
        runtime::exclude(&["/frame.plan", "/frame.key", "/frame.trust"])?;
        run()
    })
}

#[cfg(test)]
mod tests;
