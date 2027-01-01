// SPDX-License-Identifier: MIT
//! Separate file-only PID 1. No raw plan dispatch or boot selection.
mod frame_admission;
mod frame_inputs;
mod frame_receive;
mod frame_stage;
#[path = "state_generation.rs"]
mod generation;
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
mod plan;
#[allow(dead_code)]
mod protocol;
#[allow(dead_code)]
#[path = "../examples/frame_wire/reader.rs"]
mod reader;
mod runtime;
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;
#[allow(dead_code)]
#[path = "../tests/offline/volume.rs"]
mod volume;

use inventory::{Partition, open_checked};
use plan::state_spec;
use runtime::{EMERGENCY, mount, require};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
mod guest {
    use super::inventory;
    include!("../../ufs/examples/lun/shared.rs");
    pub(super) fn setup() -> io::Result<PathBuf> {
        controller()
    }
}

fn controller() -> io::Result<PathBuf> {
    #[cfg(feature = "guest-fixture")]
    return guest::setup();
    #[cfg(not(feature = "guest-fixture"))]
    inventory::phoenix_controller(Path::new("/sys"))
}

fn connect() -> io::Result<File> {
    #[cfg(not(feature = "guest-fixture"))]
    return transport::gadget(Instant::now());
    #[cfg(feature = "guest-fixture")]
    {
        use std::io::Write;
        let mut port = transport::raw_tty("/dev/hvc0")?;
        port.write_all(b"READY\n")?;
        Ok(port)
    }
}

fn run() -> io::Result<()> {
    require(cfg!(target_arch = "aarch64"), "ARM64 only")?;
    #[cfg(not(feature = "guest-fixture"))]
    eprintln!("FRICO_FRAME_RECEIVE_V1");
    #[cfg(feature = "guest-fixture")]
    eprintln!("FRICO_FRAME_FIXTURE_V1");
    runtime::exclude(&["/install.plan", "/install.key"])?;
    let raw = frame_inputs::record("/frame.plan", 83_000)?;
    let trust = frame_inputs::record("/frame.trust", 1024)?;
    let local = frame_inputs::trusted(&trust)?;
    let key = frame_inputs::key(&frame_inputs::record("/frame.key", 32)?)?;
    fs::create_dir("/state")?;
    // Allow asynchronous UFS discovery only before the single admission.
    // All later scans must match immediately; never restart a transfer.
    let start = Instant::now();
    while !controller()
        .and_then(|host| inventory::partitions(Path::new("/sys"), &host))
        .is_ok_and(|rows| {
            rows.len() >= 6
                && rows
                    .iter()
                    .all(|p| Path::new("/dev").join(&p.node).exists())
                && inventory::geometry(&rows).is_ok_and(|g| plan::hash(&g) == local.geometry)
        })
    {
        require(
            start.elapsed() < Duration::from_secs(45),
            "Frame inventory unavailable",
        )?;
        std::thread::sleep(Duration::from_millis(250));
    }
    frame_receive::receive(&raw, local, controller, connect, &key, |_| {
        require(!EMERGENCY.load(Ordering::Acquire), "emergency shutdown")
    })
    .map_err(|(phase, error)| io::Error::other(format!("Frame {phase:?}: {error}")))?;
    eprintln!("Frame receipt acknowledged");
    Ok(())
}

fn main() {
    runtime::start(run)
}
