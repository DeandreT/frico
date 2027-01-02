// SPDX-License-Identifier: MIT
//! Standalone RAM PID 1. No transfer, selection or receipt.
#[path = "../src/frame_admission.rs"]
mod frame_admission;
#[allow(dead_code)]
#[path = "../src/frame_inputs.rs"]
mod frame_inputs;
#[allow(dead_code)]
#[path = "../src/frame_stage.rs"]
mod frame_stage;
#[allow(dead_code)]
#[path = "../src/state_generation.rs"]
mod generation;
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;
#[allow(dead_code)]
#[path = "frame_wire/reader.rs"]
mod reader;
#[path = "../src/runtime.rs"]
mod runtime;
#[path = "frame_inspect/state.rs"]
mod state;
#[allow(dead_code)]
#[path = "../tests/offline/volume.rs"]
mod volume;

use generation::Measurement;
use inventory::{Partition, open_checked};
use plan::state_spec;
use runtime::require;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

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

fn root_file(path: &Path, dev: u64, length: u64) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME)
        .open(path)?;
    let m = file.metadata()?;
    require(
        m.is_file() && m.nlink() == 1 && m.len() == length && m.dev() == dev,
        "Frame file attributes",
    )?;
    Ok(file)
}

fn inspect(raw: &[u8], local: frame_admission::Trusted<'_>) -> io::Result<()> {
    let length = local.installed_length;
    let binding = local.binding;
    frame_admission::admit(
        raw,
        local,
        controller,
        |expected| {
            // Admission has measured frame.btrfs and validated the binding.
            let root = Path::new("/state");
            let dev = root.metadata()?.dev();
            let mut original = root_file(&root.join("frame.btrfs"), dev, length)?;
            let mut digest = Sha256::new();
            require(
                io::copy(&mut original, &mut digest)? == length
                    && digest.finalize()[..] == binding[32..64],
                "original Frame readback",
            )?;
            let m = Measurement(expected.measurement);
            let file = root_file(&m.frame(root), dev, expected.size)?;
            let meta = file.metadata()?;
            require(
                meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o7777 == 0o400,
                "published Frame metadata",
            )?;
            frame_stage::verify(
                &file,
                frame_stage::Expected {
                    size: expected.size,
                    sha256: expected.sha256,
                    measurement: expected.measurement,
                },
            )?;
            state::compare(root, m)
        },
        |_, _, recheck| recheck(),
    )
}

fn run() -> io::Result<()> {
    require(cfg!(target_arch = "aarch64"), "ARM64 only")?;
    runtime::exclude(&["/frame.key", "/install.plan", "/install.key"])?;
    let raw = frame_inputs::record("/frame.plan", 83_000)?;
    let trust = frame_inputs::record("/frame.trust", 1024)?;
    fs::create_dir("/state")?;
    inspect(&raw, frame_inputs::trusted(&trust)?)?;
    eprintln!("Frame inspection: current match");
    Ok(())
}

fn main() {
    runtime::start(run)
}
