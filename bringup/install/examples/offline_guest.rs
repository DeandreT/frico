// SPDX-License-Identifier: MIT
//! Generated QEMU fixture only. No device arguments or real inventory.
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
mod guest {
    use super::inventory;
    include!("../../ufs/examples/lun/shared.rs");
    pub(super) fn setup() -> io::Result<PathBuf> {
        controller()
    }
}
#[cfg(feature = "guest-fixture")]
#[path = "offline_guest/admission.rs"]
mod admission;
#[cfg(feature = "guest-fixture")]
#[path = "../src/frame_admission.rs"]
mod frame_admission;
#[cfg(feature = "guest-fixture")]
#[path = "../src/frame_receive.rs"]
mod frame_receive;
#[cfg(feature = "guest-fixture")]
#[path = "../src/frame_stage.rs"]
mod frame_stage;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "../../full/src/transport.rs"]
mod transport;
#[cfg(feature = "guest-fixture")]
fn mount(_: &str, _: &str, _: &str, _: libc::c_ulong, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
#[cfg(feature = "guest-fixture")]
#[path = "../src/state_generation.rs"]
mod generation;
#[cfg(feature = "guest-fixture")]
#[path = "offline_guest/migration.rs"]
mod migration;
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;
#[cfg(feature = "guest-fixture")]
#[allow(dead_code)]
#[path = "frame_wire/reader.rs"]
mod reader;
use plan::state_spec;
#[path = "../tests/offline/volume.rs"]
mod volume;

use inventory::{Partition, open_checked};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};
use volume::Volume;

fn require(ok: bool, msg: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}

fn seed(path: &Path) -> io::Result<()> {
    // Equivalent of the installed first boot, separate from all update paths.
    let root = File::open(path)?;
    let mut enable = [0u32; 32];
    enable[..3].copy_from_slice(&[1, 1, 4096]);
    // SAFETY: fixed 128-byte fsverity_enable_arg with no nested pointers.
    if unsafe { libc::ioctl(root.as_raw_fd(), 0x40806685, enable.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn witness(path: &str) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(b"guest witness")?;
    file.sync_all()?;
    File::open("/state")?.sync_all()
}

fn run() -> io::Result<()> {
    require(std::process::id() == 1, "guest init only")?;
    let host = guest::setup()?;
    let start = Instant::now();
    let rows = loop {
        if let Ok(rows) = inventory::partitions(Path::new("/sys"), &host)
            && rows.len() == 6
            && rows
                .iter()
                .all(|r| Path::new("/dev").join(&r.node).exists())
        {
            break rows;
        }
        require(start.elapsed().as_secs() < 15, "inventory timeout")?;
        std::thread::sleep(Duration::from_millis(100));
    };
    fs::create_dir("/state")?;
    let mode = fs::read_to_string("/case")?;
    #[cfg(feature = "guest-fixture")]
    if mode.starts_with("admit-") || mode.starts_with("receive-") {
        admission::exercise(&mode)?;
        eprintln!("OFFLINE_PASS {mode}");
        return Ok(());
    }
    let mut target = None;
    for (lun, role) in ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"]
        .iter()
        .enumerate()
    {
        let p = rows
            .iter()
            .find(|p| p.role == *role)
            .ok_or_else(inventory::invalid)?;
        let disk = Path::new("/sys/class/block").join(&p.disk);
        let addr = disk.join("device").canonicalize()?;
        require(
            addr.to_string_lossy().ends_with(&format!(":{lun}"))
                && p.index == 1
                && p.start == 2048
                && p.sectors == if lun == 0 { 20480 } else { 4096 },
            "synthetic geometry",
        )?;
        if lun == 0 {
            target = Some(p);
        }
    }
    let raw = fs::read("/state.plan")?;
    let mut v = Volume {
        host: &host,
        rows: &rows,
        target: target.unwrap(),
        spec: state_spec::parse(&raw)?,
        size: 65536,
    };
    match mode.as_str() {
        #[cfg(feature = "guest-fixture")]
        case if case.starts_with("generation-") => migration::exercise(&v, case)?,
        "guard" | "dirty" | "duplicate" => {
            let why = match mode.as_str() {
                "guard" => "state guard mismatch",
                "duplicate" => "duplicate UUID",
                _ => "unclean ext4",
            };
            require(
                v.update(|| unreachable!()).unwrap_err().to_string() == why,
                "wrong rejection",
            )?;
        }
        "seed" => {
            require(
                v.update(|| unreachable!()).unwrap_err().raw_os_error() == Some(libc::ENODATA),
                "missing verity",
            )?;
            v.mounted(true, || {
                seed(Path::new("/state/frame.btrfs"))?;
                v.original()
            })?;
        }
        "reject" => {
            let target = v.target;
            v.target = rows.iter().find(|p| p.role == "boot").unwrap();
            require(v.offline().is_err(), "accepted boot")?;
            v.target = target;
            let alias = File::open(Path::new("/dev").join(&target.disk))?;
            require(v.offline().is_err(), "accepted raw parent")?;
            drop(alias);
            v.mounted(false, || {
                require(
                    v.offline().unwrap_err().raw_os_error() == Some(libc::EBUSY),
                    "mounted admission",
                )
            })?;
            v.spec.identity = "00000000000000000000000000000000";
            require(v.offline().is_err(), "accepted UUID")?;
            v.spec = state_spec::parse(&raw)?;
            v.spec.prefix = v.spec.prefix.map(|n| n - 4096);
            require(v.offline().is_err(), "accepted extent")?;
            v.spec = state_spec::parse(&raw)?;
            v.size += 1;
            require(
                v.update(|| unreachable!()).unwrap_err().to_string() == "root attributes",
                "wrong size",
            )?;
            v.size -= 1;
            v.spec.measurement = "0000000000000000000000000000000000000000000000000000000000000000";
            require(
                v.update(|| unreachable!()).unwrap_err().to_string() == "root measurement",
                "wrong digest",
            )?;
        }
        "exercise" => {
            v.update(|| witness("/state/probe"))?;
            require(
                v.update(|| witness("/state/probe")).unwrap_err().kind()
                    == io::ErrorKind::AlreadyExists,
                "create collision",
            )?;
            v.mounted(false, || {
                v.original()?;
                require(fs::read("/state/probe")? == b"guest witness", "readback")
            })?;
        }
        "interrupt" => v.update(|| {
            witness("/state/interrupted")?;
            eprintln!("OFFLINE_CUT");
            loop {
                std::thread::park();
            }
        })?,
        _ => return Err(inventory::invalid()),
    }
    eprintln!("OFFLINE_PASS {mode}");
    Ok(())
}

fn main() {
    if std::process::id() != 1 {
        return;
    }
    if let Err(err) = run() {
        eprintln!("OFFLINE_FAIL {err}");
        return;
    }
    // SAFETY: only the verified QEMU init reaches this point.
    unsafe {
        libc::reboot(libc::RB_POWER_OFF);
    }
}
