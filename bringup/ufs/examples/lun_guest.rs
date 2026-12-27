// SPDX-License-Identifier: MIT
//! Private QEMU fixture. No paths, payloads or plans are accepted from a peer.
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod exporter {
    include!("../src/main.rs");

    pub(crate) mod shared {
        pub(crate) use super::inventory::*;
    }

    pub fn capture(rows: &[Partition]) -> io::Result<Vec<Vec<u8>>> {
        select(rows)?
            .into_iter()
            .map(|p| {
                let mut data = vec![0; p.sectors as usize * 512];
                open_partition(p)?.read_exact(&mut data)?;
                Ok(data)
            })
            .collect()
    }
}
use exporter::shared as inventory;
use inventory::{Partition, geometry, open_checked};
#[path = "../../install/src/plan.rs"]
mod plan;
use plan::{Plan, hash};

const MIB: usize = 1 << 20;
const ROLES: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];

fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn controller() -> io::Result<PathBuf> {
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0"),
        "requires QEMU virt",
    )?;
    let mut found = Vec::new();
    for entry in fs::read_dir("/sys/bus/pci/devices")? {
        let path = entry?.path();
        if fs::read_to_string(path.join("vendor"))?.trim() == "0x1b36"
            && fs::read_to_string(path.join("device"))?.trim() == "0x0013"
        {
            found.push(path.canonicalize()?);
        }
    }
    require(found.len() == 1, "expected one QEMU PCI UFS controller")?;
    Ok(found.remove(0))
}

fn read(p: &Partition) -> io::Result<Vec<u8>> {
    let mut data = vec![0; 2 * MIB];
    open_checked(p, File::options().read(true))?.read_exact(&mut data)?;
    Ok(data)
}

fn discover(host: &Path) -> io::Result<Vec<Partition>> {
    let sys = Path::new("/sys");
    let start = Instant::now();
    let rows = loop {
        if let Ok(rows) = inventory::partitions(sys, host)
            && rows.len() == ROLES.len()
            && rows
                .iter()
                .all(|p| Path::new("/dev").join(&p.node).exists())
        {
            break rows;
        }
        require(
            start.elapsed() < Duration::from_secs(15),
            "six LUNs unavailable",
        )?;
        std::thread::sleep(Duration::from_millis(100));
    };
    for (lun, role) in ROLES.iter().enumerate() {
        let p = rows
            .iter()
            .find(|p| p.role == *role)
            .ok_or_else(inventory::invalid)?;
        let disk = sys.join("class/block").join(&p.disk);
        let scsi = disk.join("device").canonicalize()?;
        let address = scsi.file_name().unwrap().to_string_lossy();
        require(
            address.rsplit(':').next() == Some(lun.to_string().as_str()),
            "wrong SCSI LUN",
        )?;
        for field in ["logical_block_size", "physical_block_size"] {
            require(
                fs::read_to_string(disk.join("queue").join(field))?.trim() == "4096",
                "expected 4K disk",
            )?;
        }
        require(
            p.index == 1 && p.start == 2048 && p.sectors == 4096,
            "GPT to sysfs scaling",
        )?;
        require(
            read(p)? == vec![lun as u8 + 1; 2 * MIB],
            "not a synthetic partition",
        )?;
    }
    Ok(rows)
}

// Build local test vectors from the guest's actual disk letters. No transport
// or authentication changes: the separate ACM fixture exercises those layers.
fn vector(
    rows: &[Partition],
    boot: bool,
    bytes: &[u8],
    context: Option<&[Vec<u8>]>,
) -> io::Result<Vec<u8>> {
    let mut raw = if context.is_some() {
        b"FRICOR01".to_vec()
    } else {
        b"FRICOI01".to_vec()
    };
    raw.push(boot as u8);
    raw.extend((bytes.len() as u64).to_le_bytes());
    raw.extend(hash(&geometry(rows)?));
    raw.extend([0x42; 16]);
    raw.extend(hash(bytes));
    if let Some(images) = context {
        for image in images {
            raw.extend(hash(image));
        }
    }
    Ok(raw)
}

fn apply(host: &Path, rows: &[Partition], raw: &[u8], data: &[u8]) -> io::Result<()> {
    let plan = Plan::parse(raw)?;
    let (p, state) = plan.select(rows)?;
    if plan.boot {
        plan.check_state(&open_checked(state, File::options().read(true))?)?;
    }
    let mut disk = open_checked(p, File::options().read(true).write(true))?;
    plan.check_context(rows, &disk)?;
    require(
        inventory::partitions(Path::new("/sys"), host)? == rows,
        "changed inventory",
    )?;
    plan.deliver(&mut disk, |offset, chunk| {
        require(
            offset == 0 && data.len() == chunk.len(),
            "unexpected fixture chunk",
        )?;
        chunk.copy_from_slice(data);
        Ok(())
    })?;
    disk.sync_all()?;
    // SAFETY: BLKFLSBUF on the checked exclusive guest partition, no pointer.
    if unsafe { libc::ioctl(disk.as_raw_fd(), 0x1261, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    plan.verify(&mut disk)
}

fn main() -> io::Result<()> {
    let host = controller()?;
    let rows = discover(&host)?;
    let original = exporter::capture(&rows)?;
    require(
        original.iter().map(|v| v[0]).eq([5, 2, 3, 4]),
        "wrong export roles",
    )?;
    println!("PCI UFS: six 4K LUNs, checked export and sector scaling");
    let mut state = [0x33; 4096];
    state[1080..1082].copy_from_slice(&[0x53, 0xef]);
    state[1128..1144].fill(0x42);
    let boot = [0x77; 8192];
    let install = vector(&rows, true, &boot, None)?;
    let plan = Plan::parse(&install)?;
    let (_, userdata) = plan.select(&rows)?;
    require(
        plan.check_state(&open_checked(userdata, File::options().read(true))?)
            .is_err(),
        "accepted unstaged state",
    )?;
    apply(&host, &rows, &vector(&rows, false, &state, None)?, &state)?;
    apply(&host, &rows, &install, &boot)?;
    let mut expected = original.clone();
    expected[0][..boot.len()].copy_from_slice(&boot);
    require(
        exporter::capture(&rows)? == expected,
        "post-install capture or tail",
    )?;
    let restore = vector(&rows, true, &original[0], Some(&expected))?;
    let mut bad = restore.clone();
    *bad.last_mut().unwrap() ^= 1;
    let (target, _) = plan.select(&rows)?;
    require(
        Plan::parse(&bad)?
            .check_context(&rows, &open_checked(target, File::options().read(true))?)
            .is_err(),
        "accepted wrong vbmeta",
    )?;
    apply(&host, &rows, &restore, &original[0])?;
    require(
        exporter::capture(&rows)? == original,
        "boot return mismatch",
    )?;
    println!("PCI UFS: staged state, paired boot, rejected wrong context, restored whole boot");
    Ok(())
}
