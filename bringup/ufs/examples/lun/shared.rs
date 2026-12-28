// SPDX-License-Identifier: MIT
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use inventory::{Partition, open_checked};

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

fn discover(host: &Path, indexed: bool) -> io::Result<Vec<Partition>> {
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
        let mut expected = vec![lun as u8 + 1; 2 * MIB];
        if indexed {
            expected[MIB..].fill(lun as u8 + 17);
        }
        require(read(p)? == expected, "not a synthetic partition")?;
    }
    Ok(rows)
}
