// SPDX-License-Identifier: MIT
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod exporter {
    include!("../../src/main.rs");

    pub(crate) mod shared {
        pub(crate) use super::inventory::*;
    }

    pub fn paced<'a>(
        port: &'a File,
        recipient: &'a RsaPublicKey,
    ) -> io::Result<impl FnMut(&[u8]) -> io::Result<()> + 'a> {
        records(
            Link {
                out: port,
                input: port.try_clone()?,
                credit: Some(WINDOW),
            },
            recipient,
        )
    }

    pub fn chunks(
        file: &File,
        bytes: u64,
        mut check: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        image(file, bytes, &mut vec![0; CHUNK], &mut check)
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
#[allow(dead_code)]
#[path = "../../../install/src/plan.rs"]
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
