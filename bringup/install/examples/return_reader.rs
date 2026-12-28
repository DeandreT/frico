// SPDX-License-Identifier: MIT
//! QEMU-only measurement. No plan, expected digests, installer or mount path.
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
pub(crate) mod inventory;

use inventory::{Partition, open_checked};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

const MIB: usize = 1 << 20;
const PREFIX: usize = 64 * MIB;
const TOTAL: usize = PREFIX + 1_908_736;
const ROLES: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

// Disk letters can change across boots. Report geometry in concrete LUN order.
pub(crate) fn scan(host: &Path) -> io::Result<Vec<Partition>> {
    let mut rows = inventory::partitions(Path::new("/sys"), host)?;
    require(rows.len() == 6, "six partitions")?;
    for row in &mut rows {
        let device = Path::new("/sys/class/block")
            .join(&row.disk)
            .join("device")
            .canonicalize()?;
        let lun = device
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit(':').next()?.parse::<u8>().ok())
            .filter(|&n| n < 6)
            .ok_or_else(inventory::invalid)?;
        require(
            device.starts_with(host) && Path::new("/dev").join(&row.node).exists(),
            "SCSI link",
        )?;
        row.disk = format!("sd{}", char::from(b'a' + lun));
    }
    rows.sort();
    for (i, row) in rows.iter().enumerate() {
        require(
            row.disk == format!("sd{}", char::from(b'a' + i as u8))
                && row.role == ROLES[i]
                && row.index == 1
                && row.start == 2048
                && row.sectors * 512 == if i == 0 { TOTAL as u64 } else { 2 * MIB as u64 },
            "generated layout",
        )?;
    }
    Ok(rows)
}

pub(crate) fn read_only(file: &File, initial: bool) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let mut ro: libc::c_int = 0;
    // SAFETY: live descriptor; Linux BLKROGET/SET take a pointer to an int.
    // The UFS model need not propagate the read-only backend into sd. Also
    // enforce the flag on this ephemeral guest partition before reading.
    unsafe {
        require(
            libc::fcntl(fd, libc::F_GETFL) & libc::O_ACCMODE == libc::O_RDONLY,
            "access mode",
        )?;
        require(libc::ioctl(fd, 0x125e, &mut ro) == 0, "BLKROGET")?;
        if initial && ro == 0 {
            let on: libc::c_int = 1;
            require(libc::ioctl(fd, 0x125d, &on) == 0, "guest read-only flag")?;
        }
        require(
            libc::ioctl(fd, 0x125e, &mut ro) == 0 && ro == 1,
            "writable partition",
        )
    }
}

pub(crate) fn discover() -> io::Result<(std::path::PathBuf, Vec<Partition>)> {
    let pci = Path::new("/sys/bus/pci/devices/0000:00:01.0");
    require(
        fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            && fs::read_to_string(pci.join("vendor"))?.trim() == "0x1b36"
            && fs::read_to_string(pci.join("device"))?.trim() == "0x0013",
        "QEMU virt UFS only",
    )?;
    let host = pci.canonicalize()?;
    let start = Instant::now();
    let rows = loop {
        match scan(&host) {
            Ok(rows) => break rows,
            Err(_) if start.elapsed() < Duration::from_secs(20) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e),
        }
    };
    Ok((host, rows))
}

fn main() -> io::Result<()> {
    let (host, rows) = discover()?;
    let files = rows
        .iter()
        .map(|r| open_checked(r, File::options().read(true)))
        .collect::<io::Result<Vec<_>>>()?;
    for file in &files {
        read_only(file, true)?;
    }
    let mut observations = Vec::new();
    for (row, mut file) in rows.iter().zip(&files) {
        let mut data = vec![0; row.sectors as usize * 512];
        file.read_exact(&mut data)?;
        require(file.read(&mut [0])? == 0, "extended partition")?;
        observations.push((row.role.as_str(), Sha256::digest(&data)));
        if row.role == "userdata" {
            for (name, bytes) in [
                ("header", &data[1024..1144]),
                ("identity", &data[1128..1144]),
                ("restored", &data[..8 * MIB]),
                ("survivor", &data[8 * MIB..PREFIX - 4096]),
                ("page", &data[PREFIX - 4096..PREFIX]),
                ("tail", &data[PREFIX..]),
            ] {
                observations.push((name, Sha256::digest(bytes)));
            }
        }
    }
    require(rows == scan(&host)?, "inventory changed")?;
    for (row, file) in rows.iter().zip(&files) {
        inventory::check_file(row, file)?;
        read_only(file, false)?;
    }
    println!(
        "READ_BOOT {}",
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
    );
    println!(
        "READ_HASH geometry {:x}",
        Sha256::digest(inventory::geometry(&rows)?)
    );
    for (name, hash) in observations {
        println!("READ_HASH {name} {hash:x}");
    }
    println!("READ_ONLY 6");
    Ok(())
}
