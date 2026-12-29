// SPDX-License-Identifier: MIT
//! Canonical names describe layout only. Actual checked opens always use node/dev.
use super::*;
use final_boot::Claim;
use session_source::Inventory;
use std::collections::BTreeMap;
use std::os::fd::AsRawFd;

fn sectors(lun: usize) -> u64 {
    match lun {
        0 => SECTORS,
        4 => BOOT as u64 / 512,
        _ => 4096,
    }
}

fn canonical(mut raw: Inventory) -> io::Result<Inventory> {
    require(
        raw.rows.len() == 6
            && raw
                .links
                .keys()
                .map(String::as_str)
                .eq(["sda", "sdb", "sdc", "sdd", "sde", "sdf"]),
        "six raw disks",
    )?;
    for row in &mut raw.rows {
        let lun = *raw.links.get(&row.disk).ok_or_else(inventory::invalid)?;
        require(
            lun < 6 && row.node == format!("{}1", row.disk),
            "raw binding",
        )?;
        row.disk = format!("sd{}", char::from(b'a' + lun as u8));
    }
    raw.rows.sort();
    for (i, p) in raw.rows.iter().enumerate() {
        require(
            p.disk == format!("sd{}", char::from(b'a' + i as u8))
                && p.index == 1
                && p.start == 2048
                && p.role == ROLES[i]
                && p.sectors == sectors(i)
                && !raw.rows[..i]
                    .iter()
                    .any(|q| q.dev == p.dev || q.node == p.node),
            "generated LUN layout",
        )?;
    }
    raw.links = raw
        .rows
        .iter()
        .enumerate()
        .map(|(i, p)| (p.disk.clone(), i as u32))
        .collect();
    Ok(raw)
}

#[derive(PartialEq)]
struct Raw {
    inventory: Inventory,
    sequence: Vec<u64>,
}

fn inspect(host: &Path) -> io::Result<Raw> {
    require(controller()? == host, "controller changed")?;
    let inventory = session_source::scan(Path::new("/sys"), host)?;
    quiet::holders(&inventory.rows)?;
    let mut sequence = vec![];
    for row in &inventory.rows {
        let disk = Path::new("/sys/class/block").join(&row.disk);
        for field in ["queue/logical_block_size", "queue/physical_block_size"] {
            require(
                fs::read_to_string(disk.join(field))?.trim() == "4096",
                "4K disk",
            )?;
        }
        require(
            Path::new("/dev").join(&row.node).exists(),
            "partition unavailable",
        )?;
        sequence.push(
            fs::read_to_string(disk.join("diskseq"))?
                .trim()
                .parse()
                .map_err(|_| inventory::invalid())?,
        );
    }
    Ok(Raw {
        inventory,
        sequence,
    })
}

pub(super) struct Disks {
    host: PathBuf,
    raw: Raw,
    writable: Option<usize>,
    held: BTreeMap<String, File>,
}

impl Disks {
    pub(super) fn discover(host: PathBuf, phase: &str) -> io::Result<Self> {
        let writable = match phase {
            #[cfg(feature = "paired-recovery")]
            "paired-data" if TOTAL == (64 << 20) + 69_017_600 => Some(0),
            #[cfg(feature = "paired-recovery")]
            "paired-boot" if TOTAL == (64 << 20) + 69_017_600 => Some(4),
            #[cfg(feature = "paired-recovery")]
            "paired-classify" | "paired-refuse" if TOTAL == (64 << 20) + 69_017_600 => None,
            #[cfg(feature = "stock-recovery")]
            "stock" if TOTAL == (64 << 20) + 69_017_600 => Some(0),
            "stage" | "use" | "data" | "cut" | "data-loss" => Some(0),
            "boot" | "final" | "boot-loss" | "refuse" => Some(4),
            "cold" | "measure" | "battery" => None,
            _ => return Err(inventory::invalid()),
        };
        let start = Instant::now();
        let raw = loop {
            if let Ok(r) = inspect(&host)
                && r.inventory.rows.len() == 6
            {
                break r;
            }
            require(start.elapsed() < Duration::from_secs(20), "UFS probe")?;
            std::thread::sleep(Duration::from_millis(100));
        };
        capture::inspect()?;
        let disks = Self {
            host,
            raw,
            writable,
            held: BTreeMap::new(),
        };
        let now = disks.scan()?;
        println!("RETURN raw {:?}", disks.raw.inventory.links);
        for (i, p) in now.rows.iter().enumerate() {
            let file = open_checked(p, File::options().read(true))?;
            require(
                open_checked(p, File::options().read(true))
                    .err()
                    .and_then(|e| e.raw_os_error())
                    == Some(libc::EBUSY),
                "second exclusive open",
            )?;
            if Some(i) != writable {
                reader::read_only(&file, true)?;
            }
            if i == 5 {
                require(digest(&file)? == pin("/witness")?, "sixth witness")?;
            }
        }
        disks.scan()?;
        Ok(disks)
    }
    pub(super) fn scan(&self) -> io::Result<Inventory> {
        let raw = inspect(&self.host)?;
        require(raw == self.raw, "raw placement changed")?;
        let now = canonical(raw.inventory)?;
        for p in &now.rows {
            if let Some(file) = self.held.get(&p.role) {
                inventory::check_file(p, file)?;
                reader::read_only(file, false)?;
            }
        }
        Ok(now)
    }
    pub(super) fn open(&self, row: &Partition, write: bool) -> io::Result<File> {
        let rows = self.scan()?.rows;
        let i = rows
            .iter()
            .position(|p| p == row)
            .ok_or_else(inventory::invalid)?;
        require(
            !write || self.writable == Some(i),
            "unauthorized writable partition",
        )?;
        let file = open_checked(row, File::options().read(true).write(write))?;
        if Some(i) != self.writable {
            reader::read_only(&file, false)?;
        }
        self.scan()?;
        Ok(file)
    }
    pub(super) fn hold_inputs(&mut self) -> io::Result<()> {
        for p in self.scan()?.rows {
            if p.role != "boot" {
                let file = self.open(&p, false)?;
                self.held.insert(p.role, file);
            }
        }
        Ok(())
    }
    pub(super) fn report(&self) -> io::Result<()> {
        for row in self.scan()?.rows {
            let mut file = self.read_only(&row)?;
            let mut h = sha2::Sha256::default();
            require(
                io::copy(&mut file, &mut h)? == row.sectors * 512,
                "cold extent",
            )?;
            use sha2::Digest;
            println!("RETURN hash {} {:x}", row.role, h.finalize());
        }
        Ok(())
    }
}

fn digest(mut file: &File) -> io::Result<Hash> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    io::copy(&mut file, &mut h)?;
    Ok(h.finalize().into())
}

pub(super) fn invalidate(file: &File) -> io::Result<()> {
    // SAFETY: BLKFLSBUF takes no pointer. Caller synced this exclusive file.
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x1261, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub(super) fn flush(file: &File) -> io::Result<()> {
    file.sync_all()?;
    invalidate(file)
}
impl whole_return::Target for Disks {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])> {
        Ok((self.scan()?.rows, LINKS))
    }
    fn read_only(&self, p: &Partition) -> io::Result<File> {
        self.open(p, false)
    }
    fn userdata(&self, p: &Partition) -> io::Result<File> {
        require(p.role == "userdata", "userdata only")?;
        self.open(p, true)
    }
    fn invalidate(&self, file: &File) -> io::Result<()> {
        inventory::check_file(&self.scan()?.rows[0], file)?;
        invalidate(file)
    }
}
impl final_boot::Target for Disks {
    fn claim(&self) -> io::Result<Claim> {
        // Incarnation only. No competing writers under private guest custody.
        Ok(Claim {
            rows: self.scan()?.rows,
            links: LINKS,
            revision: self
                .raw
                .sequence
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
        })
    }
    fn read_only(&self, p: &Partition) -> io::Result<File> {
        if p.role == "boot" {
            return self.open(p, false);
        }
        let file = self
            .held
            .get(&p.role)
            .ok_or_else(inventory::invalid)?
            .try_clone()?;
        inventory::check_file(p, &file)?;
        Ok(file)
    }
    fn commit_boot(&self, claim: &Claim, p: &Partition, bytes: &[u8]) -> io::Result<()> {
        require(
            p.role == "boot" && bytes.len() == BOOT && self.claim()? == *claim,
            "boot claim",
        )?;
        let mut file = self.open(p, true)?;
        require(self.claim()? == *claim, "late claim change")?;
        file.write_all(bytes)?;
        flush(&file)?;
        drop(file);
        self.scan()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Inventory {
        let mut links = BTreeMap::new();
        let rows = [3, 5, 0, 2, 4, 1]
            .into_iter()
            .enumerate()
            .map(|(i, lun)| {
                let disk = format!("sd{}", char::from(b'a' + i as u8));
                links.insert(disk.clone(), lun);
                Partition {
                    node: format!("{disk}1"),
                    disk,
                    index: 1,
                    start: 2048,
                    sectors: sectors(lun as usize),
                    role: ROLES[lun as usize].into(),
                    dev: format!("8:{i}"),
                }
            })
            .collect();
        Inventory { rows, links }
    }
    #[test]
    fn concrete_placement() {
        let now = canonical(sample()).unwrap();
        assert_eq!(now.rows[0].node, "sdc1");
        assert_eq!(now.rows[0].dev, "8:2");
        assert_eq!(now.rows[0].disk, "sda");
        assert_eq!(capture::placement(&now.links).unwrap(), LINKS);
        let mut wrong = sample();
        wrong.links.insert("sdc".into(), 4);
        assert!(canonical(wrong).is_err());
        let mut short = sample();
        short.rows[2].sectors -= 8;
        assert!(canonical(short).is_err());
        let mut boot = sample();
        boot.rows[4].sectors -= 8;
        assert!(canonical(boot).is_err());
    }
}
