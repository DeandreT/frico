// SPDX-License-Identifier: MIT
//! Read selected FAT16 files, including short OTA stores with complete selected chains.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Error, Result, check, le16, le32};

pub(crate) const MAX_FILE: usize = 32 * 1024 * 1024;
const MAX_DIRECTORY: usize = 256 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    cluster: u16,
    directory: bool,
    bytes: usize,
}

pub(crate) type Directory = BTreeMap<String, Entry>;

pub(crate) struct Fat16<'a> {
    data: &'a [u8],
    fat: &'a [u8],
    root: &'a [u8],
    data_start: usize,
    cluster_bytes: usize,
    max_cluster: u16,
    owned_clusters: BTreeSet<u16>,
}

impl<'a> Fat16<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        check(
            data.len() >= 512 && data[510..512] == [0x55, 0xaa],
            "Invalid FAT boot sector",
        )?;
        let sector = usize::from(le16(data, 11));
        let cluster = usize::from(data[13]);
        let reserved = usize::from(le16(data, 14));
        let copies = usize::from(data[16]);
        let root_bytes = usize::from(le16(data, 17)) * 32;
        let short_total = usize::from(le16(data, 19));
        let sectors = if short_total == 0 {
            le32(data, 32) as usize
        } else {
            short_total
        };
        let fat_sectors = usize::from(le16(data, 22));
        check(
            matches!(sector, 512 | 1024 | 2048 | 4096)
                && matches!(cluster, 1 | 2 | 4 | 8 | 16 | 32 | 64)
                && reserved > 0
                && matches!(copies, 1 | 2)
                && root_bytes > 0
                && fat_sectors > 0
                && data.len().is_multiple_of(sector),
            "Unsupported FAT geometry",
        )?;
        let cluster_bytes = sector * cluster;
        let start = reserved * sector;
        let fat_bytes = fat_sectors * sector;
        let root_start = start + copies * fat_bytes;
        let data_start = root_start + root_bytes.div_ceil(sector) * sector;
        let volume = sectors
            .checked_mul(sector)
            .ok_or(Error("Invalid FAT volume length"))?;
        let clusters = volume
            .checked_sub(data_start)
            .ok_or(Error("Invalid FAT data bounds"))?
            / cluster_bytes;
        check(
            (4085..65525).contains(&clusters) && data_start + cluster_bytes <= data.len(),
            "Invalid FAT16 table bounds",
        )?;
        let max_cluster = (clusters + 1).min(0xffef) as u16;
        check(
            (usize::from(max_cluster) + 1) * 2 <= fat_bytes,
            "Invalid FAT16 table bounds",
        )?;
        let fat = &data[start..start + fat_bytes];
        if copies == 2 {
            check(
                fat == &data[start + fat_bytes..root_start],
                "Conflicting FAT mirrors",
            )?;
        }
        Ok(Self {
            data,
            fat,
            root: &data[root_start..root_start + root_bytes],
            data_start,
            cluster_bytes,
            max_cluster,
            owned_clusters: BTreeSet::new(),
        })
    }

    pub fn root(&self) -> Result<Directory> {
        directory(self.root)
    }

    pub fn subdir(&mut self, parent: &Directory, name: &str) -> Result<Directory> {
        let entry = parent
            .get(name)
            .ok_or(Error("Required FAT directory missing"))?;
        check(entry.directory, "Required FAT directory is not a directory")?;
        directory(&self.chain(entry.cluster, None)?)
    }

    pub fn read(&mut self, parent: &Directory, name: &str) -> Result<Vec<u8>> {
        let entry = parent
            .get(name)
            .ok_or(Error("Required FAT firmware missing"))?;
        check(
            !entry.directory && (1..=MAX_FILE).contains(&entry.bytes),
            "Invalid FAT firmware entry",
        )?;
        self.chain(entry.cluster, Some(entry.bytes))
    }

    fn chain(&mut self, mut cluster: u16, bytes: Option<usize>) -> Result<Vec<u8>> {
        let mut rest = bytes.unwrap_or(MAX_DIRECTORY);
        let mut used = BTreeSet::new();
        let mut data = Vec::new();
        while (2..=self.max_cluster).contains(&cluster) {
            check(
                !self.owned_clusters.contains(&cluster) && used.insert(cluster),
                "Overlapping or cyclic FAT chain",
            )?;
            let block = self.data_start + (usize::from(cluster) - 2) * self.cluster_bytes;
            let length = if bytes.is_some() {
                rest.min(self.cluster_bytes)
            } else {
                self.cluster_bytes
            };
            check(
                length > 0 && length <= rest && block + length <= self.data.len(),
                "FAT chain exceeds stored image or entry bounds",
            )?;
            data.extend_from_slice(&self.data[block..block + length]);
            rest -= length;
            cluster = le16(self.fat, usize::from(cluster) * 2);
        }
        check(
            cluster >= 0xfff8 && (bytes.is_none() || rest == 0) && !used.is_empty(),
            "Invalid FAT chain termination",
        )?;
        self.owned_clusters.extend(used);
        Ok(data)
    }
}

fn name_checksum(short: &[u8]) -> u8 {
    short
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
}

fn long_name(rows: &[&[u8]], short: &[u8]) -> Result<String> {
    let checksum = name_checksum(short);
    for (index, row) in rows.iter().enumerate() {
        let ordinal = (rows.len() - index) as u8 | if index == 0 { 0x40 } else { 0 };
        check(
            row[0] == ordinal && row[12] == 0 && row[13] == checksum && le16(row, 26) == 0,
            "Invalid FAT long name",
        )?;
    }
    let units: Vec<u16> = rows
        .iter()
        .rev()
        .flat_map(|row| {
            [1..11, 14..26, 28..32]
                .into_iter()
                .flat_map(|part| row[part].as_chunks::<2>().0.iter())
        })
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| Error("Invalid FAT long name"))
}

fn short_name(bytes: &[u8]) -> String {
    let base = String::from_utf8_lossy(&bytes[..8]);
    let suffix = String::from_utf8_lossy(&bytes[8..]);
    let mut result = base.trim_end().to_owned();
    if !suffix.trim_end().is_empty() {
        result.push('.');
        result.push_str(suffix.trim_end());
    }
    result
}

fn directory(bytes: &[u8]) -> Result<Directory> {
    let mut entries = Directory::new();
    let mut pending: Vec<&[u8]> = Vec::new();
    for row in bytes.as_chunks::<32>().0 {
        if row[0] == 0 {
            break;
        }
        if row[0] == 0xe5 {
            pending.clear();
            continue;
        }
        let attributes = row[11];
        if attributes == 0x0f {
            check(pending.len() < 20, "Invalid FAT long name sequence")?;
            pending.push(row);
            continue;
        }
        let name = if pending.is_empty() {
            short_name(&row[..11])
        } else {
            long_name(&pending, &row[..11])?
        };
        pending.clear();
        if matches!(name.as_str(), "" | "." | "..") || attributes & 8 != 0 {
            continue;
        }
        check(
            !name.contains(['/', '\\', '\0']) && entries.len() < 4096 && le16(row, 20) == 0,
            "Unsafe FAT directory entry",
        )?;
        let entry = Entry {
            cluster: le16(row, 26),
            directory: attributes & 0x10 != 0,
            bytes: le32(row, 28) as usize,
        };
        check(
            entries.insert(name.to_lowercase(), entry).is_none(),
            "Conflicting FAT directory entry",
        )?;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTOR: usize = 512;
    const ROOT: usize = 33 * SECTOR;
    const DATA: usize = 35 * SECTOR;

    fn invented_fat() -> Vec<u8> {
        let mut bytes = vec![0; DATA + SECTOR];
        for (offset, value) in [(11, 512u16), (14, 1), (17, 32), (19, 8192), (22, 32)] {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[13] = 1;
        bytes[16] = 1;
        bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
        bytes[SECTOR + 4..SECTOR + 6].copy_from_slice(&0xffffu16.to_le_bytes());
        bytes[ROOT..ROOT + 11].copy_from_slice(b"FILE    BIN");
        bytes[ROOT + 11] = 0x20;
        bytes[ROOT + 26..ROOT + 28].copy_from_slice(&2u16.to_le_bytes());
        bytes[ROOT + 28..ROOT + 32].copy_from_slice(&4u32.to_le_bytes());
        bytes[DATA..DATA + 4].copy_from_slice(b"test");
        bytes
    }

    #[test]
    fn a_short_volume_can_supply_a_complete_selected_chain() {
        let bytes = invented_fat();
        let mut fs = Fat16::new(&bytes).expect("short OTA store");
        let root = fs.root().expect("root directory");
        assert_eq!(fs.read(&root, "file.bin").expect("selected data"), b"test");
        assert!(
            fs.read(&root, "file.bin").is_err(),
            "selected files cannot reuse clusters"
        );
    }

    #[test]
    fn broken_selected_chains_never_read_the_missing_extent() {
        for next in [2u16, 3] {
            let mut bytes = invented_fat();
            bytes[SECTOR + 4..SECTOR + 6].copy_from_slice(&next.to_le_bytes());
            bytes[ROOT + 28..ROOT + 32].copy_from_slice(&600u32.to_le_bytes());
            let mut fs = Fat16::new(&bytes).expect("valid geometry");
            assert!(
                fs.read(&fs.root().expect("root directory"), "file.bin")
                    .is_err()
            );
        }
    }
}
