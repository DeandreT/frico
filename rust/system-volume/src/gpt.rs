// SPDX-License-Identifier: MIT

use std::collections::HashSet;
use std::io;
use std::ops::Range;

use artifact_integrity::gpt::{ENTRY_BYTES, Entry, HEADER_BYTES, Header, crc32, header_crc32};

use crate::{Selector, invalid, u32_at};

pub const SECTOR: usize = 512;
const ENTRY_COUNT: usize = 128;
const TABLE: usize = ENTRY_BYTES * ENTRY_COUNT;
const TABLE_SECTORS: u64 = (TABLE / SECTOR) as u64;
pub const PREFIX: usize = 2 * SECTOR + TABLE;
pub const SUFFIX: usize = TABLE + SECTOR;
pub const MAX_DISK: u64 = 8 << 30;
const MAX_VOLUME: u64 = 5 << 30;

fn validate_header(h: Header, bytes: &[u8], current: u64, peer: u64, table: u64) -> io::Result<()> {
    let table_start = table * SECTOR as u64;
    if h.revision != 0x0001_0000
        || h.header_size != HEADER_BYTES as u32
        || Some(h.header_crc32) != header_crc32(&bytes[..HEADER_BYTES])
        || h.reserved != 0
        || bytes[HEADER_BYTES..].iter().any(|&b| b != 0)
        || h.current_lba != current
        || h.backup_lba != peer
        || h.first_usable_lba < 2 + TABLE_SECTORS
        || h.first_usable_lba > h.last_usable_lba
        || h.last_usable_lba >= current.max(peer).saturating_sub(TABLE_SECTORS)
        || h.disk_guid_le == [0; 16]
        || h.entry_count != ENTRY_COUNT as u32
        || h.entry_size != ENTRY_BYTES as u32
        || h.entry_range(SECTOR as u64) != Some(table_start..table_start + TABLE as u64)
    {
        return Err(invalid("invalid GPT header or geometry"));
    }
    Ok(())
}

pub struct Gpt<'a> {
    primary: Header,
    entries: &'a [u8],
    pub disk_bytes: u64,
    pub volume: Range<u64>,
}

impl<'a> Gpt<'a> {
    pub fn parse(prefix: &'a [u8; PREFIX], selector: &Selector) -> io::Result<Self> {
        let header_bytes = &prefix[SECTOR..2 * SECTOR];
        let primary =
            Header::decode(header_bytes).ok_or_else(|| invalid("invalid primary GPT header"))?;
        let last_lba = primary.backup_lba;
        let disk_bytes = last_lba
            .checked_add(1)
            .and_then(|n| n.checked_mul(SECTOR as u64))
            .filter(|&n| n <= MAX_DISK)
            .ok_or_else(|| invalid("disk size exceeds the supported bound"))?;
        let mbr = prefix[446..510].as_chunks::<16>().0;
        let protective = mbr.iter().filter(|entry| entry[4] == 0xee);
        if prefix[510..512] != [0x55, 0xaa]
            || protective.count() != 1
            || !mbr.iter().all(|entry| {
                *entry == [0; 16]
                    || (entry[0] == 0
                        && entry[4] == 0xee
                        && u32_at(entry, 8) == 1
                        && u64::from(u32_at(entry, 12)) == last_lba)
            })
        {
            return Err(invalid("invalid protective MBR"));
        }
        validate_header(primary, header_bytes, 1, last_lba, 2)?;
        let entries = &prefix[2 * SECTOR..];
        if crc32(entries) != primary.entry_array_crc32 {
            return Err(invalid("invalid primary GPT table CRC"));
        }

        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut occupied = Vec::new();
        let mut selected = None;
        let usable = primary.first_usable_lba..=primary.last_usable_lba;
        for bytes in entries.as_chunks::<ENTRY_BYTES>().0 {
            let entry = Entry::decode(bytes).ok_or_else(|| invalid("invalid GPT entry"))?;
            if entry.type_guid_le == [0; 16] {
                if bytes.iter().any(|&b| b != 0) {
                    return Err(invalid("nonzero unused GPT entry"));
                }
                continue;
            }
            let first = entry.first_lba;
            let last = entry.last_lba;
            if first > last
                || !usable.contains(&first)
                || !usable.contains(&last)
                || entry.unique_guid_le == [0; 16]
                || !ids.insert(entry.unique_guid_le)
            {
                return Err(invalid("invalid or duplicate GPT entry"));
            }
            occupied.push((first, last));
            let name_units: [u16; 36] = std::array::from_fn(|i| {
                u16::from_le_bytes([entry.name_utf16le[2 * i], entry.name_utf16le[2 * i + 1]])
            });
            let length = name_units
                .iter()
                .position(|&n| n == 0)
                .unwrap_or(name_units.len());
            if name_units[length..].iter().any(|&n| n != 0) {
                return Err(invalid("invalid GPT name padding"));
            }
            let name = String::from_utf16(&name_units[..length])
                .map_err(|_| invalid("invalid GPT name encoding"))?;
            if !name.is_empty() && !names.insert(name.clone()) {
                return Err(invalid("duplicate GPT name"));
            }
            if name == selector.name {
                selected = Some(first * SECTOR as u64..(last + 1) * SECTOR as u64);
            }
        }
        occupied.sort_unstable();
        if occupied.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
            return Err(invalid("overlapping GPT partitions"));
        }
        let volume = selected.ok_or_else(|| invalid("requested GPT name not found"))?;
        let size = volume.end - volume.start;
        if volume.start != selector.offset_bytes
            || size != selector.volume_bytes
            || size > MAX_VOLUME
        {
            return Err(invalid("requested GPT partition geometry does not match"));
        }
        Ok(Self {
            primary,
            entries,
            disk_bytes,
            volume,
        })
    }

    pub fn validate_backup(&self, suffix: &[u8; SUFFIX]) -> io::Result<()> {
        let last = self.primary.backup_lba;
        let bytes = &suffix[TABLE..];
        let backup = Header::decode(bytes).ok_or_else(|| invalid("invalid backup GPT header"))?;
        validate_header(backup, bytes, last, 1, last - TABLE_SECTORS)?;
        if self.primary.first_usable_lba != backup.first_usable_lba
            || self.primary.last_usable_lba != backup.last_usable_lba
            || self.primary.disk_guid_le != backup.disk_guid_le
            || self.entries != &suffix[..TABLE]
            || crc32(&suffix[..TABLE]) != backup.entry_array_crc32
        {
            return Err(invalid("GPT backup differs or has invalid table CRC"));
        }
        Ok(())
    }
}
