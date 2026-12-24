// SPDX-License-Identifier: MIT
//! Read-only GPT fields and IEEE CRC32. Callers own sector and validation policy.

use std::ops::Range;

pub const HEADER_BYTES: usize = 92;
pub const ENTRY_BYTES: usize = 128;

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset + N)?.try_into().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub reserved: u32,
    pub current_lba: u64,
    pub backup_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    /// Exactly the 16 on-disk bytes (first three GUID components little-endian).
    pub disk_guid_le: [u8; 16],
    pub entry_lba: u64,
    pub entry_count: u32,
    pub entry_size: u32,
    pub entry_array_crc32: u32,
}

impl Header {
    /// Recognize the signature and decode the fixed 92 bytes without accepting the header.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_BYTES || !bytes.starts_with(b"EFI PART") {
            return None;
        }
        Some(Self {
            revision: u32::from_le_bytes(field(bytes, 8)?),
            header_size: u32::from_le_bytes(field(bytes, 12)?),
            header_crc32: u32::from_le_bytes(field(bytes, 16)?),
            reserved: u32::from_le_bytes(field(bytes, 20)?),
            current_lba: u64::from_le_bytes(field(bytes, 24)?),
            backup_lba: u64::from_le_bytes(field(bytes, 32)?),
            first_usable_lba: u64::from_le_bytes(field(bytes, 40)?),
            last_usable_lba: u64::from_le_bytes(field(bytes, 48)?),
            disk_guid_le: field(bytes, 56)?,
            entry_lba: u64::from_le_bytes(field(bytes, 72)?),
            entry_count: u32::from_le_bytes(field(bytes, 80)?),
            entry_size: u32::from_le_bytes(field(bytes, 84)?),
            entry_array_crc32: u32::from_le_bytes(field(bytes, 88)?),
        })
    }

    /// Byte range implied by the declarations; returns `None` on integer overflow.
    #[must_use]
    pub fn entry_range(&self, sector_bytes: u64) -> Option<Range<u64>> {
        let start = self.entry_lba.checked_mul(sector_bytes)?;
        let length = u64::from(self.entry_count).checked_mul(u64::from(self.entry_size))?;
        Some(start..start.checked_add(length)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Exactly the on-disk GUID bytes; an unused entry has an all-zero type GUID.
    pub type_guid_le: [u8; 16],
    pub unique_guid_le: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    /// Exact on-disk UTF-16LE bytes, including any terminators or invalid code units.
    pub name_utf16le: [u8; 72],
}

impl Entry {
    /// Decode the fixed 128 bytes; unused entries and extensions are the caller's policy.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            type_guid_le: field(bytes, 0)?,
            unique_guid_le: field(bytes, 16)?,
            first_lba: u64::from_le_bytes(field(bytes, 32)?),
            last_lba: u64::from_le_bytes(field(bytes, 40)?),
            attributes: u64::from_le_bytes(field(bytes, 48)?),
            name_utf16le: field(bytes, 56)?,
        })
    }
}

fn ieee_crc32(bytes: impl Iterator<Item = u8>) -> u32 {
    !bytes.fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(byte), |state, _| {
            (state >> 1) ^ if state & 1 == 0 { 0 } else { 0xedb8_8320 }
        })
    })
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    ieee_crc32(bytes.iter().copied())
}

/// CRC over the caller-selected header bytes with the four checksum bytes treated as zero.
/// Does not infer the coverage length from the input's declarations.
#[must_use]
pub fn header_crc32(bytes: &[u8]) -> Option<u32> {
    (bytes.len() >= HEADER_BYTES).then(|| {
        ieee_crc32(bytes.iter().enumerate().map(
            |(i, &byte)| {
                if (16..20).contains(&i) { 0 } else { byte }
            },
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_sectors_and_overflow() {
        for sector in [512, 4096] {
            let mut data = vec![0; sector];
            data[..8].copy_from_slice(b"EFI PART");
            data[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());
            data[12..16].copy_from_slice(&92u32.to_le_bytes());
            data[16..20].copy_from_slice(&0xa10e_8464u32.to_le_bytes());
            for (offset, value) in [(24, 1u64), (32, 63), (40, 34), (48, 62), (72, 2)] {
                data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            data[56..72].copy_from_slice(&std::array::from_fn::<_, 16, _>(|idx| idx as u8));
            data[80..84].copy_from_slice(&128u32.to_le_bytes());
            data[84..88].copy_from_slice(&128u32.to_le_bytes());
            data[88..92].copy_from_slice(&0x0123_4567u32.to_le_bytes());
            let mut header = Header::decode(&data).unwrap();
            // Independent Python zlib CRC over these same synthetic bytes with the slot zeroed.
            assert_eq!(header_crc32(&data[..92]), Some(0xa10e_8464));
            assert_eq!(header.disk_guid_le[15], 15);
            assert_eq!(
                header.entry_range(sector as u64),
                Some(2 * sector as u64..2 * sector as u64 + 16384)
            );
            assert_eq!(Header::decode(&data[..91]), None);
            header.entry_lba = u64::MAX;
            assert_eq!(header.entry_range(sector as u64), None);
            assert_eq!(header.entry_range(1), None);
        }
    }

    #[test]
    fn entry_and_ieee_vectors() {
        let mut data = [0; ENTRY_BYTES];
        for (idx, slot) in data[..32].iter_mut().enumerate() {
            *slot = idx as u8;
        }
        for (offset, value) in [(32, 34u64), (40, 42), (48, 8)] {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        data[56..64].copy_from_slice(b"r\0o\0o\0t\0");
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(&data), 0xc553_39d1);
        let entry = Entry::decode(&data).unwrap();
        assert_eq!(
            (entry.first_lba, entry.last_lba, entry.attributes),
            (34, 42, 8)
        );
        assert_eq!(entry.unique_guid_le[0], 16);
        assert_eq!(&entry.name_utf16le[..8], b"r\0o\0o\0t\0");
        assert_eq!(Entry::decode(&data[..127]), None);
    }
}
