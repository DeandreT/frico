// SPDX-License-Identifier: MIT
//! Qualcomm split image metadata, limited to bounded ELF32 little-endian load layouts.

use crate::fat::MAX_FILE;
use crate::{Result, check, le16, le32};

pub(crate) const HEADER: usize = 52;
const ENTRY: usize = 32;
pub(crate) const MAX_TABLE: usize = ENTRY * 100;

pub(crate) fn table_range(header: &[u8], length: usize) -> Result<std::ops::Range<usize>> {
    check(
        header.len() == HEADER
            && (HEADER..=MAX_FILE).contains(&length)
            && header.starts_with(b"\x7fELF\x01\x01\x01"),
        "Invalid MDT header",
    )?;
    let offset = le32(header, 28) as usize;
    let entry_size = usize::from(le16(header, 42));
    let count = usize::from(le16(header, 44));
    check(
        offset >= HEADER
            && entry_size == ENTRY
            && (1..=100).contains(&count)
            && offset <= length
            && entry_size * count <= length - offset,
        "Invalid MDT program headers",
    )?;
    Ok(offset..offset + entry_size * count)
}

pub(crate) fn segments_from_table(
    header: &[u8],
    table: &[u8],
    length: usize,
) -> Result<Vec<(usize, usize)>> {
    let range = table_range(header, length)?;
    check(
        table.len() == range.len(),
        "Invalid MDT program table length",
    )?;
    let mut load = Vec::new();
    let mut split = false;
    for (index, header) in table.as_chunks::<ENTRY>().0.iter().enumerate() {
        let size = le32(header, 16);
        if le32(header, 0) != 1 || size == 0 {
            continue;
        }
        split |= u64::from(le32(header, 4)) + u64::from(size) > length as u64;
        if le32(header, 24) & (7 << 24) == 2 << 24 {
            continue;
        }
        check(
            size <= le32(header, 20) && size as usize <= MAX_FILE,
            "Invalid MDT load segment size",
        )?;
        load.push((index, size as usize));
    }
    check(!load.is_empty(), "MDT contains no loadable segments")?;
    if !split {
        load.clear();
    }
    Ok(load)
}

pub(crate) fn load_segments(data: &[u8]) -> Result<Vec<(usize, usize)>> {
    let header = data
        .get(..HEADER)
        .ok_or(crate::Error("Invalid MDT header"))?;
    segments_from_table(header, &data[table_range(header, data.len())?], data.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_loads_require_only_the_non_hash_payloads() {
        let mut bytes = [0u8; 116];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        for (index, value) in [
            (28, 52u32),
            (42, 0x0002_0020),
            (52, 1),
            (56, 120),
            (68, 4),
            (72, 4),
            (76, 2 << 24),
            (84, 1),
            (88, 124),
            (100, 7),
            (104, 8),
        ] {
            bytes[index..index + 4].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(load_segments(&bytes).expect("split MDT"), vec![(1, 7)]);
        bytes[104] = 6;
        assert!(load_segments(&bytes).is_err());
    }
}
