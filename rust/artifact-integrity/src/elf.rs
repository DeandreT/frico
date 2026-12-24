// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Bounded decoding of little-endian ELF64 records, including AArch64.
//!
//! Decoding a record makes no claim about loadability, compatibility, or trust.
//! The caller chooses table-count/byte limits, checks versions and machine,
//! and decides which referenced ranges have to fit in the file.

use std::ops::Range;

pub const EM_AARCH64: u16 = 183;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const DT_NEEDED: i64 = 1;
pub const DT_RPATH: i64 = 15;
pub const DT_RUNPATH: i64 = 29;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub ident_version: u8,
    pub kind: u16,
    pub machine: u16,
    pub version: u32,
    pub entry: u64,
    pub size: u16,
    pub programs: Table,
    pub sections: Table,
}

impl Header {
    pub const SIZE: usize = 64;

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.first_chunk::<{ Self::SIZE }>()?;
        if !bytes.starts_with(b"\x7fELF\x02\x01") {
            return None;
        }
        Some(Self {
            ident_version: bytes[6],
            kind: word(bytes, 16),
            machine: word(bytes, 18),
            version: dword(bytes, 20),
            entry: qword(bytes, 24),
            size: word(bytes, 52),
            programs: Table {
                offset: qword(bytes, 32),
                stride: word(bytes, 54),
                count: word(bytes, 56),
            },
            sections: Table {
                offset: qword(bytes, 40),
                stride: word(bytes, 58),
                count: word(bytes, 60),
            },
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Table {
    pub offset: u64,
    pub stride: u16,
    pub count: u16,
}

impl Table {
    pub fn byte_len(self) -> u64 {
        u64::from(self.stride) * u64::from(self.count)
    }

    pub fn range(self, file_len: usize) -> Option<Range<usize>> {
        file_range(self.offset, self.byte_len(), file_len)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub align: u64,
}

impl Segment {
    pub const SIZE: usize = 56;

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.first_chunk::<{ Self::SIZE }>()?;
        Some(Self {
            kind: dword(bytes, 0),
            flags: dword(bytes, 4),
            offset: qword(bytes, 8),
            address: qword(bytes, 16),
            file_size: qword(bytes, 32),
            memory_size: qword(bytes, 40),
            align: qword(bytes, 48),
        })
    }

    pub fn file_range(self, file_len: usize) -> Option<Range<usize>> {
        file_range(self.offset, self.file_size, file_len)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Section {
    pub kind: u32,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub align: u64,
    pub entry_size: u64,
}

impl Section {
    pub const SIZE: usize = 64;

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.first_chunk::<{ Self::SIZE }>()?;
        Some(Self {
            kind: dword(bytes, 4),
            offset: qword(bytes, 24),
            size: qword(bytes, 32),
            link: dword(bytes, 40),
            align: qword(bytes, 48),
            entry_size: qword(bytes, 56),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicEntry {
    pub tag: i64,
    pub value: u64,
}

impl DynamicEntry {
    pub const SIZE: usize = 16;

    /// Walk complete records up to (excluding) DT_NULL. The caller bounds
    /// `bytes` and chooses whether its role requires a terminator.
    pub fn entries(bytes: &[u8], stride: usize) -> impl Iterator<Item = Self> + '_ {
        let stride = stride.max(Self::SIZE);
        bytes
            .chunks(stride)
            .map_while(|entry| {
                let entry = entry.first_chunk::<{ Self::SIZE }>()?;
                Some(Self {
                    tag: i64::from_le_bytes(entry[..8].try_into().unwrap()),
                    value: qword(entry, 8),
                })
            })
            .take_while(|entry| entry.tag != 0)
    }
}

/// Decode a raw interpreter or string-table string up to NUL or the supplied
/// bound. No UTF-8 or path validation is implied.
pub fn string_bytes(bytes: &[u8], offset: u64, limit: usize) -> Option<&[u8]> {
    let tail = bytes.get(usize::try_from(offset).ok()?..)?;
    let bounded = &tail[..tail.len().min(limit)];
    Some(bounded.split(|byte| *byte == 0).next().unwrap_or_default())
}

pub fn file_range(offset: u64, size: u64, file_len: usize) -> Option<Range<usize>> {
    let end = usize::try_from(offset.checked_add(size)?).ok()?;
    (end <= file_len).then_some(usize::try_from(offset).ok()?..end)
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn qword(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_ranges_never_wrap() {
        assert_eq!(file_range(u64::MAX, 1, usize::MAX), None);
        assert_eq!(file_range(4, 0, 3), None);
        assert_eq!(file_range(3, 0, 3), Some(3..3));
        assert!(Header::decode(&[0; 63]).is_none());
        assert!(Segment::decode(&[0; 55]).is_none());
        assert!(Section::decode(&[0; 63]).is_none());
    }

    #[test]
    fn dynamic_records_stop_at_null_and_respect_stride() {
        let mut bytes = [0; 73];
        bytes[..8].copy_from_slice(&DT_NEEDED.to_le_bytes());
        bytes[8..16].copy_from_slice(&1u64.to_le_bytes());
        bytes[48..56].copy_from_slice(&DT_RUNPATH.to_le_bytes());
        let mut entries = DynamicEntry::entries(&bytes, 24);
        assert_eq!(
            entries.next(),
            Some(DynamicEntry {
                tag: DT_NEEDED,
                value: 1
            })
        );
        assert_eq!(entries.next(), None);
        assert_eq!(
            string_bytes(b"\0libc.so\0", 1, 512),
            Some(b"libc.so".as_slice())
        );
        assert_eq!(
            string_bytes(b"/lib/ld-musl-aarch64.so.1\0garbage", 0, 512),
            Some(b"/lib/ld-musl-aarch64.so.1".as_slice())
        );
        assert_eq!(string_bytes(b"x", u64::MAX, 1), None);
    }
}
