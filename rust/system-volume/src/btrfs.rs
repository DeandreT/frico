// SPDX-License-Identifier: MIT

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use serde::Serialize;

use crate::{invalid, u16_at, u32_at, u64_at};

const SUPER_BYTES: usize = 4096;
const PRIMARY: u64 = 64 << 10;
const SECONDARY: u64 = 64 << 20;
const METADATA_UUID: u64 = 1 << 10;
// Single-device features with the ordinary chunk tree. RAID, zoned and
// experimental alternative tree formats are intentionally outside this profile.
const KNOWN_INCOMPAT: u64 = 0x077f | (1 << 16);

#[derive(Serialize, PartialEq, Eq)]
pub struct Geometry {
    pub filesystem_bytes: u64,
    pub sector_bytes: u32,
    pub node_bytes: u32,
    pub compat_ro: u64,
    pub incompat: u64,
}

struct Superblock {
    geometry: Geometry,
    generation: u64,
    identity: [[u8; 16]; 3],
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn system_chunks(array: &[u8], dev: u64, uuid: &[u8], geom: &Geometry, root: u64) -> bool {
    let mut remaining = array;
    let sector = u64::from(geom.sector_bytes);
    let nodesize = u64::from(geom.node_bytes);
    let mut contains_root = false;
    let mut end_of_previous = 0;
    while let Some(chunk) = remaining.get(..65) {
        let address = u64_at(chunk, 9);
        let length = u64_at(chunk, 17);
        let Some(end) = address.checked_add(length) else {
            return false;
        };
        let stripes = match (u64_at(chunk, 41), u16_at(chunk, 61)) {
            (2, 1) => 1,
            (34, 2) => 2,
            _ => return false,
        };
        let Some(records) = remaining.get(65..65 + 32 * stripes) else {
            return false;
        };
        if u64_at(chunk, 0) != 256
            || chunk[8] != 228
            || u64_at(chunk, 25) != 2
            || u64_at(chunk, 33) != 65_536
            || address < end_of_previous
            || length < nodesize
            || !address.is_multiple_of(sector)
            || !length.is_multiple_of(sector)
            || u32_at(chunk, 57) != geom.sector_bytes
        {
            return false;
        }
        let mut first_offset: Option<u64> = None;
        for stripe in records.as_chunks::<32>().0 {
            let offset = u64_at(stripe, 8);
            if u64_at(stripe, 0) != dev
                || &stripe[16..32] != uuid
                || !offset.is_multiple_of(sector)
                || offset
                    .checked_add(length)
                    .is_none_or(|n| n > geom.filesystem_bytes)
                || first_offset.is_some_and(|first| first.abs_diff(offset) < length)
            {
                return false;
            }
            first_offset = Some(offset);
        }
        contains_root |= address <= root && root.checked_add(nodesize).is_some_and(|n| n <= end);
        end_of_previous = end;
        remaining = &remaining[65 + records.len()..];
    }
    remaining.is_empty() && contains_root
}

fn superblock(volume: &File, offset: u64, size: u64) -> io::Result<Superblock> {
    let mut b = [0u8; SUPER_BYTES];
    volume.read_exact_at(&mut b, offset)?;
    let total = u64_at(&b, 112);
    let sector = u32_at(&b, 144);
    let node = u32_at(&b, 148);
    let array_len = u32_at(&b, 160) as usize;
    let generation = u64_at(&b, 72);
    let fsid: [u8; 16] = b[32..48].try_into().expect("fixed superblock field");
    let device_uuid: [u8; 16] = b[267..283].try_into().expect("fixed superblock field");
    let metadata_uuid: [u8; 16] = b[571..587].try_into().expect("fixed superblock field");
    let incompat = u64_at(&b, 188);
    let compat_ro = u64_at(&b, 180);
    let geometry = Geometry {
        filesystem_bytes: total,
        sector_bytes: sector,
        node_bytes: node,
        compat_ro,
        incompat,
    };
    if &b[64..72] != b"_BHRfS_M"
        || u64_at(&b, 48) != offset
        || u16_at(&b, 196) != 0
        || u32_at(&b, 0) != crc32c(&b[32..])
        || u64_at(&b, 56) & !1 != 0
        || fsid == [0; 16]
        || device_uuid == [0; 16]
        || (incompat & METADATA_UUID != 0 && metadata_uuid == [0; 16])
        || (b[283..299] != fsid && (incompat & METADATA_UUID == 0 || b[283..299] != metadata_uuid))
        || !matches!(sector, 4096 | 8192 | 16384 | 32768 | 65536)
        || !node.is_power_of_two()
        || node < sector
        || node > 65536
        || u32_at(&b, 156) != sector
        || total < SECONDARY + SUPER_BYTES as u64
        || total > size
        || !total.is_multiple_of(u64::from(sector))
        || !size.is_multiple_of(u64::from(sector))
        || u64_at(&b, 209) != total
        || u64_at(&b, 120) > total
        || u64_at(&b, 217) > total
        || u64_at(&b, 136) != 1
        || u64_at(&b, 201) == 0
        || u32_at(&b, 233) != sector
        || generation == 0
        || u64_at(&b, 164) == 0
        || u64_at(&b, 164) > generation
        || b[198..201].iter().any(|&level| level > 8)
        || [80, 88]
            .into_iter()
            .any(|n| u64_at(&b, n) == 0 || !u64_at(&b, n).is_multiple_of(u64::from(sector)))
        || !u64_at(&b, 96).is_multiple_of(u64::from(sector))
        || u64_at(&b, 172) != 0
        || compat_ro & !0x0f != 0
        || incompat & !KNOWN_INCOMPAT != 0
        || array_len > 2048
        || !system_chunks(
            &b[811..811 + array_len],
            u64_at(&b, 201),
            &device_uuid,
            &geometry,
            u64_at(&b, 88),
        )
    {
        return Err(invalid("invalid or unsupported Btrfs superblock"));
    }
    Ok(Superblock {
        geometry,
        generation,
        identity: [fsid, device_uuid, metadata_uuid],
    })
}

pub fn validate(volume: &File, size: u64) -> io::Result<Geometry> {
    let primary = superblock(volume, PRIMARY, size)?;
    let other = superblock(volume, SECONDARY, size)?;
    if primary.identity != other.identity
        || primary.geometry != other.geometry
        || primary.generation < other.generation
    {
        return Err(invalid("inconsistent Btrfs superblock mirrors"));
    }
    Ok(primary.geometry)
}
