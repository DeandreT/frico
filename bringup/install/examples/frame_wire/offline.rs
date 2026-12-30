// SPDX-License-Identifier: MIT
//! Independent expectations for test_frame_plan.py. Read only a bounded plan.
use super::{BLOCK, Frame, expected, hash, io, operation, require};
use std::io::Read;

const GEOMETRY: &[u8] = b"sda 1 8 222432912 userdata\nsdb 1 8 8 recovery\nsdc 1 8 8 dtbo\nsdd 1 8 8 vbmeta\nsde 1 8 16 boot\nsdf 1 8 8 other\n";

pub(super) fn check(size: u64, suffix: bool) -> io::Result<()> {
    let geometry = hash(GEOMETRY);
    let mut descriptor = [0; 256];
    descriptor[..3].copy_from_slice(&[1, 1, 12]);
    descriptor[8..16].copy_from_slice(&4096_u64.to_le_bytes());
    descriptor[16..48].copy_from_slice(&hash(&[b'O'; 4096]));
    let measurement: String = hash(&descriptor)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let spec = format!(
        "FRICO_STATE_V2\n000102030405060708090a0b0c0d0e0f\n{measurement}\n113816633344 113816629248 4096\n4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019\n"
    );

    // Opaque generated spans only. Both modes pin the complete extent.
    let full = [[b'P'; 4096], [b'S'; 4096]].concat();
    let length = if suffix { 8192 } else { 4096 };
    let mut predecessor = b"FRICOI02\x01".to_vec();
    predecessor.extend((length as u64).to_le_bytes());
    predecessor.extend(geometry);
    predecessor.extend(0u8..16);
    predecessor.extend(hash(&full[..length]));
    predecessor.extend(spec.as_bytes());
    let mut binding = Vec::new();
    for pin in [
        hash(b"generated selection"),
        hash(&[b'O'; 4096]),
        hash(&predecessor),
        hash(&full),
        hash(&[b'R'; 4096]),
        hash(&[b'T'; 4096]),
        hash(&[b'V'; 4096]),
    ] {
        binding.extend(pin);
    }
    binding.extend(113_885_650_944_u64.to_le_bytes());
    binding.extend([4, 0, 3, 5, 1, 2, u8::from(suffix)]);
    binding.extend(spec.as_bytes());

    let mut raw = Vec::new();
    io::stdin().take(83_000).read_to_end(&mut raw)?;
    Frame::parse(&raw, expected(size), geometry, &binding)?;
    // The parser normally relies on authentication of the entire table.
    let end = 65 + 32 * size.div_ceil(BLOCK as u64) as usize;
    require(
        raw[65..end] == operation(size)[65..end],
        "offline chunk table",
    )
}
