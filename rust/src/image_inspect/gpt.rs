// SPDX-License-Identifier: MIT
//! Diagnostic handling of a primary GPT, independent of strict whole-disk validation.

use std::ops::Range;

use artifact_integrity::gpt::{ENTRY_BYTES, Entry, HEADER_BYTES, Header, crc32, header_crc32};
use serde_json::{Value, json};

use super::HEADER_LIMIT;

const ARM_ROOT: &str = "b921b045-1df0-41c3-af44-4c6f280d3fae";
const X86_ROOT: &str = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";

pub(super) struct Plan<'a> {
    primary_sector: &'a [u8],
    pub(super) range: Option<Range<u64>>,
    header: Header,
}

pub(super) fn plan(head: &[u8], size: u64) -> Option<Plan<'_>> {
    for sector in [512, 4096] {
        let Some(primary_sector) = head.get(sector..2 * sector) else {
            continue;
        };
        let Some(header) = Header::decode(primary_sector) else {
            continue;
        };
        let range = header.entry_range(sector as u64).filter(|range| {
            header.entry_lba >= 2
                && header.entry_size as usize >= ENTRY_BYTES
                && header.entry_count <= 4096
                && range.end - range.start <= HEADER_LIMIT
                && range.end <= size
        });
        return Some(Plan {
            primary_sector,
            range,
            header,
        });
    }
    None
}

fn guid(bytes: [u8; 16]) -> String {
    let [a, b, c, d, e, f, g, h, i, j, tail @ ..] = bytes;
    format!(
        "{:08x}-{:04x}-{:04x}-{i:02x}{j:02x}-{}",
        u32::from_le_bytes([a, b, c, d]),
        u16::from_le_bytes([e, f]),
        u16::from_le_bytes([g, h]),
        hex::encode(tail),
    )
}

fn label(guid: &str) -> &'static str {
    match guid {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "EFI System Partition",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux Filesystem Data",
        ARM_ROOT => "Linux Root (ARM64 / AArch64)",
        X86_ROOT => "Linux Root (x86-64)",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux Swap",
        "933ac7e1-2eb4-4f13-b844-0e14e2aef915" => "Linux /home",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Microsoft Basic Data",
        _ => "Other / Custom",
    }
}

impl Plan<'_> {
    pub(super) fn report(&self, entries: &[u8]) -> Value {
        let header = self.header;
        let sector = self.primary_sector.len();
        let mut warnings = Vec::new();
        let hsize = header.header_size as usize;
        let header_ok = if let Some(crc) = self.primary_sector.get(..hsize).and_then(header_crc32) {
            if crc != header.header_crc32 {
                warnings.push(format!(
                    "GPT header CRC32 mismatch (header=0x{:08x}, computed=0x{crc:08x}).",
                    header.header_crc32
                ));
            }
            crc == header.header_crc32
        } else {
            debug_assert!(hsize < HEADER_BYTES || hsize > sector);
            warnings.push(format!(
                "Invalid GPT header_size ({hsize}) for LBA size {sector}."
            ));
            false
        };
        let (mut partitions, mut arm, mut x86) = (Vec::new(), false, false);
        let array_ok = if self.range.is_some() {
            let crc = crc32(entries);
            if crc != header.entry_array_crc32 {
                warnings.push(format!(
                    "GPT partition array CRC32 mismatch (header=0x{:08x}, computed=0x{crc:08x}).",
                    header.entry_array_crc32
                ));
            }
            for (index, bytes) in entries.chunks_exact(header.entry_size as usize).enumerate() {
                let Some(entry) = Entry::decode(bytes).filter(|e| e.type_guid_le != [0; 16]) else {
                    continue;
                };
                let kind = guid(entry.type_guid_le);
                arm |= kind == ARM_ROOT;
                x86 |= kind == X86_ROOT;
                let name = String::from_utf16_lossy(
                    &entry
                        .name_utf16le
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&cell| u16::from_le_bytes(cell))
                        .take_while(|&cell| cell != 0)
                        .collect::<Vec<_>>(),
                );
                let bytes = if entry.first_lba <= entry.last_lba {
                    (entry.last_lba - entry.first_lba)
                        .checked_add(1)
                        .and_then(|count| count.checked_mul(sector as u64))
                        .unwrap_or_else(|| {
                            warnings.push(format!(
                                "GPT partition {} size exceeds the diagnostic byte range.",
                                index + 1
                            ));
                            0
                        })
                } else {
                    0
                };
                partitions.push(json!({
                    "index": index + 1, "name": name, "type_guid": kind, "type_label": label(&kind),
                    "first_lba": entry.first_lba, "last_lba": entry.last_lba,
                    "size_bytes": bytes, "attributes": entry.attributes,
                }));
            }
            Some(crc == header.entry_array_crc32)
        } else {
            warnings.push(
                "GPT partition entry array is out of bounds or exceeds safe inspection cap.".into(),
            );
            None
        };
        if x86 && !arm {
            warnings.push("Detected x86-64 Linux root partition GUID without an ARM64 root GUID — verify this is a Steam Frame ARM64 image rather than an x86-64 Steam Deck image.".into());
        }
        json!({
            "format": "gpt_disk_image", "lba_size": sector,
            "gpt_revision": format!("0x{:08x}", header.revision), "disk_guid": guid(header.disk_guid_le),
            "current_lba": header.current_lba, "backup_lba": header.backup_lba,
            "first_usable_lba": header.first_usable_lba, "last_usable_lba": header.last_usable_lba,
            "header_crc32_valid": header_ok, "partition_array_crc32_valid": array_ok,
            "partition_count": partitions.len(), "has_arm64_root_guid": arm, "has_x86_64_root_guid": x86,
            "partitions": partitions, "warnings": warnings,
        })
    }
}
