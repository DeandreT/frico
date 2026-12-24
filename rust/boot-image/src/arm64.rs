// SPDX-License-Identifier: MIT
//! Checks for Linux ARM64 Image/EFI headers and the exact production init ELF.

use artifact_integrity::digest::Sha256Digest;
use artifact_integrity::elf::{EM_AARCH64, Header, PT_DYNAMIC, PT_INTERP, PT_LOAD, Segment};

use crate::binary::{le16, le32, le64, slice};
use crate::{Error, M2, MAX_IMAGE, MAX_INIT, MIB, PAGE, PHYS_LIMIT, Result, require};

const MAX_KERNEL_RAM: u64 = 256 * MIB as u64;
const PRODUCTION_MARKER: &[u8] = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1";
const FIXTURE_MARKER: &[u8] = b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1";

#[derive(Debug)]
pub(crate) struct Kernel {
    pub(crate) text_offset: u64,
    pub(crate) image_size: u64,
    pub(crate) efi_size: Option<u64>,
}

impl Kernel {
    pub(crate) fn ram_size(&self) -> u64 {
        self.image_size.max(self.efi_size.unwrap_or(0))
    }
}

pub(crate) fn kernel_header(data: &[u8]) -> Result<Kernel> {
    require(
        (64..=MAX_IMAGE).contains(&data.len()),
        "Image: invalid ARM64 header length",
    )?;
    require(
        le32(data, 56)? == 0x644d5241
            && matches!(le64(data, 24)?, 2 | 10)
            && data[32..56].iter().all(|&byte| byte == 0),
        "Image: expected a little-endian 4 KiB ARM64 Image header",
    )?;
    let text_offset = le64(data, 8)?;
    let image_size = le64(data, 16)?;
    require(
        text_offset < M2
            && text_offset % PAGE as u64 == 0
            && (data.len() as u64..=MAX_KERNEL_RAM).contains(&image_size),
        "Image: invalid ARM64 text offset or effective size (including BSS)",
    )?;
    let pe = le32(data, 60)? as usize;
    let efi_size = if data.starts_with(b"MZ") {
        Some(efi_size(data, pe)?)
    } else {
        require(
            pe == 0,
            "Image: unexpected EFI PE offset without MZ signature",
        )?;
        None
    };
    Ok(Kernel {
        text_offset,
        image_size,
        efi_size,
    })
}

fn efi_size(data: &[u8], pe: usize) -> Result<u64> {
    require(
        (64..=data.len() - 24).contains(&pe) && slice(data, pe, 4)? == b"PE\0\0",
        "Image: invalid EFI PE signature or offset",
    )?;
    let sections = usize::from(le16(data, pe + 6)?);
    let optional = usize::from(le16(data, pe + 20)?);
    let opt = pe + 24;
    require(
        le16(data, pe + 4)? == 0xaa64
            && (1..=96).contains(&sections)
            && optional >= 112
            && opt + optional + sections * 40 <= data.len()
            && le16(data, opt)? == 0x20b,
        "Image: invalid ARM64 EFI PE32+ header",
    )?;
    let alignment = le32(data, opt + 32)?;
    let size = le32(data, opt + 56)?;
    require(
        alignment.is_power_of_two()
            && size % alignment == 0
            && (data.len() as u64..=MAX_KERNEL_RAM).contains(&u64::from(size)),
        "Image: invalid EFI SizeOfImage",
    )?;
    for base in (0..sections).map(|index| opt + optional + index * 40) {
        let field = |displacement| le32(data, base + displacement).map(u64::from);
        require(
            field(12)? + field(8)? <= u64::from(size)
                && field(20)? + field(16)? <= data.len() as u64,
            "Image: EFI section extends beyond the image",
        )?;
    }
    Ok(u64::from(size))
}

fn contains(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|window| window == marker)
}

pub(crate) fn check_init(data: &[u8], expected: Sha256Digest) -> Result<()> {
    require(
        (64..=MAX_INIT).contains(&data.len()),
        "init: invalid ELF length",
    )?;
    require(
        Sha256Digest::of(data).ct_eq(&expected),
        "init: SHA-256 must match the explicit production digest",
    )?;
    require(
        !contains(data, FIXTURE_MARKER),
        "init: QEMU fixture marker is forbidden",
    )?;
    let header = Header::decode(data)
        .filter(|header| header.ident_version == 1)
        .ok_or(Error("init: expected ELF64 little-endian executable"))?;
    let entry = header.entry;
    usize::try_from(header.programs.offset)
        .map_err(|_| Error("init: invalid ELF program offset"))?;
    let programs = header.programs.range(data.len());
    require(
        header.kind == 2
            && header.machine == EM_AARCH64
            && header.version == 1
            && usize::from(header.size) == Header::SIZE
            && usize::from(header.programs.stride) == Segment::SIZE
            && (1..=128).contains(&header.programs.count)
            && header.programs.offset >= Header::SIZE as u64
            && programs.is_some(),
        "init: malformed static AArch64 ELF program headers",
    )?;
    require(
        entry % 4 == 0,
        "init: AArch64 entry point must be four-byte aligned",
    )?;
    let mut found_entry = false;
    let mut found_marker = false;
    let programs = programs.ok_or(Error("init: malformed static AArch64 ELF program headers"))?;
    for ph in data[programs].as_chunks::<{ Segment::SIZE }>().0 {
        let segment = Segment::decode(ph)
            .ok_or(Error("init: malformed static AArch64 ELF program headers"))?;
        let Segment {
            kind,
            flags,
            offset,
            address,
            file_size: filesz,
            memory_size: memsz,
            align,
        } = segment;
        require(
            !matches!(kind, PT_DYNAMIC | PT_INTERP),
            "init: dynamic segment or interpreter is forbidden",
        )?;
        let range = segment
            .file_range(data.len())
            .ok_or(Error("init: ELF segment extends past end of file"))?;
        if kind != PT_LOAD {
            continue;
        }
        require(
            filesz <= memsz
                && memsz <= MAX_INIT as u64
                && address
                    .checked_add(memsz)
                    .is_some_and(|end| end <= PHYS_LIMIT)
                && address % PAGE as u64 == offset % PAGE as u64
                && (align <= 1 || (align.is_power_of_two() && address % align == offset % align)),
            "init: invalid ELF load segment",
        )?;
        found_entry |= flags & 1 != 0
            && address <= entry
            && entry <= address + filesz
            && address + filesz - entry >= 4;
        found_marker |= flags & 4 != 0 && contains(&data[range], PRODUCTION_MARKER);
    }
    require(
        found_entry,
        "init: entry point needs four file-backed executable bytes",
    )?;
    require(
        found_marker,
        "init: missing production marker in a readable load segment",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn static_init() -> Vec<u8> {
        let start = Header::SIZE + Segment::SIZE;
        let mut data = vec![0; start + 4];
        data.extend_from_slice(PRODUCTION_MARKER);
        let len = data.len() as u64;
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16..18].copy_from_slice(&2u16.to_le_bytes());
        data[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..32].copy_from_slice(&(start as u64).to_le_bytes());
        data[32..40].copy_from_slice(&(Header::SIZE as u64).to_le_bytes());
        data[52..54].copy_from_slice(&(Header::SIZE as u16).to_le_bytes());
        data[54..56].copy_from_slice(&(Segment::SIZE as u16).to_le_bytes());
        data[56..58].copy_from_slice(&1u16.to_le_bytes());
        data[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        data[68..72].copy_from_slice(&5u32.to_le_bytes());
        data[96..104].copy_from_slice(&len.to_le_bytes());
        data[104..112].copy_from_slice(&len.to_le_bytes());
        data
    }

    #[test]
    fn shared_elf_decoding_does_not_relax_static_init_policy() {
        let data = static_init();
        let pin = Sha256Digest::of(&data);
        assert!(check_init(&data, pin).is_ok());
        assert!(check_init(&data, Sha256Digest::of(b"wrong")).is_err());

        for segment in [PT_DYNAMIC, PT_INTERP] {
            let mut dynamic = data.clone();
            dynamic[64..68].copy_from_slice(&segment.to_le_bytes());
            assert_eq!(
                check_init(&dynamic, Sha256Digest::of(&dynamic))
                    .unwrap_err()
                    .0,
                "init: dynamic segment or interpreter is forbidden"
            );
        }
        let mut entry = data;
        entry[68..72].copy_from_slice(&4u32.to_le_bytes());
        assert!(check_init(&entry, Sha256Digest::of(&entry)).is_err());
    }
}
