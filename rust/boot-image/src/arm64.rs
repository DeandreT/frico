// SPDX-License-Identifier: MIT
//! Checks for Linux ARM64 Image/EFI headers and the exact production init ELF.

use artifact_integrity::digest::Sha256Digest;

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
    require(
        data.starts_with(b"\x7fELF\x02\x01\x01"),
        "init: expected ELF64 little-endian executable",
    )?;
    let entry = le64(data, 24)?;
    let phoff =
        usize::try_from(le64(data, 32)?).map_err(|_| Error("init: invalid ELF program offset"))?;
    let phnum = usize::from(le16(data, 56)?);
    require(
        le16(data, 16)? == 2
            && le16(data, 18)? == 183
            && le32(data, 20)? == 1
            && le16(data, 52)? == 64
            && le16(data, 54)? == 56
            && (1..=128).contains(&phnum)
            && phoff >= 64
            && phnum * 56 <= data.len().saturating_sub(phoff),
        "init: malformed static AArch64 ELF program headers",
    )?;
    require(
        entry % 4 == 0,
        "init: AArch64 entry point must be four-byte aligned",
    )?;
    let mut found_entry = false;
    let mut found_marker = false;
    for ph in data[phoff..phoff + phnum * 56].as_chunks::<56>().0 {
        let kind = le32(ph, 0)?;
        let flags = le32(ph, 4)?;
        require(
            !matches!(kind, 2 | 3),
            "init: dynamic segment or interpreter is forbidden",
        )?;
        let offset = le64(ph, 8)?;
        let address = le64(ph, 16)?;
        let filesz = le64(ph, 32)?;
        let memsz = le64(ph, 40)?;
        let align = le64(ph, 48)?;
        require(
            offset
                .checked_add(filesz)
                .is_some_and(|end| end <= data.len() as u64),
            "init: ELF segment extends past end of file",
        )?;
        if kind != 1 {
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
        found_marker |= flags & 4 != 0
            && contains(
                slice(data, offset as usize, filesz as usize)?,
                PRODUCTION_MARKER,
            );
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
