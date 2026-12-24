// SPDX-License-Identifier: MIT
//! Canonical Android boot image v2 serialization and bounded section readback.

use sha1::{Digest, Sha1};

use crate::binary::{le32, le64};
use crate::layout::Layout;
use crate::payload::{boot_args, check_gzip};
use crate::{Error, MAX_DTB, MAX_IMAGE, MAX_RAMDISK, MIB, PAGE, Result, require};

const MAGIC: &[u8; 8] = b"ANDROID!";
const LABEL: &[u8; 13] = b"frico-offline";
const HEADER: usize = 1660;
pub(crate) const MAX_BOOT: usize = 96 * MIB;

pub(crate) struct Expected<'a> {
    pub(crate) kernel: &'a [u8],
    pub(crate) ramdisk: &'a [u8],
    pub(crate) dtb: &'a [u8],
    pub(crate) cpio: &'a [u8],
}

fn image_id(kernel: &[u8], ramdisk: &[u8], dtb: &[u8]) -> [u8; 32] {
    // AOSP's legacy identifier. The independent pinned artifact checks use SHA-256.
    let mut hasher = Sha1::new();
    for part in [kernel, ramdisk, b"", b"", dtb] {
        hasher.update(part);
        hasher.update((part.len() as u32).to_le_bytes());
    }
    let mut id = [0; 32];
    id[..20].copy_from_slice(&hasher.finalize());
    id
}

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

fn padded_field(bytes: &[u8], expected: &[u8]) -> bool {
    bytes.strip_prefix(expected).is_some_and(zero)
}

pub(crate) fn pack(expected: &Expected<'_>, layout: &Layout, args: &str) -> Result<Vec<u8>> {
    boot_args(args, true)?;
    let sections = [expected.kernel, expected.ramdisk, expected.dtb];
    let size = PAGE
        + sections
            .iter()
            .map(|part| part.len().next_multiple_of(PAGE))
            .sum::<usize>();
    require(
        size <= MAX_BOOT,
        "boot image exceeds the 96 MiB size ceiling",
    )?;
    let mut image = Vec::with_capacity(size);
    image.extend_from_slice(MAGIC);
    for value in [
        expected.kernel.len() as u32,
        layout.kernel_addr as u32,
        expected.ramdisk.len() as u32,
        layout.ramdisk_addr as u32,
        0,
        0,
        layout.tags_addr as u32,
        PAGE as u32,
        2,
        0,
    ] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    image.extend_from_slice(LABEL);
    image.resize(64, 0);
    image.extend_from_slice(args.as_bytes());
    image.resize(576, 0);
    image.extend_from_slice(&image_id(expected.kernel, expected.ramdisk, expected.dtb));
    // Extra command line and recovery DTBO fields remain zero.
    image.resize(1644, 0);
    image.extend_from_slice(&(HEADER as u32).to_le_bytes());
    image.extend_from_slice(&(expected.dtb.len() as u32).to_le_bytes());
    image.extend_from_slice(&layout.dtb_addr.to_le_bytes());
    image.resize(PAGE, 0);
    for part in sections {
        image.extend_from_slice(part);
        image.resize(image.len().next_multiple_of(PAGE), 0);
    }
    Ok(image)
}

pub(crate) struct Sections<'a> {
    pub(crate) kernel: &'a [u8],
    pub(crate) ramdisk: &'a [u8],
    pub(crate) dtb: &'a [u8],
}

fn section<'a>(image: &'a [u8], offset: &mut usize, size: usize, limit: usize) -> Result<&'a [u8]> {
    require(
        (1..=limit).contains(&size),
        "boot component size outside allowed bounds",
    )?;
    let end = *offset + size;
    let padded = end.next_multiple_of(PAGE);
    require(
        padded <= image.len(),
        "boot image truncated in component or padding",
    )?;
    require(
        zero(&image[end..padded]),
        "nonzero padding after boot component",
    )?;
    let read = &image[*offset..end];
    *offset = padded;
    Ok(read)
}

pub(crate) fn verify<'a>(
    image: &'a [u8],
    expected: &Expected<'_>,
    layout: &Layout,
    args: &str,
) -> Result<Sections<'a>> {
    require(
        (PAGE..=MAX_BOOT).contains(&image.len()),
        "boot image size outside allowed bounds",
    )?;
    boot_args(args, true)?;
    require(
        image.starts_with(MAGIC)
            && le32(image, 36)? as usize == PAGE
            && le32(image, 40)? == 2
            && le32(image, 1644)? as usize == HEADER
            && zero(&image[24..32])
            && zero(&image[44..48])
            && padded_field(&image[48..64], LABEL)
            && zero(&image[608..1644]),
        "unexpected Android v2 format, identifier, or forbidden section",
    )?;
    require(
        u64::from(le32(image, 12)?) == layout.kernel_addr
            && u64::from(le32(image, 20)?) == layout.ramdisk_addr
            && u64::from(le32(image, 32)?) == layout.tags_addr
            && le64(image, 1652)? == layout.dtb_addr,
        "boot header addresses do not match the supplied layout",
    )?;
    require(
        padded_field(&image[64..576], args.as_bytes()),
        "boot image cmdline differs from the approved diagnostic args",
    )?;
    require(
        zero(&image[HEADER..PAGE]),
        "boot header contains nonzero page padding",
    )?;
    let mut offset = PAGE;
    let kernel = section(image, &mut offset, le32(image, 8)? as usize, MAX_IMAGE)?;
    let ramdisk = section(image, &mut offset, le32(image, 16)? as usize, MAX_RAMDISK)?;
    let dtb = section(image, &mut offset, le32(image, 1648)? as usize, MAX_DTB)?;
    require(
        offset == image.len(),
        "unexpected data after the sole DTB section",
    )?;
    require(
        image[576..608] == image_id(kernel, ramdisk, dtb),
        "Android v2 legacy image ID mismatch",
    )?;
    require(
        kernel == expected.kernel && dtb == expected.dtb,
        "boot kernel or DTB differs from the audited exact bytes",
    )?;
    check_gzip(
        ramdisk,
        expected.cpio,
        "ramdisk newc differs from the exact six-entry production archive",
    )?;
    if ramdisk != expected.ramdisk {
        return Err(Error(
            "ramdisk gzip differs from the deterministic encoding",
        ));
    }
    Ok(Sections {
        kernel,
        ramdisk,
        dtb,
    })
}
