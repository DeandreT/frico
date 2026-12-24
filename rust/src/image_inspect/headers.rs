// SPDX-License-Identifier: MIT
//! Header-only recognition: malformed recognized inputs remain diagnostic reports.

use serde_json::{Value, json};

fn le32(data: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        data[offset..][..4].try_into().unwrap_or_default(),
    ))
}

fn le64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..][..8].try_into().unwrap_or_default())
}

fn be32(data: &[u8], offset: usize) -> usize {
    u32::from_be_bytes(data[offset..][..4].try_into().unwrap_or_default()) as usize
}

pub(super) fn arm64(data: &[u8]) -> Option<Value> {
    if data.len() < 64 || &data[56..60] != b"ARM\x64" {
        return None;
    }
    let flags = le64(data, 24);
    let little = flags & 1 == 0;
    let page = ["unspecified", "4K", "16K", "64K"][((flags >> 1) & 3) as usize];
    let mut warnings = Vec::new();
    if !little {
        warnings.push("Kernel image flags specify big-endian; Steam Frame OS and PICO 4 require ARM64 Little Endian.");
    }
    if flags >> 4 != 0 {
        warnings.push("Kernel image header sets reserved flag bits (bits 4-63) contrary to Linux ARM64 booting.rst.");
    }
    Some(json!({
        "format": "linux_arm64_image", "architecture": "arm64",
        "endianness": if little { "little" } else { "big" },
        "page_size_hint": page,
        "text_offset": le64(data, 8), "declared_image_size": le64(data, 16),
        "image_size_semantics": "effective_memory_footprint",
        "compatible_with_arm64_le": little, "warnings": warnings,
    }))
}

pub(super) fn android(data: &[u8], size: u64) -> Option<Value> {
    if !data.starts_with(b"ANDROID!") {
        return None;
    }
    let mut report = json!({
        "format": "android_boot_image", "header_version": null, "kernel_size": null,
        "ramdisk_size": null, "page_size": null, "expected_aligned_size": null
    });
    if data.len() < 44 {
        report["warnings"] = json!([format!(
            "Android boot image header is truncated ({size} bytes; need at least 44 bytes to read header_version)."
        )]);
        return Some(report);
    }
    let version = le32(data, 40);
    let kernel = le32(data, 8);
    report["header_version"] = json!(version);
    report["kernel_size"] = json!(kernel);
    let Some(&minimum) = [1632u64, 1648, 1660, 1580, 1584].get(version as usize) else {
        report["warnings"] = json!([format!(
            "Unrecognized Android boot header_version={version}."
        )]);
        return Some(report);
    };
    let mut warnings = Vec::new();
    let truncated = (data.len() as u64) < minimum;
    if truncated {
        warnings.push(format!(
            "Android boot v{version} header is truncated ({size} bytes < {minimum}-byte header)."
        ));
    }
    let legacy = version < 3;
    let page = if legacy { le32(data, 36) } else { 4096 };
    let ramdisk = le32(data, if legacy { 16 } else { 12 });
    report["page_size"] = json!(page);
    report["ramdisk_size"] = json!(ramdisk);
    let mut sections = vec![kernel, ramdisk];
    let page_valid = page.is_power_of_two() && page >= minimum;
    let header_size = match version {
        0 => None,
        1 | 2 if !truncated => Some(le32(data, 1644)),
        3 | 4 => Some(le32(data, 20)),
        _ => None,
    };
    if let Some(header) = header_size {
        report["header_size"] = json!(header);
        if !truncated && header != 0 && header < minimum {
            warnings.push(format!("Android boot v{version} header_size ({header}) is smaller than expected ({minimum})."));
        }
    }
    if legacy {
        if !page.is_power_of_two() {
            warnings.push(format!(
                "Invalid Android boot page_size ({page}); expected a power of two >= {minimum}."
            ));
        } else if page < minimum {
            warnings.push(format!("Android boot page_size ({page}) is smaller than v{version} header struct ({minimum} bytes)."));
        }
        let second = le32(data, 24);
        report["second_size"] = json!(second);
        sections.push(second);
        if version >= 1 {
            let recovery = if truncated { 0 } else { le32(data, 1632) };
            let offset = if truncated { 0 } else { le64(data, 1636) };
            report["recovery_dtbo_size"] = json!(recovery);
            sections.push(recovery);
            if recovery != 0 && offset != 0 {
                if page_valid && offset % page != 0 {
                    warnings.push(format!(
                        "Android boot v{version} recovery_dtbo_offset ({offset}) is not aligned to page_size ({page})."
                    ));
                }
                if offset.checked_add(recovery).is_none_or(|end| end > size) {
                    warnings.push(format!(
                        "Android boot v{version} recovery_dtbo range exceeds file size ({size} bytes)."
                    ));
                }
            }
        }
        if version == 2 {
            let dtb = if truncated { 0 } else { le32(data, 1648) };
            report["dtb_size"] = json!(dtb);
            sections.push(dtb);
        }
    } else if version == 4 {
        let signature = if truncated { 0 } else { le32(data, 1580) };
        report["signature_size"] = json!(signature);
        sections.push(signature);
    }
    if page_valid {
        let mut offset = page;
        let mut unpadded = minimum;
        for section in sections.into_iter().filter(|&len| len != 0) {
            unpadded = offset + section;
            offset += section.div_ceil(page) * page;
        }
        report["expected_aligned_size"] = json!(offset);
        if !truncated || unpadded > minimum {
            if size < unpadded {
                warnings.push(format!("Android boot v{version} image appears truncated: file size ({size} bytes) is smaller than minimum payload end ({unpadded} bytes; {offset} bytes page-aligned)."));
            } else if size < offset {
                warnings.push(format!("Android boot v{version} image is not padded to {page}-byte page alignment (file size {size} bytes < {offset} bytes aligned)."));
            }
        }
    } else {
        let unaligned = minimum + sections.iter().sum::<u64>();
        if !truncated && size < unaligned {
            warnings.push(format!("Android boot v{version} declared sections ({unaligned} bytes minimum) exceed file size ({size} bytes); image appears truncated."));
        }
    }
    report["warnings"] = json!(warnings);
    Some(report)
}

type Root<'a> = (Option<&'a [u8]>, Vec<&'a [u8]>);

fn root_properties<'a>(block: &'a [u8], names: &[u8], warnings: &mut Vec<String>) -> Root<'a> {
    let (mut model, mut compatible) = (None, Vec::new());
    let mut pos = 0;
    let mut root = false;
    for _ in 0..512 {
        if pos + 4 > block.len() {
            break;
        }
        let token = be32(block, pos);
        pos += 4;
        match token {
            1 if !root => {
                let Some(end) = block[pos..].iter().position(|&byte| byte == 0) else {
                    warnings.push("Unterminated FDT node name encountered.".into());
                    break;
                };
                root = true;
                pos = (pos + end + 1).next_multiple_of(4);
            }
            1 | 2 | 9 => break,
            3 => {
                if pos + 8 > block.len() {
                    warnings.push("Truncated FDT property header.".into());
                    break;
                }
                let len = be32(block, pos);
                let name_offset = be32(block, pos + 4);
                pos += 8;
                let Some(value) = block.get(pos..pos.saturating_add(len)) else {
                    warnings.push("FDT property extends past struct block.".into());
                    break;
                };
                if root
                    && let Some(suffix) = names.get(name_offset..)
                    && let Some(end) = suffix.iter().position(|&byte| byte == 0)
                {
                    match &suffix[..end] {
                        b"model" => {
                            let len = value
                                .iter()
                                .rposition(|&byte| byte != 0)
                                .map_or(0, |i| i + 1);
                            model = Some(&value[..len]);
                        }
                        b"compatible" => {
                            compatible = value
                                .split(|&byte| byte == 0)
                                .filter(|item| !item.is_empty())
                                .take(12)
                                .collect();
                        }
                        _ => {}
                    }
                }
                pos = (pos + len).next_multiple_of(4);
            }
            4 => {}
            _ => {
                warnings.push(format!("Unknown FDT token {token} encountered."));
                break;
            }
        }
    }
    (model, compatible)
}

pub(super) fn fdt(data: &[u8], size: u64) -> Option<Value> {
    if data.len() < 40 || be32(data, 0) != 0xd00d_feed {
        return None;
    }
    let total = be32(data, 4);
    let structure = be32(data, 8);
    let strings = be32(data, 12);
    let mut warnings = Vec::new();
    if total as u64 > size {
        warnings.push(format!(
            "FDT totalsize ({total}) exceeds file size ({size}); DTB may be truncated."
        ));
    }
    let block = data.get(structure..structure.saturating_add(be32(data, 36)));
    let names = data.get(strings..strings.saturating_add(be32(data, 32)));
    let (model, compatible) = if structure >= 40
        && strings >= 40
        && let (Some(block), Some(names)) = (block, names)
    {
        root_properties(block, names, &mut warnings)
    } else {
        warnings.push(
            "FDT struct/strings block has invalid or out-of-bounds offsets; partial parse only."
                .into(),
        );
        (None, Vec::new())
    };
    Some(json!({
        "format": "flattened_device_tree",
        "version": be32(data, 20), "last_compatible_version": be32(data, 24), "totalsize": total,
        "root_model": model.map(String::from_utf8_lossy),
        "root_compatible": compatible.into_iter().map(String::from_utf8_lossy).collect::<Vec<_>>(),
        "warnings": warnings,
    }))
}
