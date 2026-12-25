// SPDX-License-Identifier: MIT
//! Strict parsing of one v17 Phoenix FDT, retaining the cells needed for layout checks.

use std::collections::BTreeMap;

use artifact_integrity::fdt::{self, FdtError, Limits};

use crate::layout::Span;
use crate::payload::boot_args;
use crate::{Error, MAX_DTB, PHYS_LIMIT, Result, require};

type Properties<'a> = BTreeMap<&'a str, &'a [u8]>;

#[derive(Debug)]
pub(crate) struct Dtb {
    pub(crate) ram: Vec<Span>,
    pub(crate) reserved: Vec<Span>,
    pub(crate) dynamic_reservations: usize,
}

fn map_fdt_error(error: FdtError) -> Error {
    match error {
        FdtError::InvalidSize => Error("DTB: invalid size"),
        FdtError::Header => Error("DTB: expected one complete v17 FDT with bounded blocks"),
        FdtError::UnterminatedReservationMap => Error("DTB: unterminated reservation map"),
        FdtError::ReservationLimitExceeded => Error("DTB: invalid reserved range"),
        FdtError::NestingTooDeep => Error("DTB: node nesting too deep"),
        FdtError::InvalidNameTerminator => Error("DTB: invalid name or terminator"),
        FdtError::NonAsciiName => Error("DTB: non-ASCII name"),
        FdtError::InvalidNodeName => Error("DTB: invalid node name"),
        FdtError::ExpectedSingleRoot => Error("DTB: expected a single unnamed root"),
        FdtError::DuplicateNode => Error("DTB: duplicate node"),
        FdtError::PropertyOutsideNode => Error("DTB: property outside a node"),
        FdtError::InvalidPropertyNameOffset => Error("DTB: invalid property name offset"),
        FdtError::InvalidPropertyName => Error("DTB: invalid property name"),
        FdtError::DuplicateProperty => Error("DTB: duplicate property"),
        FdtError::TokenLimitExceeded | FdtError::InvalidToken => {
            Error("DTB: invalid structure token or unexpected end")
        }
        FdtError::MissingEnd => Error("DTB: missing FDT_END"),
    }
}

fn strings(raw: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    let inner = raw
        .strip_suffix(b"\0")
        .ok_or(Error("DTB: missing string terminator"))?;
    Ok(inner.split(|&byte| byte == 0))
}

fn prop<'a>(props: &Properties<'a>, key: &str, fallback: &'a [u8]) -> &'a [u8] {
    props.get(key).copied().unwrap_or(fallback)
}

fn cell_count(raw: &[u8]) -> Result<usize> {
    match raw {
        b"\0\0\0\x01" => Ok(4),
        b"\0\0\0\x02" => Ok(8),
        _ => Err(Error("DTB: unsupported root memory cell widths")),
    }
}

fn cells(raw: &[u8]) -> u64 {
    raw.iter()
        .fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

fn memory(raw: &[u8], ab: usize, sb: usize, placeholder: bool, into: &mut Vec<Span>) -> Result<()> {
    let stride = ab + sb;
    require(
        !raw.is_empty() && raw.len().is_multiple_of(stride),
        "DTB: malformed memory reg tuples",
    )?;
    for pair in raw.chunks_exact(stride) {
        let address = cells(&pair[..ab]);
        let size = cells(&pair[ab..]);
        if size == 0 && placeholder {
            require(address < PHYS_LIMIT, "DTB: invalid placeholder RAM address")?;
        } else {
            into.push(
                Span::with_size(address, size)
                    .ok_or(Error("DTB: invalid physical memory tuple"))?,
            );
        }
    }
    Ok(())
}

fn chosen(props: &Properties<'_>) -> Result<()> {
    let mut args = strings(prop(props, "bootargs", b"\0"))?;
    let value = args
        .next()
        .ok_or(Error("DTB: malformed /chosen bootargs"))?;
    require(
        args.next().is_none()
            && !props.keys().any(|key| {
                key.starts_with("linux,initrd-")
                    || key.starts_with("linux,usable-memory")
                    || key.starts_with("linux,elfcorehdr")
                    || *key == "bootconfig"
            }),
        "DTB: unsupported /chosen boot payload or memory override",
    )?;
    boot_args(
        std::str::from_utf8(value).map_err(|_| Error("DTB: invalid /chosen bootargs"))?,
        false,
    )
}

pub(crate) fn check_dtb(data: &[u8]) -> Result<Dtb> {
    let parsed = fdt::parse(
        data,
        Limits {
            max_bytes: MAX_DTB,
            max_depth: 64,
            max_tokens: MAX_DTB / 4,
            max_name_bytes: 256,
            max_reservations: MAX_DTB / 16,
            require_nonempty_strings: true,
        },
    )
    .map_err(map_fdt_error)?;

    let mut reserved = Vec::with_capacity(parsed.reservations.len());
    for &(address, size) in &parsed.reservations {
        reserved.push(Span::with_size(address, size).ok_or(Error("DTB: invalid reserved range"))?);
    }

    let root = &parsed.root().properties;
    let mut compatible = strings(prop(root, "compatible", b""))?;
    require(
        compatible.next() == Some(b"pico,phoenix") && compatible.any(|item| item == b"qcom,sm8250"),
        "DTB: expected PICO 4 Phoenix SM8250 root compatible",
    )?;
    require(
        !parsed
            .root()
            .children
            .keys()
            .any(|part| *part == "__fixups__" || part.starts_with("fragment@")),
        "DTB: an overlay is not a board DTB",
    )?;
    let ac = prop(root, "#address-cells", b"\0\0\0\x02");
    let sc = prop(root, "#size-cells", b"\0\0\0\x01");
    let (ab, sb) = (cell_count(ac)?, cell_count(sc)?);
    if let Some(reserve) = parsed.node(&["reserved-memory"]) {
        require(
            reserve.properties.get("#address-cells") == Some(&ac)
                && reserve.properties.get("#size-cells") == Some(&sc)
                && reserve
                    .properties
                    .get("ranges")
                    .is_some_and(|value| value.is_empty()),
            "DTB: unsupported reserved-memory address mapping",
        )?;
    }
    let mut ram = Vec::new();
    let mut dynamic_reservations = 0;
    let (mut host_disabled, mut phy_disabled) = (false, false);
    for node_entry in &parsed.nodes[1..] {
        let props = &node_entry.properties;
        let node = node_entry.name.split('@').next().unwrap_or("");
        let compatible = strings(prop(props, "compatible", b"\0"))?;
        let mut statuses = strings(prop(props, "status", b"okay\0"))?;
        let status = statuses.next().ok_or(Error("DTB: missing status string"))?;
        require(statuses.next().is_none(), "DTB: expected one status string")?;
        let mut is_phy = false;
        let mut is_host = matches!(node, "ufs" | "ufshc");
        for value in compatible {
            is_phy |= has_word(value, b"ufs") && has_word(value, b"phy");
            is_host |= has_word(value, b"ufshc") || has_word(value, b"ufs-controller");
        }
        if is_host || is_phy {
            require(
                status == b"disabled",
                "DTB: UFS controller and PHY must be explicitly disabled",
            )?;
            if is_phy {
                phy_disabled = true;
            } else {
                host_disabled = true;
            }
        }
        if node_entry.depth == 1 && node == "chosen" {
            chosen(props)?;
        }
        if status != b"okay" && status != b"ok" {
            continue;
        }
        if node_entry.depth == 1 && prop(props, "device_type", b"") == b"memory\0" {
            let reg = prop(props, "linux,usable-memory", prop(props, "reg", b""));
            memory(reg, ab, sb, true, &mut ram)?;
        }
        if node_entry.depth == 2
            && node_entry
                .parent
                .is_some_and(|parent| parsed.nodes[parent].name == "reserved-memory")
        {
            if let Some(reg) = props.get("reg") {
                memory(reg, ab, sb, false, &mut reserved)?;
            } else {
                let size = prop(props, "size", b"");
                require(
                    size.len() == sb && Span::with_size(0, cells(size)).is_some(),
                    "DTB: reserved-memory child must specify reg or dynamic size",
                )?;
                if let Some(ranges) = props.get("alloc-ranges") {
                    memory(ranges, ab, sb, false, &mut Vec::new())?;
                }
                dynamic_reservations += 1;
            }
        }
    }
    require(
        host_disabled && phy_disabled,
        "DTB: missing disabled UFS controller or PHY",
    )?;
    Ok(Dtb {
        ram,
        reserved,
        dynamic_reservations,
    })
}

fn has_word(data: &[u8], value: &[u8]) -> bool {
    data.windows(value.len()).any(|window| window == value)
}
