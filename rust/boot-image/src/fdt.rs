// SPDX-License-Identifier: MIT
//! Strict parsing of one v17 Phoenix FDT, retaining the cells needed for layout checks.

use std::collections::BTreeMap;

use crate::binary::{be32, be64, slice};
use crate::layout::Span;
use crate::payload::boot_args;
use crate::{Error, MAX_DTB, PHYS_LIMIT, Result, require};

type Properties<'a> = BTreeMap<&'a str, &'a [u8]>;
type Nodes<'a> = BTreeMap<Vec<&'a str>, Properties<'a>>;

#[derive(Debug)]
pub(crate) struct Dtb {
    pub(crate) ram: Vec<Span>,
    pub(crate) reserved: Vec<Span>,
    pub(crate) dynamic_reservations: usize,
}

fn name(data: &[u8]) -> Result<&str> {
    let stop = data
        .iter()
        .take(256)
        .position(|&byte| byte == 0)
        .ok_or(Error("DTB: invalid name or terminator"))?;
    let raw = &data[..stop];
    require(raw.is_ascii(), "DTB: non-ASCII name")?;
    std::str::from_utf8(raw).map_err(|_| Error("DTB: invalid name"))
}

fn blocks(data: &[u8]) -> Result<(Nodes<'_>, Vec<Span>)> {
    require((40..=MAX_DTB).contains(&data.len()), "DTB: invalid size")?;
    let structure = be32(data, 8)? as usize;
    let strings = be32(data, 12)? as usize;
    let reservations = be32(data, 16)? as usize;
    let string_bytes = be32(data, 32)? as usize;
    let struct_bytes = be32(data, 36)? as usize;
    require(
        be32(data, 0)? == 0xd00dfeed
            && be32(data, 4)? as usize == data.len()
            && be32(data, 20)? == 17
            && be32(data, 24)? == 16
            && reservations.is_multiple_of(8)
            && structure.is_multiple_of(4)
            && struct_bytes.is_multiple_of(4)
            && 40 <= reservations
            && reservations < structure
            && structure < strings
            && struct_bytes != 0
            && struct_bytes <= strings - structure
            && string_bytes != 0
            && strings <= data.len()
            && string_bytes <= data.len() - strings,
        "DTB: expected one complete v17 FDT with bounded blocks",
    )?;
    let structure_data = slice(data, structure, struct_bytes)?;
    let strings_data = slice(data, strings, string_bytes)?;
    let mut reserved = Vec::new();
    let mut terminated = false;
    for pair in data[reservations..structure].as_chunks::<16>().0 {
        let address = be64(pair, 0)?;
        let size = be64(pair, 8)?;
        if address == 0 && size == 0 {
            terminated = true;
            break;
        }
        reserved.push(Span::with_size(address, size).ok_or(Error("DTB: invalid reserved range"))?);
    }
    require(terminated, "DTB: unterminated reservation map")?;

    let mut nodes = Nodes::new();
    let mut stack = Vec::new();
    let mut pos = 0;
    while pos < structure_data.len() {
        let token = be32(structure_data, pos)?;
        pos += 4;
        match token {
            1 => {
                require(stack.len() < 64, "DTB: node nesting too deep")?;
                let node = name(&structure_data[pos..])?;
                pos = (pos + node.len() + 1).next_multiple_of(4);
                let path = if let Some(parent) = stack.last() {
                    require(
                        !node.is_empty() && !node.contains('/'),
                        "DTB: invalid node name",
                    )?;
                    let mut child = Vec::<&str>::clone(parent);
                    child.push(node);
                    child
                } else {
                    require(
                        node.is_empty() && nodes.is_empty(),
                        "DTB: expected a single unnamed root",
                    )?;
                    Vec::new()
                };
                require(
                    nodes.insert(path.clone(), Properties::new()).is_none(),
                    "DTB: duplicate node",
                )?;
                stack.push(path);
            }
            2 if !stack.is_empty() => {
                stack.pop();
            }
            3 => {
                let path = stack.last().ok_or(Error("DTB: property outside a node"))?;
                let properties = nodes
                    .get_mut(path)
                    .ok_or(Error("DTB: missing property node"))?;
                let size = be32(structure_data, pos)? as usize;
                let name_offset = be32(structure_data, pos + 4)? as usize;
                pos += 8;
                let key = name(
                    strings_data
                        .get(name_offset..)
                        .ok_or(Error("DTB: invalid property name offset"))?,
                )?;
                require(!key.is_empty(), "DTB: invalid property name")?;
                let value = slice(structure_data, pos, size)?;
                pos = (pos + size).next_multiple_of(4);
                require(
                    properties.insert(key, value).is_none(),
                    "DTB: duplicate property",
                )?;
            }
            4 => {}
            9 if stack.is_empty() && !nodes.is_empty() && pos == structure_data.len() => {
                return Ok((nodes, reserved));
            }
            _ => return Err(Error("DTB: invalid structure token or unexpected end")),
        }
    }
    Err(Error("DTB: missing FDT_END"))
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
    let (nodes, mut reserved) = blocks(data)?;
    let root = nodes
        .get(&[][..])
        .ok_or(Error("DTB: missing root properties"))?;
    let mut compatible = strings(prop(root, "compatible", b""))?;
    require(
        compatible.next() == Some(b"pico,phoenix") && compatible.any(|item| item == b"qcom,sm8250"),
        "DTB: expected PICO 4 Phoenix SM8250 root compatible",
    )?;
    require(
        !nodes
            .keys()
            .filter_map(|path| path.first())
            .any(|part| *part == "__fixups__" || part.starts_with("fragment@")),
        "DTB: an overlay is not a board DTB",
    )?;
    let ac = prop(root, "#address-cells", b"\0\0\0\x02");
    let sc = prop(root, "#size-cells", b"\0\0\0\x01");
    let (ab, sb) = (cell_count(ac)?, cell_count(sc)?);
    if let Some(reserve) = nodes.get(&["reserved-memory"][..]) {
        require(
            reserve.get("#address-cells") == Some(&ac)
                && reserve.get("#size-cells") == Some(&sc)
                && reserve.get("ranges").is_some_and(|value| value.is_empty()),
            "DTB: unsupported reserved-memory address mapping",
        )?;
    }
    let mut ram = Vec::new();
    let mut dynamic_reservations = 0;
    let (mut host_disabled, mut phy_disabled) = (false, false);
    for (path, props) in nodes.iter().filter(|(path, _)| !path.is_empty()) {
        let node = path[path.len() - 1].split('@').next().unwrap_or("");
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
        if path.len() == 1 && node == "chosen" {
            chosen(props)?;
        }
        if status != b"okay" && status != b"ok" {
            continue;
        }
        if path.len() == 1 && prop(props, "device_type", b"") == b"memory\0" {
            let reg = prop(props, "linux,usable-memory", prop(props, "reg", b""));
            memory(reg, ab, sb, true, &mut ram)?;
        }
        if path.len() == 2 && path[0] == "reserved-memory" {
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
