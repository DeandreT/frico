// SPDX-License-Identifier: MIT
//! Strict parsing of one v17 Phoenix FDT, retaining the cells needed for layout checks.

use std::collections::BTreeMap;

use artifact_integrity::fdt::{self, FdtError, Limits, Node, ParsedFdt};

use crate::layout::Span;
use crate::payload::boot_args;
use crate::{Error, MAX_DTB, PHYS_LIMIT, Result, require};

mod thermal;
pub(crate) use thermal::THERMAL_ERROR;

type Properties<'a> = BTreeMap<&'a str, &'a [u8]>;

#[derive(Debug)]
pub(crate) struct Dtb {
    pub(crate) ram: Vec<Span>,
    pub(crate) reserved: Vec<Span>,
    pub(crate) dynamic_reservations: usize,
}

#[derive(Debug)]
pub(crate) struct DynamicReservation {
    pub(crate) size: u64,
    pub(crate) alignment: u64,
    pub(crate) windows: Vec<Span>,
}

#[derive(Debug)]
pub(crate) struct HandoffDtb {
    pub(crate) byte_len: usize,
    pub(crate) initrd: Span,
    pub(crate) ram: Vec<Span>,
    pub(crate) reserved: Vec<Span>,
    pub(crate) memreserve_entries: usize,
    pub(crate) static_reserved_memory_entries: usize,
    pub(crate) early_static: Vec<Span>,
    pub(crate) dynamic_reservations: Vec<DynamicReservation>,
    pub(crate) chosen_bootargs_present: bool,
}

fn fdt_limits() -> Limits {
    Limits {
        max_bytes: MAX_DTB,
        max_depth: 64,
        max_tokens: MAX_DTB / 4,
        max_name_bytes: 256,
        max_reservations: MAX_DTB / 16,
        require_nonempty_strings: true,
    }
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

fn map_handoff_fdt_error(error: FdtError) -> Error {
    match error {
        FdtError::InvalidSize => Error("handoff DTB: invalid size"),
        FdtError::Header => Error("handoff DTB: expected one complete v17 FDT with bounded blocks"),
        FdtError::UnterminatedReservationMap => Error("handoff DTB: unterminated reservation map"),
        FdtError::ReservationLimitExceeded => Error("handoff DTB: reservation map limit exceeded"),
        FdtError::NestingTooDeep => Error("handoff DTB: node nesting too deep"),
        FdtError::InvalidNameTerminator => Error("handoff DTB: invalid name or terminator"),
        FdtError::NonAsciiName => Error("handoff DTB: non-ASCII name"),
        FdtError::InvalidNodeName => Error("handoff DTB: invalid node name"),
        FdtError::ExpectedSingleRoot => Error("handoff DTB: expected a single unnamed root"),
        FdtError::DuplicateNode => Error("handoff DTB: duplicate node"),
        FdtError::PropertyOutsideNode => Error("handoff DTB: property outside a node"),
        FdtError::InvalidPropertyNameOffset => Error("handoff DTB: invalid property name offset"),
        FdtError::InvalidPropertyName => Error("handoff DTB: invalid property name"),
        FdtError::DuplicateProperty => Error("handoff DTB: duplicate property"),
        FdtError::TokenLimitExceeded | FdtError::InvalidToken => {
            Error("handoff DTB: invalid structure token or unexpected end")
        }
        FdtError::MissingEnd => Error("handoff DTB: missing FDT_END"),
    }
}

fn strings(raw: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    let inner = raw
        .strip_suffix(b"\0")
        .ok_or(Error("DTB: missing string terminator"))?;
    Ok(inner.split(|&byte| byte == 0))
}

fn single_string<'a>(
    raw: &'a [u8],
    missing_msg: &'static str,
    multi_msg: &'static str,
) -> Result<&'a [u8]> {
    let mut items = strings(raw).map_err(|_| Error(missing_msg))?;
    let first = items.next().ok_or(Error(missing_msg))?;
    require(items.next().is_none(), multi_msg)?;
    Ok(first)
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

fn check_ufs_safeguard<'a>(
    node: &str,
    compatible: impl Iterator<Item = &'a [u8]>,
    status: &[u8],
    host_disabled: &mut bool,
    phy_disabled: &mut bool,
    refusal: &'static str,
) -> Result<()> {
    let mut is_phy = false;
    let mut is_host = matches!(node, "ufs" | "ufshc");
    for value in compatible {
        is_phy |= has_word(value, b"ufs") && has_word(value, b"phy");
        is_host |= has_word(value, b"ufshc") || has_word(value, b"ufs-controller");
    }
    if is_host || is_phy {
        require(status == b"disabled", refusal)?;
        if is_phy {
            *phy_disabled = true;
        } else {
            *host_disabled = true;
        }
    }
    Ok(())
}

fn check_handoff_identity(root: &Properties<'_>) -> Result<()> {
    const COMPATIBLE: &[u8] = b"pico,phoenix\0qcom,sm8250\0";
    const MODEL: &[u8] = b"PICO 4 (phoenix)\0";
    // Pinned Linux restore_root_identity() replaces each live property from
    // its backup even when the original is correct, before PSCI matching.
    require(
        prop(root, "compatible", b"") == COMPATIBLE
            && prop(root, "pico4,compatible", COMPATIBLE) == COMPATIBLE
            && prop(root, "model", MODEL) == MODEL
            && prop(root, "pico4,model", MODEL) == MODEL,
        "handoff DTB: expected PICO 4 Phoenix root identity",
    )
}

fn is_status_okay(status: &[u8]) -> bool {
    status == b"okay" || status == b"ok"
}

fn is_unsupported_global_layout_prop(key: &str) -> bool {
    key.starts_with("linux,usable-memory")
        || key.starts_with("linux,elfcorehdr")
        || key.starts_with("linux,uefi-")
        || key.starts_with("linux,ima-kexec")
        || key == "bootconfig"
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

fn handoff_chosen(props: &Properties<'_>) -> Result<(Span, bool)> {
    require(
        props
            .keys()
            .all(|key| matches!(*key, "bootargs" | "linux,initrd-start" | "linux,initrd-end")),
        "handoff DTB: missing /chosen or unsupported /chosen property",
    )?;
    let start_raw = props.get("linux,initrd-start").copied().ok_or(Error(
        "handoff DTB: invalid or missing /chosen initrd range",
    ))?;
    let end_raw = props.get("linux,initrd-end").copied().ok_or(Error(
        "handoff DTB: invalid or missing /chosen initrd range",
    ))?;
    require(
        matches!(start_raw.len(), 4 | 8) && start_raw.len() == end_raw.len(),
        "handoff DTB: invalid or missing /chosen initrd range",
    )?;
    let start = cells(start_raw);
    let end = cells(end_raw);
    require(
        start != 0 && start < end && end <= PHYS_LIMIT,
        "handoff DTB: invalid or missing /chosen initrd range",
    )?;
    let chosen_bootargs_present = if let Some(&raw) = props.get("bootargs") {
        let value = single_string(
            raw,
            "handoff DTB: invalid or disallowed /chosen bootargs",
            "handoff DTB: invalid or disallowed /chosen bootargs",
        )?;
        let text = std::str::from_utf8(value)
            .map_err(|_| Error("handoff DTB: invalid or disallowed /chosen bootargs"))?;
        if text.is_empty() {
            false
        } else {
            boot_args(text, true)
                .map_err(|_| Error("handoff DTB: invalid or disallowed /chosen bootargs"))?;
            true
        }
    } else {
        false
    };
    Ok((Span(start, end), chosen_bootargs_present))
}

pub(crate) const SHUTDOWN_ERROR: &str =
    "handoff DTB: required Phoenix shutdown declarations are missing or changed";

// overpressure/linux dc26a086d974: sm8250.dtsi and sm8250-pico4-phoenix.dts.
// Check both trees against the same pinned declarations: equality alone would
// accept the same substitution in both. This says nothing about driver probe.
fn check_shutdown(tree: &ParsedFdt<'_>) -> Result<()> {
    let required = |path: &[&str]| {
        tree.node(path)
            .map(|node| &node.properties)
            .ok_or(Error(SHUTDOWN_ERROR))
    };
    let root = &tree.root().properties;
    let psci = required(&["psci"])?;
    let bus = required(&["soc@0"])?;
    let hold = required(&["soc@0", "restart@c264000"])?;
    for props in [root, psci, bus, hold] {
        require(
            matches!(prop(props, "status", b"okay\0"), b"okay\0" | b"ok\0"),
            SHUTDOWN_ERROR,
        )?;
    }
    for props in [root, bus] {
        require(
            prop(props, "#address-cells", b"") == 2u32.to_be_bytes()
                && prop(props, "#size-cells", b"") == 2u32.to_be_bytes(),
            SHUTDOWN_ERROR,
        )?;
    }
    // One identity-mapped bus range and exactly one four-byte MMIO resource.
    let ranges = prop(bus, "ranges", b"");
    let reg = prop(hold, "reg", b"");
    require(
        prop(psci, "compatible", b"") == b"arm,psci-1.0\0"
            && prop(psci, "method", b"") == b"smc\0"
            && prop(bus, "compatible", b"") == b"simple-bus\0"
            && ranges.len() == 24
            && ranges[..16] == [0; 16]
            && cells(&ranges[16..]) == 1 << 36
            && prop(hold, "compatible", b"") == b"qcom,pshold\0"
            && reg.len() == 16
            && cells(&reg[..8]) == 0x0c26_4000
            && cells(&reg[8..]) == 4,
        SHUTDOWN_ERROR,
    )?;

    // PSCI looks up the first match before checking availability. Include
    // disabled nodes and every compatible in a fallback list in this count.
    const MATCHES: &[&[u8]] = &[
        b"arm,psci",
        b"arm,psci-0.2",
        b"arm,psci-1.0",
        b"qcom,pshold",
    ];
    let mut matches = 0;
    for node in &tree.nodes {
        for value in prop(&node.properties, "compatible", b"").split(|&b| b == 0) {
            if MATCHES.iter().any(|id| value.eq_ignore_ascii_case(id)) {
                matches += 1;
            }
        }
    }
    require(matches == 2, SHUTDOWN_ERROR)
}

pub(crate) fn check_dtb(data: &[u8], compare_final: bool) -> Result<Dtb> {
    let parsed = fdt::parse(data, fdt_limits()).map_err(map_fdt_error)?;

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
        check_ufs_safeguard(
            node,
            compatible,
            status,
            &mut host_disabled,
            &mut phy_disabled,
            "DTB: UFS controller and PHY must be explicitly disabled",
        )?;
        if node_entry.depth == 1 && node == "chosen" {
            chosen(props)?;
        }
        if !is_status_okay(status) {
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
    if compare_final {
        check_shutdown(&parsed)?;
    }
    Ok(Dtb {
        ram,
        reserved,
        dynamic_reservations,
    })
}

fn enabled(node: &Node<'_>) -> bool {
    matches!(
        prop(&node.properties, "status", b"okay\0"),
        b"okay\0" | b"ok\0"
    )
}

// Index references once. Linux accepts either spelling and uses the first
// nonzero value. A conflicting alias or duplicate cannot identify a provider.
fn handles(tree: &ParsedFdt<'_>) -> BTreeMap<u32, Option<usize>> {
    let mut map = BTreeMap::new();
    for (index, node) in tree.nodes.iter().enumerate() {
        let props = &node.properties;
        let primary = props.get("phandle");
        let legacy = props.get("linux,phandle");
        let ambiguous = primary.is_some() && legacy.is_some() && primary != legacy;
        for raw in [primary, legacy].into_iter().flatten() {
            if let Some(bytes) = raw.first_chunk::<4>() {
                let key = u32::from_be_bytes(*bytes);
                let valid = !ambiguous && raw.len() == 4 && !matches!(key, 0 | u32::MAX);
                let entry = map.entry(key).or_insert(Some(index));
                if !valid || *entry != Some(index) {
                    *entry = None;
                }
            }
        }
    }
    map
}

fn check_usb(tree: &ParsedFdt<'_>, refs: &BTreeMap<u32, Option<usize>>) -> Result<()> {
    const WRAPPER: &str = "handoff DTB: required Phoenix USB wrapper is missing or changed";
    const PATH: &str = "handoff DTB: required Phoenix USB2 controller or PHY is missing or changed";
    // check_shutdown already requires an available root and soc@0.
    let soc = tree.node(&["soc@0"]).ok_or(Error(PATH))?;
    let wrapper = tree.node(&["soc@0", "usb@a6f8800"]).ok_or(Error(WRAPPER))?;
    let props = &wrapper.properties;
    require(
        enabled(wrapper)
            && prop(props, "compatible", b"") == b"qcom,sm8250-dwc3\0qcom,dwc3\0"
            && props
                .get("qcom,select-utmi-as-pipe-clk")
                .is_some_and(|v| v.is_empty()),
        WRAPPER,
    )?;
    // Legacy glue takes the first compatible direct child, even if disabled.
    let mut matches = wrapper
        .children
        .values()
        .map(|&i| &tree.nodes[i])
        .filter(|n| {
            prop(&n.properties, "compatible", b"")
                .split(|&b| b == 0)
                .any(|s| s.eq_ignore_ascii_case(b"snps,dwc3"))
        });
    let core = matches.next().ok_or(Error(PATH))?;
    let props = &core.properties;
    require(
        matches.next().is_none()
            && core.name == "usb@a600000"
            && enabled(core)
            && prop(props, "compatible", b"") == b"snps,dwc3\0"
            && prop(props, "dr_mode", b"") == b"peripheral\0"
            && prop(props, "maximum-speed", b"") == b"high-speed\0"
            && !props.contains_key("usb-role-switch")
            && !core
                .children
                .keys()
                .any(|name| name.split('@').next() == Some("ports"))
            && prop(props, "phy-names", b"") == b"usb2-phy\0",
        PATH,
    )?;
    let handle = u32::from_be_bytes(
        prop(props, "phys", b"")
            .try_into()
            .map_err(|_| Error(PATH))?,
    );
    let &index = soc.children.get("phy@88e3000").ok_or(Error(PATH))?;
    let phy = &tree.nodes[index];
    require(
        refs.get(&handle) == Some(&Some(index))
            && enabled(phy)
            && prop(&phy.properties, "compatible", b"")
                == b"qcom,sm8250-usb-hs-phy\0qcom,usb-snps-hs-7nm-phy\0"
            && prop(&phy.properties, "#phy-cells", b"") == 0u32.to_be_bytes(),
        PATH,
    )
}

// Keep prior ordinary first tuples disjoint in FDT order. Each inserted
// interval can be removed only once, including for nested declarations.
fn credit_static(
    ordinary: &mut BTreeMap<u64, u64>,
    Span(mut lo, mut hi): Span,
    no_map: bool,
) -> bool {
    while let Some((&start, &end)) = ordinary.range(..hi).next_back() {
        if end <= lo {
            break;
        }
        if no_map {
            // early_init_dt_reserve_memory returns -EBUSY for the entire span.
            return false;
        }
        ordinary.remove(&start);
        lo = lo.min(start);
        hi = hi.max(end);
    }
    if !no_map {
        ordinary.insert(lo, hi);
    }
    true
}

pub(crate) fn check_handoff_dtb(data: &[u8]) -> Result<HandoffDtb> {
    let parsed = fdt::parse(data, fdt_limits()).map_err(map_handoff_fdt_error)?;

    let mut reserved = Vec::with_capacity(parsed.reservations.len());
    for &(address, size) in &parsed.reservations {
        reserved.push(
            Span::with_size(address, size)
                .ok_or(Error("handoff DTB: invalid /memreserve/ range"))?,
        );
    }
    let memreserve_entries = parsed.reservations.len();

    let root = &parsed.root().properties;
    check_handoff_identity(root)?;
    require(
        !parsed.root().children.keys().any(|part| {
            *part == "__fixups__" || *part == "__local_fixups__" || part.starts_with("fragment@")
        }),
        "handoff DTB: an overlay is not a board DTB",
    )?;
    require(
        !root.keys().any(|key| {
            matches!(*key, "ranges" | "dma-ranges") || is_unsupported_global_layout_prop(key)
        }),
        "handoff DTB: unsupported layout-affecting property",
    )?;
    if let Some(&raw_status) = root.get("status") {
        let root_status = single_string(
            raw_status,
            "handoff DTB: unsupported layout-affecting property",
            "handoff DTB: unsupported layout-affecting property",
        )?;
        require(
            is_status_okay(root_status),
            "handoff DTB: unsupported layout-affecting property",
        )?;
    }

    let ac = prop(root, "#address-cells", b"\0\0\0\x02");
    let sc = prop(root, "#size-cells", b"\0\0\0\x01");
    let (ab, sb) = (
        cell_count(ac).map_err(|_| Error("handoff DTB: unsupported root memory cell widths"))?,
        cell_count(sc).map_err(|_| Error("handoff DTB: unsupported root memory cell widths"))?,
    );

    if let Some(reserve) = parsed.node(&["reserved-memory"]) {
        require(
            reserve.properties.keys().all(|key| {
                matches!(
                    *key,
                    "#address-cells"
                        | "#size-cells"
                        | "ranges"
                        | "status"
                        | "phandle"
                        | "linux,phandle"
                )
            }) && reserve.properties.get("#address-cells") == Some(&ac)
                && reserve.properties.get("#size-cells") == Some(&sc)
                && reserve
                    .properties
                    .get("ranges")
                    .is_some_and(|value| value.is_empty()),
            "handoff DTB: unsupported reserved-memory structure or address mapping",
        )?;
        if let Some(&raw_status) = reserve.properties.get("status") {
            let status = single_string(
                raw_status,
                "handoff DTB: unsupported reserved-memory structure or address mapping",
                "handoff DTB: unsupported reserved-memory structure or address mapping",
            )?;
            require(
                is_status_okay(status),
                "handoff DTB: unsupported reserved-memory structure or address mapping",
            )?;
        }
    }

    let mut ram = Vec::new();
    let mut static_reserved_memory_entries = 0usize;
    let mut early_static = Vec::new();
    let mut ordinary = BTreeMap::new();
    let mut dynamic_reservations = Vec::new();
    let (mut host_disabled, mut phy_disabled) = (false, false);
    let mut chosen_info: Option<(Span, bool)> = None;

    for node_entry in &parsed.nodes[1..] {
        let props = &node_entry.properties;
        let node = node_entry.name.split('@').next().unwrap_or("");
        let compatible = strings(prop(props, "compatible", b"\0"))
            .map_err(|_| Error("handoff DTB: malformed compatible property"))?;
        let status = single_string(
            prop(props, "status", b"okay\0"),
            "handoff DTB: malformed status property",
            "handoff DTB: malformed status property",
        )?;
        require(
            !props
                .keys()
                .any(|key| is_unsupported_global_layout_prop(key)),
            "handoff DTB: unsupported layout-affecting property",
        )?;
        check_ufs_safeguard(
            node,
            compatible,
            status,
            &mut host_disabled,
            &mut phy_disabled,
            "handoff DTB: UFS controller and PHY must be explicitly disabled",
        )?;

        if node == "chosen" {
            require(
                node_entry.depth == 1
                    && node_entry.name == "chosen"
                    && node_entry.children.is_empty(),
                "handoff DTB: missing /chosen or unsupported /chosen property",
            )?;
            chosen_info = Some(handoff_chosen(props)?);
            continue;
        }
        if node == "reserved-memory" {
            require(
                node_entry.depth == 1 && node_entry.name == "reserved-memory",
                "handoff DTB: unsupported reserved-memory structure or address mapping",
            )?;
            continue;
        }

        let is_memory_device_type = prop(props, "device_type", b"") == b"memory\0";
        if is_memory_device_type || (node_entry.depth == 1 && node == "memory") {
            require(
                node_entry.depth == 1
                    && is_memory_device_type
                    && node_entry.children.is_empty()
                    && is_status_okay(status)
                    && props.keys().all(|key| {
                        matches!(
                            *key,
                            "device_type" | "reg" | "status" | "phandle" | "linux,phandle"
                        )
                    }),
                "handoff DTB: invalid, unpopulated, or unsupported memory layout",
            )?;
            let reg = props.get("reg").copied().ok_or(Error(
                "handoff DTB: invalid, unpopulated, or unsupported memory layout",
            ))?;
            memory(reg, ab, sb, false, &mut ram).map_err(|_| {
                Error("handoff DTB: invalid, unpopulated, or unsupported memory layout")
            })?;
            continue;
        }

        if node_entry.depth == 2
            && node_entry
                .parent
                .is_some_and(|parent| parsed.nodes[parent].name == "reserved-memory")
        {
            require(
                node_entry.children.is_empty()
                    && !props.keys().any(|key| {
                        matches!(
                            *key,
                            "ranges" | "dma-ranges" | "#address-cells" | "#size-cells"
                        )
                    }),
                "handoff DTB: unsupported reserved-memory structure or address mapping",
            )?;
            if !is_status_okay(status) {
                continue;
            }
            if let Some(&reg) = props.get("reg") {
                require(
                    !props.contains_key("size")
                        && !props.contains_key("alignment")
                        && !props.contains_key("alloc-ranges"),
                    "handoff DTB: unsupported reserved-memory structure or address mapping",
                )?;
                let before = reserved.len();
                memory(reg, ab, sb, false, &mut reserved).map_err(|_| {
                    Error("handoff DTB: unsupported reserved-memory structure or address mapping")
                })?;
                static_reserved_memory_entries += reserved.len() - before;
                // Phoenix __reserved_mem_reserve_reg uses only tuple zero.
                // Keep every tuple in the original evidence and overlap checks.
                if credit_static(
                    &mut ordinary,
                    reserved[before],
                    props.contains_key("no-map"),
                ) {
                    early_static.push(reserved[before]);
                }
            } else {
                let size = prop(props, "size", b"");
                require(
                    size.len() == sb && Span::with_size(0, cells(size)).is_some(),
                    "handoff DTB: unsupported reserved-memory structure or address mapping",
                )?;
                if let Some(&align) = props.get("alignment") {
                    let align_value = cells(align);
                    require(
                        align.len() == sb
                            && align_value != 0
                            && align_value.is_power_of_two()
                            && align_value < PHYS_LIMIT,
                        "handoff DTB: unsupported reserved-memory structure or address mapping",
                    )?;
                }
                let mut windows = Vec::new();
                if let Some(&ranges) = props.get("alloc-ranges") {
                    memory(ranges, ab, sb, false, &mut windows).map_err(|_| {
                        Error(
                            "handoff DTB: unsupported reserved-memory structure or address mapping",
                        )
                    })?;
                } else {
                    windows.push(Span(0, PHYS_LIMIT));
                }
                dynamic_reservations.push(DynamicReservation {
                    size: cells(size),
                    // ARM64 SMP_CACHE_BYTES. CMA can further restrict alignment.
                    alignment: props.get("alignment").map_or(64, |raw| cells(raw)),
                    windows,
                });
            }
        }
    }

    require(
        host_disabled && phy_disabled,
        "handoff DTB: missing disabled UFS controller or PHY",
    )?;
    let (initrd, chosen_bootargs_present) = chosen_info.ok_or(Error(
        "handoff DTB: missing /chosen or unsupported /chosen property",
    ))?;
    require(
        !ram.is_empty(),
        "handoff DTB: invalid, unpopulated, or unsupported memory layout",
    )?;
    let mut sorted_ram = ram.clone();
    sorted_ram.sort_unstable();
    require(
        sorted_ram.windows(2).all(|pair| pair[0].1 <= pair[1].0),
        "handoff DTB: invalid, unpopulated, or unsupported memory layout",
    )?;

    check_shutdown(&parsed)?;
    let refs = handles(&parsed);
    thermal::check(&parsed, &refs)?;
    check_usb(&parsed, &refs)?;
    Ok(HandoffDtb {
        byte_len: data.len(),
        initrd,
        ram,
        reserved,
        memreserve_entries,
        static_reserved_memory_entries,
        early_static,
        dynamic_reservations,
        chosen_bootargs_present,
    })
}

fn has_word(data: &[u8], value: &[u8]) -> bool {
    data.windows(value.len()).any(|window| window == value)
}
