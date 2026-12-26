// SPDX-License-Identifier: MIT
//! Only the Phoenix thermal declarations needed by the optional final-tree check.

use std::collections::{BTreeMap, BTreeSet};

use artifact_integrity::fdt::{Node, ParsedFdt};

use super::{enabled, prop};
use crate::{Error, Result, require};

pub(crate) const THERMAL_ERROR: &str =
    "handoff DTB: required Phoenix thermal declarations are missing or changed";
const INVALID: Error = Error(THERMAL_ERROR);

// Linux dc26a086d974: sm8250.dtsi and pm8150{,b,l}.dtsi. Keep in sync
// with TSENS_ZONES and PMIC_ZONES in bringup/kernel/phoenix_kernel.py.
const TSENS: &[u8] = b"qcom,sm8250-tsens\0qcom,tsens-v2\0";
const ALARM: &[u8] = b"qcom,spmi-temp-alarm\0";
const PROVIDERS: [(&str, u32); 5] = [
    ("soc@0/thermal-sensor@c263000", 16),
    ("soc@0/thermal-sensor@c265000", 9),
    ("soc@0/spmi@c440000/pmic@0/temp-alarm@2400", 0),
    ("soc@0/spmi@c440000/pmic@2/temp-alarm@2400", 0),
    ("soc@0/spmi@c440000/pmic@4/temp-alarm@2400", 0),
];
// Provider index and hardware ID. Zero-cell alarms register as ID zero.
const ZONES: [(&str, usize, u32); 17] = [
    ("cpu0-thermal", 0, 1),
    ("cpu1-thermal", 0, 2),
    ("cpu2-thermal", 0, 3),
    ("cpu3-thermal", 0, 4),
    ("cpu4-top-thermal", 0, 7),
    ("cpu5-top-thermal", 0, 8),
    ("cpu6-top-thermal", 0, 9),
    ("cpu7-top-thermal", 0, 10),
    ("cpu4-bottom-thermal", 0, 11),
    ("cpu5-bottom-thermal", 0, 12),
    ("cpu6-bottom-thermal", 0, 13),
    ("cpu7-bottom-thermal", 0, 14),
    ("gpu-top-thermal", 0, 15),
    ("gpu-bottom-thermal", 1, 8),
    ("pm8150-thermal", 2, 0),
    ("pm8150b-thermal", 3, 0),
    ("pm8150l-thermal", 4, 0),
];

fn cell(raw: &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(raw.try_into().map_err(|_| INVALID)?))
}

fn base(name: &str) -> &str {
    name.split('@').next().unwrap_or("")
}

fn check_trips(tree: &ParsedFdt<'_>, zone: &Node<'_>, ceiling: u32) -> Result<()> {
    // of_get_child_by_name matches the name before '@'. Do not let another
    // container shadow the checked one. Linux parses *all* direct children,
    // including disabled siblings, and a parse failure loses the whole zone.
    let mut containers = zone
        .children
        .iter()
        .filter(|(name, _)| base(name) == "trips");
    let (_, &index) = containers.next().ok_or(INVALID)?;
    let trips = &tree.nodes[index];
    require(
        containers.next().is_none() && trips.name == "trips" && enabled(trips),
        THERMAL_ERROR,
    )?;
    let mut critical = false;
    for &idx in trips.children.values() {
        let trip = &tree.nodes[idx];
        let props = &trip.properties;
        let temp = cell(prop(props, "temperature", b""))?;
        cell(prop(props, "hysteresis", b""))?;
        let kind = prop(props, "type", b"");
        if kind.eq_ignore_ascii_case(b"critical\0") {
            require(
                !critical && enabled(trip) && (1..=ceiling).contains(&temp),
                THERMAL_ERROR,
            )?;
            critical = true;
        } else {
            require(
                [b"active\0".as_slice(), b"passive\0", b"hot\0"]
                    .iter()
                    .any(|t| kind.eq_ignore_ascii_case(t)),
                THERMAL_ERROR,
            )?;
        }
    }
    require(critical, THERMAL_ERROR)
}

// Without a usable named IIO input the alarm can report a stage estimate.
fn check_adc(
    tree: &ParsedFdt<'_>,
    refs: &BTreeMap<u32, Option<usize>>,
    alarm: &Node<'_>,
) -> Result<()> {
    let pmic = &tree.nodes[alarm.parent.ok_or(INVALID)?];
    let &index = pmic.children.get("adc@3100").ok_or(INVALID)?;
    let adc = &tree.nodes[index];
    let props = &alarm.properties;
    let (handle, channel) = prop(props, "io-channels", b"")
        .split_first_chunk::<4>()
        .ok_or(INVALID)?;
    require(
        cell(prop(props, "reg", b""))? == 0x2400
            && prop(props, "io-channel-names", b"") == b"thermal\0"
            && refs.get(&u32::from_be_bytes(*handle)) == Some(&Some(index))
            && cell(channel)? == 6
            && enabled(adc)
            && prop(&adc.properties, "compatible", b"") == b"qcom,spmi-adc5\0"
            && cell(prop(&adc.properties, "reg", b""))? == 0x3100
            && cell(prop(&adc.properties, "#io-channel-cells", b""))? == 1,
        THERMAL_ERROR,
    )?;
    // ADC5 reads the first reg cell even on a differently named sibling.
    let mut claims = adc.children.values().map(|&i| &tree.nodes[i]).filter(|n| {
        prop(&n.properties, "reg", b"").starts_with(&6u32.to_be_bytes())
            && matches!(
                prop(&n.properties, "status", b"okay\0")
                    .split(|&b| b == 0)
                    .next(),
                Some(b"ok" | b"okay")
            )
    });
    let die = claims.next().ok_or(INVALID)?;
    require(
        claims.next().is_none()
            && enabled(die)
            && cell(prop(&die.properties, "reg", b""))? == 6
            && prop(&die.properties, "qcom,pre-scaling", b"") == [0, 0, 0, 1, 0, 0, 0, 1],
        THERMAL_ERROR,
    )
}

fn sensor_map(
    tree: &ParsedFdt<'_>,
    refs: &BTreeMap<u32, Option<usize>>,
) -> Result<BTreeMap<(u32, u32), &'static str>> {
    let mut required = BTreeMap::new();
    let mut selected = [0; PROVIDERS.len()];
    for (provider, (path, count)) in PROVIDERS.iter().copied().enumerate() {
        let mut index = 0;
        for segment in path.split('/') {
            index = *tree.nodes[index].children.get(segment).ok_or(INVALID)?;
            require(enabled(&tree.nodes[index]), THERMAL_ERROR)?;
        }
        selected[provider] = index;
        let props = &tree.nodes[index].properties;
        let handle = cell(prop(props, "phandle", b""))?;
        require(
            refs.get(&handle) == Some(&Some(index))
                && prop(props, "compatible", b"") == if count == 0 { ALARM } else { TSENS }
                && cell(prop(props, "#thermal-sensor-cells", b""))? == u32::from(count != 0)
                && (count == 0 || cell(prop(props, "#qcom,sensors", b""))? == count),
            THERMAL_ERROR,
        )?;
        if count == 0 {
            check_adc(tree, refs, &tree.nodes[index])?;
        }
        for (name, source, id) in ZONES {
            if source == provider {
                required.insert((handle, id), name);
            }
        }
    }
    // Match the package's enabled provider set. Disabled ancestors suppress
    // provider creation; a disabled node can still collide by phandle above.
    for (index, node) in tree.nodes.iter().enumerate() {
        if selected.contains(&index)
            || !prop(&node.properties, "compatible", b"")
                .split(|&b| b == 0)
                .any(|s| {
                    s.eq_ignore_ascii_case(b"qcom,sm8250-tsens")
                        || s.eq_ignore_ascii_case(b"qcom,spmi-temp-alarm")
                })
        {
            continue;
        }
        let active =
            std::iter::successors(Some(node), |n| n.parent.map(|p| &tree.nodes[p])).all(enabled);
        require(!active, THERMAL_ERROR)?;
    }
    Ok(required)
}

pub(super) fn check(tree: &ParsedFdt<'_>, refs: &BTreeMap<u32, Option<usize>>) -> Result<()> {
    let required = sensor_map(tree, refs)?;
    let mut claimed = BTreeSet::new();
    // Linux finds the container globally and uses the first active match.
    // Check every active child so a later claim cannot hide behind that match.
    let parent = tree
        .nodes
        .iter()
        .position(|n| base(n.name) == "thermal-zones")
        .ok_or(INVALID)?;
    let zones = &tree.nodes[parent];
    require(
        zones.parent == Some(0) && zones.name == "thermal-zones" && enabled(zones),
        THERMAL_ERROR,
    )?;
    for zone in tree
        .nodes
        .iter()
        .filter(|n| n.parent == Some(parent) && enabled(n))
    {
        let raw = prop(&zone.properties, "thermal-sensors", b"");
        require(!raw.is_empty(), THERMAL_ERROR)?;
        let mut rest = raw;
        while !rest.is_empty() {
            let (first, args) = rest.split_first_chunk::<4>().ok_or(INVALID)?;
            let handle = u32::from_be_bytes(*first);
            let index = refs.get(&handle).copied().flatten().ok_or(INVALID)?;
            let arity = cell(prop(
                &tree.nodes[index].properties,
                "#thermal-sensor-cells",
                b"",
            ))?;
            let size = (arity as usize).checked_mul(4).ok_or(INVALID)?;
            let (params, tail) = args.split_at_checked(size).ok_or(INVALID)?;
            rest = tail;
            let id = params
                .first_chunk::<4>()
                .copied()
                .map(u32::from_be_bytes)
                .unwrap_or(0);
            if let Some(&name) = required.get(&(handle, id)) {
                require(
                    claimed.insert((handle, id)) && zone.name == name && raw.len() == 4 + size,
                    THERMAL_ERROR,
                )?;
                if let Some(value) = zone.properties.get("name") {
                    require(
                        value.strip_suffix(b"\0") == Some(name.as_bytes()),
                        THERMAL_ERROR,
                    )?;
                }
                check_trips(tree, zone, if arity == 0 { 145_000 } else { 110_000 })?;
            }
        }
    }
    require(claimed.len() == ZONES.len(), THERMAL_ERROR)
}
