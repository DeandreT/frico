// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Passive tracking, fan UART, and SLPI device correlation for the pinned Phoenix topology.

use std::collections::{BTreeMap, BTreeSet};

use rustix::fs::Access;

use super::kernel::{
    DT_BASE, DevNumber, Node, PLATFORM, RW, bus_device, char_dev_number, child, descendant,
    directory, driver, dt_alias_matches, dt_node, has_compatible, is_descendant, kernel_node,
    node_from_entry, of_node, record, record_bytes, same_directory, same_identity, strict_numbered,
};
use super::root::{Entry, Links, LookupError, Root, Status, quote};

const SPI_BUS: &str = "/sys/bus/spi";
const MEDIA_BUS: &str = "/sys/bus/media";
const RPMSG_BUS: &str = "/sys/bus/rpmsg";
const SERIAL_BASE_BUS: &str = "/sys/bus/serial-base";

const TTY_CLASS: &str = "/sys/class/tty";
const SPIDEV_CLASS: &str = "/sys/class/spidev";
const VIDEO_CLASS: &str = "/sys/class/video4linux";
const RPROC_CLASS: &str = "/sys/class/remoteproc";
const MISC_CLASS: &str = "/sys/class/misc";

const SPIDEV_MAJOR: u32 = 153;
const VIDEO_MAJOR: u32 = 81;
const MISC_MAJOR: u32 = 10;

const DT_ROOT_ENTRIES: usize = 256;
const PLATFORM_ENTRIES: usize = 2048;
const VIDEO_ENTRIES: usize = 256;
const MEDIA_ENTRIES: usize = 64;
const RPROC_ENTRIES: usize = 64;
const RPMSG_ENTRIES: usize = 256;

const UART_OF: &str = "/sys/firmware/devicetree/base/soc@0/geniqup@9c0000/serial@984000";
const SPI_OF: &str = "/sys/firmware/devicetree/base/soc@0/geniqup@8c0000/spi@894000";
const CAMSS_OF: &str = "/sys/firmware/devicetree/base/soc@0/camss@ac6a000";
const SLPI_OF: &str = "/sys/firmware/devicetree/base/soc@0/remoteproc@5c00000";
const FASTRPC_SDSP_OF: &str =
    "/sys/firmware/devicetree/base/soc@0/remoteproc@5c00000/glink-edge/fastrpc";
const FASTRPC_VIRTUAL: &str = "/sys/devices/virtual/misc/fastrpc-sdsp";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct CamssEvidence {
    pub(super) video_count: usize,
    pub(super) media_name: String,
    pub(super) media_number: DevNumber,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SlpiEvidence {
    pub(super) rproc_name: String,
    pub(super) fastrpc: DevNumber,
}

fn sorted_bounded_names(root: &Root, path: &str, cap: usize) -> Result<Vec<String>, String> {
    let mut names = root.bounded_names(path, cap)?;
    names.sort();
    Ok(names)
}

fn correlate_uart(
    root: &Root,
    require_rw: bool,
    observe: &impl Fn(&str, Option<Access>) -> Result<Node, String>,
) -> Result<DevNumber, String> {
    let ctrl = bus_device(root, PLATFORM, "984000.serial")
        .map_err(|err| format!("GD32 UART1 platform device 984000.serial: {err}"))?;
    driver(root, &ctrl, PLATFORM, "qcom_geni_serial")?;
    let ctrl_of = of_node(root, &ctrl, "qcom,geni-uart")?;
    if ctrl_of.canonical != UART_OF {
        return Err("GD32 UART1 does not have the pinned Phoenix serial@984000 OF node".to_owned());
    }
    dt_alias_matches(root, &["serial1", "hsuart1"], &ctrl_of)?;

    let class = format!("{TTY_CLASS}/ttyHS1");
    let tty_dir = directory(root, &class, Links::Resolve)
        .map_err(|err| format!("missing or invalid {class} (GD32 MCU UART1 not bound: {err})"))?;
    descendant(&tty_dir, &ctrl)?;
    let tty_dev = directory(root, &format!("{class}/device"), Links::Resolve)?;
    if !same_identity(&tty_dev, &ctrl) {
        descendant(&tty_dev, &ctrl)?;
        let serial_base = directory(root, SERIAL_BASE_BUS, Links::Reject)?;
        same_directory(
            root,
            &format!("{}/subsystem", tty_dev.canonical),
            &serial_base,
        )?;
    }
    if tty_dir.canonical != format!("{}/tty/ttyHS1", tty_dev.canonical) {
        return Err(format!(
            "{class} does not resolve under its correlated serial device parent"
        ));
    }
    let number = char_dev_number(root, &tty_dir, None, "ttyHS1")?;
    let access = require_rw.then_some(RW);
    let node = observe("/dev/ttyHS1", access)?;
    if node.number != number {
        return Err(format!(
            "/dev/ttyHS1: device number does not match {}/dev",
            tty_dir.canonical
        ));
    }
    if observe("/dev/ttyHS1", access)? != node {
        return Err("/dev/ttyHS1 metadata changed during inspection".to_owned());
    }
    Ok(number)
}

pub(super) fn uart(root: &Root, require_rw: bool) -> Result<DevNumber, String> {
    correlate_uart(root, require_rw, &|path, access| {
        kernel_node(root, path, access)
    })
}

fn correlate_station_spi(
    root: &Root,
    observe: &impl Fn(&str, Option<Access>) -> Result<Node, String>,
) -> Result<DevNumber, String> {
    let ctrl = bus_device(root, PLATFORM, "894000.spi")
        .map_err(|err| format!("nRF52832 station SPI controller 894000.spi: {err}"))?;
    driver(root, &ctrl, PLATFORM, "geni_spi")?;
    let ctrl_of = of_node(root, &ctrl, "qcom,geni-spi")?;
    if ctrl_of.canonical != SPI_OF {
        return Err(
            "SPI controller does not have the pinned Phoenix spi@894000 OF node".to_owned(),
        );
    }
    dt_alias_matches(root, &["spi0"], &ctrl_of)?;

    let spi_dev = bus_device(root, SPI_BUS, "spi0.0")
        .map_err(|err| format!("nRF52832 SPI device spi0.0: {err}"))?;
    descendant(&spi_dev, &ctrl)?;
    driver(root, &spi_dev, SPI_BUS, "spidev")?;
    let spi_of = of_node(root, &spi_dev, "linux,spidev")?;
    child(&spi_of, &ctrl_of)?;
    let reg = record_bytes(root, &format!("{}/reg", spi_of.canonical), 16)?;
    if reg != 0_u32.to_be_bytes() {
        return Err(format!(
            "{} does not select chip-select 0",
            spi_of.canonical
        ));
    }

    let class = format!("{SPIDEV_CLASS}/spidev0.0");
    let class_dir = directory(root, &class, Links::Resolve)?;
    if !is_descendant(&class_dir, &spi_dev)
        || class_dir.canonical.rsplit('/').next() != Some("spidev0.0")
    {
        return Err(format!("{class}: unexpected kernel device path"));
    }
    same_directory(root, &format!("{class}/device"), &spi_dev)?;
    let number = char_dev_number(root, &class_dir, Some(SPIDEV_MAJOR), "spidev")?;
    let node = observe("/dev/spidev0.0", Some(RW))?;
    if node.number != number {
        return Err(format!(
            "/dev/spidev0.0: device number does not match {}/dev",
            class_dir.canonical
        ));
    }
    if observe("/dev/spidev0.0", Some(RW))? != node {
        return Err("/dev/spidev0.0 metadata changed during inspection".to_owned());
    }
    Ok(number)
}

pub(super) fn station_spi(root: &Root) -> Result<DevNumber, String> {
    correlate_station_spi(root, &|path, access| kernel_node(root, path, access))
}

fn bound_ov7251_sensors(root: &Root) -> Result<[Entry; 4], String> {
    let mut of_nodes: Vec<Entry> = Vec::with_capacity(4);
    for slot in 0..4_u32 {
        let path = format!("{DT_BASE}/camera-{slot}");
        let node = dt_node(root, &path, "pico,phoenix-ov7251")
            .map_err(|err| format!("tracking camera slot {slot} DT node: {err}"))?;
        let slot_bytes = record_bytes(root, &format!("{}/pico,camera-slot", node.canonical), 16)?;
        if slot_bytes != slot.to_be_bytes() {
            return Err(format!(
                "{}/pico,camera-slot does not match slot {slot}",
                node.canonical
            ));
        }
        of_nodes.push(node);
    }

    let dt_entries = sorted_bounded_names(root, DT_BASE, DT_ROOT_ENTRIES)?;
    let mut claims = [0_u16; 4];
    for name in dt_entries.iter().filter(|name| name.starts_with("camera-")) {
        let node_path = format!("{DT_BASE}/{name}");
        let compat_path = format!("{node_path}/compatible");
        let raw = match root.lookup(&compat_path, Links::Reject) {
            Err(LookupError(Status::Missing, _)) => continue,
            Err(error) => return Err(error.1),
            Ok(entry) => entry
                .read(512, false)
                .map_err(|err| format!("{compat_path}: {err}"))?,
        };
        if !has_compatible(&raw, "pico,phoenix-ov7251") {
            continue;
        }
        if let Ok(bytes) = record_bytes(root, &format!("{node_path}/pico,camera-slot"), 16)
            && let Ok(bytes) = <[u8; 4]>::try_from(bytes)
            && let Some(count) = claims.get_mut(u32::from_be_bytes(bytes) as usize)
        {
            *count += 1;
        }
    }
    if let Some((slot, _)) = claims.iter().enumerate().find(|(_, count)| **count > 1) {
        return Err(format!(
            "ambiguous Device Tree pico,phoenix-ov7251 declarations for camera slot {slot}"
        ));
    }

    let platform_bus = directory(root, PLATFORM, Links::Reject)?;
    let dev_names = sorted_bounded_names(root, &format!("{PLATFORM}/devices"), PLATFORM_ENTRIES)?;
    let mut matched: [Option<Entry>; 4] = [None, None, None, None];
    for name in dev_names {
        let dev_link = format!("{PLATFORM}/devices/{name}");
        let dev = match directory(root, &dev_link, Links::Resolve) {
            Ok(entry) if entry.canonical.starts_with("/sys/devices/") => entry,
            Ok(_) => continue,
            Err(err) => return Err(err),
        };
        let of_link = format!("{}/of_node", dev.canonical);
        let of = match root.lookup(&of_link, Links::Resolve) {
            Err(LookupError(Status::Missing, _)) => continue,
            Err(error) => return Err(error.1),
            Ok(entry) => entry,
        };
        for (slot, expected_of) in of_nodes.iter().enumerate() {
            if same_identity(&of, expected_of) {
                if matched[slot].is_some() {
                    return Err(format!(
                        "ambiguous platform device binding for OV7251 tracking slot {slot}"
                    ));
                }
                same_directory(root, &format!("{}/subsystem", dev.canonical), &platform_bus)?;
                driver(root, &dev, PLATFORM, "pico4-ov7251")?;
                matched[slot] = Some(dev);
                break;
            }
        }
    }

    let mut bound = Vec::with_capacity(4);
    let mut missing = Vec::new();
    for (slot, entry) in matched.into_iter().enumerate() {
        match entry {
            Some(entry) => bound.push(entry),
            None => missing.push(slot.to_string()),
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "missing bound pico4-ov7251 tracking sensor platform device(s) for slot(s): {}",
            missing.join(", ")
        ));
    }
    bound
        .try_into()
        .map_err(|_| "expected 4 bound OV7251 tracking sensors".to_owned())
}

fn kernel_video_node(root: &Root, path: &str, expected: DevNumber) -> Result<Option<Node>, String> {
    let entry = match root.lookup(path, Links::Reject) {
        Err(LookupError(Status::Missing, _)) => return Ok(None),
        Err(error) => return Err(error.1),
        Ok(entry) => entry,
    };
    let node = node_from_entry(root, path, &entry, None)?;
    if node.number != expected {
        return Err(format!(
            "{path}: device number does not match CAMSS sysfs dev ({}:{})",
            expected.major, expected.minor
        ));
    }
    if !entry.accessible(RW) {
        return Ok(None);
    }
    Ok(Some(node))
}

fn correlate_camss(
    root: &Root,
    observe_video: &impl Fn(&str, DevNumber) -> Result<Option<Node>, String>,
    observe_media: &impl Fn(&str, Option<Access>) -> Result<Node, String>,
    errors: &mut Vec<String>,
) -> Option<CamssEvidence> {
    let camss = (|| -> Result<Entry, String> {
        let dev = bus_device(root, PLATFORM, "ac6a000.camss")
            .map_err(|err| format!("CAMSS platform device ac6a000.camss: {err}"))?;
        driver(root, &dev, PLATFORM, "qcom-camss")?;
        if of_node(root, &dev, "qcom,sm8250-camss")?.canonical != CAMSS_OF {
            return Err("CAMSS does not have the pinned Phoenix camss@ac6a000 OF node".to_owned());
        }
        Ok(dev)
    })()
    .map_err(|err| errors.push(err))
    .ok();

    let sensors = bound_ov7251_sensors(root)
        .map_err(|err| errors.push(err))
        .ok();

    let mut verified_videos: BTreeMap<DevNumber, (String, Node)> = BTreeMap::new();
    let mut sensor_subdevs: [Option<(String, DevNumber)>; 4] = [None, None, None, None];
    let mut subdev_numbers = BTreeSet::new();

    match sorted_bounded_names(root, VIDEO_CLASS, VIDEO_ENTRIES) {
        Err(err) => errors.push(format!("{VIDEO_CLASS}: {err}")),
        Ok(names) => {
            for name in names {
                if strict_numbered(&name, "video") {
                    let Some(camss_dev) = &camss else {
                        continue;
                    };
                    let class = format!("{VIDEO_CLASS}/{name}");
                    let Ok(owner) = directory(root, &format!("{class}/device"), Links::Resolve)
                    else {
                        continue;
                    };
                    if !same_identity(&owner, camss_dev) {
                        continue;
                    }
                    let dir = match directory(root, &class, Links::Resolve) {
                        Ok(dir)
                            if is_descendant(&dir, camss_dev)
                                && dir.canonical.rsplit('/').next() == Some(name.as_str()) =>
                        {
                            dir
                        }
                        Ok(_) => {
                            errors.push(format!("{class}: unexpected kernel device path"));
                            continue;
                        }
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                    let number = match char_dev_number(root, &dir, Some(VIDEO_MAJOR), "CAMSS video")
                    {
                        Ok(num) => num,
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                    let dev_path = format!("/dev/{name}");
                    match observe_video(&dev_path, number) {
                        Ok(Some(node)) => {
                            if node.number != number {
                                errors.push(format!(
                                    "{dev_path}: device number does not match {}/dev",
                                    dir.canonical
                                ));
                            } else if let Some((existing, _)) =
                                verified_videos.insert(number, (name.clone(), node))
                            {
                                errors.push(format!(
                                    "duplicate CAMSS video device number {}:{} across {existing} and {name}",
                                    number.major, number.minor
                                ));
                            }
                        }
                        Ok(None) => {}
                        Err(err) => errors.push(err),
                    }
                } else if strict_numbered(&name, "v4l-subdev") {
                    let Some(bound_sensors) = &sensors else {
                        continue;
                    };
                    let class = format!("{VIDEO_CLASS}/{name}");
                    let Ok(owner) = directory(root, &format!("{class}/device"), Links::Resolve)
                    else {
                        continue;
                    };
                    let Some(slot) = bound_sensors
                        .iter()
                        .position(|sensor| same_identity(&owner, sensor))
                    else {
                        continue;
                    };
                    let dir = match directory(root, &class, Links::Resolve) {
                        Ok(dir)
                            if is_descendant(&dir, &bound_sensors[slot])
                                && dir.canonical.rsplit('/').next() == Some(name.as_str()) =>
                        {
                            dir
                        }
                        Ok(_) => {
                            errors.push(format!("{class}: unexpected kernel device path"));
                            continue;
                        }
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                    let number =
                        match char_dev_number(root, &dir, Some(VIDEO_MAJOR), "OV7251 v4l-subdev") {
                            Ok(num) => num,
                            Err(err) => {
                                errors.push(err);
                                continue;
                            }
                        };
                    if !subdev_numbers.insert(number) {
                        errors.push(format!(
                            "duplicate OV7251 v4l-subdev device number {}:{} at {name}",
                            number.major, number.minor
                        ));
                        continue;
                    }
                    if sensor_subdevs[slot].is_some() {
                        errors.push(format!(
                            "ambiguous v4l-subdev registration for OV7251 tracking slot {slot}"
                        ));
                    } else {
                        sensor_subdevs[slot] = Some((name, number));
                    }
                }
            }
        }
    }

    if camss.is_some() && verified_videos.len() < 4 {
        errors.push(format!(
            "need >=4 readable/writable CAMSS /dev/video* tracking camera nodes (found {})",
            verified_videos.len()
        ));
    }

    if sensors.is_some() {
        let missing_subdevs: Vec<_> = sensor_subdevs
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| entry.is_none().then_some(slot.to_string()))
            .collect();
        if !missing_subdevs.is_empty() {
            errors.push(format!(
                "OV7251 tracking sensor slot(s) missing registered v4l-subdev: {}",
                missing_subdevs.join(", ")
            ));
        }
    }

    let mut verified_media: BTreeMap<DevNumber, (String, Node)> = BTreeMap::new();
    let media_bus_devices = format!("{MEDIA_BUS}/devices");
    match sorted_bounded_names(root, &media_bus_devices, MEDIA_ENTRIES) {
        Err(err) => errors.push(format!("{media_bus_devices}: {err}")),
        Ok(names) => {
            if let Some(camss_dev) = &camss {
                for name in names.into_iter().filter(|n| strict_numbered(n, "media")) {
                    let link = format!("{media_bus_devices}/{name}");
                    let Ok(dir) = directory(root, &link, Links::Resolve) else {
                        continue;
                    };
                    if dir.canonical.rsplit('/').next() != Some(name.as_str())
                        || child(&dir, camss_dev).is_err()
                    {
                        continue;
                    }
                    let number = match char_dev_number(root, &dir, None, "CAMSS media") {
                        Ok(num) => num,
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                    let dev_path = format!("/dev/{name}");
                    match observe_media(&dev_path, Some(RW)) {
                        Ok(node) if node.number == number => {
                            if let Some((existing, _)) =
                                verified_media.insert(number, (name.clone(), node))
                            {
                                errors.push(format!(
                                    "duplicate CAMSS media device number {}:{} across {existing} and {name}",
                                    number.major, number.minor
                                ));
                            }
                        }
                        Ok(_) => errors.push(format!(
                            "{dev_path}: device number does not match {}/dev",
                            dir.canonical
                        )),
                        Err(err) => errors.push(err),
                    }
                }
            }
        }
    }

    let media = if camss.is_some() {
        match verified_media.len() {
            0 => {
                errors.push(
                    "need 1 readable/writable CAMSS /dev/media* graph node (found 0)".to_owned(),
                );
                None
            }
            1 => verified_media.into_iter().next(),
            n => {
                errors.push(format!(
                    "ambiguous CAMSS /dev/media* graph nodes (found {n})"
                ));
                None
            }
        }
    } else {
        None
    };

    for (number, (name, snapshot)) in &verified_videos {
        let dev_path = format!("/dev/{name}");
        match observe_video(&dev_path, *number) {
            Ok(Some(current)) if current == *snapshot => {}
            Ok(_) => errors.push(format!("{dev_path} metadata changed during inspection")),
            Err(err) => errors.push(err),
        }
    }
    if let Some((media_number, (media_name, snapshot))) = &media {
        let dev_path = format!("/dev/{media_name}");
        match observe_media(&dev_path, Some(RW)) {
            Ok(current) if current == *snapshot => {
                if errors.is_empty() {
                    return Some(CamssEvidence {
                        video_count: verified_videos.len(),
                        media_name: media_name.clone(),
                        media_number: *media_number,
                    });
                }
            }
            Ok(_) => errors.push(format!("{dev_path} metadata changed during inspection")),
            Err(err) => errors.push(err),
        }
    }
    None
}

pub(super) fn camss(root: &Root, errors: &mut Vec<String>) -> Option<CamssEvidence> {
    correlate_camss(
        root,
        &|path, expected| kernel_video_node(root, path, expected),
        &|path, access| kernel_node(root, path, access),
        errors,
    )
}

fn correlate_slpi(
    root: &Root,
    observe: &impl Fn(&str, Option<Access>) -> Result<Node, String>,
    errors: &mut Vec<String>,
) -> Option<SlpiEvidence> {
    let pdev = (|| -> Result<Entry, String> {
        let dev = bus_device(root, PLATFORM, "5c00000.remoteproc")
            .map_err(|err| format!("SLPI platform device 5c00000.remoteproc: {err}"))?;
        driver(root, &dev, PLATFORM, "qcom_q6v5_pas")?;
        if of_node(root, &dev, "qcom,sm8250-slpi-pas")?.canonical != SLPI_OF {
            return Err(
                "SLPI platform device does not have the pinned Phoenix remoteproc@5c00000 OF node"
                    .to_owned(),
            );
        }
        Ok(dev)
    })()
    .map_err(|err| errors.push(err))
    .ok();

    let mut rproc_match: Option<(String, Entry)> = None;
    if let Some(pdev) = &pdev {
        match sorted_bounded_names(root, RPROC_CLASS, RPROC_ENTRIES) {
            Err(err) => errors.push(format!("{RPROC_CLASS}: {err}")),
            Ok(names) => {
                let mut matches = Vec::new();
                for name in names
                    .into_iter()
                    .filter(|n| strict_numbered(n, "remoteproc"))
                {
                    let class = format!("{RPROC_CLASS}/{name}");
                    let Ok(dir) = directory(root, &class, Links::Resolve) else {
                        continue;
                    };
                    if is_descendant(&dir, pdev)
                        && same_directory(root, &format!("{class}/device"), pdev).is_ok()
                    {
                        matches.push((name, dir));
                    }
                }
                match matches.len() {
                    0 => errors.push(
                        "missing /sys/class/remoteproc entry attached to 5c00000.remoteproc"
                            .to_owned(),
                    ),
                    1 => rproc_match = matches.into_iter().next(),
                    _ => errors.push(
                        "ambiguous /sys/class/remoteproc entries attached to 5c00000.remoteproc"
                            .to_owned(),
                    ),
                }
            }
        }
    }

    if let Some((_, rp_dir)) = &rproc_match {
        let name = record(root, &format!("{}/name", rp_dir.canonical), 128)
            .ok()
            .map(|s| s.trim().to_owned());
        if name.as_deref() != Some("slpi") {
            errors.push(format!(
                "5c00000.remoteproc name is {} (expected 'slpi')",
                name.as_deref().map_or("None".to_owned(), quote)
            ));
        }
        let state = record(root, &format!("{}/state", rp_dir.canonical), 128)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if state.as_deref() != Some("running") {
            errors.push(format!(
                "SLPI remoteproc state is {} (expected 'running')",
                state.as_deref().map_or("None".to_owned(), quote)
            ));
        }
        let recovery = record(root, &format!("{}/recovery", rp_dir.canonical), 128)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if recovery.as_deref() != Some("enabled") {
            errors.push(format!(
                "SLPI remoteproc recovery is {} (expected 'enabled')",
                recovery.as_deref().map_or("None".to_owned(), quote)
            ));
        }
    }

    let rpmsg_dev = (|| -> Result<Entry, String> {
        let fastrpc_of = dt_node(root, FASTRPC_SDSP_OF, "qcom,fastrpc")
            .map_err(|err| format!("SLPI FastRPC SDSP DT node: {err}"))?;
        let label = record_bytes(root, &format!("{}/label", fastrpc_of.canonical), 64)?;
        if label != b"sdsp\0" {
            return Err(format!(
                "{}/label does not identify 'sdsp'",
                fastrpc_of.canonical
            ));
        }
        // Boolean DT property exposed in sysfs as a 0-byte regular file.
        let _ = record_bytes(
            root,
            &format!("{}/qcom,non-secure-domain", fastrpc_of.canonical),
            64,
        )
        .map_err(|err| format!("SLPI FastRPC SDSP missing qcom,non-secure-domain ({err})"))?;

        let ancestor = rproc_match
            .as_ref()
            .map(|(_, dir)| dir)
            .or(pdev.as_ref())
            .ok_or_else(|| {
                "cannot correlate FastRPC SDSP rpmsg device without SLPI remoteproc".to_owned()
            })?;
        let bus_devices = format!("{RPMSG_BUS}/devices");
        let names = sorted_bounded_names(root, &bus_devices, RPMSG_ENTRIES)?;
        let mut matches = Vec::new();
        for name in names {
            let link = format!("{bus_devices}/{name}");
            let Ok(dev) = directory(root, &link, Links::Resolve) else {
                continue;
            };
            if !dev.canonical.starts_with("/sys/devices/") || !is_descendant(&dev, ancestor) {
                continue;
            }
            let of_link = format!("{}/of_node", dev.canonical);
            let of = match root.lookup(&of_link, Links::Resolve) {
                Err(LookupError(Status::Missing, _)) => continue,
                Err(error) => return Err(error.1),
                Ok(entry) => entry,
            };
            if same_identity(&of, &fastrpc_of) {
                matches.push(dev);
            }
        }
        let dev = match matches.len() {
            0 => {
                return Err(
                    "missing bound qcom,fastrpc rpmsg channel under SLPI remoteproc".to_owned(),
                );
            }
            1 => matches.into_iter().next().unwrap(),
            _ => {
                return Err(
                    "ambiguous qcom,fastrpc rpmsg channels under SLPI remoteproc".to_owned(),
                );
            }
        };
        driver(root, &dev, RPMSG_BUS, "qcom,fastrpc")?;
        Ok(dev)
    })()
    .map_err(|err| errors.push(err))
    .ok();

    let fastrpc_node = (|| -> Result<Node, String> {
        let class = format!("{MISC_CLASS}/fastrpc-sdsp");
        let misc_dir = directory(root, &class, Links::Resolve)?;
        let expected_location = misc_dir.canonical == FASTRPC_VIRTUAL
            || (rpmsg_dev
                .as_ref()
                .is_some_and(|rp| is_descendant(&misc_dir, rp))
                && misc_dir.canonical.rsplit('/').next() == Some("fastrpc-sdsp"));
        if !expected_location {
            return Err(format!("{class}: unexpected kernel device path"));
        }
        let number = char_dev_number(root, &misc_dir, Some(MISC_MAJOR), "FastRPC SDSP")?;
        // Ordinary users do not need RW access to /dev/fastrpc-sdsp; operator hexagonrpcd opens it.
        let node = observe("/dev/fastrpc-sdsp", None)?;
        if node.number != number {
            return Err(format!(
                "/dev/fastrpc-sdsp: device number does not match {}/dev",
                misc_dir.canonical
            ));
        }
        Ok(node)
    })()
    .map_err(|err| errors.push(err))
    .ok();

    if let Some(snapshot) = fastrpc_node {
        match observe("/dev/fastrpc-sdsp", None) {
            Ok(current) if current == snapshot => {}
            Ok(_) => errors.push("/dev/fastrpc-sdsp metadata changed during inspection".to_owned()),
            Err(err) => errors.push(err),
        }
    }

    if errors.is_empty()
        && let (Some((rproc_name, _)), Some(node)) = (rproc_match, fastrpc_node)
    {
        return Some(SlpiEvidence {
            rproc_name,
            fastrpc: node.number,
        });
    }
    None
}

pub(super) fn slpi(root: &Root, errors: &mut Vec<String>) -> Option<SlpiEvidence> {
    correlate_slpi(
        root,
        &|path, access| kernel_node(root, path, access),
        errors,
    )
}

#[cfg(test)]
mod tests;
