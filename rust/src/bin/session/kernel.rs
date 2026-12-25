// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Shared confined sysfs, Device Tree, and character-device correlation primitives.

use rustix::fs::{Access, FileType, major, minor};

use super::root::{Entry, Links, LookupError, Root, Status};

pub(super) const PLATFORM: &str = "/sys/bus/platform";
pub(super) const DT_BASE: &str = "/sys/firmware/devicetree/base";
pub(super) const RW: Access = Access::READ_OK.union(Access::WRITE_OK);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DevNumber {
    pub(super) major: u32,
    pub(super) minor: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Node {
    pub(super) number: DevNumber,
    pub(super) inode: (u64, u64),
    pub(super) mode: u32,
    pub(super) owner: (u32, u32),
    pub(super) changed: (i128, i128),
}

pub(super) fn directory(root: &Root, path: &str, links: Links) -> Result<Entry, String> {
    let entry = root.lookup(path, links).map_err(|error| error.1)?;
    if entry.kind() != FileType::Directory {
        return Err(format!("{path} is not a directory"));
    }
    Ok(entry)
}

pub(super) fn same_identity(a: &Entry, b: &Entry) -> bool {
    a.canonical == b.canonical && (a.stat.st_dev, a.stat.st_ino) == (b.stat.st_dev, b.stat.st_ino)
}

pub(super) fn same_directory(root: &Root, link: &str, expected: &Entry) -> Result<(), String> {
    let actual = directory(root, link, Links::Resolve)?;
    if !same_identity(&actual, expected) {
        return Err(format!("{link} does not resolve to {}", expected.canonical));
    }
    Ok(())
}

pub(super) fn bus_device(root: &Root, bus: &str, name: &str) -> Result<Entry, String> {
    let device = directory(root, &format!("{bus}/devices/{name}"), Links::Resolve)?;
    if !device.canonical.starts_with("/sys/devices/")
        || device.canonical.rsplit('/').next() != Some(name)
    {
        return Err(format!("{name}: unexpected kernel device path"));
    }
    Ok(device)
}

pub(super) fn driver(root: &Root, device: &Entry, bus: &str, name: &str) -> Result<(), String> {
    let expected = directory(root, &format!("{bus}/drivers/{name}"), Links::Reject)?;
    same_directory(root, &format!("{}/driver", device.canonical), &expected)
        .map_err(|err| format!("{} binding: {err}", device.canonical))
}

pub(super) fn child(device: &Entry, parent: &Entry) -> Result<(), String> {
    if device.canonical.rsplit_once('/').map(|(path, _)| path) != Some(parent.canonical.as_str()) {
        return Err(format!(
            "{} is not a child of {}",
            device.canonical, parent.canonical
        ));
    }
    Ok(())
}

pub(super) fn is_descendant(device: &Entry, ancestor: &Entry) -> bool {
    device
        .canonical
        .strip_prefix(&ancestor.canonical)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn descendant(device: &Entry, ancestor: &Entry) -> Result<(), String> {
    if !is_descendant(device, ancestor) {
        return Err(format!(
            "{} is not under {}",
            device.canonical, ancestor.canonical
        ));
    }
    Ok(())
}

pub(super) fn record_bytes(root: &Root, path: &str, limit: usize) -> Result<Vec<u8>, String> {
    root.lookup(path, Links::Reject)
        .map_err(|error| error.1)?
        .read(limit, false)
        .map_err(|error| format!("{path}: {error}"))
}

pub(super) fn record(root: &Root, path: &str, limit: usize) -> Result<String, String> {
    let bytes = record_bytes(root, path, limit)?;
    String::from_utf8(bytes).map_err(|_| format!("{path}: invalid UTF-8"))
}

pub(super) fn has_compatible(raw: &[u8], expected: &str) -> bool {
    raw.strip_suffix(b"\0").is_some_and(|values| {
        values
            .split(|b| *b == 0)
            .any(|value| value == expected.as_bytes())
    })
}

pub(super) fn dt_enabled(root: &Root, node: &Entry) -> Result<(), String> {
    let mut current = node.canonical.as_str();
    while current.starts_with("/sys/firmware/devicetree/base/") {
        let status_path = format!("{current}/status");
        match root.lookup(&status_path, Links::Reject) {
            Err(LookupError(Status::Missing, _)) => {}
            Err(error) => return Err(error.1),
            Ok(entry) => {
                let raw = entry
                    .read(64, false)
                    .map_err(|err| format!("{status_path}: {err}"))?;
                match raw.as_slice() {
                    b"ok\0" | b"okay\0" => {}
                    b"disabled\0" | b"reserved\0" | b"fail\0" => {
                        return Err(format!("{current} is disabled in Device Tree"));
                    }
                    other if other.starts_with(b"fail-") && other.ends_with(b"\0") => {
                        return Err(format!("{current} is disabled in Device Tree"));
                    }
                    _ => return Err(format!("{status_path}: invalid Device Tree status")),
                }
            }
        }
        let Some((parent, _)) = current.rsplit_once('/') else {
            break;
        };
        current = parent;
    }
    Ok(())
}

pub(super) fn dt_node(root: &Root, path: &str, expected_compatible: &str) -> Result<Entry, String> {
    let node = directory(root, path, Links::Reject)?;
    if !node.canonical.starts_with("/sys/firmware/devicetree/base/") {
        return Err(format!("{path} is not an in-tree OF node"));
    }
    let compatible = record_bytes(root, &format!("{}/compatible", node.canonical), 512)?;
    if !has_compatible(&compatible, expected_compatible) {
        return Err(format!(
            "{} does not advertise OF compatible {expected_compatible}",
            node.canonical
        ));
    }
    dt_enabled(root, &node)?;
    Ok(node)
}

pub(super) fn of_node(
    root: &Root,
    device: &Entry,
    expected_compatible: &str,
) -> Result<Entry, String> {
    let node = directory(
        root,
        &format!("{}/of_node", device.canonical),
        Links::Resolve,
    )?;
    if !node.canonical.starts_with("/sys/firmware/devicetree/base/") {
        return Err(format!("{} has no in-tree OF node", device.canonical));
    }
    let compatible = record_bytes(root, &format!("{}/compatible", node.canonical), 512)?;
    if !has_compatible(&compatible, expected_compatible) {
        return Err(format!(
            "{} does not advertise OF compatible {expected_compatible}",
            device.canonical
        ));
    }
    dt_enabled(root, &node)?;
    Ok(node)
}

pub(super) fn dt_alias_matches(
    root: &Root,
    aliases: &[&str],
    expected: &Entry,
) -> Result<(), String> {
    for &alias in aliases {
        let path = format!("{DT_BASE}/aliases/{alias}");
        let entry = match root.lookup(&path, Links::Reject) {
            Err(LookupError(Status::Missing, _)) => continue,
            Err(error) => return Err(error.1),
            Ok(entry) => entry,
        };
        let raw = entry
            .read(256, false)
            .map_err(|err| format!("{path}: {err}"))?;
        let text = std::str::from_utf8(raw.strip_suffix(b"\0").unwrap_or(&raw))
            .map_err(|_| format!("{path}: invalid UTF-8"))?;
        if !text.starts_with('/')
            || text == "/"
            || text.contains('\0')
            || text.split('/').any(|seg| matches!(seg, "." | ".."))
        {
            return Err(format!("{path}: invalid Device Tree alias target"));
        }
        let target = directory(root, &format!("{DT_BASE}{text}"), Links::Reject)?;
        if !same_identity(&target, expected) {
            return Err(format!(
                "{path} points to {}, expected {}",
                target.canonical, expected.canonical
            ));
        }
        return Ok(());
    }
    Err(format!(
        "missing Device Tree alias ({}) for {}",
        aliases.join("/"),
        expected.canonical
    ))
}

pub(super) fn decimal(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

pub(super) fn strict_numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).and_then(decimal).is_some()
}

pub(super) fn dev_record(raw: &str) -> Option<DevNumber> {
    let (major, minor) = raw.strip_suffix('\n').unwrap_or(raw).split_once(':')?;
    Some(DevNumber {
        major: decimal(major)?,
        minor: decimal(minor)?,
    })
}

pub(super) fn char_dev_number(
    root: &Root,
    dir: &Entry,
    expected_major: Option<u32>,
    label: &str,
) -> Result<DevNumber, String> {
    let sys_dev = format!("{}/dev", dir.canonical);
    let number = dev_record(&record(root, &sys_dev, 32)?)
        .ok_or_else(|| format!("{sys_dev}: invalid device number"))?;
    if let Some(major) = expected_major
        && number.major != major
    {
        return Err(format!(
            "{sys_dev}: expected {label} character major {major}"
        ));
    }
    same_directory(
        root,
        &format!("/sys/dev/char/{}:{}", number.major, number.minor),
        dir,
    )?;
    Ok(number)
}

pub(super) fn node_from_entry(
    root: &Root,
    path: &str,
    entry: &Entry,
    access: Option<Access>,
) -> Result<Node, String> {
    let number = (entry.kind() == FileType::CharacterDevice).then(|| DevNumber {
        major: major(entry.stat.st_rdev),
        minor: minor(entry.stat.st_rdev),
    });
    #[cfg(test)]
    let number = number.or_else(|| {
        if entry.kind() != FileType::RegularFile {
            return None;
        }
        let [major, minor] = root.char_fixture_number(path)?;
        Some(DevNumber { major, minor })
    });
    let _ = (root, path);
    let number = number.ok_or_else(|| format!("{path} is not a character device"))?;
    if let Some(flags) = access
        && !entry.accessible(flags)
    {
        return Err(format!("{path} is not readable and writable by the caller"));
    }
    let stat = entry.stat;
    Ok(Node {
        number,
        inode: (stat.st_dev, stat.st_ino),
        mode: stat.st_mode,
        owner: (stat.st_uid, stat.st_gid),
        changed: (stat.st_ctime.into(), stat.st_ctime_nsec.into()),
    })
}

pub(super) fn kernel_node(root: &Root, path: &str, access: Option<Access>) -> Result<Node, String> {
    let entry = root.lookup(path, Links::Reject).map_err(|error| error.1)?;
    node_from_entry(root, path, &entry, access)
}
