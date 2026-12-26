// SPDX-License-Identifier: MIT
//! Single fixed QEMU xHCI port, BOT interface and whole SCSI disk.

use crate::{BootResult, emit};
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

const LOWER: &str = "/run/frico-native-lower";
const INVALID: &str = "invalid_usb_root";
const DEV: u64 = libc::makedev(8, 0);

fn require(ok: bool) -> BootResult {
    ok.then_some(()).ok_or(INVALID)
}

fn attribute(dir: &Path, name: &str, value: &str) -> BootResult {
    require(fs::read_to_string(dir.join(name)).is_ok_and(|s| s == value))
}

fn link(path: &Path, expected: &Path) -> BootResult {
    require(fs::canonicalize(path).is_ok_and(|p| p == expected))
}

// Resolve kernel-created links against the same device, never by matching a
// substring of a block name or accepting a matching but unrelated USB device.
fn topology(sys: &Path) -> BootResult {
    let class = sys.join("class/block");
    let disk = fs::canonicalize(class.join("sda")).map_err(|_| INVALID)?;
    require(disk.starts_with(sys.join("devices")) && disk.ends_with("block/sda"))?;
    link(&sys.join("dev/block/8:0"), &disk)?;
    link(&sys.join("block/sda"), &disk)?;
    for entry in fs::read_dir(class).map_err(|_| INVALID)? {
        let entry = entry.map_err(|_| INVALID)?;
        let path = fs::canonicalize(entry.path()).map_err(|_| INVALID)?;
        require(
            (entry.file_name() == "sda" && path == disk)
                || path.starts_with(sys.join("devices/virtual/block")),
        )?;
    }
    require(
        fs::symlink_metadata(disk.join("partition"))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
    )?;
    for (key, value) in [
        ("dev", "8:0\n"),
        ("size", "774144\n"),
        ("ro", "1\n"),
        ("removable", "1\n"),
    ] {
        attribute(&disk, key, value)?;
    }

    let scsi = disk.ancestors().nth(2).ok_or(INVALID)?;
    link(&disk.join("device"), scsi)?;
    attribute(scsi, "type", "0\n")?;
    link(&scsi.join("driver"), &sys.join("bus/scsi/drivers/sd"))?;
    let interface = scsi.ancestors().nth(3).ok_or(INVALID)?; // target, host, interface
    link(
        &interface.join("driver"),
        &sys.join("bus/usb/drivers/usb-storage"),
    )?;
    for (key, value) in [
        ("bInterfaceClass", "08\n"),
        ("bInterfaceSubClass", "06\n"),
        ("bInterfaceProtocol", "50\n"),
    ] {
        attribute(interface, key, value)?;
    }
    let usb = interface.parent().ok_or(INVALID)?;
    attribute(usb, "serial", "FRICO-USB-ROOT-1\n")?;
    let bus = sys.join("bus/usb/devices");
    link(&bus.join(interface.file_name().ok_or(INVALID)?), interface)?;
    let mut devices = 0;
    for entry in fs::read_dir(bus).map_err(|_| INVALID)? {
        let entry = entry.map_err(|_| INVALID)?;
        let name = entry.file_name().into_string().map_err(|_| INVALID)?;
        if !name.contains(':') && !name.starts_with("usb") {
            link(&entry.path(), usb)?;
            devices += 1;
        }
    }
    require(devices == 1)?;
    let pci = usb.ancestors().nth(2).ok_or(INVALID)?;
    link(&pci.join("driver"), &sys.join("bus/pci/drivers/xhci_hcd"))
}

fn inspect(sys: &Path, node: io::Result<fs::Metadata>) -> BootResult<Option<u64>> {
    match node {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Ok(meta) if meta.file_type().is_block_device() && meta.rdev() == DEV => {
            topology(sys)?;
            Ok(Some(meta.rdev()))
        }
        _ => Err(INVALID),
    }
}

fn current() -> BootResult<Option<u64>> {
    inspect(Path::new("/sys"), fs::symlink_metadata("/dev/sda"))
}

pub fn wait() -> BootResult<u64> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Some(id) = current()? {
            if Instant::now() >= deadline {
                break;
            }
            emit(
                "FRICO_NATIVE_USB_ROOT",
                "FRICO-USB-ROOT-1 8:0 xhci_hcd usb-storage 08:06:50 removable ro",
            );
            return Ok(id);
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100)),
        );
    }
    Err("usb_root_timeout")
}

fn mount_entry<'a>(text: &'a str, target: &str) -> BootResult<(&'a str, &'a str, &'a str)> {
    let mut rows = text
        .lines()
        .filter(|line| line.split_ascii_whitespace().nth(4) == Some(target));
    let (left, right) = rows
        .next()
        .ok_or(INVALID)?
        .split_once(" - ")
        .ok_or(INVALID)?;
    require(rows.next().is_none())?;
    let mut fields = left.split_ascii_whitespace().skip(2);
    let dev = fields.next().ok_or(INVALID)?;
    require(fields.next() == Some("/"))?;
    Ok((dev, fields.nth(1).ok_or(INVALID)?, right))
}

fn lower(text: &str, id: u64) -> BootResult {
    let (dev, opts, fs) = mount_entry(text, LOWER)?;
    let options = fs.strip_prefix("ext4 /dev/sda ").ok_or(INVALID)?;
    require(
        id == DEV
            && dev == "8:0"
            && [opts, options]
                .iter()
                .all(|s| s.split(',').any(|v| v == "ro") && !s.split(',').any(|v| v == "rw"))
            && options
                .split(',')
                .any(|v| matches!(v, "noload" | "norecovery")),
    )
}

pub fn mounted(id: u64) -> BootResult {
    require(fs::metadata(LOWER).is_ok_and(|m| m.dev() == id))?;
    lower(
        &fs::read_to_string("/proc/self/mountinfo").map_err(|_| INVALID)?,
        id,
    )
}

pub fn live() -> BootResult {
    mounted(current()?.ok_or(INVALID)?)?;
    let text = fs::read_to_string("/proc/self/mountinfo").map_err(|_| INVALID)?;
    let upper = fs::metadata("/run/frico-native-state/upper")
        .map_err(|_| INVALID)?
        .dev();
    backing(&text, upper)
}

fn backing(text: &str, upper: u64) -> BootResult {
    let (dev, opts, fs) = mount_entry(text, "/run/frico-native-state")?;
    require(
        fs.starts_with("tmpfs tmpfs rw,")
            && opts.split(',').next() == Some("rw")
            && dev == format!("{}:{}", libc::major(upper), libc::minor(upper)),
    )
}

#[cfg(test)]
mod tests;
