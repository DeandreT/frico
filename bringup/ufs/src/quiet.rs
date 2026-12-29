// SPDX-License-Identifier: MIT
use super::inventory::{Partition, invalid};
use std::os::unix::fs::FileTypeExt;
use std::{fs, io, path::Path};

fn require(ok: bool, message: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}

fn mounts(text: &str) -> io::Result<()> {
    let mut seen = 0;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let bit = match (fields.next(), fields.next(), fields.next()) {
            (_, Some("/"), Some("rootfs" | "tmpfs" | "ramfs")) => 1,
            (_, Some("/dev"), Some("devtmpfs")) => 2,
            (_, Some("/sys"), Some("sysfs")) => 4,
            (_, Some("/proc"), Some("proc")) => 8,
            (Some("configfs"), Some("/sys/kernel/config"), Some("configfs"))
                if fields
                    .next()
                    .is_some_and(|s| s.split(',').any(|v| v == "nodev")) =>
            {
                16
            }
            _ => return Err(invalid()),
        };
        require(seen & bit == 0, "duplicate mount")?;
        seen |= bit;
    }
    // The initial rootfs can be omitted from /proc/mounts.
    require(seen & 14 == 14, "missing virtual mount")
}

pub(crate) fn check() -> io::Result<()> {
    environment()?;
    for fd in fs::read_dir("/proc/1/fd")? {
        require(
            !fs::metadata(fd?.path())?.file_type().is_block_device(),
            "inherited block fd",
        )?;
    }
    Ok(())
}

// Recheck while PID 1 itself holds the approved block descriptors.
pub(crate) fn environment() -> io::Result<()> {
    require(std::process::id() == 1, "requires RAM PID 1")?;
    mounts(&fs::read_to_string("/proc/mounts")?)?;
    require(
        fs::read_to_string("/proc/swaps")?.lines().count() == 1,
        "active swap",
    )?;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
            && pid != 1
        {
            let status = fs::read_to_string(entry.path().join("status"))?;
            require(
                status
                    .lines()
                    .any(|line| line.split_whitespace().eq(["Kthread:", "1"])),
                "other userspace process",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn holders(rows: &[Partition]) -> io::Result<()> {
    for p in rows {
        for node in [&p.disk, &p.node] {
            let holders = Path::new("/sys/class/block").join(node).join("holders");
            require(fs::read_dir(holders)?.next().is_none(), "block holder")?;
        }
    }
    Ok(())
}

#[test]
fn only_expected_gadget_mount() {
    let base = "dev /dev devtmpfs rw\nsys /sys sysfs rw\nproc /proc proc rw\n";
    let gadget = "configfs /sys/kernel/config configfs rw,nodev,relatime";
    assert!(mounts(base).is_ok());
    assert!(mounts(&format!("{base}{gadget}")).is_ok());
    for bad in [
        "debugfs /sys/kernel/debug debugfs rw",
        "disk /data ext4 ro",
        "configfs /other configfs rw,nodev",
        "configfs /sys/kernel/config configfs rw",
        "sys /sys sysfs rw",
    ] {
        assert!(mounts(&format!("{base}{bad}")).is_err());
    }
}
