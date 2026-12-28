// SPDX-License-Identifier: MIT
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(crate) const ROLES: [&str; 4] = ["boot", "recovery", "dtbo", "vbmeta"];

pub(crate) fn invalid() -> io::Error {
    io::Error::other("invalid UFS reference set")
}
fn number(path: &Path, name: &str) -> io::Result<u64> {
    fs::read_to_string(path.join(name))?
        .trim()
        .parse()
        .map_err(|_| invalid())
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Partition {
    pub(crate) disk: String,
    pub(crate) index: u64,
    pub(crate) start: u64,
    pub(crate) sectors: u64,
    pub(crate) dev: String,
    pub(crate) node: String,
    pub(crate) role: String,
}

pub(crate) fn inventory(sys: &Path) -> io::Result<Vec<Partition>> {
    partitions(sys, &phoenix_controller(sys)?)
}

pub(crate) fn phoenix_controller(sys: &Path) -> io::Result<std::path::PathBuf> {
    let dt = sys.join("firmware/devicetree/base");
    let host = sys
        .join("bus/platform/devices/1d84000.ufshc")
        .canonicalize()?;
    if !fs::read(dt.join("compatible"))?.starts_with(b"pico,phoenix\0qcom,sm8250\0")
        || host.join("of_node").canonicalize()? != dt.join("soc@0/ufshc@1d84000")
    {
        return Err(invalid());
    }
    Ok(host)
}

pub(crate) fn partitions(sys: &Path, host: &Path) -> io::Result<Vec<Partition>> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(sys.join("class/block"))? {
        let path = entry?.path().canonicalize()?;
        if !path.starts_with(host) || !path.join("partition").try_exists()? {
            continue;
        }
        let disk = path.parent().ok_or_else(invalid)?;
        let name = |p: &Path| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(String::from)
                .ok_or_else(invalid)
        };
        let events = fs::read_to_string(path.join("uevent"))?;
        let label = events
            .lines()
            .find_map(|s| s.strip_prefix("PARTNAME="))
            .unwrap_or("");
        // Report geometry for every partition, without identifiers or arbitrary labels.
        let role = if ROLES.contains(&label)
            || matches!(
                label,
                "super" | "userdata" | "cache" | "vbmeta_system" | "dtbobak" | "vbmetabak"
            ) {
            label
        } else {
            "other"
        };
        let start = number(&path, "start")?;
        let sectors = number(&path, "size")?;
        if sectors == 0 || start.checked_add(sectors).ok_or_else(invalid)? > number(disk, "size")? {
            return Err(invalid());
        }
        rows.push(Partition {
            disk: name(disk)?,
            index: number(&path, "partition")?,
            start,
            sectors,
            dev: fs::read_to_string(path.join("dev"))?.trim().into(),
            node: name(&path)?,
            role: role.into(),
        });
    }
    rows.sort();
    if rows.is_empty() || rows.len() > 512 {
        return Err(invalid());
    }
    Ok(rows)
}

pub(crate) fn open_checked(p: &Partition, options: &mut fs::OpenOptions) -> io::Result<File> {
    let f = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_EXCL)
        .open(Path::new("/dev").join(&p.node))?;
    check_file(p, &f)?;
    Ok(f)
}

pub(crate) fn check_file(p: &Partition, f: &File) -> io::Result<()> {
    let m = f.metadata()?;
    let id = m.rdev();
    let mut bytes = 0u64;
    // BLKGETSIZE64 on Linux ARM64; f owns the live block descriptor.
    if !m.file_type().is_block_device()
        || format!("{}:{}", libc::major(id), libc::minor(id)) != p.dev
        || unsafe { libc::ioctl(f.as_raw_fd(), 0x80081272u32 as _, &mut bytes) } != 0
        || Some(bytes) != p.sectors.checked_mul(512)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn geometry(rows: &[Partition]) -> io::Result<Vec<u8>> {
    let mut geometry = Vec::new();
    for p in rows {
        writeln!(
            geometry,
            "{} {} {} {} {}",
            p.disk, p.index, p.start, p.sectors, p.role
        )?;
    }
    Ok(geometry)
}
