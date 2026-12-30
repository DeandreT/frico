// SPDX-License-Identifier: MIT
use super::inventory::{self, Partition, invalid};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

pub(crate) type Links = BTreeMap<String, u32>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Inventory {
    pub rows: Vec<Partition>,
    pub links: Links,
}

// Bind the partition's actual parent to the SCSI device under this controller.
// Do not treat the numeric suffix of an unrelated sysfs link as a LUN.
pub(crate) fn scan(sys: &Path, host: &Path) -> io::Result<Inventory> {
    let rows = inventory::partitions(sys, host)?;
    let mut links = Links::new();
    for p in &rows {
        let disk = sys.join("class/block").join(&p.disk).canonicalize()?;
        let scsi = disk.join("device").canonicalize()?;
        if !scsi.starts_with(host)
            || disk != scsi.join("block").join(&p.disk)
            || sys.join("class/block").join(&p.node).canonicalize()? != disk.join(&p.node)
        {
            return Err(invalid());
        }
        let address = scsi
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let fields: Vec<_> = address.split(':').collect();
        let [bus, "0", "0", lun] = fields.as_slice() else {
            return Err(invalid());
        };
        let _: u32 = bus.parse().map_err(|_| invalid())?;
        let n = lun.parse().map_err(|_| invalid())?;
        if links.insert(p.disk.clone(), n).is_some_and(|old| old != n) {
            return Err(invalid());
        }
    }
    Ok(Inventory { rows, links })
}
