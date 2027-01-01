// SPDX-License-Identifier: MIT
//! Read-only admission in isolated PID 1. No stream, writing or receipt.
use crate::inventory::{self, Partition, ROLES, invalid, open_checked};
use crate::plan::{Hash, Plan, hash};
use crate::reader::{Expected, Frame};
use crate::{require, volume::Volume};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[path = "../../ufs/src/placement.rs"]
mod placement;
#[allow(dead_code)]
#[path = "../../ufs/src/quiet.rs"]
mod quiet;

/// Supplied locally after package and paired-record authentication. The
/// installed length is from the retained root record, not the new file.
pub struct Trusted<'a> {
    pub operation: Hash,
    pub candidate: Expected,
    pub geometry: Hash,
    pub binding: &'a [u8],
    pub installed_length: u64,
}

fn placement_matches(links: &placement::Links, expected: [u8; 6]) -> bool {
    let mut sorted = expected;
    sorted.sort();
    // Both the inventory rows and map group by disk name. A name's
    // position in that order says nothing about its SCSI LUN.
    sorted == [0, 1, 2, 3, 4, 5] && links.values().copied().eq(expected.map(u32::from))
}

fn unique<'a>(rows: &'a [Partition], role: &str) -> io::Result<&'a Partition> {
    let mut found = rows.iter().filter(|p| p.role == role);
    let row = found.next().ok_or_else(invalid)?;
    require(found.next().is_none(), "ambiguous Frame partition")?;
    Ok(row)
}

/// `controller` must identify the single approved controller. Keep exclusive
/// custody and the same isolated environment through the consumer's handoff.
/// Returning from this function alone never acknowledges a file transfer.
pub fn admit<T>(
    raw: &[u8],
    local: Trusted<'_>,
    controller: impl Fn() -> io::Result<PathBuf>,
    preflight: impl FnOnce(&Expected) -> io::Result<()>,
    consumer: impl FnOnce(Frame<'_>, &Volume<'_>, &dyn Fn() -> io::Result<()>) -> io::Result<T>,
) -> io::Result<T> {
    require(hash(raw) == local.operation, "unapproved Frame operation")?;
    let (frame, installed) =
        Frame::parse_with_context(raw, local.candidate, local.geometry, local.binding)?;
    let host = controller()?;
    let scan = || {
        quiet::check()?;
        let live = placement::scan(Path::new("/sys"), &host)?;
        quiet::holders(&live.rows)?;
        Ok::<_, io::Error>(live)
    };
    let live = scan()?;
    let rows = &live.rows;
    require(
        hash(&inventory::geometry(rows)?) == local.geometry,
        "Frame geometry",
    )?;
    require(
        placement_matches(&live.links, installed.links),
        "Frame placement",
    )?;
    let target = unique(rows, "userdata")?;
    require(
        target.sectors.checked_mul(512) == Some(installed.capacity),
        "Frame capacity",
    )?;
    let volume = Volume {
        host: &host,
        rows,
        target,
        spec: installed.spec,
        size: local.installed_length,
    };
    let references = || {
        for role in &ROLES[1..] {
            unique(rows, role)?;
        }
        let boot = open_checked(unique(rows, "boot")?, File::options().read(true))?;
        Plan::check_references(rows, &boot, installed.references)
    };
    let inventory = || {
        require(
            controller()? == host && scan()? == live,
            "Frame inventory changed",
        )
    };
    references()?;
    volume.mounted(false, || {
        volume.original()?;
        preflight(&frame.expected)
    })?;
    inventory()?;
    consumer(frame, &volume, &|| {
        inventory()?;
        references()
    })
}

#[test]
fn geometry_order_is_not_lun_order() {
    let links = ["sda", "sdb", "sdc", "sdd", "sde", "sdf"]
        .map(String::from)
        .into_iter()
        .zip([4, 0, 3, 5, 1, 2])
        .collect();
    assert!(placement_matches(&links, [4, 0, 3, 5, 1, 2]));
    assert!(!placement_matches(&links, [0, 1, 2, 3, 4, 5]));
}
