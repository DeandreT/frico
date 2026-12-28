// SPDX-License-Identifier: MIT
//! Generated sysfs only. The original geometry has no historical links.
#![allow(dead_code)]

#[path = "../src/inventory.rs"]
mod inventory;
#[path = "../src/session_source.rs"]
mod session_source;
#[path = "../src/source.rs"]
mod source;
#[path = "../src/wire.rs"]
mod wire;

use inventory::{Partition, geometry, invalid};
use session_source::{Evidence, Inventory, Record, select};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;

const SECTORS: u64 = 222_432_912;
const ROLES: [&str; 6] = ["userdata", "recovery", "dtbo", "vbmeta", "boot", "other"];
const ORIGINAL: &str = include_str!("groups/original.txt");
const CURRENT: &str = include_str!("groups/current.txt");
const LINKS: [u32; 6] = [2, 5, 0, 4, 1, 3];

// Exercise the ordinary inventory parser on independent generated trees.
// Round-trip before grouping: sorting by the kernel observer must never
// silently repair a malformed or reordered supplied geometry.
fn observe(text: &str, links: Option<[u32; 6]>) -> io::Result<Inventory> {
    let temp = tempfile::tempdir()?;
    let sys = temp.path();
    let host = sys.join("controller");
    let class = sys.join("class/block");
    fs::create_dir_all(&class)?;
    for (i, line) in text.lines().enumerate() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [disk, index, start, size, role] = fields.as_slice() else {
            return Err(invalid());
        };
        let n = ["sda", "sdb", "sdc", "sdd", "sde", "sdf"]
            .iter()
            .position(|d| d == disk)
            .ok_or_else(invalid)?;
        let _: u32 = index.parse().map_err(|_| invalid())?;
        let parent = match links {
            Some(map) => host.join(format!("7:0:0:{}", map[n])),
            None => host.clone(),
        };
        let dir = parent.join("block").join(disk);
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("size"), "250000000")?;
            symlink(&dir, class.join(disk))?;
            if links.is_some() {
                symlink(parent, dir.join("device"))?;
            }
        }
        let node = format!("{disk}{index}");
        let part = dir.join(&node);
        fs::create_dir(&part)?;
        symlink(&part, class.join(node))?;
        fs::write(part.join("partition"), index)?;
        fs::write(part.join("start"), start)?;
        fs::write(part.join("size"), size)?;
        fs::write(part.join("dev"), format!("8:{i}"))?;
        fs::write(part.join("uevent"), format!("PARTNAME={role}\n"))?;
    }
    let result = if links.is_some() {
        session_source::scan(sys, &host)?
    } else {
        Inventory {
            rows: inventory::partitions(sys, &host)?,
            links: Default::default(),
        }
    };
    if geometry(&result.rows)? != text.as_bytes() {
        return Err(invalid());
    }
    Ok(result)
}

fn groups(rows: &[Partition]) -> Vec<Vec<(u64, u64, u64, &str)>> {
    let mut groups: Vec<_> = rows
        .chunk_by(|a, b| a.disk == b.disk)
        .map(|disk| {
            disk.iter()
                .map(|p| (p.index, p.start, p.sectors, p.role.as_str()))
                .collect()
        })
        .collect();
    groups.sort();
    groups
}

fn pins(initial: &Inventory) -> Evidence {
    let references = inventory::ROLES
        .into_iter()
        .zip(b"\0rdv")
        .map(|(role, &fill)| {
            let mut data = vec![fill; 4096];
            if role == "boot" {
                data.resize(8192, 0);
                data[..8].copy_from_slice(b"ANDROID!");
            }
            let sha256 = Sha256::digest(&data).into();
            (
                role,
                Record {
                    bytes: data.len() as u64,
                    sha256,
                },
            )
        })
        .collect();
    Evidence {
        geometry: geometry(&initial.rows).unwrap(),
        links: initial.links.clone(),
        references,
        userdata_bytes: SECTORS * 512,
    }
}

// Only the cross-boot comparison omits names. Admission and all later
// checks still operate on the exact current observation.
fn check(original: &Inventory, initial: &Inventory, now: &Inventory) -> io::Result<()> {
    if groups(&original.rows) != groups(&initial.rows)
        || initial.links.values().any(|&lun| lun >= 6)
        || now != initial
    {
        return Err(invalid());
    }
    select(now, &pins(initial))?;
    Ok(())
}

#[test]
fn whole_groups_only_between_boots() -> io::Result<()> {
    let original = observe(ORIGINAL, None)?;
    let current = observe(CURRENT, Some(LINKS))?;
    assert!(original.links.is_empty());
    assert_ne!(geometry(&original.rows)?, geometry(&current.rows)?);
    assert_eq!(groups(&original.rows), groups(&current.rows));
    check(&original, &current, &current)?;
    let mut expected = pins(&current);
    assert_eq!(select(&current, &expected)?.len(), 4);
    expected.geometry = ORIGINAL.as_bytes().to_vec();
    assert!(select(&current, &expected).is_err());

    for changed in [
        ORIGINAL.replace(
            "sdb 2 2064 8 recovery\nsdc 1 2048 8 dtbo",
            "sdc 1 2048 8 dtbo\nsdc 2 2064 8 recovery",
        ),
        ORIGINAL.replace("sdf 1 2048 8 other\n", ""),
        ORIGINAL.replace("sdf 1", "sdf 2"),
        ORIGINAL.replace("sdf 1 2048", "sdf 1 2056"),
        ORIGINAL.replace("sdf 1 2048 8", "sdf 1 2048 16"),
        ORIGINAL.replace("sdf 1 2048 8 other", "sdf 1 2048 8 cache"),
        ORIGINAL.replace("222432912", "222432904"),
    ] {
        assert!(check(&observe(&changed, None)?, &current, &current).is_err());
    }
    for bad in [
        ORIGINAL.replace("sdb 2", "sdb 1"),
        ORIGINAL.replace("2048", "02048"),
        ORIGINAL.replace(
            "sdb 1 2048 16 boot\nsdb 2 2064 8 recovery",
            "sdb 2 2064 8 recovery\nsdb 1 2048 16 boot",
        ),
        ORIGINAL.replace("other", "unknown"),
    ] {
        assert!(observe(&bad, None).is_err());
    }
    Ok(())
}

#[test]
fn same_session_requires_exact_snapshot() -> io::Result<()> {
    let original = observe(ORIGINAL, None)?;
    let initial = observe(CURRENT, Some(LINKS))?;
    let expected = pins(&initial);
    check(&original, &initial, &observe(CURRENT, Some(LINKS))?)?;
    // A cross-boot exchange of identical other groups cannot be inferred.
    // In one session we have concrete links and reject even that exchange.
    let mut swapped = LINKS;
    swapped.swap(1, 3);
    let drift = observe(CURRENT, Some(swapped))?;
    assert_eq!(groups(&drift.rows), groups(&initial.rows));
    assert_eq!(geometry(&drift.rows)?, expected.geometry);
    check(&original, &drift, &drift)?;
    assert!(check(&original, &initial, &drift).is_err());
    assert!(select(&drift, &expected).is_err());
    let mut changed = observe(CURRENT, Some(LINKS))?;
    changed.rows[0].dev = "8:99".into();
    assert!(check(&original, &initial, &changed).is_err());
    let names = CURRENT
        .replace("dtbo", "temp")
        .replace("vbmeta", "dtbo")
        .replace("temp", "vbmeta");
    let renamed = observe(&names, Some([3, 5, 0, 4, 1, 2]))?;
    check(&original, &renamed, &renamed)?;
    assert!(check(&original, &initial, &renamed).is_err());
    Ok(())
}
