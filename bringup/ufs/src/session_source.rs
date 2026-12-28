// SPDX-License-Identifier: MIT
//! Example-only source evidence. The caller supplies trusted expectations and
//! a quiet controller scan. No session identity, transport or receipt here.
use super::inventory::{self, Partition, ROLES, check_file, geometry, invalid, open_checked};
use super::{source, wire};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

pub(crate) type Links = BTreeMap<String, u32>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Inventory {
    pub rows: Vec<Partition>,
    pub links: Links,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub geometry: Vec<u8>,
    pub links: Links,
    pub references: BTreeMap<&'static str, Record>,
    pub userdata_bytes: u64,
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

pub(crate) fn select<'a>(
    live: &'a Inventory,
    expected: &Evidence,
) -> io::Result<Vec<&'a Partition>> {
    let rows = &live.rows;
    let user = source::select(rows, &expected.geometry)?;
    let disks: BTreeSet<_> = rows.iter().map(|p| &p.disk).collect();
    if user.sectors * 512 != expected.userdata_bytes
        || live.links != expected.links
        || live.links.len() != 6
        || live.links.values().collect::<BTreeSet<_>>().len() != 6
        || disks.into_iter().ne(live.links.keys())
        || expected.references.len() != ROLES.len()
    {
        return Err(invalid());
    }
    // source::select checks every extent and comparisons against userdata.
    // Also reject aliases and overlaps between the remaining partitions.
    for (i, p) in rows.iter().enumerate() {
        if rows[..i].iter().any(|q| {
            p.dev == q.dev
                || p.node == q.node
                || (p.disk == q.disk
                    && (p.index == q.index
                        || (p.start < q.start + q.sectors && q.start < p.start + p.sectors)))
        }) {
            return Err(invalid());
        }
    }
    ROLES
        .into_iter()
        .zip([128, 128, 32, 8])
        .map(|(role, limit)| {
            let mut found = rows.iter().filter(|p| p.role == role);
            let p = found.next().ok_or_else(invalid)?;
            if found.next().is_some()
                || p.sectors > limit * 2048
                || expected.references.get(role).ok_or_else(invalid)?.bytes != p.sectors * 512
            {
                return Err(invalid());
            }
            Ok(p)
        })
        .collect()
}

fn measure(reader: impl Read, pin: &Record, buf: &mut [u8]) -> io::Result<Record> {
    let bytes = pin.bytes;
    let mut left = bytes;
    let mut digest = None;
    wire::image(reader, bytes, buf, &mut |part| {
        if left == 0 {
            digest = Some(part.try_into().map_err(|_| invalid())?);
        } else {
            left -= part.len() as u64;
        }
        Ok(())
    })?;
    let record = Record {
        bytes,
        sha256: digest.ok_or_else(invalid)?,
    };
    if record != *pin {
        return Err(invalid());
    }
    Ok(record)
}

pub(crate) fn observe(
    expected: &Evidence,
    mut scan: impl FnMut() -> io::Result<Inventory>,
    mut emit: impl FnMut(&Evidence, &[u8]) -> io::Result<()>,
) -> io::Result<Evidence> {
    let live = scan()?;
    let selected = select(&live, expected)?;
    let mut held = selected
        .into_iter()
        .map(|p| Ok((p, open_checked(p, File::options().read(true))?)))
        .collect::<io::Result<Vec<_>>>()?;
    let mut buf = vec![0; wire::CHUNK];
    let mut verify = || {
        let mut records = BTreeMap::new();
        for (role, (p, file)) in ROLES.into_iter().zip(&mut held) {
            file.rewind()?;
            let record = measure(&mut *file, &expected.references[role], &mut buf)?;
            check_file(p, file)?;
            records.insert(role, record);
        }
        let current = scan()?;
        if current != live {
            return Err(io::Error::other("changed reference inventory"));
        }
        Ok((current.rows, records))
    };
    let user = source::Source::acquire(&live.rows, &expected.geometry)?;
    let (_, references) = verify()?;
    // These measurements are provisional until capture calls the sink with
    // complete, after remeasuring all references and checking the held fd.
    let evidence = Evidence {
        geometry: geometry(&live.rows)?,
        links: live.links.clone(),
        references,
        userdata_bytes: source::select(&live.rows, &expected.geometry)?.sectors * 512,
    };
    user.capture(|| Ok(verify()?.0), |data| emit(&evidence, data))?;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn fixture() -> (Inventory, Evidence) {
        let mut rows = Vec::new();
        let mut links = Links::new();
        let mut references = BTreeMap::new();
        for (i, role) in super::super::ROLES.into_iter().enumerate() {
            let disk = format!("sd{}", char::from(b'a' + i as u8));
            links.insert(disk.clone(), i as u32);
            rows.push(Partition {
                node: format!("{disk}1"),
                disk,
                index: 1,
                start: 2048,
                sectors: if role == "userdata" {
                    super::super::SECTORS
                } else {
                    4096
                },
                dev: format!("8:{}", 16 * i + 1),
                role: role.into(),
            });
            if ROLES.contains(&role) {
                references.insert(
                    role,
                    Record {
                        bytes: 2 << 20,
                        sha256: [i as u8; 32],
                    },
                );
            }
        }
        let expected = Evidence {
            geometry: geometry(&rows).unwrap(),
            links: links.clone(),
            references,
            userdata_bytes: super::super::SECTORS * 512,
        };
        (Inventory { rows, links }, expected)
    }

    #[test]
    fn full_reference_including_padding() {
        let mut bytes = vec![71; wire::CHUNK + 4096];
        bytes[wire::CHUNK..].fill(0);
        let pin = Record {
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(&bytes).into(),
        };
        let mut buf = vec![0; wire::CHUNK];
        assert_eq!(measure(bytes.as_slice(), &pin, &mut buf).unwrap(), pin);
        for offset in [0, wire::CHUNK - 1, bytes.len() - 1] {
            bytes[offset] ^= 1;
            assert!(measure(bytes.as_slice(), &pin, &mut buf).is_err());
            bytes[offset] ^= 1;
        }
        assert!(measure(&bytes[..wire::CHUNK], &pin, &mut buf).is_err());
    }

    #[test]
    fn independent_layout_and_pins() {
        let (live, expected) = fixture();
        assert_eq!(select(&live, &expected).unwrap().len(), 4);
        for change in [
            (|e: &mut Evidence| e.geometry.clear()) as fn(&mut Evidence),
            |e| e.geometry.push(b'\n'),
            |e| e.userdata_bytes -= 512,
            |e| {
                e.references.remove("recovery");
            },
            |e| e.references.get_mut("boot").unwrap().bytes -= 4096,
            |e| {
                e.links.remove("sdf");
            },
        ] {
            let (live, mut expected) = fixture();
            change(&mut expected);
            assert!(select(&live, &expected).is_err());
        }
        let (mut live, expected) = fixture();
        live.links.insert("sda".into(), 4);
        live.links.insert("sde".into(), 0);
        assert_eq!(geometry(&live.rows).unwrap(), expected.geometry);
        assert!(select(&live, &expected).is_err());
    }

    #[test]
    fn reject_alias_and_overlap_even_with_matching_layout() {
        for change in [
            (|p: &mut Partition| p.node = "sdb1".into()) as fn(&mut Partition),
            |p| p.dev = "8:17".into(),
            |p| {
                p.disk = "sdb".into();
                p.index = 2;
                p.node = "sdb2".into();
            },
            |p| p.role = "boot".into(),
        ] {
            let (mut live, mut expected) = fixture();
            let mut extra = fixture().0.rows.remove(5);
            extra.node = "sdf2".into();
            extra.dev = "8:82".into();
            extra.index = 2;
            extra.start += extra.sectors;
            live.rows.push(extra);
            expected.geometry = geometry(&live.rows).unwrap();
            assert!(select(&live, &expected).is_ok());
            change(&mut live.rows[5]);
            expected.geometry = geometry(&live.rows).unwrap();
            assert!(select(&live, &expected).is_err());
        }
    }
}
