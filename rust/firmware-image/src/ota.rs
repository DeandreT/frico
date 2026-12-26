// SPDX-License-Identifier: MIT
//! Product metadata and integrity policy for the two explicit 5.13.8 component sets.

use std::collections::BTreeMap;
use std::fs::File;
use std::ops::Range;

use artifact_integrity::digest::Sha256Digest;

use crate::archive::{self, BLUETOOTH, Entry, MODEM, TRANSFER, VENDOR_BROTLI, VENDOR_PATCH};
use crate::vendor::{self, Plan, Sealed};
use crate::{ComponentSet, Error, MIB, Result, check};

pub(crate) const TARGET: &str = "phoenix_ovs";
pub(crate) const VERSION: &str = "5.13.8";
const METADATA: &str = "META-INF/com/android/metadata";
const MAX_TRANSFER: u64 = 2 * MIB;
const MAX_MODEM: u64 = 384 * MIB;
const MAX_BT: u64 = 16 * MIB;
const MAX_IMAGE: u64 = 1536 * MIB;
const BLOCK: u64 = 4096;
const MAX_PAIRS: usize = 65_536;

#[derive(Clone, Copy)]
struct ImagePin<'a> {
    length: u64,
    sha256: &'a str,
}

impl ImagePin<'_> {
    fn digest(&self) -> Result<Sha256Digest> {
        Sha256Digest::parse_strict(self.sha256)
            .map_err(|_| Error("Invalid built-in firmware reference"))
    }

    fn check(&self, data: &[u8], failure: &'static str) -> Result<()> {
        let expected = self.digest()?;
        check(
            data.len() as u64 == self.length && Sha256Digest::of(data).ct_eq(&expected),
            failure,
        )
    }
}

pub(crate) struct Reference<'a> {
    pub zip_len: u64,
    modem: ImagePin<'a>,
    bt: ImagePin<'a>,
    vendor: ImagePin<'a>,
}

// Only public sizes and SHA-256 fields from tooling/stock/firmware.json,
// overpressure/phoenix revision 169450331e82f1b1ace576a5bbea493fa1e5df18.
const GLOBAL_10102: Reference<'static> = Reference {
    zip_len: 3_723_661_327,
    modem: ImagePin {
        length: 61_173_760,
        sha256: "e8a2eb5b3de55485bed7f898904a26d0819fde4ac1caeca0d2642cc20af5e2e0",
    },
    bt: ImagePin {
        length: 913_408,
        sha256: "c881abc97dd3a6afdb54f38e85e51fd71d870fba03987060096deb85442ff562",
    },
    vendor: ImagePin {
        length: 931_987_456,
        sha256: "30e11feac50fe0c19cc68cb962987daa68197b51081fad3d0cf5c38ab110005e",
    },
};
const GLOBAL_10113: Reference<'static> = Reference {
    zip_len: 3_723_728_178,
    modem: ImagePin {
        length: 61_173_760,
        sha256: "90aeaf5e25deae62e7d4911aeabb1b14cf9dc4c8b9c219ef8409a0a7fe01db4d",
    },
    bt: ImagePin {
        length: 913_408,
        sha256: "0cf81f99248aae097b1315cd650ac0fb083a012f6154b66398487d22eaab98b0",
    },
    vendor: ImagePin {
        length: 931_971_072,
        sha256: "7e8991dc439af936ef4bb9898cb7cc5d05ad93068b820f757a0d06bcdb4adbee",
    },
};

pub(crate) const fn catalog(set: ComponentSet) -> &'static Reference<'static> {
    match set {
        ComponentSet::B10102 => &GLOBAL_10102,
        ComponentSet::B10113 => &GLOBAL_10113,
    }
}

fn check_release(build: &str) -> bool {
    build.match_indices(VERSION).any(|(index, token)| {
        let blocked = |b: u8| b.is_ascii_digit() || b == b'.';
        let before = index
            .checked_sub(1)
            .and_then(|i| build.as_bytes().get(i))
            .copied();
        let after = build.as_bytes().get(index + token.len()).copied();
        !before.is_some_and(blocked) && !after.is_some_and(blocked)
    })
}

fn check_metadata(content: &[u8]) -> Result<()> {
    let text =
        std::str::from_utf8(content).map_err(|_| Error("Malformed OTA identity metadata"))?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or(Error("Malformed OTA identity metadata"))?;
        check(
            fields.insert(key, value).is_none(),
            "Conflicting OTA identity metadata",
        )?;
    }
    let get = |key| fields.get(key).copied().unwrap_or_default();
    let (product, build) = get("post-build").split_once(':').unwrap_or_default();
    let mut aliases = product.rsplit('/');
    let product_ok = aliases
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case("picoa8110"))
        && aliases
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case(TARGET));
    check(
        get("ota-type") == "BLOCK"
            && get("pre-device").eq_ignore_ascii_case("picoa8110")
            && product_ok
            && check_release(build.split(':').next().unwrap_or_default())
            && [
                "pre-build",
                "pre-build-incremental",
                "ota-downgrade",
                "ota-wipe",
            ]
            .iter()
            .all(|key| get(key).is_empty()),
        "OTA identity or full-update metadata did not match",
    )
}

fn decimal(text: &str) -> Result<u64> {
    check(
        !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit()),
        "Malformed vendor transfer number",
    )?;
    text.parse()
        .map_err(|_| Error("Malformed vendor transfer number"))
}

fn add_ranges(text: &str, ranges: &mut Vec<Range<u64>>) -> Result<()> {
    let mut fields = text.split(',');
    let count = decimal(fields.next().unwrap_or_default())? as usize;
    check(
        count > 0 && count.is_multiple_of(2) && count / 2 + ranges.len() <= MAX_PAIRS,
        "Invalid vendor transfer range count",
    )?;
    let mut prior = 0;
    for _ in 0..count / 2 {
        let start = decimal(fields.next().unwrap_or_default())?;
        let end = decimal(fields.next().unwrap_or_default())?;
        check(
            prior <= start && start < end && end <= MAX_IMAGE / BLOCK,
            "Invalid vendor transfer range",
        )?;
        ranges.push(start..end);
        prior = end;
    }
    check(
        fields.next().is_none(),
        "Vendor transfer range count did not match",
    )
}

fn transfer_plan(content: &[u8], complete: bool) -> Result<Plan> {
    let text =
        std::str::from_utf8(content).map_err(|_| Error("Unsupported vendor transfer header"))?;
    let mut lines = text.lines();
    check(
        lines.next() == Some("4"),
        "Unsupported vendor transfer header",
    )?;
    let blocks = decimal(lines.next().unwrap_or_default())?;
    check(
        lines.next() == Some("0") && lines.next() == Some("0"),
        "Unsupported vendor stash metadata",
    )?;
    let (mut new, mut zero, mut erase) = (Vec::new(), Vec::new(), Vec::new());
    for line in lines {
        let mut words = line.split_ascii_whitespace();
        let list = match words.next() {
            Some("new") => &mut new,
            Some("zero") => &mut zero,
            Some("erase") if !complete => &mut erase,
            _ => return Err(Error("Unsupported vendor transfer operation")),
        };
        add_ranges(words.next().unwrap_or_default(), list)?;
        check(
            words.next().is_none(),
            "Malformed vendor transfer operation",
        )?;
    }
    check(
        new.iter().any(|range| range.start == 0),
        "Vendor transfer lacks a filesystem header range",
    )?;
    let mut written: Vec<_> = new.iter().chain(&zero).cloned().collect();
    written.sort_unstable_by_key(|range| range.start);
    check(
        written
            .iter()
            .map(|range| range.end - range.start)
            .sum::<u64>()
            == blocks
            && written.windows(2).all(|pair| {
                if complete {
                    pair[0].end == pair[1].start
                } else {
                    pair[0].end <= pair[1].start
                }
            }),
        "Conflicting or incomplete vendor transfer coverage",
    )?;
    for range in &erase {
        let at = written.partition_point(|written| written.start < range.end);
        check(
            at == 0 || written[at - 1].end <= range.start,
            "Vendor erase overlaps a written range",
        )?;
    }
    let last = written
        .iter()
        .chain(&erase)
        .map(|range| range.end)
        .max()
        .unwrap_or_default();
    Ok(Plan {
        length: last * BLOCK,
        new: new
            .into_iter()
            .map(|range| (range.start * BLOCK)..(range.end * BLOCK))
            .collect(),
    })
}

pub(crate) struct Captures {
    pub modem: Vec<u8>,
    pub bluetooth: Option<Vec<u8>>,
    pub vendor: Sealed,
}

fn capture(source: &mut File, entry: &Entry, limit: u64) -> Result<Vec<u8>> {
    check(
        (1..=limit).contains(&entry.size),
        "Required OTA member length exceeds its bound",
    )?;
    archive::stream(source, entry, true)
}

pub(crate) fn verify_entries(
    source: &mut File,
    entries: &[Entry],
    reference: Option<&Reference<'_>>,
    bluetooth: bool,
) -> Result<Captures> {
    let need_bt = bluetooth || reference.is_some();
    let find = |name: &str| {
        entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or(Error("Required OTA member missing"))
    };
    check_metadata(&capture(source, find(METADATA)?, 64 * 1024)?)?;
    check(
        find(VENDOR_PATCH)?.size == 0,
        "Delta vendor OTA is unsupported",
    )?;
    let vendor_entry = find(VENDOR_BROTLI)?;
    check(
        (1..=MAX_IMAGE).contains(&vendor_entry.size),
        "Vendor Brotli stream exceeds its bound",
    )?;
    let transfer = capture(source, find(TRANSFER)?, MAX_TRANSFER)?;
    let plan = transfer_plan(&transfer, reference.is_some())?;
    if let Some(reference) = reference {
        check(
            plan.length == reference.vendor.length,
            "Declared vendor length does not match the selected set",
        )?;
    }
    let modem = capture(
        source,
        find(MODEM)?,
        reference.map_or(MAX_MODEM, |set| set.modem.length),
    )?;
    if let Some(set) = reference {
        set.modem.check(
            &modem,
            "Modem size or SHA-256 did not match the selected set",
        )?;
    }
    let bt = if need_bt {
        let raw = capture(
            source,
            find(BLUETOOTH)?,
            reference.map_or(MAX_BT, |set| set.bt.length),
        )?;
        if let Some(set) = reference {
            set.bt.check(
                &raw,
                "Bluetooth size or SHA-256 did not match the selected set",
            )?;
        }
        Some(raw)
    } else {
        None
    };
    for entry in entries {
        if matches!(
            entry.name.as_str(),
            METADATA | MODEM | TRANSFER | VENDOR_BROTLI
        ) || (need_bt && entry.name == BLUETOOTH)
        {
            continue;
        }
        archive::stream(source, entry, false)?;
    }
    let mut vendor = vendor::materialize(source, vendor_entry, plan)?;
    if let Some(reference) = reference {
        vendor.verify(reference.vendor.length, reference.vendor.digest()?)?;
    }
    Ok(Captures {
        modem,
        bluetooth: bt,
        vendor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::{compressed, file, stored};

    const TEST_METADATA: &[u8] = b"ota-type=BLOCK\npre-device=PICOA8110\npost-build=fixture/Phoenix_ovs/PICOA8110:10/fixture/5.13.8-test:user/test-keys\n";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const TEST: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn component_inventory_and_publication_use_only_the_three_pins() {
        use std::collections::BTreeMap;
        use std::path::Path;
        use std::process::Command;

        // Share the permanent synthetic FAT/ext4 fixture; no shipping binary accepts test pins.
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bringup/firmware");
        let root = tempfile::tempdir().expect("private synthetic root");
        let python = std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
        let setup = Command::new(python)
            .args([
                "-IB",
                "-c",
                concat!(
                    "import json, sys\n",
                    "from pathlib import Path\n",
                    "sys.path.insert(0, sys.argv[1])\n",
                    "from test_stage import component_fixture\n",
                    "print(json.dumps(component_fixture(Path(sys.argv[2]))))\n",
                ),
            ])
            .arg(fixture)
            .arg(root.path())
            .output()
            .expect("build synthetic OTA with Python");
        assert!(
            setup.status.success(),
            "{}",
            String::from_utf8_lossy(&setup.stderr)
        );
        let pins: BTreeMap<String, (u64, String)> =
            serde_json::from_slice(&setup.stdout).expect("independent synthetic component pins");
        let archive = root.path().join("input.zip");
        let pin = |name: &str| ImagePin {
            length: pins[name].0,
            sha256: &pins[name].1,
        };
        let reference = Reference {
            zip_len: archive.metadata().expect("synthetic OTA metadata").len(),
            modem: pin("modem"),
            bt: pin("bt"),
            vendor: pin("vendor"),
        };
        let select = |bluetooth| {
            crate::collect_open(
                crate::input::open(&archive).expect("synthetic OTA"),
                None,
                Some(&reference),
                bluetooth,
            )
            .expect("verified component payloads")
        };
        let destination = root.path().join("published");
        let variant = Some(ComponentSet::B10113);
        let inventory = crate::emit(&select(false), crate::Mode::Inventory, variant)
            .expect("component inventory");
        assert!(!destination.exists());
        let stage = crate::emit(&select(true), crate::Mode::Stage(&destination), variant)
            .expect("component stage");
        let proof = serde_json::json!({
            "component_set": "b10113",
            "scope": "firmware_component_sha256",
            "whole_zip_sha256_verified": false,
        });
        let inventory: serde_json::Value = serde_json::from_slice(&inventory).expect("report");
        assert_eq!(inventory["mode"], "inventory");
        assert_eq!(inventory["verification"], proof);
        assert!(
            inventory["files_by_subsystem"]
                .get("bluetooth-qca6390")
                .is_none()
        );
        let mut stage: serde_json::Value = serde_json::from_slice(&stage).expect("report");
        assert_eq!(stage["mode"], "stage");
        assert_eq!(stage["files_by_subsystem"]["bluetooth-qca6390"], 2);
        let fresh = select(true);
        let compare = || crate::emit(&fresh, crate::Mode::Compare(&destination), variant);
        let mut matched: serde_json::Value =
            serde_json::from_slice(&compare().expect("verified component comparison")).unwrap();
        assert_eq!(matched["mode"], "compare");
        matched["mode"] = "stage".into();
        assert_eq!(matched, stage);
        assert_eq!(
            stage.as_object_mut().unwrap().remove("verification"),
            Some(proof)
        );
        let disk = std::fs::read(destination.join("firmware-manifest.json")).expect("manifest");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&disk).unwrap(),
            stage
        );
        assert_eq!(
            std::fs::read(destination.join("usr/lib/firmware/qca/htbtfw20.tlv")).unwrap(),
            b"bt"
        );
        std::fs::write(destination.join("usr/lib/firmware/qca/htbtfw20.tlv"), b"xx").unwrap();
        assert!(compare().is_err());
    }

    #[test]
    fn component_radios_are_checked_even_when_bluetooth_is_not_selected() {
        let image = [0x42; 4096];
        let vendor_stream = compressed(&image);
        let vendor_digest = Sha256Digest::of(&[&image[..], &[0; 4096]].concat()).to_hex();
        let entries: [(&str, &[u8]); 7] = [
            (METADATA, TEST_METADATA),
            (MODEM, b"abc"),
            (BLUETOOTH, b"test"),
            (VENDOR_PATCH, b""),
            (VENDOR_BROTLI, &vendor_stream),
            (TRANSFER, b"4\n2\n0\n0\nnew 2,0,1\nzero 2,1,2\n"),
            ("unused.bin", b"unused CRC witness"),
        ];
        let raw = stored(&entries);
        let mut source = file(&raw);
        let index = archive::read_index(&mut source, raw.len() as u64).expect("synthetic ZIP");
        let mut reference = Reference {
            zip_len: raw.len() as u64,
            modem: ImagePin {
                length: 3,
                sha256: ABC,
            },
            bt: ImagePin {
                length: 4,
                sha256: TEST,
            },
            vendor: ImagePin {
                length: 8192,
                sha256: &vendor_digest,
            },
        };
        let capture = verify_entries(&mut source, &index, Some(&reference), false)
            .expect("all three pinned components");
        assert_eq!(capture.modem, b"abc");
        assert_eq!(capture.bluetooth.as_deref(), Some(b"test".as_slice()));
        // With all component pins matching, the intentionally non-FAT modem reaches inspection.
        let inspect = |bytes: &[u8], pin: &Reference<'_>| {
            crate::collect_open(file(bytes), None, Some(pin), false).err()
        };
        assert_eq!(
            inspect(&raw, &reference),
            Some(Error("Invalid FAT boot sector"))
        );
        reference.modem.sha256 = TEST;
        assert_eq!(
            inspect(&raw, &reference),
            Some(Error(
                "Modem size or SHA-256 did not match the selected set"
            ))
        );
        reference.modem.sha256 = ABC;
        reference.bt.sha256 = ABC;
        assert_eq!(
            inspect(&raw, &reference),
            Some(Error(
                "Bluetooth size or SHA-256 did not match the selected set"
            ))
        );
        reference.bt.sha256 = TEST;
        reference.vendor.sha256 = ABC;
        assert_eq!(
            inspect(&raw, &reference),
            Some(Error(
                "Raw vendor size or SHA-256 did not match the selected component set"
            ))
        );
        reference.vendor.sha256 = &vendor_digest;
        reference.zip_len += 1;
        assert_eq!(
            inspect(&raw, &reference),
            Some(Error("ZIP length did not match the selected component set"))
        );
        reference.zip_len -= 1;
        let mut altered = raw.clone();
        let witness = b"unused CRC witness";
        let at = altered
            .windows(witness.len())
            .position(|chunk| chunk == witness)
            .expect("fabricated entry");
        altered[at] = b'X';
        assert_eq!(
            inspect(&altered, &reference),
            Some(Error("ZIP member length or CRC did not match"))
        );
        let wrong_metadata = String::from_utf8_lossy(TEST_METADATA).replace(VERSION, "5.13.7");
        let mut invalid_entries = entries;
        invalid_entries[0].1 = wrong_metadata.as_bytes();
        let wrong_identity = stored(&invalid_entries);
        assert_eq!(
            inspect(&wrong_identity, &reference),
            Some(Error("OTA identity or full-update metadata did not match"))
        );
        assert!(
            verify_entries(&mut source, &index, None, false)
                .expect("whole mode selection")
                .bluetooth
                .is_none()
        );
    }

    #[test]
    fn strict_component_transfer_disallows_implicit_zero_blocks() {
        let gap = b"4\n2\n0\n0\nnew 2,0,1\nzero 2,2,3\n";
        assert_eq!(
            transfer_plan(gap, false)
                .expect("legacy whole archive policy")
                .length,
            3 * BLOCK
        );
        assert!(transfer_plan(gap, true).is_err());
        let incremental = b"4\n1\n0\n0\nmove 2,0,1\n";
        assert!(transfer_plan(incremental, false).is_err());
    }

    #[test]
    fn full_ota_identity_uses_an_exact_release_token() {
        check_metadata(TEST_METADATA).expect("expected product");
        for different in [
            String::from_utf8_lossy(TEST_METADATA).replace(VERSION, "15.13.8"),
            String::from_utf8_lossy(TEST_METADATA).replace(VERSION, "5.13.80"),
            format!(
                "{}pre-build-incremental=old\n",
                String::from_utf8_lossy(TEST_METADATA)
            ),
        ] {
            assert!(check_metadata(different.as_bytes()).is_err());
        }
    }
}
