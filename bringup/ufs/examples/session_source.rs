// SPDX-License-Identifier: MIT
//! Child of the existing six-LUN test shell. No device command or PID 1.
#[path = "../src/quiet.rs"]
#[allow(dead_code)]
mod quiet;
#[path = "../src/session_source.rs"]
mod session_source;
use session_source::{Evidence, Record, observe};
use sha2::{Digest, Sha256};

include!("lun/shared.rs");
include!("lun/source.rs");

fn expectations(host: &Path) -> io::Result<Evidence> {
    // Only resolve the test machine's name permutation. The test generator
    // assigned a distinct role to each LUN, independent of live GPT contents.
    let geometry = fixture_layout(host)?;
    let mut links = session_source::Links::new();
    for letter in 'a'..='f' {
        let disk = format!("sd{letter}");
        let device = fs::canonicalize(Path::new("/sys/block").join(&disk).join("device"))?;
        let lun = device
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit(':').next()?.parse::<u32>().ok())
            .filter(|&n| device.starts_with(host) && n < 6)
            .ok_or_else(inventory::invalid)?;
        links.insert(disk, lun);
    }
    // The existing shell archive's plan slot holds only four generated
    // length/digest pairs in inventory::ROLES order. No installer is present.
    let pins = fs::read("/state.plan")?;
    require(pins.len() == 4 * 40, "reference count")?;
    let references = inventory::ROLES
        .into_iter()
        .zip(pins.as_chunks::<40>().0)
        .map(|(role, pin)| {
            (
                role,
                Record {
                    bytes: u64::from_le_bytes(pin[..8].try_into().unwrap()),
                    sha256: pin[8..].try_into().unwrap(),
                },
            )
        })
        .collect();
    Ok(Evidence {
        geometry,
        links,
        references,
        userdata_bytes: 2 * MIB as u64,
    })
}

// The existing shell waits for this child; quiet::check is PID-1-only.
fn idle() -> io::Result<()> {
    require(
        fs::read_to_string("/proc/swaps")?.lines().count() == 1,
        "swap",
    )?;
    for line in fs::read_to_string("/proc/mounts")?.lines() {
        require(
            matches!(
                line.split_whitespace().nth(2),
                Some("rootfs" | "tmpfs" | "ramfs" | "proc" | "sysfs" | "devtmpfs")
            ),
            "unexpected mount",
        )?;
    }
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
            && pid != 1
            && pid != std::process::id()
        {
            require(
                fs::read_to_string(entry.path().join("status"))?
                    .lines()
                    .any(|s| s.split_whitespace().eq(["Kthread:", "1"])),
                "other userspace",
            )?;
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    require(std::process::id() != 1, "test child only")?;
    let host = controller()?;
    idle()?;
    let initial = discover(&host, true)?;
    let expected = expectations(&host)?;
    let scan = || {
        idle()?;
        require(controller()? == host, "controller changed")?;
        let live = session_source::scan(Path::new("/sys"), &host)?;
        require(live.rows == initial, "fixture changed")?;
        quiet::holders(&live.rows)?;
        Ok(live)
    };
    let target = source::select(&initial, &expected.geometry)?;
    let payload = [vec![1; MIB], vec![17; MIB]].concat();
    let digest = Sha256::digest(&payload);
    let pieces = [&payload[..MIB], &payload[MIB..], &digest[..], b"complete"];
    let mut wrong = expected.clone();
    wrong.references.get_mut("boot").unwrap().sha256[31] ^= 1;
    require(
        observe(&wrong, scan, |_, _| panic!("premature emission")).is_err(),
        "accepted wrong boot",
    )?;
    for (cut, changed) in [(true, false), (false, true), (false, false)] {
        let mut sent = 0;
        let mut scans = 0;
        let result = observe(
            &expected,
            || {
                let mut live = scan()?;
                scans += 1;
                if changed && scans == 3 {
                    live.rows[0].dev = "changed".into();
                }
                Ok(live)
            },
            |_, bytes| {
                busy(claim(target))?;
                require(bytes == pieces[sent], "unexpected source record")?;
                sent += 1;
                require(!cut, "interrupted")
            },
        );
        drop(claim(target)?);
        if cut {
            require(result.is_err() && sent == 1, "accepted interruption")?;
        } else if changed {
            require(
                result.is_err() && sent == 3 && scans == 3,
                "accepted final drift",
            )?;
        } else {
            require(
                result? == expected && sent == 4 && scans == 3,
                "source mismatch",
            )?;
        }
    }
    println!("SESSION_SOURCE_PASS");
    Ok(())
}
