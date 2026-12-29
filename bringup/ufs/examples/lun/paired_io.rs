// SPDX-License-Identifier: MIT
//! Scaled QEMU device hooks for the production paired request.
use super::*;
use std::os::unix::fs::FileExt;

pub(super) fn run(phase: &str, disks: &Disks, port: &File) -> io::Result<()> {
    let mode = match phase {
        "paired-data" => b'U',
        "paired-boot" => b'B',
        "paired-classify" | "paired-refuse" => b'C',
        _ => return Err(inventory::invalid()),
    };
    let initial = disks.scan()?;
    let plan = fs::read("/paired.plan")?;
    require(plan.get(176) == Some(&mode), "wrong packaged approval")?;
    let request = paired_recovery::Request::new(
        fs::read("/geometry.txt")?,
        &plan,
        &pin("/paired.key")?,
        &initial,
    )?;
    let result = request.run(port, initial, || disks.scan(), expired);
    if phase == "paired-refuse" {
        require(
            result.is_err_and(|(_, e)| e.to_string() == "userdata differs"),
            "expected refusal before userdata return",
        )?;
        println!("PAIRED refused: userdata differs");
    } else {
        result.map_err(|(_, e)| e)?;
        println!("PAIRED verified and acknowledged");
    }
    Ok(())
}

pub(super) fn claim(row: &Partition) -> io::Result<File> {
    let phase = fs::read_to_string("/phase")?;
    require(
        matches!(
            (phase.as_str(), row.role.as_str()),
            ("paired-data", "userdata") | ("paired-boot", "boot")
        ),
        "unapproved claim",
    )?;
    let file = open_checked(row, File::options().read(true).write(true))?;
    require(
        open_checked(row, File::options().read(true))
            .err()
            .and_then(|e| e.raw_os_error())
            == Some(libc::EBUSY),
        "missing exclusive claim",
    )?;
    println!("PAIRED exclusive {}", row.role);
    Ok(file)
}

pub(super) fn invalidate(file: &File) -> io::Result<()> {
    target::invalidate(file)?;
    if fs::read_to_string("/phase")? == "paired-data" {
        let mut page = [0; 4096];
        file.read_exact_at(&mut page, (64 << 20) - 4096)?;
        println!("PAIRED exclusion {}", page == [b'X'; 4096]);
    }
    println!("PAIRED BLKFLSBUF complete");
    Ok(())
}

// Same parent-disk write/discard fields as paired-recovery-init. The guest
// additionally checks the raw LUN map and diskseq on every Disks::scan.
pub(super) fn revision(live: &session_source::Inventory) -> io::Result<Vec<u8>> {
    let mut revision = Vec::new();
    for disk in live.links.keys() {
        let stat = fs::read_to_string(Path::new("/sys/class/block").join(disk).join("stat"))?;
        let fields = stat
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| inventory::invalid())?;
        require(fields.len() >= 11, "short disk statistics")?;
        for i in [4, 6, 11, 13] {
            if let Some(value) = fields.get(i) {
                revision.extend(value.to_le_bytes());
            }
        }
    }
    Ok(revision)
}
