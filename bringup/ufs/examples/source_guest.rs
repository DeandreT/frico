// SPDX-License-Identifier: MIT
//! Synthetic PCI UFS only. No input channel or installation path.
use sha2::{Digest, Sha256};
use std::os::unix::fs::OpenOptionsExt;

include!("lun/shared.rs");

include!("lun/source.rs");

fn controls(rows: &mut [Partition], layout: &[u8]) -> io::Result<()> {
    // Reach the selector even with an independently malformed layout.
    let rejected = |rows: &[Partition]| -> io::Result<bool> {
        Ok(source::select(rows, &inventory::geometry(rows)?).is_err())
    };
    require(
        source::Source::acquire(rows, &layout[1..]).is_err(),
        "stale geometry accepted",
    )?;
    let i = rows.iter().position(|p| p.role == "userdata").unwrap();
    let j = rows.iter().position(|p| p.role == "other").unwrap();
    rows[i].role = "other".into();
    require(rejected(rows)?, "missing role accepted")?;
    rows[i].role = "userdata".into();
    rows[j].role = "userdata".into();
    require(rejected(rows)?, "duplicate role accepted")?;
    rows[j].role = "other".into();
    let target_disk = rows[i].disk.clone();
    let disk = std::mem::replace(&mut rows[j].disk, target_disk);
    rows[j].index = 2;
    require(rejected(rows)?, "overlap accepted")?;
    rows[j].index = 1;
    rows[j].disk = disk;

    let other_node = rows[j].node.clone();
    let node = std::mem::replace(&mut rows[i].node, other_node);
    require(
        rejected(rows)? && claim(&rows[i]).is_err(),
        "wrong device accepted",
    )?;
    rows[i].node = node;
    rows[i].sectors -= 8;
    require(
        rejected(rows)? && claim(&rows[i]).is_err(),
        "short extent accepted",
    )?;
    rows[i].sectors += 8;
    let p = source::select(rows, layout)?;
    let whole = File::options()
        .read(true)
        .custom_flags(libc::O_EXCL)
        .open(Path::new("/dev").join(&p.disk))?;
    busy(source::Source::acquire(rows, layout))?;
    drop(whole);
    let held = claim(p)?;
    busy(source::Source::acquire(rows, layout))?;
    // Open only. This guest's exclusive holder does not bar ordinary writers.
    drop(
        File::options()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(Path::new("/dev").join(&p.node))?,
    );
    drop(held);
    Ok(())
}

fn main() -> io::Result<()> {
    let host = controller()?;
    let mut rows = discover(&host, true)?;
    let layout = fixture_layout(&host)?;
    controls(&mut rows, &layout)?;
    let p = source::select(&rows, &layout)?;
    let expected = [vec![1; MIB], vec![17; MIB]].concat();
    let digest = Sha256::digest(&expected);
    let records = [&expected[..MIB], &expected[MIB..], &digest[..], b"complete"];
    for (limit, error) in [
        (1, Some("interrupt")),
        (3, Some("changed inventory")),
        (4, None),
    ] {
        let mut count = 0;
        let result = source::Source::acquire(&rows, &layout)?.capture(
            || {
                busy(claim(p))?;
                let mut after = inventory::partitions(Path::new("/sys"), &host)?;
                if limit == 3 {
                    after[0].start += 8;
                }
                Ok(after)
            },
            |data| {
                busy(claim(p))?;
                require(data == records[count], "wrong chunk, digest or completion")?;
                count += 1;
                require(limit != 1, "interrupt")
            },
        );
        drop(claim(p)?);
        require(
            count == limit && result.err().map(|e| e.to_string()).as_deref() == error,
            "unexpected capture outcome",
        )?;
    }
    println!("PCI UFS: userdata lifetime passed; ordinary writable open succeeded without writing");
    Ok(())
}
