// SPDX-License-Identifier: MIT
//! Synthetic PCI UFS only. No input channel or installation path.
use std::os::unix::fs::OpenOptionsExt;

include!("lun/shared.rs");

include!("lun/source.rs");

fn controls(rows: &mut [Partition]) -> io::Result<()> {
    let i = rows.iter().position(|p| p.role == "userdata").unwrap();
    let j = rows.iter().position(|p| p.role == "other").unwrap();
    rows[i].role = "other".into();
    require(select(rows).is_err(), "missing role accepted")?;
    rows[i].role = "userdata".into();
    rows[j].role = "userdata".into();
    require(select(rows).is_err(), "duplicate role accepted")?;
    rows[j].role = "other".into();
    let target_disk = rows[i].disk.clone();
    let disk = std::mem::replace(&mut rows[j].disk, target_disk);
    require(select(rows).is_err(), "overlap accepted")?;
    rows[j].disk = disk;

    let other_node = rows[j].node.clone();
    let node = std::mem::replace(&mut rows[i].node, other_node);
    require(claim(select(rows)?).is_err(), "wrong device accepted")?;
    rows[i].node = node;
    rows[i].sectors -= 8;
    require(claim(select(rows)?).is_err(), "short extent accepted")?;
    rows[i].sectors += 8;
    let p = select(rows)?;
    let whole = File::options()
        .read(true)
        .custom_flags(libc::O_EXCL)
        .open(Path::new("/dev").join(&p.disk))?;
    busy(claim(p))?;
    drop(whole);
    let held = claim(p)?;
    busy(claim(p))?;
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
    controls(&mut rows)?;
    let p = select(&rows)?;
    let expected = [vec![1; MIB], vec![17; MIB]].concat();
    let digest = hash(&expected);
    let records = [&expected[..MIB], &expected[MIB..], &digest[..], b"complete"];
    for (limit, error) in [
        (1, Some("interrupt")),
        (3, Some("changed inventory")),
        (4, None),
    ] {
        let mut count = 0;
        let result = capture(
            &rows,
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
