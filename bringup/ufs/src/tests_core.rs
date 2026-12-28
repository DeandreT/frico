// SPDX-License-Identifier: MIT
use super::*;
use inventory::{Partition, geometry};
use std::os::unix::net::UnixStream;

fn layout() -> [Partition; 2] {
    let row = |index, start, sectors, role: &str| Partition {
        disk: "sda".into(),
        index,
        start,
        sectors,
        dev: format!("8:{index}"),
        node: format!("sda{index}"),
        role: role.into(),
    };
    [
        row(1, 2048, 2048, "other"),
        row(2, 4096, SECTORS, "userdata"),
    ]
}

#[test]
fn full_extent_and_complete_geometry() -> io::Result<()> {
    let rows = layout();
    let expected = b"sda 1 2048 2048 other\nsda 2 4096 222432912 userdata\n";
    let target = source::select(&rows, expected)?;
    assert_eq!(target.sectors * 512, 113_885_650_944);
    assert_eq!(target.sectors * 512 - (106 << 30), 69_017_600);
    assert!(source::select(&rows[1..], expected).is_err());
    let mut changed = layout();
    changed[0].role = "boot".into();
    assert!(source::select(&changed, expected).is_err());
    for size in [0, 4096, 106 << 21, SECTORS - 8, SECTORS + 8, u64::MAX] {
        changed[1].sectors = size;
        assert!(source::select(&changed, &geometry(&changed)?).is_err());
    }
    Ok(())
}

#[test]
fn malformed_or_aliased_source() -> io::Result<()> {
    // Supply matching serialized geometry so each independent guard is exercised.
    for change in [
        (|r: &mut [Partition]| r[1].role = "other".into()) as fn(&mut [Partition]),
        |r| r[0].role = "userdata".into(),
        |r| r[1].start = 0,
        |r| r[1].start += 1,
        |r| r[1].start = u64::MAX - 7,
        |r| r[1].start = 1 << 60,
        |r| r[1].index = 0,
        |r| r[0].index = 2,
        |r| r[0].sectors += 1,
        |r| r[0].sectors = u64::MAX,
        |r| r[0].start = 4096 + SECTORS - 8,
        |r| r[0].node = "sda2".into(),
        |r| r[0].dev = "8:2".into(),
    ] {
        let mut rows = layout();
        change(&mut rows);
        assert!(source::select(&rows, &geometry(&rows)?).is_err());
    }
    Ok(())
}

#[test]
fn credit_disconnect_and_output_errors_survive() -> io::Result<()> {
    let (port, peer) = UnixStream::pair()?;
    let mut link = wire::Transport::<_, _, true> {
        input: port.try_clone()?,
        out: port.try_clone()?,
        credit: Some(0),
    };
    drop(peer);
    assert_eq!(
        link.write_all(b"x").unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    link.credit = Some(1);
    assert_eq!(
        link.write_all(b"x").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    Ok(())
}
