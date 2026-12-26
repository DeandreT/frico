// SPDX-License-Identifier: MIT
use super::*;
use plan::{BLOCK, hash};
use std::io::{Cursor, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

fn rows() -> Vec<Partition> {
    ["boot", "userdata"]
        .iter()
        .enumerate()
        .map(|(i, role)| Partition {
            disk: "sda".into(),
            index: i as u64 + 1,
            start: 2048 + i as u64 * 32768,
            sectors: 32768,
            dev: format!("8:{}", i + 1),
            node: format!("sda{}", i + 1),
            role: role.to_string(),
        })
        .collect()
}

fn raw(data: &[u8], boot: bool) -> Vec<u8> {
    let mut v = b"FRICOI01".to_vec();
    v.push(boot as u8);
    v.extend((data.len() as u64).to_le_bytes());
    v.extend(hash(&inventory::geometry(&rows()).unwrap()));
    v.extend([9; 16]);
    for chunk in data.chunks(BLOCK) {
        v.extend(hash(chunk));
    }
    v
}

#[test]
fn geometry_role_extent_and_state_identity() -> io::Result<()> {
    let mut rows = rows();
    let plan = Plan::parse(&raw(&[2; 4096], true))?;
    assert_eq!(plan.select(&rows)?.0.node, "sda1");
    rows[0].start += 1;
    assert!(plan.select(&rows).is_err());
    rows[0].start -= 1;
    rows[0].role = "recovery".into();
    assert!(plan.select(&rows).is_err());
    let mut short = raw(&[2; 4096], true);
    short[17..49].copy_from_slice(&hash(&inventory::geometry(&rows)?));
    assert!(Plan::parse(&short)?.select(&rows).is_err());
    rows[0].role = "boot".into();
    rows[0].sectors = 7;
    short[17..49].copy_from_slice(&hash(&inventory::geometry(&rows)?));
    assert!(Plan::parse(&short)?.select(&rows).is_err());
    let mut f = tempfile::tempfile()?;
    let mut sb = [0u8; 4096];
    sb[1080..1082].copy_from_slice(&[0x53, 0xef]);
    f.write_all(&sb)?;
    assert!(plan.check_state(&f).is_err());
    use std::os::unix::fs::FileExt;
    f.write_all_at(&[9; 16], 1128)?;
    plan.check_state(&f)
}

#[test]
fn restore_requires_whole_boot_and_checks_last_padding_byte() -> io::Result<()> {
    let mut rows = rows();
    for (i, role) in ["recovery", "dtbo", "vbmeta"].into_iter().enumerate() {
        rows.push(Partition {
            disk: "sdb".into(),
            index: i as u64 + 1,
            start: (i as u64 + 1) * 2048,
            sectors: 2048,
            dev: format!("8:{}", i + 17),
            node: format!("sdb{}", i + 1),
            role: role.into(),
        });
    }
    let data = vec![1; BLOCK + 4096];
    let mut bytes = raw(&data, true);
    bytes[..8].copy_from_slice(b"FRICOR01");
    bytes[17..49].copy_from_slice(&hash(&inventory::geometry(&rows)?));
    assert!(Plan::parse(&bytes).is_err());
    bytes.extend([3; 128]);
    assert!(Plan::parse(&bytes)?.select(&rows).is_err());
    rows[0].sectors = data.len() as u64 / 512;
    bytes[17..49].copy_from_slice(&hash(&inventory::geometry(&rows)?));
    let plan = Plan::parse(&bytes)?;
    plan.select(&rows)?;
    let mut disk = Cursor::new(data);
    plan.verify(&mut disk)?;
    *disk.get_mut().last_mut().unwrap() ^= 1;
    assert!(plan.verify(&mut disk).is_err());
    bytes[8] = 0;
    assert!(Plan::parse(&bytes).is_err());
    Ok(())
}

#[test]
fn incomplete_or_corrupt_never_commits_bad_blocks() -> io::Result<()> {
    let data = vec![7; BLOCK + 4096];
    for boot in [false, true] {
        let plan = Plan::parse(&raw(&data, boot))?;
        for corrupt in [false, true] {
            let mut disk = Cursor::new(vec![3; data.len() + 4096]);
            assert!(
                plan.deliver(&mut disk, |offset, chunk| {
                    if offset > 0 && !corrupt {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    chunk.fill(if offset == 0 { 7 } else { 1 });
                    Ok(())
                })
                .is_err()
            );
            assert_eq!(disk.position(), if boot { 0 } else { BLOCK as u64 });
            assert!(
                disk.get_ref()[disk.position() as usize..]
                    .iter()
                    .all(|v| *v == 3)
            );
            assert!(plan.verify(&mut disk).is_err());
        }
    }
    Ok(())
}

#[test]
fn authenticated_python_transfer_and_zero_extent() -> io::Result<()> {
    let mut data = vec![0; 2 * BLOCK + 4096];
    data[..BLOCK].fill(5);
    data[2 * BLOCK..].fill(6);
    let mut raw = raw(&data, false);
    raw[97..129].fill(0);
    let plan = Plan::parse(&raw)?;
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("state.ext4"), &data)?;
    let (mut device, host) = UnixStream::pair()?;
    device.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut client = Command::new("python3")
        .args([
            "-B",
            "-c",
            r#"
from installer import feed,plan
from pathlib import Path
import sys
p=Path(sys.argv[1])
geometry=b'sda 1 2048 32768 boot\nsda 2 34816 32768 userdata\n'
feed(0,p,plan(p,False,geometry,bytes([9])*16),bytes([11])*32,False)
"#,
        ])
        .arg(dir.path().join("state.ext4"))
        .stdin(Stdio::from(OwnedFd::from(host)))
        .spawn()?;
    let mut disk = Cursor::new(vec![3; data.len() + 4096]);
    protocol::session(&mut device, &[11; 32], &raw, |stream| {
        plan.deliver(&mut disk, |_, chunk| stream.read_exact(chunk))?;
        plan.verify(&mut disk)
    })?;
    assert!(client.wait()?.success());
    assert_eq!(&disk.get_ref()[..data.len()], data);
    assert_eq!(&disk.get_ref()[data.len()..], &[3; 4096]);
    disk.get_mut()[BLOCK] = 4;
    assert!(plan.verify(&mut disk).is_err());
    Ok(())
}

#[test]
fn unauthenticated_peer_cannot_open_destination() -> io::Result<()> {
    let (mut device, mut host) = UnixStream::pair()?;
    host.write_all(&[b'!'; 65])?;
    assert!(
        protocol::session(&mut device, &[8; 32], b"plan", |_| panic!(
            "unauthenticated write"
        ))
        .is_err()
    );
    let mut reply = vec![0; b"FRICO_INSTALL_V1\n".len() + 96];
    host.read_exact(&mut reply)?;
    Ok(())
}
