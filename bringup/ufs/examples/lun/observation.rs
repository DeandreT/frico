// SPDX-License-Identifier: MIT
//! Generated RAM guest only. The fixture supplies pins and a fresh tag.
use super::session_source::{self, Evidence, Record};
use super::*;
use sha2::{Digest, Sha256};

pub(super) const START: &[u8; 17] = b"FRICO_TEST_OBS_1\n";

#[test]
fn greetings_are_not_interchangeable() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    for (sent, expected) in [(START, transport::START), (transport::START, START)] {
        let (device, mut host) = UnixStream::pair().unwrap();
        host.write_all(sent).unwrap();
        let limit = Duration::from_secs(2);
        let (phase, error) = transport::session_with_start(
            &File::from(OwnedFd::from(device)),
            transport::Limits {
                greeting: limit,
                total: limit,
                idle: limit,
                receipt: limit,
            },
            |_| panic!("watchdog"),
            expected,
            |_| panic!("wrong greeting accepted"),
        )
        .unwrap_err();
        assert!(matches!(phase, transport::Phase::Greeting));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

fn encode(e: &Evidence, tag: &[u8; 16], mismatch: bool) -> io::Result<[u8; 290]> {
    let mut buf = [0; 290];
    let mut out = &mut buf[..];
    out.write_all(b"OBS1")?;
    out.write_all(tag)?;
    // Fictional fixture values, independent of the reference measurements.
    out.write_all(&[0x42; 32])?;
    out.write_all(&[if mismatch { 0x54 } else { 0x53 }; 32])?;
    out.write_all(&Sha256::digest(&e.geometry))?;
    for letter in 'a'..='f' {
        let lun = e
            .links
            .get(&format!("sd{letter}"))
            .filter(|&&n| n < 6)
            .ok_or_else(inventory::invalid)?;
        out.write_all(&[*lun as u8])?;
    }
    for role in inventory::ROLES {
        let r = &e.references[role];
        out.write_all(&r.bytes.to_le_bytes())?;
        out.write_all(&r.sha256)?;
    }
    out.write_all(&e.userdata_bytes.to_le_bytes())?;
    require(out.is_empty(), "observation length")?;
    Ok(buf)
}

pub(super) fn send(
    host: &Path,
    rows: &[Partition],
    layout: &[u8],
    recipient: &RsaPublicKey,
    port: transport::Port<'_>,
    case: &str,
) -> io::Result<()> {
    let plan = fs::read("/state.plan")?;
    require(plan.len() == 16 + 4 * 40, "fixture plan")?;
    let tag = plan[..16].try_into().unwrap();
    let expected = Evidence {
        geometry: layout.to_vec(),
        links: rows
            .iter()
            .map(|p| {
                let lun = ROLES
                    .iter()
                    .position(|role| *role == p.role)
                    .ok_or_else(inventory::invalid)?;
                Ok((p.disk.clone(), lun as u32))
            })
            .collect::<io::Result<_>>()?,
        references: inventory::ROLES
            .into_iter()
            .zip(plan[16..].as_chunks::<40>().0)
            .map(|(role, pin)| {
                (
                    role,
                    Record {
                        bytes: u64::from_le_bytes(pin[..8].try_into().unwrap()),
                        sha256: pin[8..].try_into().unwrap(),
                    },
                )
            })
            .collect(),
        userdata_bytes: 2 * MIB as u64,
    };
    let p = source::select(rows, layout)?;
    let mut link = Some(wire::Transport::<_, _, true> {
        out: CheckedWriter(port, p),
        input: port,
        credit: Some(wire::WINDOW),
    });
    let mut scans = 0;
    let mut part = 0;
    let mut writer = None;
    let result = session_source::observe(
        &expected,
        || {
            require(controller()? == host, "controller changed")?;
            let mut live = session_source::scan(Path::new("/sys"), host)?;
            require(live.rows == rows, "inventory changed")?;
            quiet::holders(&live.rows)?;
            scans += 1;
            if scans == 3 && case == "observe-drift" {
                live.links.insert(p.disk.clone(), 5);
            }
            Ok(live)
        },
        |e, data| {
            // No payload pre-read. Check each generated chunk before forwarding.
            if part < 2 {
                require(
                    data.len() == MIB && data.iter().all(|&v| v == 1 + 16 * part),
                    "unexpected generated payload",
                )?;
            }
            if part == 0 {
                let mut send =
                    wire::records(link.take().ok_or_else(inventory::invalid)?, recipient)?;
                send(&e.geometry)?;
                send(b"userdata")?;
                writer = Some(send);
            }
            let send = writer.as_mut().ok_or_else(inventory::invalid)?;
            match part {
                0 | 1 => (),
                2 => require(data.len() == 32, "digest")?,
                3 if data == b"complete" => send(&encode(e, &tag, case == "observe-mismatch")?)?,
                _ => return Err(inventory::invalid()),
            }
            send(data)?;
            if part == 3 {
                CheckedWriter(port, p).flush()?;
            }
            part += 1;
            Ok(())
        },
    );
    if case == "observe-drift"
        && scans == 3
        && part == 3
        && matches!(&result, Err(e) if e.to_string()=="changed reference inventory")
    {
        return Err(io::Error::other("final link drift"));
    }
    result?;
    require(part == 4, "incomplete observation")
}
