// SPDX-License-Identifier: MIT
//! The dedicated capture exchange. Only the guest example scales SECTORS.
use super::inventory::{ROLES, invalid};
use super::session_source::{self, Evidence, Inventory, Links, Record};
use super::{SECTORS, quiet, transport, wire};
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Write};
use std::time::Duration;

const START: &[u8; 17] = b"FRICO_CAPTURE_V1\n";
const LIMITS: transport::Limits = transport::Limits {
    greeting: Duration::from_secs(60),
    total: Duration::from_secs(16 * 3600),
    idle: Duration::from_secs(300),
    receipt: Duration::from_secs(15),
};

pub(crate) fn inspect() -> io::Result<()> {
    // A transient battery read may close between readdir and stat.
    match quiet::check() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => quiet::check(),
        result => result,
    }
}

pub(crate) struct Request {
    tag: [u8; 16],
    pub(super) expected: Evidence,
    pub(super) recipient: RsaPublicKey,
}

pub(super) fn placement(links: &Links) -> io::Result<[u8; 6]> {
    let mut result = [0; 6];
    let mut seen = 0u8;
    if links.len() != 6 {
        return Err(invalid());
    }
    // BTreeMap order matches inventory::geometry's canonical disk groups.
    for (slot, &n) in result.iter_mut().zip(links.values()) {
        if n >= 6 || seen & (1 << n) != 0 {
            return Err(invalid());
        }
        seen |= 1 << n;
        *slot = n as u8;
    }
    Ok(result)
}

type Pins = std::collections::BTreeMap<&'static str, Record>;

pub(super) fn references(plan: &[u8]) -> io::Result<([u8; 16], Pins)> {
    if plan.len() != 176 || plan[..16] == [0; 16] {
        return Err(invalid());
    }
    let mut refs = Pins::new();
    for (role, pin) in ROLES.into_iter().zip(plan[16..].as_chunks::<40>().0) {
        refs.insert(
            role,
            Record {
                bytes: u64::from_le_bytes(pin[..8].try_into().unwrap()),
                sha256: pin[8..].try_into().unwrap(),
            },
        );
    }
    Ok((plan[..16].try_into().unwrap(), refs))
}

impl Request {
    pub(crate) fn new(
        geometry: Vec<u8>,
        plan: &[u8],
        key: &[u8],
        initial: &Inventory,
    ) -> io::Result<Self> {
        let (tag, references) = references(plan)?;
        let recipient = RsaPublicKey::from_public_key_der(key).map_err(|_| invalid())?;
        if recipient.n().bits() != 3072 || geometry.len() > 65536 {
            return Err(invalid());
        }
        placement(&initial.links)?;
        let expected = Evidence {
            geometry,
            // Observed at admission. This is not a historical placement pin.
            links: initial.links.clone(),
            references,
            userdata_bytes: SECTORS * 512,
        };
        session_source::select(initial, &expected)?;
        Ok(Self {
            tag,
            expected,
            recipient,
        })
    }

    pub(crate) fn run(
        self,
        port: &File,
        initial: Inventory,
        mut scan: impl FnMut() -> io::Result<Inventory>,
        expired: fn(transport::Phase) -> !,
    ) -> Result<(), (transport::Phase, io::Error)> {
        transport::session_with_start(port, LIMITS, expired, START, |link| {
            // Reinspect after the greeting, before acquiring any block fd.
            inspect()?;
            let mut paced = wire::Transport::<_, _, true> {
                out: link,
                input: link,
                credit: Some(wire::WINDOW),
            };
            {
                let mut output = Some(&mut paced);
                let mut records = None;
                let mut remaining = self.expected.userdata_bytes;
                let mut digested = false;
                session_source::observe(
                    &self.expected,
                    || {
                        let now = scan()?;
                        if now != initial {
                            return Err(io::Error::other("changed capture inventory"));
                        }
                        quiet::holders(&now.rows)?;
                        Ok(now)
                    },
                    |e, part| {
                        // Defer even the wrapped key until initial measurement succeeds.
                        if let Some(out) = output.take() {
                            let mut send = wire::records(out, &self.recipient)?;
                            send(&e.geometry)?;
                            send(b"userdata")?;
                            records = Some(send);
                        }
                        let send = records.as_mut().ok_or_else(invalid)?;
                        if remaining != 0 {
                            remaining = remaining
                                .checked_sub(part.len() as u64)
                                .ok_or_else(invalid)?;
                        } else if !digested && part.len() == 32 {
                            digested = true;
                        } else if digested && part == b"complete" {
                            // Source has repeated both measurements and checked the
                            // same open userdata fd. All five claims are still held.
                            send(&observation(&self.tag, e)?)?;
                        } else {
                            return Err(invalid());
                        }
                        send(part)
                    },
                )?;
            }
            paced.flush()
        })
    }
}

fn observation(tag: &[u8; 16], e: &Evidence) -> io::Result<[u8; 226]> {
    let mut raw = [0; 226];
    let mut out = &mut raw[..];
    out.write_all(b"CAP1")?;
    out.write_all(tag)?;
    out.write_all(&Sha256::digest(&e.geometry))?;
    out.write_all(&placement(&e.links)?)?;
    for role in ROLES {
        let record = &e.references[role];
        out.write_all(&record.bytes.to_le_bytes())?;
        out.write_all(&record.sha256)?;
    }
    out.write_all(&e.userdata_bytes.to_le_bytes())?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn exact_plan_and_canonical_links() {
        let mut plan = [0; 176];
        assert!(references(&plan).is_err());
        plan[0] = 1;
        assert!(references(&plan[..175]).is_err());
        assert!(references(&[1; 177]).is_err());
        for (i, r) in plan[16..].as_chunks_mut::<40>().0.iter_mut().enumerate() {
            r[..8].copy_from_slice(&((i as u64 + 1) * 4096).to_le_bytes());
            r[8..].fill(i as u8);
        }
        let (tag, references) = references(&plan).unwrap();
        let mut e = Evidence {
            geometry: b"generated\n".to_vec(),
            links: ('a'..='f')
                .rev()
                .enumerate()
                .map(|(i, l)| (format!("sd{l}"), i as u32))
                .collect(),
            references,
            userdata_bytes: SECTORS * 512,
        };
        let bytes = observation(&tag, &e).unwrap();
        assert_eq!(&bytes[..4], b"CAP1");
        assert_eq!(&bytes[4..20], &plan[..16]);
        assert_eq!(&bytes[20..52], &Sha256::digest(&e.geometry)[..]);
        assert_eq!(&bytes[52..58], &[5, 4, 3, 2, 1, 0]);
        assert_eq!(&bytes[58..218], &plan[16..]);
        assert_eq!(&bytes[218..], &(SECTORS * 512).to_le_bytes());
        for lun in [0, 6, 256] {
            e.links.insert("sda".into(), lun);
            assert!(placement(&e.links).is_err());
        }
        e.links.remove("sda");
        assert!(placement(&e.links).is_err());
    }

    #[test]
    fn other_requests_never_start_capture() {
        for bytes in [
            transport::START,
            b"FRICO_TEST_OBS_1\n",
            b"?0000000000000000",
            b"FRICO_INSTALL_V1\n",
        ] {
            let (device, mut host) = UnixStream::pair().unwrap();
            host.write_all(bytes).unwrap();
            let (phase, e) = transport::session_with_start(
                &File::from(OwnedFd::from(device)),
                LIMITS,
                |_| panic!(),
                START,
                |_| panic!("unexpected admission"),
            )
            .unwrap_err();
            assert!(matches!(phase, transport::Phase::Greeting));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
    }
}
