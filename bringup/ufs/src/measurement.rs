// SPDX-License-Identifier: MIT
//! Consume the checked source locally. Never give the source a wire writer.
use super::inventory::invalid;
use super::session_source::{self, Inventory};
use super::{capture, quiet, transport, wire};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Write};
use std::time::Duration;

const START: &[u8; 17] = b"FRICO_MEASURE_V1\n";
const BLOCK: u64 = 4 << 20;
const PAGE: u64 = 4096;

struct Scan {
    total: u64,
    at: u64,
    ranges: [(u64, u64, Sha256); 6],
    layout: Option<[u8; 32]>,
    whole: Option<[u8; 32]>,
    complete: bool,
}

impl Scan {
    fn new(total: u64, prefix: u64, cut: u64) -> io::Result<Self> {
        if prefix >= total
            || !prefix.is_multiple_of(BLOCK)
            || cut == 0
            || !cut.is_multiple_of(BLOCK)
            || cut >= prefix
        {
            return Err(invalid());
        }
        let end = prefix - PAGE;
        let ranges = [
            (1024, 2048),
            (0, prefix),
            (0, cut),
            (cut, end),
            (end, prefix),
            (prefix, total),
        ]
        .map(|(a, b)| (a, b, Sha256::new()));
        Ok(Self {
            total,
            at: 0,
            ranges,
            layout: None,
            whole: None,
            complete: false,
        })
    }

    fn consume(&mut self, data: &[u8]) -> io::Result<()> {
        if self.at == self.total {
            if self.whole.is_none() {
                self.whole = Some(data.try_into().map_err(|_| invalid())?);
            } else if data == b"complete" && !self.complete {
                self.complete = true;
            } else {
                return Err(invalid());
            }
            return Ok(());
        }
        if data.len() as u64 != (self.total - self.at).min(wire::CHUNK as u64) {
            return Err(invalid());
        }
        if self.at == 0 {
            // Only the fields used by guarded admission, excluding mutable
            // mount counts, timestamps, free space and journal state.
            let sb = &data[1024..2048];
            let mut layout = Sha256::new();
            for field in [
                &sb[56..58],
                &sb[104..120],
                &sb[24..28],
                &sb[4..8],
                &sb[336..340],
            ] {
                layout.update(field);
            }
            self.layout = Some(layout.finalize().into());
        }
        let next = self.at + data.len() as u64;
        for (start, stop, hash) in &mut self.ranges {
            let lo = self.at.max(*start);
            let hi = next.min(*stop);
            if lo < hi {
                hash.update(&data[(lo - self.at) as usize..(hi - self.at) as usize]);
            }
        }
        self.at = next;
        Ok(())
    }

    fn finish(self, plan: &[u8; 32], geometry: &[u8], links: [u8; 6]) -> io::Result<[u8; 338]> {
        if !self.complete || self.at != self.total {
            return Err(invalid());
        }
        let mut report = [0; 338];
        let mut out = &mut report[..];
        out.write_all(b"MSR1")?;
        out.write_all(plan)?;
        out.write_all(&Sha256::digest(geometry))?;
        out.write_all(&links)?;
        out.write_all(&self.total.to_le_bytes())?;
        out.write_all(&self.whole.ok_or_else(invalid)?)?;
        out.write_all(&self.layout.ok_or_else(invalid)?)?;
        for (_, _, digest) in self.ranges {
            out.write_all(&digest.finalize())?;
        }
        Ok(report)
    }
}

pub(crate) struct Request {
    source: capture::Request,
    scan: Scan,
    plan: [u8; 32],
}

impl Request {
    pub(crate) fn new(
        geometry: Vec<u8>,
        plan: &[u8],
        key: &[u8],
        initial: &Inventory,
    ) -> io::Result<Self> {
        let plan: &[u8; 224] = plan.try_into().map_err(|_| invalid())?;
        let source = capture::Request::new(geometry, &plan[..176], key, initial)?;
        let prefix = u64::from_le_bytes(plan[176..184].try_into().unwrap());
        let cut = u64::from_le_bytes(plan[184..192].try_into().unwrap());
        let scan = Scan::new(source.expected.userdata_bytes, prefix, cut)?;
        Ok(Self {
            source,
            scan,
            plan: Sha256::digest(plan).into(),
        })
    }

    pub(crate) fn run(
        mut self,
        port: &File,
        initial: Inventory,
        mut scan: impl FnMut() -> io::Result<Inventory>,
        expired: fn(transport::Phase) -> !,
    ) -> Result<(), (transport::Phase, io::Error)> {
        // No progress messages during the local scan. Bound the silent
        // interval by the standalone state verifier's total timeout.
        let limits = transport::Limits {
            greeting: Duration::from_secs(60),
            total: Duration::from_secs(7200),
            idle: Duration::from_secs(7200),
            receipt: Duration::from_secs(15),
        };
        transport::session_with_start(port, limits, expired, START, |link| {
            capture::inspect()?;
            let evidence = session_source::observe(
                &self.source.expected,
                || {
                    let now = scan()?;
                    if now != initial {
                        return Err(invalid());
                    }
                    quiet::holders(&now.rows)?;
                    Ok(now)
                },
                |_, data| self.scan.consume(data),
            )?;
            let report = self.scan.finish(
                &self.plan,
                &evidence.geometry,
                capture::placement(&evidence.links)?,
            )?;
            reply(link, &self.source.recipient, &report)
        })
    }
}

fn reply(link: impl Write, key: &rsa::RsaPublicKey, report: &[u8; 338]) -> io::Result<()> {
    let mut send = wire::records(link, key)?;
    send(report)?;
    send(b"complete")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuse_short_or_unfinished_measurements() {
        let prefix = 3 * BLOCK;
        let cut = 2 * BLOCK;
        let total = prefix + 1_908_736;
        for bad in [0, 1, cut - 1, cut + 1, prefix, u64::MAX] {
            assert!(Scan::new(total, prefix, bad).is_err());
        }
        assert!(Scan::new(total, prefix - 1, cut).is_err());
        assert!(Scan::new(prefix, prefix, cut).is_err());
        let mut scan = Scan::new(total, prefix, cut).unwrap();
        let mut buf = vec![0; wire::CHUNK];
        let short = std::io::Read::take(io::repeat(0), total - 1);
        assert!(wire::image(short, total, &mut buf, &mut |chunk| scan.consume(chunk)).is_err());
        assert!(scan.consume(&buf[..860_159]).is_err());
        assert!(scan.consume(&buf).is_err());
        scan.consume(&buf[..860_160]).unwrap();
        assert!(scan.consume(b"complete").is_err());
        scan.consume(&[0; 32]).unwrap();
        assert!(scan.finish(&[0; 32], b"", [0; 6]).is_err());
    }

    #[test]
    fn standard_offsets_without_a_full_scan() {
        let total = 113_885_650_944;
        assert_eq!(total % BLOCK, 1_908_736);
        assert_eq!(total % wire::CHUNK as u64, 860_160);
        let scan = Scan::new(total, 106 << 30, 2 * BLOCK).unwrap();
        assert_eq!(scan.ranges[3].1, 113_816_629_248);
        assert_eq!(scan.total - scan.ranges[5].0, 69_017_600);
    }
}
