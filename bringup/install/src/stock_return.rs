// SPDX-License-Identifier: MIT
//! Generated regular files only. No installer dispatch or paired-return mode.
use crate::inventory::{ROLES, check_file, geometry, invalid};
use crate::plan::{BLOCK, Hash, Plan, hash};
use crate::whole_return::{Target, digest, read_only, used};
use crate::{protocol, require};
use std::fs::File;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

const PURPOSE: &[u8; 8] = b"FRICOS01";
const CHUNK: u64 = BLOCK as u64;
const CONTACT: Duration = Duration::from_secs(30);

// Local approval, never decoded from the socket. Evidence includes the
// exact stock request (and thus the guarded stage binding) and MSR1 report.
pub struct Approval {
    pub table: Hash,
    pub evidence: Hash,
    pub original: Hash,
    pub links: [u8; 6],
    pub total: u64,
    pub end: u64,
}

pub trait StockTarget: Target {
    // Fixture custody spans reopens. Check the same incarnation and unmodified
    // baseline after the contact exchange, up to the first displacement.
    fn unchanged(&self, file: &File) -> io::Result<()>;
    fn write_at(&self, file: &File, at: u64, bytes: &[u8]) -> io::Result<()>;
    fn sync(&self, file: &File) -> io::Result<()>;
}

struct Body<'a, T> {
    target: &'a T,
    disk: &'a File,
    contact: Instant,
    end: u64,
    at: u64,
}

impl<T: StockTarget> Write for Body<'_, T> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.at == 0 {
            self.target.unchanged(self.disk)?;
            require(self.contact.elapsed() < CONTACT, "stale first chunk")?;
        }
        let next = self.at + data.len() as u64;
        require(
            next <= self.end && next.is_multiple_of(4096),
            "stock extent",
        )?;
        self.target.write_at(self.disk, self.at, data)?;
        self.at = next;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.target.sync(self.disk)
    }
}

fn number(raw: &[u8]) -> u64 {
    u64::from_le_bytes(raw.try_into().unwrap())
}

impl Approval {
    pub fn session(
        &self,
        target: &impl StockTarget,
        wire: &mut (impl Read + Write),
        key: &Hash,
        table: &[u8],
        evidence: &[u8; 562],
    ) -> io::Result<()> {
        require(
            hash(table) == self.table && hash(evidence) == self.evidence,
            "stock pins",
        )?;
        let (request, report) = evidence.split_at(224);
        let prefix = number(&request[176..184]);
        let (rows, links) = target.scan()?;
        let layout = hash(&geometry(&rows)?);
        let mut sorted = links;
        sorted.sort();
        require(
            table.len() >= 65
                && &table[..8] == PURPOSE
                && table[8] == 0
                && number(&table[9..17]) == self.end
                && table[17..49] == layout
                && table[49..65] == [0; 16]
                && (self.end != 0 || table.len() == 65),
            "stock purpose or endpoint",
        )?;
        require(
            prefix > CHUNK
                && prefix < self.total
                && prefix.is_multiple_of(CHUNK)
                && [0, CHUNK, prefix - 4096, prefix].contains(&self.end)
                && number(&request[184..192]) == CHUNK
                && &report[..4] == b"MSR1"
                && report[4..36] == hash(request)
                && report[36..68] == layout
                && report[68..74] == links
                && links == self.links
                && sorted == [0, 1, 2, 3, 4, 5]
                && number(&report[74..82]) == self.total
                && (report[82..114] == self.original) == (self.end == 0),
            "stock observation context",
        )?;
        let unique = |role: &str| {
            let mut found = rows.iter().filter(|r| r.role == role);
            let row = found.next().ok_or_else(invalid)?;
            require(found.next().is_none(), "duplicate role")?;
            Ok::<_, io::Error>(row)
        };
        let data = unique("userdata")?;
        require(
            data.sectors.checked_mul(512) == Some(self.total),
            "userdata size",
        )?;
        let refs = ROLES
            .iter()
            .map(|role| {
                let row = unique(role)?;
                Ok((row, read_only(target.read_only(row)?)?))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let stable = || {
            let (now, placement) = target.scan()?;
            require(now == rows && placement == links, "stock placement")?;
            for (i, (row, file)) in refs.iter().enumerate() {
                check_file(row, file)?;
                let record = &request[16 + i * 40..56 + i * 40];
                let size = number(&record[..8]);
                require(
                    row.sectors.checked_mul(512) == Some(size)
                        && digest(file, size, None)? == record[8..],
                    "stock reference",
                )?;
            }
            Ok::<_, io::Error>(())
        };
        let baseline = |disk: &File| {
            check_file(data, disk)?;
            used(disk, self.total, prefix, CHUNK, &report[82..])?;
            stable()?;
            target.unchanged(disk)
        };
        let mut op = PURPOSE.to_vec();
        for pin in [self.table, self.evidence, self.original] {
            op.extend(pin);
        }
        op.extend(links);
        op.extend(self.total.to_le_bytes());
        op.extend(self.end.to_le_bytes());
        let (nonce, _) = protocol::authenticate(wire, key, &op)?;
        op.extend(nonce);
        let contact = |stream: &mut _, phase: &[u8]| {
            let start = Instant::now();
            let (_, receipt) =
                protocol::authenticate(stream, key, &[op.as_slice(), phase].concat())?;
            require(start.elapsed() < CONTACT, "stale stock contact")?;
            Ok::<_, io::Error>((start, receipt))
        };
        let initial = read_only(target.read_only(data)?)?;
        stable()?;
        baseline(&initial)?;
        if self.end != 0 {
            // Only translate the locally checked table for the chunk decoder.
            let mut raw = table.to_vec();
            raw[..8].copy_from_slice(b"FRICOI01");
            let plan = Plan::parse(&raw)?;
            require(plan.select(&rows)?.0 == data, "stock selection")?;
            contact(wire, b"claim")?;
            target.unchanged(&initial)?;
            drop(initial);
            let disk = target.userdata(data)?;
            baseline(&disk)?;
            let (start, _) = contact(wire, b"body")?;
            let mut body = Body {
                target,
                disk: &disk,
                contact: start,
                end: self.end,
                at: 0,
            };
            let result =
                plan.deliver_checked(&mut body, |_, buf| wire.read_exact(buf), |_| unreachable!());
            body.flush()?;
            target.invalidate(&disk)?;
            result?;
            require(body.at == self.end, "short stock body")?;
            drop(disk);
        } else {
            drop(initial);
        }
        let readback = read_only(target.read_only(data)?)?;
        check_file(data, &readback)?;
        require(
            digest(&readback, self.total, None)? == self.original,
            "stock readback",
        )?;
        check_file(data, &readback)?;
        stable()?;
        let (_, receipt) = contact(wire, b"verify")?;
        protocol::finish(wire, &receipt)
    }
}
