// SPDX-License-Identifier: MIT
//! First return only. Compiled by the regular-file integration test, not PID 1.
use crate::inventory::{Partition, ROLES, check_file, geometry, invalid};
use crate::plan::{BLOCK, Hash, Plan, hash, state_spec};
use crate::{protocol, require};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

const PAGE: usize = 4096;
const ARMED: [u8; PAGE] = [b'X'; PAGE];
const CHUNK: u64 = BLOCK as u64;
const CONTACT: Duration = Duration::from_secs(30);

pub(crate) fn read_only(file: File) -> io::Result<File> {
    // SAFETY: F_GETFL takes only the live file descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    require(
        flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY,
        "writable reference",
    )?;
    Ok(file)
}

// Supplied by the trusted local operation, never learned from the stream.
pub struct Pins {
    pub wire: Hash,
    pub context: Hash,
    pub measurement: Hash,
    pub original: Hash,
    pub links: [u8; 6],
    pub total: u64,
}

impl Pins {
    fn operation(&self) -> Vec<u8> {
        let mut raw = b"FRICOU01".to_vec();
        for digest in [self.wire, self.context, self.measurement, self.original] {
            raw.extend(digest);
        }
        raw.extend(self.links);
        raw.extend(self.total.to_le_bytes());
        raw
    }
}

pub struct Return<'a> {
    pub pins: &'a Pins,
    pub wire: &'a [u8],
    pub context: &'a [u8],
    pub measurement: &'a [u8; 562],
}

// The caller owns exclusive quiescence across reopens. No production adapter.
pub trait Target {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])>;
    fn read_only(&self, row: &Partition) -> io::Result<File>;
    fn userdata(&self, row: &Partition) -> io::Result<File>;
    fn invalidate(&self, file: &File) -> io::Result<()>;
}

fn number(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

pub(crate) fn digest(file: &File, size: u64, page: Option<(u64, &[u8])>) -> io::Result<Hash> {
    let mut buf = vec![0; BLOCK];
    let mut h = Sha256::new();
    for at in (0..size).step_by(BLOCK) {
        let data = &mut buf[..(size - at).min(CHUNK) as usize];
        file.read_exact_at(data, at)?;
        if let Some((prefix, replacement)) = page
            && at + CHUNK == prefix
        {
            let reserved = &mut data[BLOCK - PAGE..];
            require(reserved == ARMED, "lost exclusion")?;
            reserved.copy_from_slice(replacement);
        }
        h.update(data);
    }
    Ok(h.finalize().into())
}

// Reproduce all eight MSR1 digests from the current unmounted target. The
// label "guarded layout and original tail" alone says nothing about use.
pub(crate) fn used(
    file: &File,
    total: u64,
    prefix: u64,
    cut: u64,
    expected: &[u8],
) -> io::Result<()> {
    let end = prefix - PAGE as u64;
    let mut hashes = [(); 8].map(|_| Sha256::new());
    let mut buf = vec![0; BLOCK];
    for at in (0..total).step_by(BLOCK) {
        let data = &mut buf[..(total - at).min(CHUNK) as usize];
        file.read_exact_at(data, at)?;
        hashes[0].update(&*data);
        if at == 0 {
            let sb = &data[1024..2048];
            for field in [
                &sb[56..58],
                &sb[104..120],
                &sb[24..28],
                &sb[4..8],
                &sb[336..340],
            ] {
                hashes[1].update(field);
            }
            hashes[2].update(sb);
        }
        if at < prefix {
            hashes[3].update(&*data);
            if at < cut {
                hashes[4].update(&*data);
            } else {
                hashes[5].update(&data[..(end - at).min(CHUNK) as usize]);
            }
            if at + CHUNK == prefix {
                hashes[6].update(&data[BLOCK - PAGE..]);
            }
        } else {
            hashes[7].update(&*data);
        }
    }
    for (h, pin) in hashes.into_iter().zip(expected.as_chunks::<32>().0) {
        require(&h.finalize()[..] == pin, "used measurement changed")?;
    }
    Ok(())
}

#[test]
fn each_measurement_field_is_required() -> io::Result<()> {
    let file = tempfile::tempfile()?;
    let prefix = 2 * CHUNK;
    let total = prefix + PAGE as u64;
    file.set_len(total)?;
    file.write_all_at(&state_spec::GUARD, prefix - PAGE as u64)?;
    let mut expected = [
        digest(&file, total, None)?,
        hash(&[0; 30]),
        hash(&[0; 1024]),
        digest(&file, prefix, None)?,
        digest(&file, CHUNK, None)?,
        digest(&file, CHUNK - PAGE as u64, None)?,
        hash(&state_spec::GUARD),
        hash(&[0; PAGE]),
    ];
    used(&file, total, prefix, CHUNK, expected.as_flattened())?;
    for index in 0..8 {
        expected[index][0] ^= 1;
        assert!(used(&file, total, prefix, CHUNK, expected.as_flattened()).is_err());
        expected[index][0] ^= 1;
    }
    Ok(())
}

// One verified plan chunk per write. The withheld page can contain zeros.
struct Body<'a> {
    authorized: Instant,
    disk: &'a File,
    prefix: u64,
    at: u64,
    page: Option<[u8; PAGE]>,
}

impl Write for Body<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.at == 0 {
            require(self.authorized.elapsed() < CONTACT, "stale first chunk")?;
        }
        let next = self.at + data.len() as u64;
        let bytes = if self.at < self.prefix && next > self.prefix - PAGE as u64 {
            require(next == self.prefix && data.len() == BLOCK, "split guard")?;
            self.page = Some(data[BLOCK - PAGE..].try_into().unwrap());
            &data[..BLOCK - PAGE]
        } else {
            data
        };
        self.disk.write_all_at(bytes, self.at)?;
        self.at = next;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.sync_all()
    }
}

impl Return<'_> {
    pub fn session(
        &self,
        target: &impl Target,
        wire: &mut (impl Read + Write),
        key: &Hash,
    ) -> io::Result<()> {
        let pins = self.pins;
        require(
            hash(self.wire) == pins.wire
                && hash(self.context) == pins.context
                && hash(self.measurement) == pins.measurement,
            "operation mismatch",
        )?;
        require(self.wire.starts_with(b"FRICOU01\0"), "return purpose")?;
        // Only the table layout is shared. Never authenticate this internal copy.
        let mut table = self.wire.to_vec();
        table[..8].copy_from_slice(b"FRICOI01");
        let plan = Plan::parse(&table)?;
        let stock = Plan::parse(self.context)?;
        let (request, report) = self.measurement.split_at(224);
        let prefix = number(&request[176..184]);
        let cut = number(&request[184..192]);
        let total = pins.total;
        let (rows, links) = target.scan()?;
        let (data, _) = plan.select(&rows)?;
        stock.select(&rows)?;
        let mut order = links;
        order.sort();
        require(
            !plan.boot
                && plan.bytes == total
                && data.sectors.checked_mul(512) == Some(total)
                && self.context.starts_with(b"FRICOR02")
                && stock.boot
                && self.wire[49..65] == self.context[49..65]
                && cut > 0
                && cut < prefix
                && prefix < total
                && cut.is_multiple_of(CHUNK)
                && prefix.is_multiple_of(CHUNK)
                && &report[..4] == b"MSR1"
                && report[4..36] == hash(request)
                && report[36..68] == hash(&geometry(&rows)?)
                && report[68..74] == links
                && pins.links == links
                && order == [0, 1, 2, 3, 4, 5]
                && number(&report[74..82]) == total
                && report[82..114] != pins.original,
            "wrong return context",
        )?;
        let start = 65 + stock.bytes.div_ceil(CHUNK) as usize * 32;
        let context = &self.context[start..start + 128];
        require(
            state_spec::parse(&self.context[start + 128..])?.prefix == Some(prefix),
            "measurement prefix differs from pair",
        )?;
        let refs = ROLES
            .iter()
            .map(|role| {
                let row = rows.iter().find(|r| r.role == *role).ok_or_else(invalid)?;
                Ok((row, read_only(target.read_only(row)?)?))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let stable = || -> io::Result<()> {
            let (now, placement) = target.scan()?;
            require(now == rows && placement == links, "target changed")?;
            for (i, (row, file)) in refs.iter().enumerate() {
                check_file(row, file)?;
                let record = &request[16 + 40 * i..56 + 40 * i];
                let size = number(&record[..8]);
                require(
                    row.sectors.checked_mul(512) == Some(size)
                        && record[8..] == context[i * 32..i * 32 + 32]
                        && digest(file, size, None)? == record[8..],
                    "boot or companion drift",
                )?;
            }
            Ok(())
        };
        let open = |write| {
            let file = if write {
                target.userdata(data)?
            } else {
                read_only(target.read_only(data)?)?
            };
            check_file(data, &file)?;
            Ok::<_, io::Error>(file)
        };
        let synced = |disk: File| {
            disk.sync_all()?;
            target.invalidate(&disk)?;
            drop(disk);
            open(false)
        };
        let initial = open(false)?;
        stock.check_state(&initial)?;
        let mut operation = pins.operation();
        let (nonce, _) = protocol::authenticate(wire, key, &operation)?;
        operation.extend(nonce);
        let contact = |stream: &mut _, phase: &[u8]| {
            let start = Instant::now();
            let (_, receipt) =
                protocol::authenticate(stream, key, &[operation.as_slice(), phase].concat())?;
            require(start.elapsed() < CONTACT, "stale return contact")?;
            Ok::<_, io::Error>((start, receipt))
        };
        stable()?;
        used(&initial, total, prefix, cut, &report[82..])?;
        stable()?;
        let stream = wire;
        contact(stream, b"claim")?;
        check_file(data, &initial)?;
        drop(initial);
        let disk = open(true)?;
        stock.check_state(&disk)?;
        used(&disk, total, prefix, cut, &report[82..])?;
        stable()?;
        let end = prefix - PAGE as u64;
        contact(stream, b"exclude")?;
        disk.write_all_at(&ARMED, end)?;
        let armed = synced(disk)?;
        let mut page = [0; PAGE];
        armed.read_exact_at(&mut page, end)?;
        require(
            page == ARMED
                && digest(&armed, total, Some((prefix, &state_spec::GUARD)))? == report[82..114],
            "exclusion or surviving data readback",
        )?;
        stable()?;
        drop(armed);
        let disk = open(true)?;
        disk.read_exact_at(&mut page, end)?;
        require(page == ARMED, "exclusion lost before displacement")?;
        let (authorized, _) = contact(stream, b"body")?;
        let mut body = Body {
            authorized,
            disk: &disk,
            prefix,
            at: 0,
            page: None,
        };
        let delivery = plan.deliver_checked(
            &mut body,
            |_, buf| stream.read_exact(buf),
            |_| unreachable!(),
        );
        let Body { at, page, .. } = body;
        let readback = synced(disk)?;
        delivery?;
        require(at == total, "short body")?;
        let page = page.ok_or_else(invalid)?;
        require(
            page != ARMED && digest(&readback, total, Some((prefix, &page)))? == pins.original,
            "body readback",
        )?;
        stable()?;
        drop(readback);
        let disk = open(true)?;
        let mut current = [0; PAGE];
        disk.read_exact_at(&mut current, end)?;
        require(current == ARMED, "late exclusion loss")?;
        let (_, receipt) = contact(stream, b"release")?;
        disk.write_all_at(&page, end)?;
        let final_disk = synced(disk)?;
        require(
            digest(&final_disk, total, None)? == pins.original,
            "whole readback",
        )?;
        stable()?;
        protocol::finish(stream, &receipt)
    }
}
