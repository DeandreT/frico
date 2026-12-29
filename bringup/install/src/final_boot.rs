// SPDX-License-Identifier: MIT
//! Separate final boot operation. Only the generated integration adapter links it.
use crate::inventory::{Partition, ROLES, check_file, invalid};
use crate::plan::{BLOCK, Hash, Plan, hash};
use crate::{protocol, require};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

const PURPOSE: &[u8] = b"FRICO_FINAL_BOOT_V1\n";

#[derive(Debug, PartialEq)]
pub enum State {
    Paired,
    Original,
    Unknown,
}

// The adapter owns quiescence through the last readback. The revision must
// change on any competing edit, including edits during the contact exchange.
#[derive(PartialEq)]
pub struct Claim {
    pub rows: Vec<Partition>,
    pub links: [u8; 6],
    pub revision: Vec<u8>,
}

pub trait Target {
    fn claim(&self) -> io::Result<Claim>;
    fn read_only(&self, row: &Partition) -> io::Result<File>;
    fn commit_boot(&self, claim: &Claim, boot: &Partition, bytes: &[u8]) -> io::Result<()>;
}

fn digest(target: &impl Target, row: &Partition) -> io::Result<Hash> {
    let file = target.read_only(row)?;
    // SAFETY: F_GETFL only inspects this live descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    require(
        flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY,
        "writable input",
    )?;
    check_file(row, &file)?;
    let size = row.sectors.checked_mul(512).ok_or_else(invalid)?;
    let mut buf = vec![0; BLOCK];
    let mut h = Sha256::new();
    for at in (0..size).step_by(BLOCK) {
        let part = &mut buf[..(size - at).min(BLOCK as u64) as usize];
        file.read_exact_at(part, at)?;
        h.update(part);
    }
    check_file(row, &file)?;
    Ok(h.finalize().into())
}

pub struct Operation<'a> {
    raw: &'a [u8],
    plan: Plan,
    links: [u8; 6],
    total: u64,
    data: Hash,
    original: Hash,
    context: &'a [u8],
}

impl<'a> Operation<'a> {
    // The operation digest and expected physical size come from local custody.
    pub fn parse(raw: &'a [u8], pin: Hash, total: u64) -> io::Result<Self> {
        require(hash(raw) == pin, "unapproved operation")?;
        let mut rest = raw.strip_prefix(PURPOSE).ok_or_else(invalid)?;
        let mut links = [0; 6];
        let mut length = [0; 8];
        let mut data = [0; 32];
        let mut original = [0; 32];
        rest.read_exact(&mut links)?;
        rest.read_exact(&mut length)?;
        rest.read_exact(&mut data)?;
        rest.read_exact(&mut original)?;
        rest.read_exact(&mut [0; 32])?; // Five retained pins bound by the operation ID.
        let mut order = links;
        order.sort();
        require(
            order == [0, 1, 2, 3, 4, 5]
                && u64::from_le_bytes(length) == total
                && total > 0
                && rest.starts_with(b"FRICOR02"),
            "wrong final boot context",
        )?;
        let plan = Plan::parse(rest)?;
        let start = 65 + plan.bytes.div_ceil(BLOCK as u64) as usize * 32;
        let context = &rest[start..start + 128];
        require(context[..32] != original, "ambiguous boot")?;
        Ok(Self {
            raw,
            plan,
            links,
            total,
            data,
            original,
            context,
        })
    }

    fn inspect(&self, target: &impl Target, claim: &Claim) -> io::Result<State> {
        let (boot, data) = self.plan.select(&claim.rows)?;
        require(
            claim.links == self.links && data.sectors.checked_mul(512) == Some(self.total),
            "wrong placement or extent",
        )?;
        require(digest(target, data)? == self.data, "userdata differs")?;
        for (role, expected) in ROLES[1..]
            .iter()
            .zip(self.context[32..].as_chunks::<32>().0)
        {
            let row = claim
                .rows
                .iter()
                .find(|p| p.role == *role)
                .ok_or_else(invalid)?;
            require(digest(target, row)? == *expected, "companion differs")?;
        }
        let current = digest(target, boot)?;
        require(target.claim()? == *claim, "changed during verification")?;
        Ok(if current == self.original {
            State::Original
        } else if current == self.context[..32] {
            State::Paired
        } else {
            State::Unknown
        })
    }

    pub fn classify(&self, target: &impl Target) -> io::Result<State> {
        self.inspect(target, &target.claim()?)
    }

    pub fn transfer<W>(&self, target: &impl Target, wire: &W, key: &Hash) -> io::Result<()>
    where
        for<'b> &'b W: Read + Write,
    {
        let claim = target.claim()?;
        let (boot, _) = self.plan.select(&claim.rows)?;
        let mut contact = wire;
        protocol::session(&mut &*wire, key, self.raw, |input| {
            let mut sink = Commit {
                target,
                claim: &claim,
                boot,
                original: self.original,
            };
            self.plan.deliver_checked(
                &mut sink,
                |_, chunk| input.read_exact(chunk),
                |_| {
                    require(
                        self.inspect(target, &claim)? == State::Paired,
                        "ineligible boot",
                    )?;
                    let mut nonce = [0; 32];
                    getrandom::getrandom(&mut nonce).map_err(|_| invalid())?;
                    let mac = |label: &[u8]| {
                        let mut h = Hmac::<Sha256>::new_from_slice(key).unwrap();
                        h.update(label);
                        h.update(&hash(self.raw));
                        h.update(&nonce);
                        h
                    };
                    contact.write_all(&nonce)?;
                    contact.write_all(&mac(b"ready").finalize().into_bytes())?;
                    contact.flush()?;
                    let mut answer = [0; 32];
                    contact.read_exact(&mut answer)?;
                    mac(b"commit")
                        .verify_slice(&answer)
                        .map_err(|_| invalid())?;
                    require(target.claim()? == claim, "changed during contact")
                },
            )?;
            require(self.classify(target)? == State::Original, "final readback")
        })
    }
}

// Plan::deliver_checked submits a single verified whole boot after admission.
struct Commit<'a, T> {
    target: &'a T,
    claim: &'a Claim,
    boot: &'a Partition,
    original: Hash,
}

impl<T: Target> Write for Commit<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        require(hash(bytes) == self.original, "wrong buffered boot")?;
        self.target.commit_boot(self.claim, self.boot, bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
