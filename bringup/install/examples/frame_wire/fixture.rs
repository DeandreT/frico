// SPDX-License-Identifier: MIT
use crate::plan::{BLOCK, Hash, hash};
use crate::reader::{Expected, Frame, MAX};
use crate::{protocol, require};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SMALL: u64 = 3 * BLOCK as u64 + 4096;

pub(super) fn hex(s: &str) -> Hash {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

// Whole-file SHA-256 and fs-verity v1 measurements for the two generated
// sources, fixed independently of any host request or transmitted bytes.
fn expected(size: u64) -> Expected {
    let (sha, verity) = match size {
        SMALL => (
            "f04785a8201cd1f3c2b1f168ea24c85116813bdf6797d2cb76eb81fe1e77b022",
            "7485f9e42316f3bfd0be54c47f8769a91b52df327363dd7d4f04ffae432eeb6b",
        ),
        MAX => (
            "ae9f34b239b66e8626d69966cb4af96d5eab4ea9b8ab4550d6720d12c4e39e70",
            "ff088a7826dfad93a06dabaa44a615c0f21b0d7770355b6689f8ab65b688ef5d",
        ),
        _ => unreachable!(),
    };
    Expected {
        size,
        sha256: hex(sha),
        measurement: hex(verity),
    }
}

pub(super) fn binding() -> Vec<u8> {
    let mut data = Vec::new();
    for label in [
        "signed source",
        "old root",
        "installed receipt",
        "full boot",
        "recovery",
        "dtbo",
        "vbmeta",
    ] {
        data.extend(hash(label.as_bytes()));
    }
    data.extend(113_885_650_944_u64.to_le_bytes());
    data.extend([0, 1, 2, 3, 4, 5, 0]);
    let old: String = hash(b"old verity")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    data.extend(format!("FRICO_STATE_V2\n000102030405060708090a0b0c0d0e0f\n{old}\n113816633344 113816629248 4096\n4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019\n").bytes());
    data
}

fn operation(size: u64) -> Vec<u8> {
    let mut raw = b"FRICOF01F".to_vec();
    raw.extend(size.to_le_bytes());
    raw.extend(hash(b"fixture geometry"));
    raw.extend(0u8..16);
    let count = size.div_ceil(BLOCK as u64);
    for i in 0..count {
        let pin = match i {
            0 => hash(&vec![b'A'; BLOCK]),
            2 => hash(&vec![b'B'; BLOCK]),
            1025 => hash(&vec![b'C'; BLOCK]),
            _ if i + 1 == count => hash(&vec![b'D'; (size - i * BLOCK as u64) as usize]),
            _ => [0; 32],
        };
        raw.extend(pin);
    }
    let file = expected(size);
    raw.extend(file.sha256);
    raw.extend(file.measurement);
    raw.extend(binding());
    raw
}

fn parse(raw: &[u8], size: u64) -> io::Result<Frame<'_>> {
    Frame::parse(raw, expected(size), hash(b"fixture geometry"), &binding())
}

pub(super) fn copy_file(
    mut source: impl Read,
    file: &mut std::fs::File,
    size: u64,
) -> io::Result<()> {
    let mut buf = vec![0; 128 << 10];
    let mut left = size;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        source.read_exact(&mut buf[..n])?;
        if buf[..n].iter().all(|&b| b == 0) {
            file.seek(SeekFrom::Current(n as i64))?;
        } else {
            file.write_all(&buf[..n])?;
        }
        left -= n as u64;
    }
    require(source.read(&mut [0])? == 0, "logical EOF")?;
    // Seeking past a final zero span alone does not extend a file.
    file.set_len(size)
}

fn sink(frame: &Frame<'_>, wire: &mut dyn Read, damage: bool) -> io::Result<()> {
    let mut file = tempfile::tempfile()?;
    copy_file(frame.reader(wire), &mut file, frame.expected.size)?;
    if damage {
        file.rewind()?;
        file.write_all(b"!")?;
    }
    file.rewind()?;
    let mut digest = Sha256::new();
    let bytes = io::copy(&mut file, &mut digest)?;
    require(
        bytes == frame.expected.size && digest.finalize()[..] == frame.expected.sha256,
        "generated sink readback",
    )
}

pub fn run() -> io::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let size = match mode.as_str() {
        "plan-prefix" => return offline::check(SMALL, false),
        "plan-suffix" => return offline::check(SMALL, true),
        "plan-large" => return offline::check(MAX, true),
        "small" | "damage" | "idle" => SMALL,
        "large" => MAX,
        _ => return Err(io::Error::other("expected generated fixture")),
    };
    let mut peer = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    require(
        peer.local_addr()?.is_unnamed() && peer.peer_addr()?.is_unnamed(),
        "local socket pair",
    )?;
    peer.set_read_timeout(Some(if mode == "idle" {
        Duration::from_millis(250)
    } else {
        Duration::from_secs(25)
    }))?;
    peer.set_write_timeout(Some(Duration::from_secs(25)))?;
    let raw = operation(size);
    let frame = parse(&raw, size)?;
    protocol::session(&mut peer, &hash(b"Frame wire fixture only"), &raw, |wire| {
        sink(&frame, wire, mode == "damage")
    })?;
    println!("generated readback and ACK");
    Ok(())
}

#[path = "offline.rs"]
mod offline;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
