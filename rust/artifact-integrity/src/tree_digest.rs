// SPDX-License-Identifier: MIT
//! Canonical clean-base and Gamescope identities over caller-observed metadata.
//!
//! `FCT1`, domain (u8), record count and body length (big-endian u64) introduce
//! length-prefixed data frames (u32, at most 64 KiB). A zero frame and EOF end
//! the transaction. Each logical record can span frames: u32 record length,
//! u8 kind, u16 mode, u32-length UTF-8 path, then file (u64 size, 32 digest
//! bytes), directory (nothing), or link (u32-length UTF-8 target).

use std::fmt::{self, Write as _};
use std::io::{self, Read};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::bridge::REQUEST_LIMIT;
use crate::digest::Sha256Digest;

const MAGIC: &[u8; 4] = b"FCT1";
// No path or link from a producer needs more bytes than its source archive.
// This is the largest existing uncompressed archive limit of these callers.
const MAX_TEXT_BYTES: u32 = 256 * 1024 * 1024;
const MIN_FRAMED_RECORD_BYTES: u64 = 4 + 1 + 2 + 4 + 1;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

struct Frames<'a, R> {
    input: &'a mut R,
    remaining: u64,
    frame_remaining: usize,
}

impl<R: Read> Read for Frames<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        if self.frame_remaining == 0 {
            let expected = self.remaining.min(REQUEST_LIMIT as u64);
            let size = u32::from_be_bytes(read_array(self.input)?);
            if u64::from(size) != expected {
                return Err(invalid());
            }
            self.frame_remaining = size as usize;
        }
        let permitted = self.frame_remaining.min(buf.len());
        let n = self.input.read(&mut buf[..permitted])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.frame_remaining -= n;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn text<R: Read>(record: &mut io::Take<R>) -> io::Result<String> {
    let length = u32::from_be_bytes(read_array(record)?);
    if !(1..=MAX_TEXT_BYTES).contains(&length) || u64::from(length) > record.limit() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    record
        .by_ref()
        .take(u64::from(length))
        .read_to_end(&mut bytes)?;
    if bytes.len() != length as usize || bytes.contains(&0) {
        return Err(invalid());
    }
    String::from_utf8(bytes).map_err(|_| invalid())
}

#[derive(Clone, Copy)]
enum Dialect {
    Base(&'static str),
    Gamescope,
    Composed,
}

impl Dialect {
    fn from_byte(byte: u8) -> io::Result<Self> {
        match byte {
            0 => Ok(Self::Base("minimal")),
            1 => Ok(Self::Base("xr-extended")),
            2 => Ok(Self::Base("pico4-runtime")),
            3 => Ok(Self::Gamescope),
            4 => Ok(Self::Composed),
            _ => Err(invalid()),
        }
    }

    fn header(self, hash: &mut HashWriter) -> fmt::Result {
        match self {
            Self::Base(profile) => writeln!(hash, "frico-system-base-v1\nprofile={profile}"),
            Self::Gamescope => writeln!(hash, "frico-gamescope-overlay-v1\ngamescope-xwayland"),
            Self::Composed => {
                writeln!(
                    hash,
                    "frico-composed-base-v1\npico4-runtime+gamescope-xwayland"
                )
            }
        }
    }
}

struct HashWriter(Sha256);

impl fmt::Write for HashWriter {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0.update(value.as_bytes());
        Ok(())
    }
}

pub(crate) enum DigestNode<'a> {
    Directory,
    File { size: u64, sha256: Sha256Digest },
    Symlink(&'a str),
}

fn write_record(
    hash: &mut HashWriter,
    dialect: Dialect,
    path: &str,
    mode: u16,
    node: DigestNode<'_>,
) -> fmt::Result {
    match (dialect, node) {
        (Dialect::Base(_), DigestNode::Directory) => {
            writeln!(hash, "{path}\tdir\t{mode:04o}\t0\t\t")
        }
        (_, DigestNode::Directory) => writeln!(hash, "D {mode:04o} {path}"),
        (Dialect::Base(_), DigestNode::File { size, sha256 }) => {
            writeln!(
                hash,
                "{path}\tfile\t{mode:04o}\t{size}\t{}\t",
                sha256.to_hex()
            )
        }
        (_, DigestNode::File { size, sha256 }) => {
            writeln!(hash, "F {mode:04o} {size} {} {path}", sha256.to_hex())
        }
        (Dialect::Base(_), DigestNode::Symlink(target)) => {
            writeln!(hash, "{path}\tsymlink\t{mode:04o}\t0\t\t{target}")
        }
        (_, DigestNode::Symlink(target)) => writeln!(hash, "L 0777 {path} -> {target}"),
    }
}

/// Render path-sorted, verified clean-base records without another bridge transaction.
pub(crate) fn digest_clean_base<'a>(
    profile: &str,
    entries: impl IntoIterator<Item = (&'a str, u16, DigestNode<'a>)>,
) -> Option<Sha256Digest> {
    let dialect = match profile {
        "minimal" => Dialect::Base("minimal"),
        "xr-extended" => Dialect::Base("xr-extended"),
        "pico4-runtime" => Dialect::Base("pico4-runtime"),
        _ => return None,
    };
    digest_records(dialect, entries)
}

pub(crate) fn digest_gamescope<'a>(
    composed: bool,
    entries: impl IntoIterator<Item = (&'a str, u16, DigestNode<'a>)>,
) -> Option<Sha256Digest> {
    let dialect = if composed {
        Dialect::Composed
    } else {
        Dialect::Gamescope
    };
    digest_records(dialect, entries)
}

fn digest_records<'a>(
    dialect: Dialect,
    entries: impl IntoIterator<Item = (&'a str, u16, DigestNode<'a>)>,
) -> Option<Sha256Digest> {
    let mut hash = HashWriter(Sha256::new());
    dialect.header(&mut hash).ok()?;
    for (path, mode, node) in entries {
        write_record(&mut hash, dialect, path, mode, node).ok()?;
    }
    Some(Sha256Digest::from_bytes(hash.0.finalize().into()))
}

fn hash_record<R: Read>(
    record: &mut io::Take<R>,
    dialect: Dialect,
    previous: &mut String,
    hash: &mut HashWriter,
) -> io::Result<()> {
    let [kind] = read_array(record)?;
    let mode = u16::from_be_bytes(read_array(record)?);
    let path = text(record)?;
    // All three callers have unique paths. For those records the base sort
    // key (path, kind) is equivalent to the Gamescope path key.
    if mode > 0o7777 || path <= *previous {
        return Err(invalid());
    }
    let link;
    let node = match kind {
        0 => DigestNode::Directory,
        1 => DigestNode::File {
            size: u64::from_be_bytes(read_array(record)?),
            sha256: Sha256Digest::from_bytes(read_array(record)?),
        },
        2 => {
            link = text(record)?;
            DigestNode::Symlink(&link)
        }
        _ => return Err(invalid()),
    };
    write_record(hash, dialect, &path, mode, node).map_err(|_| invalid())?;
    *previous = path;
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct TreeDigest {
    sha256: Sha256Digest,
    entries: u64,
}

pub(crate) fn read_digest(mut input: impl Read) -> io::Result<TreeDigest> {
    if &read_array::<4>(&mut input)? != MAGIC {
        return Err(invalid());
    }
    let [domain] = read_array(&mut input)?;
    let dialect = Dialect::from_byte(domain)?;
    let entries = u64::from_be_bytes(read_array(&mut input)?);
    let body_length = u64::from_be_bytes(read_array(&mut input)?);
    if entries > body_length / MIN_FRAMED_RECORD_BYTES {
        return Err(invalid());
    }

    let mut hash = HashWriter(Sha256::new());
    dialect.header(&mut hash).map_err(|_| invalid())?;
    let mut frames = Frames {
        input: &mut input,
        remaining: body_length,
        frame_remaining: 0,
    };
    let mut previous = String::new();
    for _ in 0..entries {
        let length = u64::from(u32::from_be_bytes(read_array(&mut frames)?));
        if length > frames.remaining {
            return Err(invalid());
        }
        let mut record = frames.by_ref().take(length);
        hash_record(&mut record, dialect, &mut previous, &mut hash)?;
        if record.limit() != 0 {
            return Err(invalid());
        }
    }
    if frames.remaining != 0 || read_array::<4>(&mut input)? != [0; 4] || input.read(&mut [0])? != 0
    {
        return Err(invalid());
    }
    Ok(TreeDigest {
        sha256: Sha256Digest::from_bytes(hash.0.finalize().into()),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(path: &str) -> Vec<u8> {
        let length = u32::try_from(path.len()).unwrap();
        let mut record = Vec::new();
        record.extend_from_slice(&(7 + length).to_be_bytes());
        record.push(0);
        record.extend_from_slice(&0o755_u16.to_be_bytes());
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(path.as_bytes());
        record
    }

    fn stream(records: &[Vec<u8>], count: u64) -> Vec<u8> {
        let body = records.concat();
        let mut request = MAGIC.to_vec();
        request.push(3);
        request.extend_from_slice(&count.to_be_bytes());
        request.extend_from_slice(&(body.len() as u64).to_be_bytes());
        for frame in body.chunks(REQUEST_LIMIT) {
            request.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            request.extend_from_slice(frame);
        }
        request.extend_from_slice(&[0; 4]);
        request
    }

    #[test]
    fn requires_exact_records_frames_and_end_of_input() {
        let records = [directory("a"), directory("b")];
        let complete = stream(&records, 2);
        assert_eq!(read_digest(complete.as_slice()).unwrap().entries, 2);
        for cut in 0..complete.len() {
            assert!(read_digest(&complete[..cut]).is_err(), "accepted cut {cut}");
        }
        for bad in [
            stream(&records, 1),
            stream(&records, 3),
            stream(&[directory("b"), directory("a")], 2),
            stream(&[directory("a"), directory("a")], 2),
            [complete.clone(), vec![0]].concat(),
        ] {
            assert!(read_digest(bad.as_slice()).is_err());
        }
        let mut bad_frame = complete.clone();
        let over = (REQUEST_LIMIT as u32 + 1).to_be_bytes();
        bad_frame[21..25].copy_from_slice(&over);
        assert!(read_digest(bad_frame.as_slice()).is_err());
        let mut bad_record = complete;
        bad_record[25..29].copy_from_slice(&6_u32.to_be_bytes());
        assert!(read_digest(bad_record.as_slice()).is_err());
    }
}
