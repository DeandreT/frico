// SPDX-License-Identifier: MIT
//! Classic single-volume OTA ZIP framing; established zlib and CRC implementations do the decoding.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use flate2::{Decompress, FlushDecompress, Status};

use crate::{Error, MIB, Result, check, le16, le32};

pub(crate) const MODEM: &str = "firmware-update/NON-HLOS.bin";
pub(crate) const BLUETOOTH: &str = "firmware-update/BTFM.bin";
pub(crate) const TRANSFER: &str = "vendor.transfer.list";
pub(crate) const VENDOR_PATCH: &str = "vendor.patch.dat";
pub(crate) const VENDOR_BROTLI: &str = "vendor.new.dat.br";

const EOCD: &[u8; 4] = b"PK\x05\x06";
const LOCAL: &[u8; 4] = b"PK\x03\x04";
const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const DESCRIPTOR: &[u8; 4] = b"PK\x07\x08";
const MAX_INFLATED: u64 = 12 * 1024 * MIB;
const CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) struct Entry {
    pub name: String,
    pub size: u64,
    method: u16,
    flags: u16,
    crc: u32,
    compressed: u64,
    local: u64,
    data: u64,
}

struct Directory {
    count: usize,
    offset: u64,
    bytes: Vec<u8>,
}

fn directory(source: &mut File, length: u64) -> Result<Directory> {
    let span = length.min(22 + 65_535);
    let starting = length - span;
    source.seek(SeekFrom::Start(starting))?;
    let mut tail = vec![0; span as usize];
    source.read_exact(&mut tail)?;
    let offset = tail
        .windows(4)
        .rposition(|bytes| bytes == EOCD)
        .ok_or(Error("Missing ZIP end record"))?;
    let end = tail
        .get(offset..)
        .filter(|record| record.len() >= 22)
        .ok_or(Error("Incomplete ZIP end record"))?;
    let count = usize::from(le16(end, 10));
    let bytes = u64::from(le32(end, 12));
    let directory = u64::from(le32(end, 16));
    check(
        le16(end, 4) == 0
            && le16(end, 6) == 0
            && usize::from(le16(end, 8)) == count
            && (1..=512).contains(&count)
            && (46 * count as u64..=MIB).contains(&bytes)
            && directory + bytes == starting + offset as u64
            && usize::from(le16(end, 20)) + 22 == end.len(),
        "Unsupported ZIP envelope or central directory",
    )?;
    source.seek(SeekFrom::Start(directory))?;
    let mut body = vec![0; bytes as usize];
    source.read_exact(&mut body)?;
    Ok(Directory {
        count,
        offset: directory,
        bytes: body,
    })
}

fn normalized_path(name: &str) -> Result<&str> {
    let path = name.strip_suffix('/').unwrap_or(name);
    check(
        path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part.len() <= 128
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
        }),
        "Unsafe ZIP entry name",
    )?;
    Ok(path)
}

fn check_reserved(path: &str, name: &str) -> Result<()> {
    let leaf = path
        .rsplit('/')
        .next()
        .ok_or(Error("Unsafe ZIP entry name"))?;
    let leaf = leaf.to_ascii_lowercase();
    check(
        !matches!(
            leaf.as_str(),
            "payload.bin" | "super.img" | "vendor.img" | "vendor.new.dat"
        ),
        "Conflicting OTA container",
    )?;
    for fixed in [MODEM, BLUETOOTH, TRANSFER, VENDOR_PATCH, VENDOR_BROTLI] {
        if fixed
            .rsplit('/')
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case(&leaf))
        {
            check(name == fixed, "Conflicting OTA container")?;
        }
    }
    Ok(())
}

fn central_entries(directory: &Directory) -> Result<Vec<Entry>> {
    let mut remaining = directory.bytes.as_slice();
    let mut entries = Vec::with_capacity(directory.count);
    let mut paths = BTreeMap::new();
    let mut total: u64 = 0;
    for _ in 0..directory.count {
        check(
            remaining.len() >= 46 && remaining.starts_with(CENTRAL),
            "Malformed ZIP central entry",
        )?;
        let name_len = usize::from(le16(remaining, 28));
        let entry_len =
            46 + name_len + usize::from(le16(remaining, 30)) + usize::from(le16(remaining, 32));
        check(entry_len <= remaining.len(), "Truncated ZIP central entry")?;
        let name = std::str::from_utf8(&remaining[46..46 + name_len])
            .map_err(|_| Error("Unsafe ZIP entry name"))?;
        let path = normalized_path(name)?;
        check_reserved(path, name)?;
        let is_directory = name.ends_with('/');
        check(
            paths
                .insert(path.to_ascii_lowercase(), is_directory)
                .is_none(),
            "Conflicting ZIP entry",
        )?;

        let flags = le16(remaining, 8);
        let method = le16(remaining, 10);
        let mode = (le32(remaining, 38) >> 16) & 0o170000;
        let compressed = u64::from(le32(remaining, 20));
        let size = u64::from(le32(remaining, 24));
        let local = u64::from(le32(remaining, 42));
        let expected_mode = if is_directory { 0o040000 } else { 0o100000 };
        check(
            le16(remaining, 34) == 0
                && flags & !0x080e == 0
                && matches!(method, 0 | 8)
                && (mode == 0 || mode == expected_mode)
                && (method != 0 || compressed == size)
                && (!is_directory || size == 0)
                && [compressed, size, local]
                    .iter()
                    .all(|n| *n < u64::from(u32::MAX)),
            "Unsupported ZIP member flags, method, or type",
        )?;
        total += size;
        check(total <= MAX_INFLATED, "ZIP inflated size exceeds its bound")?;
        entries.push(Entry {
            name: name.to_owned(),
            size,
            method,
            flags,
            crc: le32(remaining, 16),
            compressed,
            local,
            data: 0,
        });
        remaining = &remaining[entry_len..];
    }
    check(
        remaining.is_empty(),
        "ZIP entry count did not match its directory",
    )?;
    for path in paths.keys() {
        let mut ancestor = path.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            check(
                paths.get(parent) != Some(&false),
                "ZIP file conflicts with a directory",
            )?;
            ancestor = parent;
        }
    }
    Ok(entries)
}

fn local_header(source: &mut File, entry: &mut Entry, upper: u64) -> Result<()> {
    let mut header = [0; 30];
    check(
        entry.local + header.len() as u64 <= upper,
        "Overlapping ZIP local headers",
    )?;
    source.seek(SeekFrom::Start(entry.local))?;
    source.read_exact(&mut header)?;
    let has_descriptor = entry.flags & 8 != 0;
    let name_len = usize::from(le16(&header, 26));
    entry.data = entry.local + 30 + name_len as u64 + u64::from(le16(&header, 28));
    let payload_end = entry.data + entry.compressed;
    let local_fields = [
        (le32(&header, 14), entry.crc),
        (le32(&header, 18), entry.compressed as u32),
        (le32(&header, 22), entry.size as u32),
    ];
    check(
        header.starts_with(LOCAL)
            && le16(&header, 6) == entry.flags
            && le16(&header, 8) == entry.method
            && name_len == entry.name.len()
            && payload_end <= upper
            && local_fields
                .iter()
                .all(|&(actual, known)| actual == known || has_descriptor && actual == 0),
        "ZIP local header is inconsistent or overlaps another entry",
    )?;
    let mut name = vec![0; name_len];
    source.read_exact(&mut name)?;
    check(
        name == entry.name.as_bytes(),
        "ZIP local and central names differ",
    )?;
    if has_descriptor {
        check(
            payload_end + 12 <= upper,
            "ZIP data descriptor exceeds its entry",
        )?;
        source.seek(SeekFrom::Start(payload_end))?;
        let mut first = [0; 4];
        source.read_exact(&mut first)?;
        let mut rest = [0; 12];
        if &first == DESCRIPTOR {
            check(
                payload_end + 16 <= upper,
                "ZIP data descriptor exceeds its entry",
            )?;
            source.read_exact(&mut rest)?;
        } else {
            rest[..4].copy_from_slice(&first);
            source.read_exact(&mut rest[4..])?;
        }
        check(
            le32(&rest, 0) == entry.crc
                && u64::from(le32(&rest, 4)) == entry.compressed
                && u64::from(le32(&rest, 8)) == entry.size,
            "ZIP data descriptor disagrees with its entry",
        )?;
    }
    Ok(())
}

pub(crate) fn read_index(source: &mut File, size: u64) -> Result<Vec<Entry>> {
    let directory = directory(source, size)?;
    let mut entries = central_entries(&directory)?;
    entries.sort_unstable_by_key(|entry| entry.local);
    check(
        entries.first().is_some_and(|entry| entry.local == 0),
        "ZIP has an unsupported prefix",
    )?;
    for index in 0..entries.len() {
        let upper = entries
            .get(index + 1)
            .map_or(directory.offset, |next| next.local);
        local_header(source, &mut entries[index], upper)?;
    }
    Ok(entries)
}

fn inflate(
    source: impl Read,
    length: u64,
    mut emit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut compressed = BufReader::with_capacity(CHUNK, source);
    let mut decoder = Decompress::new(false);
    let mut output = vec![0; CHUNK];
    loop {
        let input = compressed.fill_buf()?;
        let before = (decoder.total_in(), decoder.total_out());
        let flush = if input.is_empty() {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decoder
            .decompress(input, &mut output, flush)
            .map_err(|_| Error("Invalid ZIP deflate stream"))?;
        let consumed = (decoder.total_in() - before.0) as usize;
        let produced = (decoder.total_out() - before.1) as usize;
        compressed.consume(consumed);
        emit(&output[..produced])?;
        if status == Status::StreamEnd {
            return check(
                decoder.total_in() == length,
                "ZIP deflate length did not match",
            );
        }
        check(
            consumed != 0 || produced != 0,
            "Truncated or stalled ZIP deflate stream",
        )?;
    }
}

pub(crate) fn pump(
    source: &mut File,
    entry: &Entry,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    source.seek(SeekFrom::Start(entry.data))?;
    let mut input = source.take(entry.compressed);
    let mut crc = crc32fast::Hasher::new();
    let mut total: u64 = 0;
    let mut emit = |chunk: &[u8]| {
        total += chunk.len() as u64;
        check(
            total <= entry.size,
            "ZIP entry expanded past its declared length",
        )?;
        crc.update(chunk);
        consume(chunk)
    };
    if entry.method == 0 {
        let mut buffer = vec![0; CHUNK];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            emit(&buffer[..count])?;
        }
    } else {
        inflate(input, entry.compressed, &mut emit)?;
    }
    check(
        total == entry.size && crc.finalize() == entry.crc,
        "ZIP member length or CRC did not match",
    )
}

pub(crate) fn stream(source: &mut File, entry: &Entry, capture: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    pump(source, entry, |chunk| {
        if capture {
            data.extend_from_slice(chunk);
        }
        Ok(())
    })?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::test_fixture::{file, stored};

    #[test]
    fn actual_crc_and_local_central_agreement_are_required() {
        let mut sample = stored(&[("safe.bin", b"invented")]);
        let mut input = file(&sample);
        let index = read_index(&mut input, sample.len() as u64).expect("valid ZIP");
        assert_eq!(
            stream(&mut input, &index[0], true).expect("verified bytes"),
            b"invented"
        );
        sample[30 + "safe.bin".len()] ^= 1;
        let mut input = file(&sample);
        let index = read_index(&mut input, sample.len() as u64).expect("intact headers");
        assert!(stream(&mut input, &index[0], false).is_err());
        sample[30] = b't';
        assert!(read_index(&mut file(&sample), sample.len() as u64).is_err());
    }

    #[test]
    fn ambiguous_names_and_file_ancestors_are_refused() {
        for entries in [
            vec![("dupe", &b"a"[..]), ("DUPE", &b"b"[..])],
            vec![("safe", &b"a"[..]), ("safe/file", &b"b"[..])],
            vec![("relative/../other", &b"a"[..])],
        ] {
            let sample = stored(&entries);
            assert!(read_index(&mut file(&sample), sample.len() as u64).is_err());
        }
    }

    #[test]
    fn raw_deflate_requires_the_exact_complete_stream() {
        let payload = vec![102u8; CHUNK + 19];
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload).expect("compress");
        let mut deflated = encoder.finish().expect("complete stream");
        let mut result = Vec::new();
        inflate(deflated.as_slice(), deflated.len() as u64, |bytes| {
            result.extend_from_slice(bytes);
            Ok(())
        })
        .expect("complete input");
        assert_eq!(result, payload);
        let shortened = &deflated[..deflated.len() - 1];
        assert!(inflate(shortened, shortened.len() as u64, |_| Ok(())).is_err());
        deflated.push(0);
        assert!(inflate(deflated.as_slice(), deflated.len() as u64, |_| Ok(())).is_err());
    }
}
