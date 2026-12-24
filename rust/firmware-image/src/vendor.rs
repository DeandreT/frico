// SPDX-License-Identifier: MIT
//! Materialization of a bounded vendor transfer and kernel-verified sealing.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;

use artifact_integrity::confined::hash_regular_bounded;
use artifact_integrity::digest::Sha256Digest;
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};

use crate::archive::{Entry, pump};
use crate::{Error, Result, brotli, check, le32};

const REQUIRED: SealFlags = SealFlags::SEAL
    .union(SealFlags::WRITE)
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK);

pub(crate) struct Plan {
    pub length: u64,
    pub new: Vec<Range<u64>>,
}

pub(crate) struct Sealed(File);

fn check_seals(mask: SealFlags) -> Result<()> {
    check(
        mask.contains(REQUIRED),
        "Vendor memfd lacks mandatory seals",
    )
}

fn readback(result: rustix::io::Result<SealFlags>) -> Result<()> {
    check_seals(result.map_err(|_| Error("Could not read vendor memfd seals"))?)
}

fn allocated(result: rustix::io::Result<OwnedFd>) -> Result<File> {
    result
        .map(File::from)
        .map_err(|_| Error("Could not create a sealable vendor image"))
}

impl Sealed {
    fn new(file: File) -> Result<Self> {
        fcntl_add_seals(&file, REQUIRED)
            .map_err(|_| Error("Could not apply mandatory vendor memfd seals"))?;
        readback(fcntl_get_seals(&file))?;
        Ok(Self(file))
    }

    pub fn file(&self) -> &File {
        &self.0
    }

    pub fn verify(&mut self, length: u64, digest: Sha256Digest) -> Result<()> {
        self.0.seek(SeekFrom::Start(0))?;
        let (found, read) = hash_regular_bounded(self.0.as_fd(), length)
            .map_err(|_| Error("Could not hash the sealed vendor image"))?;
        check(
            read == length && found.ct_eq(&digest),
            "Raw vendor size or SHA-256 did not match the selected component set",
        )
    }

    pub fn check_ext4_header(&self) -> Result<()> {
        let mut header = [0; 1024];
        self.0.read_exact_at(&mut header, 1024)?;
        let shift = le32(&header, 24);
        let flags = le32(&header, 96);
        let mut blocks = u64::from(le32(&header, 4));
        if flags & 0x80 != 0 {
            blocks |= u64::from(le32(&header, 336)) << 32;
        }
        let length = self.0.metadata()?.len();
        check(
            header[56..58] == [0x53, 0xef]
                && shift <= 2
                && flags & 0x40 != 0
                && flags & 4 == 0
                && blocks > 0
                && blocks <= length / (1024 << shift),
            "Unsupported, dirty, or truncated vendor ext4 image",
        )
    }
}

struct Writer {
    file: File,
    ranges: std::vec::IntoIter<Range<u64>>,
    current: Range<u64>,
}

impl Writer {
    fn new(plan: Plan) -> Result<Self> {
        let file = allocated(memfd_create(
            "vendor-image",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        ))?;
        file.set_len(plan.length)?;
        let mut ranges = plan.new.into_iter();
        let current = ranges
            .next()
            .ok_or(Error("Vendor transfer has no new blocks"))?;
        Ok(Self {
            file,
            ranges,
            current,
        })
    }

    fn write(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            if self.current.is_empty() {
                self.current = self
                    .ranges
                    .next()
                    .ok_or(Error("Excess vendor Brotli output"))?;
            }
            let length = (self.current.end - self.current.start).min(bytes.len() as u64) as usize;
            self.file
                .write_all_at(&bytes[..length], self.current.start)?;
            self.current.start += length as u64;
            bytes = &bytes[length..];
        }
        Ok(())
    }

    fn seal(mut self) -> Result<Sealed> {
        check(
            self.current.is_empty() && self.ranges.next().is_none(),
            "Short vendor Brotli output",
        )?;
        Sealed::new(self.file)
    }
}

pub(crate) fn materialize(archive: &mut File, entry: &Entry, plan: Plan) -> Result<Sealed> {
    let mut writer = Writer::new(plan)?;
    let mut decoder = brotli::Decoder::new()?;
    pump(archive, entry, |chunk| {
        if chunk.is_empty() {
            return Ok(());
        }
        decoder.push(chunk, |decoded| writer.write(decoded))
    })?;
    decoder.finish()?;
    writer.seal()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{VENDOR_BROTLI, read_index};
    use crate::test_fixture::{compressed, file, stored};
    use rustix::io::Errno;

    fn synthetic(input: &[u8], plan: Plan) -> Result<Sealed> {
        let zip = stored(&[(VENDOR_BROTLI, input)]);
        let mut source = file(&zip);
        let index = read_index(&mut source, zip.len() as u64)?;
        materialize(&mut source, &index[0], plan)
    }

    #[test]
    fn out_of_order_new_ranges_are_exact_then_all_seals_are_enforced() {
        let raw = [b"second!".as_slice(), b"first!".as_slice()].concat();
        let seal = synthetic(
            &compressed(&raw),
            Plan {
                length: 20,
                new: vec![13..20, 0..6],
            },
        )
        .expect("sealed reconstruction");
        let mut output = [0u8; 20];
        let fd = seal.file();
        fd.read_exact_at(&mut output, 0)
            .expect("independent readback");
        assert_eq!(&output, b"first!\0\0\0\0\0\0\0second!");
        assert!(
            fcntl_get_seals(fd)
                .expect("kernel readback")
                .contains(REQUIRED)
        );
        for err in [
            fd.write_at(b"x", 0).expect_err("write seal"),
            fd.set_len(21).expect_err("grow seal"),
            fd.set_len(19).expect_err("shrink seal"),
        ] {
            assert_eq!(err.raw_os_error(), Some(Errno::PERM.raw_os_error()));
        }
        assert_eq!(fcntl_add_seals(fd, SealFlags::WRITE), Err(Errno::PERM));
    }

    #[test]
    fn missing_or_refused_seals_cannot_construct_an_image() {
        for seal in [
            SealFlags::SEAL,
            SealFlags::WRITE,
            SealFlags::GROW,
            SealFlags::SHRINK,
        ] {
            assert!(check_seals(REQUIRED - seal).is_err());
        }
        let file = File::from(
            memfd_create("non-sealable-fixture", MemfdFlags::CLOEXEC).expect("fixture memfd"),
        );
        assert!(Sealed::new(file).is_err());
        assert_eq!(
            readback(Err(Errno::INVAL)),
            Err(Error("Could not read vendor memfd seals"))
        );
    }

    #[test]
    fn unavailable_memfd_is_a_redacted_refusal() {
        assert_eq!(
            allocated(Err(Errno::NOSYS)).err(),
            Some(Error("Could not create a sealable vendor image"))
        );
    }

    #[test]
    fn truncated_trailing_short_and_excess_vendor_streams_are_refused() {
        let raw = [0x52; 131_072];
        let compressed = compressed(&raw);
        let mut padded = compressed.clone();
        padded.push(0);
        for (payload, declared) in [
            (&compressed[..compressed.len() - 1], raw.len()),
            (padded.as_slice(), raw.len()),
            (compressed.as_slice(), raw.len() + 1),
            (compressed.as_slice(), raw.len() - 1),
        ] {
            assert!(
                synthetic(
                    payload,
                    Plan {
                        length: declared as u64,
                        new: std::iter::once(0..declared as u64).collect()
                    }
                )
                .is_err()
            );
        }
    }
}
