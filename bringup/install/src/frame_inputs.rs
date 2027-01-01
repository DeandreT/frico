// SPDX-License-Identifier: MIT
//! Fixed initramfs records, provisioned independently of the connection.
use crate::{frame_admission::Trusted, reader::Expected, require};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub fn record(path: &str, limit: usize) -> io::Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == 0o400
            && m.len() <= limit as u64,
        "invalid Frame input attributes",
    )?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 == m.len(), "changed Frame input")?;
    Ok(bytes)
}

pub fn key(bytes: &[u8]) -> io::Result<[u8; 32]> {
    require(bytes.len() == 32 && bytes != [0; 32], "invalid Frame key")?;
    Ok(bytes.try_into().unwrap())
}

pub fn trusted(bytes: &[u8]) -> io::Result<Trusted<'_>> {
    require(
        bytes.len() > 152 && bytes.starts_with(b"FRICOT01"),
        "Frame trust header",
    )?;
    let installed_length = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    require(
        installed_length > 0 && installed_length.is_multiple_of(4096),
        "installed root length",
    )?;
    let size = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let [operation, sha256, measurement, geometry]: [[u8; 32]; 4] =
        bytes[24..152].as_chunks::<32>().0.try_into().unwrap();
    Ok(Trusted {
        operation,
        candidate: Expected {
            size,
            sha256,
            measurement,
        },
        geometry,
        installed_length,
        // Shared Frame parser validates the complete variable-length suffix.
        binding: &bytes[152..],
    })
}
