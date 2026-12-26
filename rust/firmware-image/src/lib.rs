// SPDX-License-Identifier: MIT
//! Offline owner-run PICO 4 firmware inventory and private staging.
#![deny(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("firmware-image requires a Linux host");

mod archive;
pub mod bridge;
mod brotli;
mod compare;
mod ext4;
mod fat;
mod input;
mod mdt;
mod ota;
mod output;
mod payload;
mod radio;
#[cfg(test)]
mod test_fixture;
mod vendor;
mod vendor_files;

use std::fmt;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::path::Path;

use artifact_integrity::confined::hash_regular_bounded;
use artifact_integrity::digest::Sha256Digest;
use serde_json::ser::Formatter;

const MIB: u64 = 1024 * 1024;
const MAX_ARCHIVE: u64 = 8 * 1024 * MIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(&'static str);

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self("Local archive I/O failed")
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(_: rustix::io::Errno) -> Self {
        Self("Local input could not be opened safely")
    }
}

type Result<T> = std::result::Result<T, Error>;

fn check(condition: bool, failure: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error(failure))
    }
}

fn le16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ComponentSet {
    #[value(name = "b10102")]
    B10102,
    #[value(name = "b10113")]
    B10113,
}

impl ComponentSet {
    pub const fn id(self) -> &'static str {
        match self {
            Self::B10102 => "b10102",
            Self::B10113 => "b10113",
        }
    }
}

pub enum Verification {
    WholeArchive(Sha256Digest),
    Components(ComponentSet),
}

impl Verification {
    /// The firmware CLI accepts exactly 64 ASCII hex digits and no padding or MD5.
    pub fn whole_archive(value: &str) -> Result<Self> {
        check(
            value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "Expected a whole-archive SHA-256",
        )?;
        Ok(Self::WholeArchive(
            Sha256Digest::parse_pin(value)
                .map_err(|_| Error("Expected a whole-archive SHA-256"))?,
        ))
    }
}

pub enum Mode<'a> {
    Inventory,
    Stage(&'a Path),
    Compare(&'a Path),
}

// Preserve the existing compact, sorted Python JSON wire bytes, including separators.
struct SummaryFormat;

impl Formatter for SummaryFormat {
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.begin_array_value(writer, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(b": ")
    }
}

fn summary(
    data: &payload::Payloads,
    mode: &'static str,
    variant: Option<ComponentSet>,
) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(data.summary(mode))
        .map_err(|_| Error("Could not encode firmware inventory"))?;
    if let Some(variant) = variant {
        let fields = value
            .as_object_mut()
            .ok_or(Error("Could not encode firmware inventory"))?;
        fields.insert(
            "verification".to_owned(),
            serde_json::json!({
                "scope": "firmware_component_sha256",
                "component_set": variant.id(),
                "whole_zip_sha256_verified": false,
            }),
        );
    }
    let mut out = Vec::new();
    use serde::Serialize as _;
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut out,
            SummaryFormat,
        ))
        .map_err(|_| Error("Could not encode firmware inventory"))?;
    out.push(b'\n');
    Ok(out)
}

/// Verify the explicitly selected OTA, then inventory, publish or compare its allowlist.
pub fn run(
    path: &Path,
    target: &str,
    version: &str,
    verification: Verification,
    bluetooth: bool,
    mode: Mode<'_>,
) -> Result<Vec<u8>> {
    check(
        target == ota::TARGET && version == ota::VERSION,
        "Unsupported expected target or version",
    )?;
    let (whole, variant, reference) = match verification {
        Verification::WholeArchive(digest) => (Some(digest), None, None),
        Verification::Components(variant) => (None, Some(variant), Some(ota::catalog(variant))),
    };
    let data = collect_open(input::open(path)?, whole.as_ref(), reference, bluetooth)?;
    emit(&data, mode, variant)
}

fn emit(
    data: &payload::Payloads,
    mode: Mode<'_>,
    variant: Option<ComponentSet>,
) -> Result<Vec<u8>> {
    match mode {
        Mode::Inventory => summary(data, "inventory", variant),
        Mode::Compare(path) => {
            compare::verify(path, data)?;
            summary(data, "compare", variant)
        }
        Mode::Stage(destination) => {
            let result = summary(data, "stage", variant)?;
            output::publish(destination, data)?;
            Ok(result)
        }
    }
}

fn collect_open(
    mut source: std::fs::File,
    whole: Option<&Sha256Digest>,
    reference: Option<&ota::Reference<'_>>,
    bluetooth: bool,
) -> Result<payload::Payloads> {
    let original = input::identity(&source)?;
    check(
        (1..=MAX_ARCHIVE).contains(&original.len),
        "OTA length exceeds the supported bound",
    )?;
    if let Some(reference) = reference {
        check(
            original.len == reference.zip_len,
            "ZIP length did not match the selected component set",
        )?;
    }
    let entries = archive::read_index(&mut source, original.len)?;
    if let Some(expected) = whole {
        source.seek(SeekFrom::Start(0))?;
        let (digest, length) = hash_regular_bounded(source.as_fd(), original.len)
            .map_err(|_| Error("Could not hash the bounded OTA"))?;
        check(
            length == original.len && digest.ct_eq(expected),
            "OTA SHA-256 did not match",
        )?;
    }
    let captures = ota::verify_entries(&mut source, &entries, reference, bluetooth)?;
    check(
        original == input::identity(&source)?,
        "OTA changed during verification",
    )?;
    let mut data = payload::Payloads::default();
    radio::select(
        &captures.modem,
        captures.bluetooth.as_deref().filter(|_| bluetooth),
        &mut data,
    )?;
    vendor_files::select(captures.vendor, &mut data)?;
    check(
        original == input::identity(&source)?,
        "OTA changed during verification",
    )?;
    Ok(data)
}
