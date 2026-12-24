// SPDX-License-Identifier: MIT
//! Offline validation and sealed handoff of one explicitly selected partition.

#![deny(unsafe_code)]

mod btrfs;
#[allow(unsafe_code)]
mod bzip;
mod gpt;

use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use artifact_integrity::confined;
use artifact_integrity::digest::Sha256Digest;
use rustix::fs::{self, MemfdFlags, Mode, OFlags, SealFlags};
use rustix::net::{
    self, AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Filesystem {
    Btrfs,
}

pub struct Selector {
    pub name: String,
    pub offset_bytes: u64,
    pub volume_bytes: u64,
    pub filesystem: Filesystem,
}

#[derive(Serialize)]
pub struct Report {
    pub schema_version: u8,
    pub source_sha256: Sha256Digest,
    pub source_bytes: u64,
    pub disk_bytes: u64,
    pub partition_offset_bytes: u64,
    pub volume_bytes: u64,
    pub volume_sha256: Sha256Digest,
    pub filesystem: Filesystem,
    pub geometry: btrfs::Geometry,
}

pub struct Selection {
    volume: File,
    report: Report,
}

impl Selection {
    pub fn into_parts(self) -> (OwnedFd, Report) {
        (self.volume.into(), self.report)
    }

    /// Send one bounded JSON record and its matching read-only FD in a single local message.
    pub fn send(self, socket: BorrowedFd<'_>) -> io::Result<()> {
        check_socket(socket)?;
        let message = serde_json::to_vec(&self.report)?;
        let mut control = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut control);
        let descriptors = [self.volume.as_fd()];
        if !control.push(SendAncillaryMessage::ScmRights(&descriptors))
            || net::sendmsg(
                socket,
                &[io::IoSlice::new(&message)],
                &mut control,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            )? != message.len()
        {
            return Err(io::Error::other("incomplete private descriptor handoff"));
        }
        Ok(())
    }
}

pub fn check_socket(socket: BorrowedFd<'_>) -> io::Result<()> {
    if net::sockopt::socket_type(socket)? != SocketType::SEQPACKET
        || !net::getpeername(socket)?
            .is_some_and(|peer| peer.address_family() == AddressFamily::UNIX)
    {
        return Err(invalid(
            "handoff requires a connected Unix seqpacket socket",
        ));
    }
    Ok(())
}

struct PinnedInput {
    file: File,
    hash: Sha256,
    remaining: u64,
}

impl Read for PinnedInput {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let length = self.remaining.min(bytes.len() as u64) as usize;
        let count = self.file.read(&mut bytes[..length])?;
        self.remaining -= count as u64;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
}

fn identity(meta: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

fn open_image(path: &Path) -> io::Result<File> {
    let mut parts = path.components().peekable();
    let anchor = if parts.next_if_eq(&Component::RootDir).is_some() {
        "/"
    } else {
        parts.next_if_eq(&Component::CurDir);
        "."
    };
    let mut dir = confined::open_dir_path(Path::new(anchor))?;
    while let Some(Component::Normal(name)) = parts.next() {
        if parts.peek().is_none() {
            return confined::open_regular_at(dir.as_fd(), name)
                .map(File::from)
                .map_err(|_| invalid("could not pin a regular image file"));
        }
        dir = confined::open_dir_at(dir.as_fd(), name)?;
    }
    Err(invalid("invalid source image path component"))
}

/// Every decoded byte comes from the pinned regular file read used for the source hash.
pub fn select(path: &Path, expected: Sha256Digest, selector: &Selector) -> io::Result<Selection> {
    let path_bytes = path.as_os_str().as_encoded_bytes();
    let compressed = if path_bytes.ends_with(b".img.bz2") {
        true
    } else if path_bytes.ends_with(b".img") {
        false
    } else {
        return Err(invalid("expected a whole .img or .img.bz2"));
    };
    if selector.name.is_empty()
        || selector.name.contains('\0')
        || selector.name.encode_utf16().count() > 36
    {
        return Err(invalid("invalid requested GPT name"));
    }
    let file = open_image(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() == 0 || before.len() > gpt::MAX_DISK {
        return Err(invalid("expected a bounded regular image file"));
    }
    let mut input = PinnedInput {
        file,
        hash: Sha256::new(),
        remaining: before.len(),
    };
    let (volume, mut report) = if compressed {
        capture(&mut bzip::Decoder::new(&mut input)?, selector)?
    } else {
        capture(&mut input, selector)?
    };
    let digest = Sha256Digest::from_bytes(input.hash.finalize().into());
    if input.remaining != 0
        || identity(&before) != identity(&input.file.metadata()?)
        || !digest.ct_eq(&expected)
    {
        return Err(invalid(
            "original image changed or SHA-256 pin did not match",
        ));
    }
    report.source_sha256 = digest;
    report.source_bytes = before.len();
    fs::fchmod(&volume, Mode::RUSR)?;
    let required = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    fs::fcntl_add_seals(&volume, required)?;
    // Reopen only our sealed anonymous object to change the access mode to O_RDONLY.
    let read_only = File::open(format!("/proc/self/fd/{}", volume.as_raw_fd()))?;
    let metadata = read_only.metadata()?;
    if !metadata.is_file()
        || metadata.len() != report.volume_bytes
        || identity(&metadata) != identity(&volume.metadata()?)
        || fs::fcntl_getfl(&read_only)? & OFlags::ACCMODE != OFlags::RDONLY
        || !fs::fcntl_get_seals(&read_only)?.contains(required)
    {
        return Err(invalid("invalid read-only volume descriptor"));
    }
    drop(volume);
    Ok(Selection {
        volume: read_only,
        report,
    })
}

fn capture(reader: &mut dyn Read, selector: &Selector) -> io::Result<(File, Report)> {
    let mut prefix = [0; gpt::PREFIX];
    reader.read_exact(&mut prefix)?;
    let layout = gpt::Gpt::parse(&prefix, selector)?;
    let mut volume = File::from(fs::memfd_create(
        "system-volume",
        MemfdFlags::CLOEXEC | MemfdFlags::NOEXEC_SEAL,
    )?);
    fs::fchmod(&volume, Mode::RUSR | Mode::WUSR)?;
    let mut buffer = vec![0; 1024 * 1024];
    let mut hash = Sha256::new();
    let size = layout.volume.end - layout.volume.start;
    for (count, keep) in [
        (layout.volume.start - gpt::PREFIX as u64, false),
        (size, true),
        (
            layout.disk_bytes - gpt::SUFFIX as u64 - layout.volume.end,
            false,
        ),
    ] {
        let mut remaining = count;
        while remaining > 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            let bytes = &mut buffer[..length];
            reader.read_exact(bytes)?;
            if keep {
                hash.update(&*bytes);
                if bytes.iter().all(|&b| b == 0) {
                    volume.seek_relative(length as i64)?;
                } else {
                    volume.write_all(bytes)?;
                }
            }
            remaining -= length as u64;
        }
    }
    let mut suffix = [0; gpt::SUFFIX];
    reader.read_exact(&mut suffix)?;
    layout.validate_backup(&suffix)?;
    if reader.read(&mut [0])? != 0 {
        return Err(invalid("trailing bytes after GPT backup"));
    }
    volume.set_len(size)?;
    let geometry = match selector.filesystem {
        Filesystem::Btrfs => btrfs::validate(&volume, size)?,
    };
    Ok((
        volume,
        Report {
            schema_version: 1,
            source_sha256: Sha256Digest::from_bytes([0; 32]),
            source_bytes: 0,
            disk_bytes: layout.disk_bytes,
            partition_offset_bytes: layout.volume.start,
            volume_bytes: size,
            volume_sha256: Sha256Digest::from_bytes(hash.finalize().into()),
            filesystem: selector.filesystem,
            geometry,
        },
    ))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("validated field range"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("validated field range"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("validated field range"))
}
