// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Index the decompressed bytes of one Arch package. No paths are opened.
//! A consumer must discard provisional records unless it receives the final
//! record and a successful process exit.

mod format;
mod metadata;
#[cfg(test)]
mod tests;

use std::io::{self, BufWriter, Read, Write};

use serde::Serialize;

use self::format::{Extensions, Header, MemberKind};
use self::metadata::{META_LIMIT, PackageInfo, RootKind, classify, normalize, validate_link};

const BLOCK: usize = 512;
const STREAM_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
const INDEX_LIMIT: usize = 64 * 1024 * 1024;
const HEADER_LIMIT: usize = 262_144;
const EXTENSION_LIMIT: u64 = 256 * 1024;
const METADATA_BUDGET: u64 = 16 * 1024 * 1024;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Vfs,
    Selective,
}

/// The only wire input is a TAR stream at offset zero; all output is index
/// metadata. Refusal codes never contain archive-controlled data.
pub fn serve(input: impl Read, output: impl Write) -> u8 {
    serve_profile(input, output, Profile::Vfs)
}

/// Retain effective names and entry types for policy-specific selection.
pub fn serve_selective(input: impl Read, output: impl Write) -> u8 {
    serve_profile(input, output, Profile::Selective)
}

fn serve_profile(input: impl Read, output: impl Write, profile: Profile) -> u8 {
    let mut output = BufWriter::new(output);
    let mut index_bytes = 0;
    let status = match index(input, &mut output, &mut index_bytes, profile) {
        Ok(()) => 0,
        Err(code) => {
            let _ = serde_json::to_writer(&mut output, &Record::Refused { code });
            let _ = output.write_all(b"\n");
            2
        }
    };
    if output.flush().is_err() { 2 } else { status }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Record<'a> {
    Header {
        version: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        profile: Option<&'static str>,
    },
    Member {
        path: &'a str,
        path_chars: usize,
        kind: MemberKind,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
        offset: u64,
        size: u64,
        link: Option<&'a str>,
    },
    Complete {
        bytes: u64,
        members: usize,
        pkginfo: Option<PackageInfo>,
        install_scripts: usize,
    },
    Refused {
        code: &'static str,
    },
}

fn write_record(output: &mut impl Write, record: &Record<'_>, total: &mut usize) -> Result<()> {
    let bytes = serde_json::to_vec(record).map_err(|_| "index_write")?;
    *total += bytes.len() + 1;
    // Leave room for the fixed refusal record if indexing fails.
    if *total > INDEX_LIMIT - 128 {
        return Err("index_limit");
    }
    output.write_all(&bytes).map_err(|_| "index_write")?;
    output.write_all(b"\n").map_err(|_| "index_write")
}

fn index(
    input: impl Read,
    output: &mut impl Write,
    index_bytes: &mut usize,
    profile: Profile,
) -> Result<()> {
    let mut input = Input {
        reader: input,
        offset: 0,
    };
    let selective = profile == Profile::Selective;
    write_record(
        output,
        &Record::Header {
            version: 1,
            profile: selective.then_some("selective"),
        },
        index_bytes,
    )?;
    let mut global = Extensions::default();
    let mut local = Extensions::default();
    let mut metadata_left = METADATA_BUDGET;
    let mut info = None;
    let mut installs = 0;
    let mut members = 0;
    for _ in 0..HEADER_LIMIT {
        let mut block = [0; BLOCK];
        input.exact(&mut block)?;
        if block == [0; BLOCK] {
            if !local.is_empty() {
                return Err("orphan_extension");
            }
            input.finish()?;
            if !selective && info.is_none() {
                return Err("missing_pkginfo");
            }
            return write_record(
                output,
                &Record::Complete {
                    bytes: input.offset,
                    members,
                    pkginfo: info,
                    install_scripts: installs,
                },
                index_bytes,
            );
        }
        let header = Header::parse(&block)?;
        if let Some(extension) = header.extension {
            let data = input.metadata(header.size, EXTENSION_LIMIT, &mut metadata_left)?;
            extension.apply(&data, &mut global, &mut local)?;
            input.padding(header.size)?;
            continue;
        }

        let member = header.effective(&global, std::mem::take(&mut local), profile)?;
        let path = normalize(&member.path)?;
        let root_kind = classify(&member.path, &path)?;
        let offset = input.offset;
        if member.kind != MemberKind::File && member.size != 0 {
            return Err("nonfile_payload");
        }
        let link = validate_link(&path, member.kind, member.link.as_deref())?;
        if selective && root_kind.is_metadata() && member.kind != MemberKind::File {
            return Err("invalid_package_metadata_type");
        }
        match root_kind {
            RootKind::PkgInfo => {
                if member.kind != MemberKind::File {
                    return Err("invalid_pkginfo");
                }
                let data = input.metadata(member.size, META_LIMIT, &mut metadata_left)?;
                info = Some(PackageInfo::parse(&data, selective)?);
            }
            RootKind::Install => {
                installs += 1;
                input.skip(member.size)?;
            }
            RootKind::Metadata => input.skip(member.size)?,
            RootKind::Root if member.kind != MemberKind::Directory => {
                return Err("invalid_root_member");
            }
            RootKind::Root if !selective => {}
            RootKind::Root | RootKind::Payload => {
                input.skip(member.size)?;
                write_record(
                    output,
                    &Record::Member {
                        path: if selective { &member.path } else { &path },
                        path_chars: member.path.chars().count(),
                        kind: member.kind,
                        mode: member.mode,
                        uid: member.uid,
                        gid: member.gid,
                        mtime: member.mtime,
                        offset,
                        size: member.size,
                        link,
                    },
                    index_bytes,
                )?;
                members += 1;
            }
        }
        input.padding(member.size)?;
    }
    Err("header_limit")
}

struct Input<R> {
    reader: R,
    offset: u64,
}

impl<R: Read> Input<R> {
    fn account(&mut self, size: u64) -> Result<()> {
        self.offset = self
            .offset
            .checked_add(size)
            .filter(|&end| end <= STREAM_LIMIT)
            .ok_or("archive_limit")?;
        Ok(())
    }

    fn exact(&mut self, part: &mut [u8]) -> Result<()> {
        self.account(part.len() as u64)?;
        self.reader.read_exact(part).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                "truncated_tar"
            } else {
                "archive_read"
            }
        })
    }

    fn skip(&mut self, mut size: u64) -> Result<()> {
        let mut buf = [0u8; 32 * 1024];
        while size > 0 {
            let len = size.min(buf.len() as u64) as usize;
            self.exact(&mut buf[..len])?;
            size -= len as u64;
        }
        Ok(())
    }

    fn padding(&mut self, size: u64) -> Result<()> {
        let len = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
        let mut padding = [0; BLOCK];
        self.exact(&mut padding[..len])?;
        if padding != [0; BLOCK] {
            return Err("invalid_padding");
        }
        Ok(())
    }

    fn metadata(&mut self, size: u64, limit: u64, left: &mut u64) -> Result<Vec<u8>> {
        if size > limit {
            return Err("metadata_limit");
        }
        *left = left.checked_sub(size).ok_or("metadata_limit")?;
        let mut data = vec![0; size as usize];
        self.exact(&mut data)?;
        Ok(data)
    }

    fn finish(&mut self) -> Result<()> {
        let mut block = [0; BLOCK];
        self.exact(&mut block)?;
        if block != [0; BLOCK] {
            return Err("invalid_end");
        }
        let mut remaining = [0; 32 * 1024];
        loop {
            let len = match self.reader.read(&mut remaining) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result.map_err(|_| "archive_read")?,
            };
            if len == 0 {
                break;
            }
            self.account(len as u64)?;
            if remaining[..len].iter().any(|&byte| byte != 0) {
                return Err("invalid_trailer");
            }
        }
        if self.offset % BLOCK as u64 != 0 {
            return Err("invalid_trailer");
        }
        Ok(())
    }
}
