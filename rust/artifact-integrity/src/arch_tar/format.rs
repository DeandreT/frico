// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! USTAR headers, GNU long names, and a bounded POSIX PAX subset.

use serde::Serialize;

use super::{BLOCK, Profile, Result, metadata::MAX_NAME_BYTES};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum MemberKind {
    File,
    #[serde(rename = "dir")]
    Directory,
    Symlink,
    Hardlink,
    CharacterDevice,
    BlockDevice,
    Fifo,
}

#[derive(Clone, Copy)]
pub(super) enum Extension {
    Local,
    Global,
    LongName,
    LongLink,
}

pub(super) struct Header<'a> {
    block: &'a [u8; BLOCK],
    pub(super) size: u64,
    pub(super) extension: Option<Extension>,
    ustar: bool,
}

pub(super) struct Member {
    pub(super) path: String,
    pub(super) kind: MemberKind,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mtime: i64,
    pub(super) size: u64,
    pub(super) link: Option<String>,
}

impl<'a> Header<'a> {
    pub(super) fn parse(block: &'a [u8; BLOCK]) -> Result<Self> {
        let checksum = number(&block[148..156])?;
        let values =
            block.iter().enumerate().map(
                |(i, &byte)| {
                    if (148..156).contains(&i) { b' ' } else { byte }
                },
            );
        let unsigned = values.clone().map(i128::from).sum::<i128>();
        let signed = values.map(|byte| i128::from(byte as i8)).sum::<i128>();
        if checksum != unsigned && checksum != signed {
            return Err("bad_checksum");
        }
        let ustar = match &block[257..265] {
            b"ustar\x0000" => true,
            b"ustar  \x00" => false,
            _ => return Err("unsupported_tar_format"),
        };
        let extension = match block[156] {
            b'x' => Some(Extension::Local),
            b'g' => Some(Extension::Global),
            b'L' => Some(Extension::LongName),
            b'K' => Some(Extension::LongLink),
            _ => None,
        };
        Ok(Self {
            block,
            size: unsigned_field(&block[124..136])?,
            extension,
            ustar,
        })
    }

    pub(super) fn effective(
        &self,
        global: &Extensions,
        local: Extensions,
        profile: Profile,
    ) -> Result<Member> {
        let kind = match self.block[156] {
            0 | b'0' => MemberKind::File,
            b'1' => MemberKind::Hardlink,
            b'2' => MemberKind::Symlink,
            b'5' => MemberKind::Directory,
            b'3' | b'4' if profile == Profile::Selective => {
                unsigned_field::<u32>(&self.block[329..337])?;
                unsigned_field::<u32>(&self.block[337..345])?;
                if self.block[156] == b'3' {
                    MemberKind::CharacterDevice
                } else {
                    MemberKind::BlockDevice
                }
            }
            b'6' if profile == Profile::Selective => MemberKind::Fifo,
            _ => return Err("unsupported_member_type"),
        };
        let path = match local.path {
            Some(path) => path,
            None => {
                let name = text_field(&self.block[..100])?;
                let prefix = if self.ustar {
                    text_field(&self.block[345..500])?
                } else {
                    ""
                };
                if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                }
            }
        };
        // POSIX type NUL denotes a directory when its effective name ends in '/'.
        let kind = if self.block[156] == 0 && path.ends_with('/') {
            MemberKind::Directory
        } else {
            kind
        };
        let link = match kind {
            MemberKind::Hardlink | MemberKind::Symlink => Some(match local.link {
                Some(link) => link,
                None => text_field(&self.block[157..257])?.to_owned(),
            }),
            _ if local.link.is_some() => return Err("unexpected_link_extension"),
            _ => None,
        };
        Ok(Member {
            path,
            kind,
            link,
            mode: unsigned_field::<u32>(&self.block[100..108])? & 0o7777,
            uid: match local.uid.or(global.uid) {
                Some(uid) => uid,
                None => unsigned_field(&self.block[108..116])?,
            },
            gid: match local.gid.or(global.gid) {
                Some(gid) => gid,
                None => unsigned_field(&self.block[116..124])?,
            },
            mtime: match local.mtime.or(global.mtime) {
                Some(mtime) => mtime,
                None => {
                    i64::try_from(number(&self.block[136..148])?).map_err(|_| "invalid_number")?
                }
            },
            size: local.size.unwrap_or(self.size),
        })
    }
}

fn text_field(bytes: &[u8]) -> Result<&str> {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    if bytes[end..].iter().any(|&byte| byte != 0) {
        return Err("invalid_text_field");
    }
    std::str::from_utf8(&bytes[..end]).map_err(|_| "invalid_utf8")
}

fn number(bytes: &[u8]) -> Result<i128> {
    if bytes[0] & 0x80 != 0 {
        let value = bytes[1..]
            .iter()
            .fold(i128::from(bytes[0] & 0x7f), |n, &b| {
                (n << 8) | i128::from(b)
            });
        return Ok(if bytes[0] & 0x40 == 0 {
            value
        } else {
            value - (1i128 << (bytes.len() * 8 - 1))
        });
    }
    let bytes = bytes.trim_ascii_start();
    let end = bytes
        .iter()
        .position(|&b| b == b' ' || b == 0)
        .unwrap_or(bytes.len());
    if bytes[end..].iter().any(|&b| b != b' ' && b != 0) {
        return Err("invalid_number");
    }
    bytes[..end].iter().try_fold(0, |value, &b| match b {
        b'0'..=b'7' => Ok(value * 8 + i128::from(b - b'0')),
        _ => Err("invalid_number"),
    })
}

fn unsigned_field<T: TryFrom<i128>>(bytes: &[u8]) -> Result<T> {
    T::try_from(number(bytes)?).map_err(|_| "invalid_number")
}

#[derive(Default)]
pub(super) struct Extensions {
    local_record: bool,
    path: Option<String>,
    link: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<i64>,
    size: Option<u64>,
}

impl Extensions {
    pub(super) fn is_empty(&self) -> bool {
        !self.local_record
    }

    fn pax(&mut self, mut data: &[u8], global: bool) -> Result<()> {
        // Duplicate keys within a PAX header are ambiguous. Distinct global
        // headers may update portable defaults; a local override still wins.
        let mut seen = std::collections::BTreeSet::new();
        if data.is_empty() {
            return Err("invalid_pax");
        }
        while !data.is_empty() {
            let space = data
                .iter()
                .take(10)
                .position(|&b| b == b' ')
                .ok_or("invalid_pax")?;
            let len = decimal::<usize>(&data[..space])?;
            if len <= space + 3 || len > data.len() || data[len - 1] != b'\n' {
                return Err("invalid_pax");
            }
            let record = &data[space + 1..len - 1];
            let eq = record
                .iter()
                .position(|&b| b == b'=')
                .ok_or("invalid_pax")?;
            let key = &record[..eq];
            let value = &record[eq + 1..];
            if !seen.insert(key) {
                return Err("duplicate_pax_key");
            }
            match key {
                b"path" if !global => set(&mut self.path, name(value)?)?,
                b"linkpath" if !global => set(&mut self.link, name(value)?)?,
                b"size" if !global => set(&mut self.size, decimal(value)?)?,
                b"uid" if global => self.uid = Some(decimal(value)?),
                b"gid" if global => self.gid = Some(decimal(value)?),
                b"mtime" if global => self.mtime = Some(time(value)?),
                b"uid" => set(&mut self.uid, decimal(value)?)?,
                b"gid" => set(&mut self.gid, decimal(value)?)?,
                b"mtime" => set(&mut self.mtime, time(value)?)?,
                b"atime" | b"ctime" => {
                    time(value)?;
                }
                // Names and comments are not projected by the VFS.
                b"uname" | b"gname" | b"comment" => {
                    if value.contains(&0) {
                        return Err("invalid_pax");
                    }
                }
                _ => return Err("unsupported_pax_key"),
            }
            data = &data[len..];
        }
        Ok(())
    }
}

impl Extension {
    pub(super) fn apply(
        self,
        bytes: &[u8],
        global: &mut Extensions,
        local: &mut Extensions,
    ) -> Result<()> {
        if matches!(self, Self::Global) {
            if !local.is_empty() {
                return Err("orphan_extension");
            }
            return global.pax(bytes, true);
        }
        local.local_record = true;
        match self {
            Self::Local => local.pax(bytes, false),
            Self::LongName => set(&mut local.path, long_text(bytes)?),
            Self::LongLink => set(&mut local.link, long_text(bytes)?),
            Self::Global => Err("invalid_extension"),
        }
    }
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.is_some() {
        return Err("duplicate_extension_override");
    }
    *slot = Some(value);
    Ok(())
}

fn long_text(bytes: &[u8]) -> Result<String> {
    if !bytes.contains(&0) {
        return Err("invalid_gnu_long_name");
    }
    name(text_field(bytes)?.as_bytes())
}

fn name(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES || bytes.contains(&0) {
        return Err("invalid_name");
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "invalid_utf8")
}

fn decimal<T: std::str::FromStr>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err("invalid_pax_number");
    }
    std::str::from_utf8(bytes)
        .map_err(|_| "invalid_pax_number")?
        .parse()
        .map_err(|_| "invalid_pax_number")
}

fn time(bytes: &[u8]) -> Result<i64> {
    let value = std::str::from_utf8(bytes).map_err(|_| "invalid_pax_number")?;
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (integer, fractional) = unsigned.split_once('.').unwrap_or((unsigned, "0"));
    if integer.is_empty()
        || fractional.is_empty()
        || !integer
            .bytes()
            .chain(fractional.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err("invalid_pax_number");
    }
    let time = value.parse::<f64>().map_err(|_| "invalid_pax_number")?;
    if !time.is_finite() || time < i64::MIN as f64 || time >= -(i64::MIN as f64) {
        return Err("invalid_pax_number");
    }
    // Match the existing VFS int(float_mtime) truncation toward zero.
    Ok(time as i64)
}
