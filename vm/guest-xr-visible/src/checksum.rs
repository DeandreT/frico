// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Streaming SHA-256 manifest verification without invoking external shells.

use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
};

use sha2::{Digest as _, Sha256};

use crate::wire::read_regular_bounded;

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_MEMBER_BYTES: u64 = 256 * 1024 * 1024;

pub fn verify_manifest(manifest_path: &Path) -> io::Result<usize> {
    verify_manifest_under(manifest_path, Path::new("/"))
}

pub fn verify_manifest_under(manifest_path: &Path, root: &Path) -> io::Result<usize> {
    let raw = read_regular_bounded(manifest_path, MAX_MANIFEST_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::other("checksum manifest is not UTF-8"))?;
    let mut seen = HashSet::new();
    let mut checked = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((digest, member)) = line.split_once("  ") else {
            return Err(io::Error::other("malformed checksum manifest entry"));
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(io::Error::other("invalid checksum digest syntax"));
        }
        let target = resolve_manifest_member(root, member)?;
        if !seen.insert(member.to_string()) {
            return Err(io::Error::other("duplicate checksum manifest entry"));
        }
        let actual = hash_regular_streaming(&target)?;
        if actual != digest {
            return Err(io::Error::other("checksum mismatch"));
        }
        checked += 1;
    }

    if checked == 0 {
        return Err(io::Error::other("empty checksum manifest"));
    }
    Ok(checked)
}

fn resolve_manifest_member(root: &Path, member: &str) -> io::Result<PathBuf> {
    if member.is_empty() || member.contains('\0') {
        return Err(io::Error::other("invalid checksum path"));
    }
    let path = Path::new(member);
    if !path.is_absolute() {
        return Err(io::Error::other("checksum path must be absolute"));
    }
    let mut rel = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(part) => rel.push(part),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::other("unsafe checksum path component"));
            }
        }
    }
    if rel.as_os_str().is_empty() {
        return Err(io::Error::other("empty checksum target"));
    }
    Ok(root.join(rel))
}

fn hash_regular_streaming(path: &Path) -> io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_MEMBER_BYTES {
        return Err(io::Error::other("checksum target type or size invalid"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > MAX_MEMBER_BYTES {
            return Err(io::Error::other("checksum target exceeded cap"));
        }
        hasher.update(&buf[..count]);
    }
    if total != meta.len() {
        return Err(io::Error::other("checksum target changed during read"));
    }
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}
