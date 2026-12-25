// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! VFS package metadata and virtual paths. None of these names is a host path.

use serde::Serialize;

use super::{Result, format::MemberKind};

pub(super) const META_LIMIT: u64 = 256 * 1024;
pub(super) const MAX_NAME_BYTES: usize = 16 * 1024;

#[derive(Default, Serialize)]
pub(super) struct PackageInfo {
    pkgname: String,
    pkgver: String,
    arch: String,
    pkgdesc: String,
    licenses: Vec<String>,
}

impl PackageInfo {
    pub(super) fn parse(bytes: &[u8], strict: bool) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid_pkginfo_utf8")?;
        let mut facts = Self::default();
        let mut fields = [
            ("pkgname", &mut facts.pkgname, false),
            ("pkgver", &mut facts.pkgver, false),
            ("arch", &mut facts.arch, false),
            ("pkgdesc", &mut facts.pkgdesc, false),
        ];
        for line in text.split(is_line_separator).map(strip) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                if strict {
                    return Err("invalid_pkginfo");
                }
                continue;
            };
            let (key, value) = (strip(key), strip(value));
            if strict && (key.is_empty() || key.contains('\0') || value.contains('\0')) {
                return Err("invalid_pkginfo");
            }
            if key == "license" {
                if !value.is_empty() {
                    facts.licenses.push(value.to_owned());
                }
            } else if let Some((_, field, seen)) =
                fields.iter_mut().find(|(name, _, _)| *name == key)
                && !*seen
            {
                field.push_str(value);
                *seen = true;
            }
        }
        if strict && (facts.pkgname.is_empty() || facts.pkgver.is_empty() || facts.arch.is_empty())
        {
            return Err("invalid_pkginfo");
        }
        Ok(facts)
    }
}

fn is_line_separator(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

fn strip(text: &str) -> &str {
    // Python's whitespace includes the four ASCII information separators.
    text.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f'))
}

pub(super) fn normalize(raw: &str) -> Result<String> {
    validate_name(raw)?;
    let mut path = String::new();
    for part in raw.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err("path_traversal"),
            _ => {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(part);
            }
        }
    }
    Ok(path)
}

fn validate_name(raw: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_NAME_BYTES || raw.contains(['\0', '\r', '\n']) {
        return Err("invalid_name");
    }
    Ok(())
}

pub(super) enum RootKind {
    Root,
    PkgInfo,
    Install,
    Metadata,
    Payload,
}

impl RootKind {
    pub(super) fn is_metadata(&self) -> bool {
        matches!(self, Self::PkgInfo | Self::Install | Self::Metadata)
    }
}

pub(super) fn classify(raw: &str, path: &str) -> Result<RootKind> {
    let kind = match path {
        "" => return Ok(RootKind::Root),
        ".PKGINFO" => RootKind::PkgInfo,
        ".INSTALL" => RootKind::Install,
        ".MTREE" | ".BUILDINFO" | ".CHANGELOG" => RootKind::Metadata,
        _ => return Ok(RootKind::Payload),
    };
    if raw.strip_prefix("./").unwrap_or(raw) != path {
        return Err("metadata_alias");
    }
    Ok(kind)
}

pub(super) fn validate_link<'a>(
    path: &str,
    kind: MemberKind,
    target: Option<&'a str>,
) -> Result<Option<&'a str>> {
    let Some(target) = target else {
        return Ok(None);
    };
    validate_name(target)?;
    if kind == MemberKind::Hardlink {
        if normalize(target)?.is_empty() {
            return Err("invalid_link");
        }
    } else {
        let mut depth = if target.starts_with('/') {
            0
        } else {
            path.bytes().filter(|&b| b == b'/').count()
        };
        for part in target.split('/') {
            match part {
                "" | "." => {}
                ".." => depth = depth.checked_sub(1).ok_or("link_escape")?,
                _ => depth += 1,
            }
        }
    }
    Ok(Some(target))
}
