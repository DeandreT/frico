// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Bounded, policy-free structural decoding of one v17 Flattened Device Tree (FDT).
//!
//! Decoding validates header geometry, alignment, reservation termination, token
//! balance, nesting depth, token budgets, ASCII node/property names, and uniqueness
//! without making board, overlay, memory-layout, or trust decisions.

use std::collections::BTreeMap;

pub const MAGIC: u32 = 0xd00d_feed;
pub const HEADER_SIZE: usize = 40;
pub const VERSION: u32 = 17;
pub const LAST_COMPATIBLE_VERSION: u32 = 16;

pub const BEGIN_NODE: u32 = 1;
pub const END_NODE: u32 = 2;
pub const PROP: u32 = 3;
pub const NOP: u32 = 4;
pub const END: u32 = 9;

/// Structural decoding budgets chosen by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_tokens: usize,
    pub max_name_bytes: usize,
    pub max_reservations: usize,
    pub require_nonempty_strings: bool,
}

/// Structural refusal independent of untrusted bytes and paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdtError {
    InvalidSize,
    Header,
    UnterminatedReservationMap,
    ReservationLimitExceeded,
    NestingTooDeep,
    InvalidNameTerminator,
    NonAsciiName,
    InvalidNodeName,
    ExpectedSingleRoot,
    DuplicateNode,
    PropertyOutsideNode,
    InvalidPropertyNameOffset,
    InvalidPropertyName,
    DuplicateProperty,
    TokenLimitExceeded,
    InvalidToken,
    MissingEnd,
}

/// One decoded FDT node stored in a flat linear-memory arena.
#[derive(Debug)]
pub struct Node<'a> {
    pub name: &'a str,
    pub parent: Option<usize>,
    pub depth: usize,
    pub children: BTreeMap<&'a str, usize>,
    pub properties: BTreeMap<&'a str, &'a [u8]>,
}

/// Zero-copy structural view of one complete v17 FDT blob.
#[derive(Debug)]
pub struct ParsedFdt<'a> {
    pub nodes: Vec<Node<'a>>,
    pub reservations: Vec<(u64, u64)>,
}

impl<'a> ParsedFdt<'a> {
    /// Return the single unnamed root node (`/`).
    #[must_use]
    pub fn root(&self) -> &Node<'a> {
        &self.nodes[0]
    }

    /// Look up a node by exact path segments relative to `/` without allocating.
    #[must_use]
    pub fn node(&self, segments: &[&str]) -> Option<&Node<'a>> {
        let mut idx = 0;
        for segment in segments {
            idx = *self.nodes[idx].children.get(segment)?;
        }
        Some(&self.nodes[idx])
    }

    /// Look up a node by a validated relative path (`a/b/c`) without allocating.
    #[must_use]
    pub fn node_by_relative_path(&self, rel: &str) -> Option<&Node<'a>> {
        if rel.is_empty() {
            return None;
        }
        let mut idx = 0;
        for segment in rel.split('/') {
            if segment.is_empty() {
                return None;
            }
            idx = *self.nodes[idx].children.get(segment)?;
        }
        Some(&self.nodes[idx])
    }

    /// Look up raw property bytes by a validated relative path (`prop` or `a/b/prop`).
    #[must_use]
    pub fn property_by_relative_path(&self, rel: &str) -> Option<&'a [u8]> {
        if rel.is_empty() {
            return None;
        }
        match rel.rsplit_once('/') {
            Some((parent_rel, prop)) if !prop.is_empty() => self
                .node_by_relative_path(parent_rel)?
                .properties
                .get(prop)
                .copied(),
            Some(_) => None,
            None => self.root().properties.get(rel).copied(),
        }
    }
}

fn be32(data: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = data.get(start..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn be64(data: &[u8], start: usize) -> Option<u64> {
    let end = start.checked_add(8)?;
    let bytes: [u8; 8] = data.get(start..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn cstr(data: &[u8], max_bytes: usize) -> Result<&str, FdtError> {
    let stop = data
        .iter()
        .take(max_bytes)
        .position(|&byte| byte == 0)
        .ok_or(FdtError::InvalidNameTerminator)?;
    let raw = &data[..stop];
    if !raw.is_ascii() {
        return Err(FdtError::NonAsciiName);
    }
    std::str::from_utf8(raw).map_err(|_| FdtError::NonAsciiName)
}

/// Decode one complete v17 FDT blob into a bounded zero-copy node arena.
pub fn parse<'a>(data: &'a [u8], limits: Limits) -> Result<ParsedFdt<'a>, FdtError> {
    if !(HEADER_SIZE..=limits.max_bytes).contains(&data.len()) {
        return Err(FdtError::InvalidSize);
    }

    let magic = be32(data, 0).ok_or(FdtError::Header)?;
    let totalsize = be32(data, 4).ok_or(FdtError::Header)? as usize;
    let structure = be32(data, 8).ok_or(FdtError::Header)? as usize;
    let strings = be32(data, 12).ok_or(FdtError::Header)? as usize;
    let reservations_off = be32(data, 16).ok_or(FdtError::Header)? as usize;
    let version = be32(data, 20).ok_or(FdtError::Header)?;
    let last_comp = be32(data, 24).ok_or(FdtError::Header)?;
    let string_bytes = be32(data, 32).ok_or(FdtError::Header)? as usize;
    let struct_bytes = be32(data, 36).ok_or(FdtError::Header)? as usize;

    let strings_ok = !limits.require_nonempty_strings || string_bytes != 0;
    if !(magic == MAGIC
        && totalsize == data.len()
        && version == VERSION
        && last_comp == LAST_COMPATIBLE_VERSION
        && reservations_off.is_multiple_of(8)
        && structure.is_multiple_of(4)
        && struct_bytes.is_multiple_of(4)
        && HEADER_SIZE <= reservations_off
        && reservations_off < structure
        && structure < strings
        && struct_bytes != 0
        && struct_bytes <= strings - structure
        && strings_ok
        && strings <= data.len()
        && string_bytes <= data.len() - strings)
    {
        return Err(FdtError::Header);
    }

    let structure_data = data
        .get(structure..structure + struct_bytes)
        .ok_or(FdtError::Header)?;
    let strings_data = data
        .get(strings..strings + string_bytes)
        .ok_or(FdtError::Header)?;

    let mut reservations = Vec::new();
    let mut terminated = false;
    for pair in data[reservations_off..structure].as_chunks::<16>().0 {
        let address = be64(pair, 0).ok_or(FdtError::UnterminatedReservationMap)?;
        let size = be64(pair, 8).ok_or(FdtError::UnterminatedReservationMap)?;
        if address == 0 && size == 0 {
            terminated = true;
            break;
        }
        if reservations.len() >= limits.max_reservations {
            return Err(FdtError::ReservationLimitExceeded);
        }
        reservations.push((address, size));
    }
    if !terminated {
        return Err(FdtError::UnterminatedReservationMap);
    }

    let mut nodes: Vec<Node<'a>> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    let mut tokens = 0usize;

    while pos < structure_data.len() {
        tokens += 1;
        if tokens > limits.max_tokens {
            return Err(FdtError::TokenLimitExceeded);
        }
        let token = be32(structure_data, pos).ok_or(FdtError::InvalidToken)?;
        pos += 4;
        match token {
            BEGIN_NODE => {
                if stack.len() >= limits.max_depth {
                    return Err(FdtError::NestingTooDeep);
                }
                let node_name = cstr(&structure_data[pos..], limits.max_name_bytes)?;
                pos = pos
                    .checked_add(node_name.len() + 1)
                    .and_then(|next| next.checked_next_multiple_of(4))
                    .filter(|&next| next <= structure_data.len())
                    .ok_or(FdtError::InvalidToken)?;

                if let Some(&parent_idx) = stack.last() {
                    if node_name.is_empty()
                        || node_name.contains('/')
                        || matches!(node_name, "." | "..")
                    {
                        return Err(FdtError::InvalidNodeName);
                    }
                    if nodes[parent_idx].children.contains_key(node_name) {
                        return Err(FdtError::DuplicateNode);
                    }
                    let child_idx = nodes.len();
                    let depth = stack.len();
                    nodes.push(Node {
                        name: node_name,
                        parent: Some(parent_idx),
                        depth,
                        children: BTreeMap::new(),
                        properties: BTreeMap::new(),
                    });
                    nodes[parent_idx].children.insert(node_name, child_idx);
                    stack.push(child_idx);
                } else {
                    if !node_name.is_empty() || !nodes.is_empty() {
                        return Err(FdtError::ExpectedSingleRoot);
                    }
                    nodes.push(Node {
                        name: "",
                        parent: None,
                        depth: 0,
                        children: BTreeMap::new(),
                        properties: BTreeMap::new(),
                    });
                    stack.push(0);
                }
            }
            END_NODE => {
                if stack.pop().is_none() {
                    return Err(FdtError::InvalidToken);
                }
            }
            PROP => {
                let &current = stack.last().ok_or(FdtError::PropertyOutsideNode)?;
                let size = be32(structure_data, pos).ok_or(FdtError::InvalidToken)? as usize;
                let name_offset =
                    be32(structure_data, pos + 4).ok_or(FdtError::InvalidToken)? as usize;
                pos += 8;
                let key = cstr(
                    strings_data
                        .get(name_offset..)
                        .ok_or(FdtError::InvalidPropertyNameOffset)?,
                    limits.max_name_bytes,
                )?;
                if key.is_empty() || key.contains('/') || matches!(key, "." | "..") {
                    return Err(FdtError::InvalidPropertyName);
                }
                let end = pos.checked_add(size).ok_or(FdtError::InvalidToken)?;
                let value = structure_data.get(pos..end).ok_or(FdtError::InvalidToken)?;
                pos = end
                    .checked_next_multiple_of(4)
                    .filter(|&next| next <= structure_data.len())
                    .ok_or(FdtError::InvalidToken)?;
                if nodes[current].properties.insert(key, value).is_some() {
                    return Err(FdtError::DuplicateProperty);
                }
            }
            NOP => {}
            END if stack.is_empty() && !nodes.is_empty() && pos == structure_data.len() => {
                return Ok(ParsedFdt {
                    nodes,
                    reservations,
                });
            }
            _ => return Err(FdtError::InvalidToken),
        }
    }
    Err(FdtError::MissingEnd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_bytes: 1024 * 1024,
            max_depth: 64,
            max_tokens: 10_000,
            max_name_bytes: 256,
            max_reservations: 128,
            require_nonempty_strings: false,
        }
    }

    fn pad4(out: &mut Vec<u8>) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn push_begin(out: &mut Vec<u8>, name: &[u8]) {
        out.extend_from_slice(&BEGIN_NODE.to_be_bytes());
        out.extend_from_slice(name);
        out.push(0);
        pad4(out);
    }

    fn push_end_node(out: &mut Vec<u8>) {
        out.extend_from_slice(&END_NODE.to_be_bytes());
    }

    fn push_prop(out: &mut Vec<u8>, name_off: u32, val: &[u8]) {
        out.extend_from_slice(&PROP.to_be_bytes());
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
        out.extend_from_slice(&name_off.to_be_bytes());
        out.extend_from_slice(val);
        pad4(out);
    }

    fn push_end(out: &mut Vec<u8>) {
        out.extend_from_slice(&END.to_be_bytes());
    }

    fn build_blob(struct_data: &[u8], strings_data: &[u8]) -> Vec<u8> {
        let off_rsv = 40u32;
        let rsv = [0u8; 16];
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + struct_data.len() as u32;
        let total = off_strings + strings_data.len() as u32;
        let mut out = Vec::with_capacity(total as usize);
        for word in [
            MAGIC,
            total,
            off_struct,
            off_strings,
            off_rsv,
            VERSION,
            LAST_COMPATIBLE_VERSION,
            0,
            strings_data.len() as u32,
            struct_data.len() as u32,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&rsv);
        out.extend_from_slice(struct_data);
        out.extend_from_slice(strings_data);
        out
    }

    #[test]
    fn decodes_minimal_tree_and_relative_lookups() {
        let strings = b"compatible\0rev\0";
        let mut st = Vec::new();
        push_begin(&mut st, b"");
        push_prop(&mut st, 0, b"pico,phoenix\0qcom,sm8250\0");
        push_begin(&mut st, b"board-info");
        push_prop(&mut st, 11, b"evt\0");
        push_end_node(&mut st);
        push_end_node(&mut st);
        push_end(&mut st);

        let blob = build_blob(&st, strings);
        let fdt = parse(&blob, limits()).expect("valid v17 fdt");
        assert_eq!(
            fdt.root().properties["compatible"],
            b"pico,phoenix\0qcom,sm8250\0"
        );
        assert!(fdt.node_by_relative_path("board-info").is_some());
        assert_eq!(
            fdt.property_by_relative_path("board-info/rev"),
            Some(&b"evt\0"[..])
        );
        assert_eq!(fdt.property_by_relative_path("missing"), None);
    }

    #[test]
    fn rejects_trailing_bytes_duplicates_slashes_and_dot_names() {
        let strings = b"compatible\0a/b\0..\0";
        let mut ok = Vec::new();
        push_begin(&mut ok, b"");
        push_prop(&mut ok, 0, b"pico,phoenix\0");
        push_end_node(&mut ok);
        push_end(&mut ok);
        let mut trailing = build_blob(&ok, strings);
        trailing.extend_from_slice(b"junk");
        assert_eq!(parse(&trailing, limits()).unwrap_err(), FdtError::Header);

        let mut dup_prop = Vec::new();
        push_begin(&mut dup_prop, b"");
        push_prop(&mut dup_prop, 0, b"a\0");
        push_prop(&mut dup_prop, 0, b"b\0");
        push_end_node(&mut dup_prop);
        push_end(&mut dup_prop);
        assert_eq!(
            parse(&build_blob(&dup_prop, strings), limits()).unwrap_err(),
            FdtError::DuplicateProperty
        );

        let mut slash_node = Vec::new();
        push_begin(&mut slash_node, b"");
        push_begin(&mut slash_node, b"a/b");
        push_end_node(&mut slash_node);
        push_end_node(&mut slash_node);
        push_end(&mut slash_node);
        assert_eq!(
            parse(&build_blob(&slash_node, strings), limits()).unwrap_err(),
            FdtError::InvalidNodeName
        );

        let mut slash_prop = Vec::new();
        push_begin(&mut slash_prop, b"");
        push_prop(&mut slash_prop, 11, b"x\0");
        push_end_node(&mut slash_prop);
        push_end(&mut slash_prop);
        assert_eq!(
            parse(&build_blob(&slash_prop, strings), limits()).unwrap_err(),
            FdtError::InvalidPropertyName
        );

        let mut dotdot_prop = Vec::new();
        push_begin(&mut dotdot_prop, b"");
        push_prop(&mut dotdot_prop, 15, b"x\0");
        push_end_node(&mut dotdot_prop);
        push_end(&mut dotdot_prop);
        assert_eq!(
            parse(&build_blob(&dotdot_prop, strings), limits()).unwrap_err(),
            FdtError::InvalidPropertyName
        );
    }

    #[test]
    fn enforces_token_and_depth_caps() {
        let mut st = Vec::new();
        push_begin(&mut st, b"");
        for _ in 0..10 {
            st.extend_from_slice(&NOP.to_be_bytes());
        }
        push_end_node(&mut st);
        push_end(&mut st);
        let blob = build_blob(&st, b"");
        let mut tight = limits();
        tight.max_tokens = 8;
        assert_eq!(
            parse(&blob, tight).unwrap_err(),
            FdtError::TokenLimitExceeded
        );
        assert!(parse(&blob, limits()).is_ok());

        let mut deep = Vec::new();
        push_begin(&mut deep, b"");
        for i in 0..5u8 {
            push_begin(&mut deep, &[b'a' + i]);
        }
        for _ in 0..6 {
            push_end_node(&mut deep);
        }
        push_end(&mut deep);
        let deep_blob = build_blob(&deep, b"");
        let mut shallow = limits();
        shallow.max_depth = 4;
        assert_eq!(
            parse(&deep_blob, shallow).unwrap_err(),
            FdtError::NestingTooDeep
        );
    }
}
