// SPDX-License-Identifier: MIT
//! Native loader policy over the shared ELF record decoder.

use std::os::unix::fs::FileExt;

use crate::elf::{self, DynamicEntry, EM_AARCH64, Header, PT_DYNAMIC, PT_INTERP, PT_LOAD, Segment};

use super::root::{Node, library_name};
use super::{Budget, Status};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PF_X: u32 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;
const DF_1_NODEFLIB: u64 = 0x800;
const MAX_PROGRAMS: u16 = 128;
const MAX_DYNAMIC: u64 = 64 * 1024;
const MAX_STRINGS: u64 = 256 * 1024;
const MAX_NEEDED: usize = 64;
const MAX_FILE: u64 = 512 * 1024 * 1024;
const MAX_PATH_STRING: usize = 512;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Program,
    Library,
    Interpreter,
}

#[derive(Default)]
pub(super) struct Metadata {
    pub interpreter: Option<String>,
    pub requires_interpreter: bool,
    pub needed: Vec<String>,
    pub runpath: Option<String>,
}

pub(super) fn read(
    node: &Node,
    offset: u64,
    size: usize,
    budget: &mut Budget,
) -> Result<Vec<u8>, Status> {
    if offset
        .checked_add(size as u64)
        .is_none_or(|end| end > node.len)
    {
        return Err(Status::MalformedElf);
    }
    budget.bytes(size)?;
    let mut bytes = vec![0; size];
    node.file
        .read_exact_at(&mut bytes, offset)
        .map_err(|_| Status::Unreadable)?;
    Ok(bytes)
}

fn segment_bytes(
    node: &Node,
    segment: Segment,
    cap: u64,
    budget: &mut Budget,
) -> Result<Vec<u8>, Status> {
    if segment.file_size == 0 {
        return Err(Status::MalformedElf);
    }
    if segment.file_size > cap {
        return Err(Status::BudgetExceeded);
    }
    read(node, segment.offset, segment.file_size as usize, budget)
}

fn terminated(bytes: &[u8], offset: u64, limit: usize) -> Result<&str, Status> {
    let raw = elf::string_bytes(bytes, offset, limit).ok_or(Status::MalformedElf)?;
    let start = usize::try_from(offset).map_err(|_| Status::MalformedElf)?;
    if raw.is_empty() || raw.len() == limit || bytes.get(start + raw.len()) != Some(&0) {
        return Err(Status::MalformedElf);
    }
    std::str::from_utf8(raw).map_err(|_| Status::MalformedElf)
}

fn file_offset(segments: &[Segment], address: u64, size: u64) -> Result<u64, Status> {
    let mut matches = segments
        .iter()
        .filter(|load| load.kind == PT_LOAD)
        .filter_map(|load| {
            let delta = address.checked_sub(load.address)?;
            (delta.checked_add(size)? <= load.file_size)
                .then(|| load.offset.checked_add(delta))
                .flatten()
        });
    let location = matches.next().ok_or(Status::MalformedElf)?;
    if matches.next().is_some() {
        return Err(Status::MalformedElf);
    }
    Ok(location)
}

fn unique(segments: &[Segment], kind: u32) -> Result<Option<Segment>, Status> {
    let mut found = segments
        .iter()
        .copied()
        .filter(|segment| segment.kind == kind);
    let first = found.next();
    if found.next().is_some() {
        return Err(Status::MalformedElf);
    }
    Ok(first)
}

fn dynamic(
    node: &Node,
    segments: &[Segment],
    segment: Segment,
    budget: &mut Budget,
) -> Result<(Metadata, u64), Status> {
    if file_offset(segments, segment.address, segment.file_size)? != segment.offset {
        return Err(Status::MalformedElf);
    }
    let records = segment_bytes(node, segment, MAX_DYNAMIC, budget)?;
    let chunks = records.chunks_exact(DynamicEntry::SIZE);
    if !chunks.remainder().is_empty() || !chunks.into_iter().any(|entry| entry[..8] == [0; 8]) {
        return Err(Status::MalformedElf);
    }
    let mut needed = Vec::new();
    let mut table = None;
    let mut size = None;
    let mut runpath = None;
    let mut flags = None;
    for entry in DynamicEntry::entries(&records, DynamicEntry::SIZE) {
        let slot = match entry.tag {
            DT_STRTAB => &mut table,
            DT_STRSZ => &mut size,
            elf::DT_RUNPATH => &mut runpath,
            DT_FLAGS_1 => &mut flags,
            elf::DT_NEEDED => {
                if needed.len() >= MAX_NEEDED {
                    return Err(Status::BudgetExceeded);
                }
                needed.push(entry.value);
                continue;
            }
            // RPATH inheritance, audit modules and ELF filter/auxiliary objects
            // are outside the selected search model.
            elf::DT_RPATH | 0x6fff_fefb | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff => {
                return Err(Status::UnsupportedSearch);
            }
            _ => continue,
        };
        if slot.replace(entry.value).is_some() {
            return Err(Status::MalformedElf);
        }
    }
    let flags = flags.unwrap_or_default();
    if flags & DF_1_NODEFLIB != 0 {
        return Err(Status::UnsupportedSearch);
    }
    let mut result = Metadata::default();
    if !needed.is_empty() || runpath.is_some() {
        let table = table.ok_or(Status::MalformedElf)?;
        let size = size.ok_or(Status::MalformedElf)?;
        if size > MAX_STRINGS {
            return Err(Status::BudgetExceeded);
        }
        let bytes = read(
            node,
            file_offset(segments, table, size)?,
            size as usize,
            budget,
        )?;
        for offset in needed {
            let name = terminated(&bytes, offset, 129)?;
            if !library_name(name) {
                return Err(Status::UnsafePath);
            }
            result.needed.push(name.to_owned());
        }
        if let Some(offset) = runpath {
            result.runpath = Some(terminated(&bytes, offset, MAX_PATH_STRING)?.to_owned());
        }
    }
    Ok((result, flags))
}

pub(super) fn inspect(node: &Node, kind: Kind, budget: &mut Budget) -> Result<Metadata, Status> {
    if node.len > MAX_FILE {
        return Err(Status::BudgetExceeded);
    }
    if node.len < Header::SIZE as u64 {
        return Err(Status::MalformedElf);
    }
    let bytes = read(node, 0, Header::SIZE, budget)?;
    let header = Header::decode(&bytes).ok_or(Status::UnsupportedElfFormat)?;
    if header.machine != EM_AARCH64 {
        return Err(if header.machine == 62 && matches!(kind, Kind::Program) {
            Status::TranslationRequired
        } else {
            Status::WrongAbi
        });
    }
    if header.size as usize != Header::SIZE
        || header.ident_version != 1
        || header.version != 1
        || header.programs.count == 0
        || header.programs.stride as usize != Segment::SIZE
        || header.programs.offset < Header::SIZE as u64
    {
        return Err(Status::MalformedElf);
    }
    if header.programs.count > MAX_PROGRAMS {
        return Err(Status::BudgetExceeded);
    }
    if !matches!(header.kind, ET_EXEC | ET_DYN)
        || matches!(kind, Kind::Library | Kind::Interpreter) && header.kind != ET_DYN
    {
        return Err(Status::UnsupportedElfFormat);
    }
    let programs = read(
        node,
        header.programs.offset,
        header.programs.byte_len() as usize,
        budget,
    )?;
    let segments: Vec<_> = programs
        .chunks_exact(Segment::SIZE)
        .filter_map(Segment::decode)
        .collect();
    let is_entry = |segment: &Segment| {
        segment.kind == PT_LOAD
            && segment.flags & PF_X != 0
            && header
                .entry
                .checked_sub(segment.address)
                .and_then(|delta| delta.checked_add(4))
                .is_some_and(|end| end <= segment.file_size)
    };
    if !segments
        .iter()
        .any(|segment| segment.kind == PT_LOAD && segment.memory_size > 0)
        || segments.iter().any(|segment| {
            (segment.file_size != 0 && segment.file_range(node.len as usize).is_none())
                || segment.kind == PT_LOAD
                    && (segment.file_size > segment.memory_size
                        || segment.address.checked_add(segment.memory_size).is_none()
                        || segment.align > 1
                            && (!segment.align.is_power_of_two()
                                || segment.address % segment.align
                                    != segment.offset % segment.align))
        })
    {
        return Err(Status::MalformedElf);
    }
    if !matches!(kind, Kind::Library)
        && (node.mode & 0o111 == 0
            || header.entry == 0
            || header.entry % 4 != 0
            || !segments.iter().any(is_entry))
    {
        return Err(Status::NotExecutable);
    }
    let interp = unique(&segments, PT_INTERP)?;
    let (mut meta, flags) = match unique(&segments, PT_DYNAMIC)? {
        Some(segment) => dynamic(node, &segments, segment, budget)?,
        None if interp.is_some() || !matches!(kind, Kind::Program) => {
            return Err(Status::MalformedElf);
        }
        None => (Metadata::default(), 0),
    };
    if let Some(segment) = interp {
        if !matches!(kind, Kind::Program) {
            return Err(Status::UnsupportedInterpreter);
        }
        let bytes = segment_bytes(node, segment, MAX_PATH_STRING as u64, budget)?;
        let path = terminated(&bytes, 0, MAX_PATH_STRING)?;
        if path.len() + 1 != bytes.len()
            || !matches!(
                path,
                "/lib/ld-linux-aarch64.so.1" | "/usr/lib/ld-linux-aarch64.so.1"
            )
        {
            return Err(Status::UnsupportedInterpreter);
        }
        meta.interpreter = Some(path[1..].to_owned());
    }
    meta.requires_interpreter = matches!(kind, Kind::Program)
        && (!meta.needed.is_empty() || header.kind == ET_DYN && flags & DF_1_PIE == 0);
    Ok(meta)
}
