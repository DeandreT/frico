// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Steam Frame ABI evidence, with the audit's permissive ELF table semantics.

use std::collections::BTreeSet;
use std::io;

use artifact_integrity::elf::{
    DT_NEEDED, DynamicEntry, EM_AARCH64, Header, PT_DYNAMIC, PT_INTERP, PT_LOAD, Section, Segment,
    Table, string_bytes,
};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Source, TextBudget, invalid};

const MAX_TABLE: u64 = 4 * 1024 * 1024;
const MAX_STRTAB: u64 = 2 * 1024 * 1024;
const MAX_NOTE: u64 = 65_536;
const STRING_LIMIT: usize = 512;
const PAGE_SIZE: u64 = 4096;

#[derive(Default, Serialize)]
struct Facts {
    elf_type: u16,
    entry_point: u64,
    interp: Option<String>,
    needed_libs: BTreeSet<String>,
    glibc_candidates: BTreeSet<String>,
    aarch64_features: Vec<&'static str>,
    load_alignments: BTreeSet<u64>,
    notes: Vec<String>,
    has_pt_load: bool,
    is_pie: bool,
    has_dynamic_deps: bool,
}

enum AuditError {
    Elf { detail: String, with_label: bool },
    Transport(io::Error),
}

impl From<io::Error> for AuditError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

type Result<T> = std::result::Result<T, AuditError>;

fn malformed(detail: String) -> AuditError {
    AuditError::Elf {
        detail,
        with_label: true,
    }
}

pub(super) fn inspect(source: &mut Source<'_>) -> io::Result<Value> {
    match facts(source) {
        Ok(facts) => serde_json::to_value(facts).map_err(|_| invalid()),
        Err(AuditError::Elf { detail, with_label }) => {
            Ok(json!({"error": detail, "with_label": with_label}))
        }
        Err(AuditError::Transport(error)) => Err(error),
    }
}

fn bounded_read(source: &mut Source<'_>, offset: u64, size: u64, label: &str) -> Result<Vec<u8>> {
    let file_size = source.len;
    if size > MAX_TABLE || offset.checked_add(size).is_none_or(|end| end > file_size) {
        return Err(AuditError::Elf {
            detail: format!(
                "{label} out of bounds (offset={offset}, size={size}, file_size={file_size})"
            ),
            with_label: false,
        });
    }
    Ok(source.read(offset, size as usize)?)
}

fn table(
    source: &mut Source<'_>,
    table: Table,
    maximum: u16,
    minimum_stride: usize,
    name: &str,
) -> Result<Vec<u8>> {
    if table.count > maximum {
        return Err(malformed(format!(
            "excessive {name} header count ({})",
            table.count
        )));
    }
    if table.count == 0 || table.offset == 0 {
        return Ok(Vec::new());
    }
    let abbreviation = if name == "program" { "ph" } else { "sh" };
    if usize::from(table.stride) < minimum_stride {
        return Err(malformed(format!(
            "invalid {abbreviation}entsize {}",
            table.stride
        )));
    }
    bounded_read(
        source,
        table.offset,
        table.byte_len(),
        &format!("{abbreviation}dr table"),
    )
}

fn facts(source: &mut Source<'_>) -> Result<Facts> {
    if source.len < Header::SIZE as u64 {
        return Err(malformed("truncated ELF64 header".into()));
    }
    let header = Header::decode(&source.read(0, Header::SIZE)?)
        .filter(|header| header.machine == EM_AARCH64)
        .ok_or_else(|| malformed("expected little-endian AArch64 ELF64".into()))?;
    let mut report = Facts {
        elf_type: header.kind,
        entry_point: header.entry,
        ..Facts::default()
    };
    let mut budget = TextBudget::default();
    let mut properties = 0;
    let programs = table(source, header.programs, 256, Segment::SIZE, "program")?;
    for (index, ph) in programs
        .chunks(usize::from(header.programs.stride).max(1))
        .enumerate()
    {
        let ph = Segment::decode(ph).ok_or_else(invalid)?;
        match ph.kind {
            PT_LOAD => load(&mut report, ph, index),
            PT_DYNAMIC if (1..=MAX_TABLE).contains(&ph.file_size) => {
                let bytes = bounded_read(source, ph.offset, ph.file_size, "PT_DYNAMIC")?;
                dynamic(&mut report, &bytes, &[], &mut budget)?;
            }
            PT_INTERP if ph.file_size != 0 => {
                let bytes = bounded_read(
                    source,
                    ph.offset,
                    ph.file_size.min(STRING_LIMIT as u64),
                    "PT_INTERP",
                )?;
                report.interp =
                    Some(budget.decode(string_bytes(&bytes, 0, STRING_LIMIT).unwrap_or_default())?);
            }
            4 if (1..=MAX_NOTE).contains(&ph.file_size) => {
                let bytes = bounded_read(source, ph.offset, ph.file_size, "PT_NOTE")?;
                properties |= gnu_properties(&bytes, ph.align);
            }
            _ => {}
        }
    }

    let sections = table(source, header.sections, 4096, Section::SIZE, "section")?;
    let sections = sections
        .chunks(usize::from(header.sections.stride).max(1))
        .map(|bytes| Section::decode(bytes).ok_or_else(invalid))
        .collect::<io::Result<Vec<_>>>()?;
    for &section in &sections {
        match section.kind {
            6 if (1..=MAX_TABLE).contains(&section.size) => {
                let strings = strtab(source, &sections, section.link)?;
                let bytes = bounded_read(source, section.offset, section.size, "SHT_DYNAMIC")?;
                dynamic(&mut report, &bytes, &strings, &mut budget)?;
            }
            0x6fff_fffe if (16..=MAX_TABLE).contains(&section.size) => {
                let strings = strtab(source, &sections, section.link)?;
                let bytes = bounded_read(source, section.offset, section.size, "SHT_GNU_verneed")?;
                versions(&mut report, &bytes, &strings, &mut budget)?;
            }
            7 if properties == 0 && (1..=MAX_NOTE).contains(&section.size) => {
                let bytes = bounded_read(source, section.offset, section.size, "SHT_NOTE")?;
                properties = gnu_properties(&bytes, section.align);
            }
            _ => {}
        }
    }
    report.aarch64_features = [(1, "BTI"), (4, "GCS"), (2, "PAC")]
        .into_iter()
        .filter_map(|(mask, feature)| (properties & mask != 0).then_some(feature))
        .collect();
    Ok(report)
}

fn load(report: &mut Facts, ph: Segment, index: usize) {
    report.has_pt_load = true;
    if ph.align != 0 {
        report.load_alignments.insert(ph.align);
    }
    if ph.offset % PAGE_SIZE != ph.address % PAGE_SIZE {
        report.notes.push(format!(
            "PT_LOAD[{index}] offset/vaddr misaligned for 4 KiB pages (p_offset=0x{:x}, p_vaddr=0x{:x})",
            ph.offset, ph.address
        ));
    }
    if ph.align != 0 && !ph.align.is_power_of_two() {
        report.notes.push(format!(
            "PT_LOAD[{index}] has non-power-of-two p_align={}",
            ph.align
        ));
    } else if ph.align != 0 && ph.align < PAGE_SIZE {
        report
            .notes
            .push(format!("PT_LOAD[{index}] p_align={} < 4096", ph.align));
    }
}

fn strtab(source: &mut Source<'_>, sections: &[Section], index: u32) -> Result<Vec<u8>> {
    match sections.get(index as usize) {
        Some(section) if section.kind == 3 && (1..=MAX_STRTAB).contains(&section.size) => {
            bounded_read(
                source,
                section.offset,
                section.size,
                &format!("strtab[{index}]"),
            )
        }
        _ => Ok(Vec::new()),
    }
}

fn dynamic(
    report: &mut Facts,
    bytes: &[u8],
    strings: &[u8],
    budget: &mut TextBudget,
) -> io::Result<()> {
    for entry in DynamicEntry::entries(bytes, DynamicEntry::SIZE) {
        match entry.tag {
            DT_NEEDED => {
                report.has_dynamic_deps = true;
                if let Some(name) =
                    string_bytes(strings, entry.value, STRING_LIMIT).filter(|s| !s.is_empty())
                {
                    report.needed_libs.insert(budget.decode(name)?);
                }
            }
            0x6fff_fffb if entry.value & 0x0800_0000 != 0 => report.is_pie = true,
            _ => {}
        }
    }
    Ok(())
}

fn versions(
    report: &mut Facts,
    bytes: &[u8],
    strings: &[u8],
    budget: &mut TextBudget,
) -> io::Result<()> {
    let mut offset = 0;
    for _ in 0..512 {
        let Some(header) = bytes
            .get(offset..)
            .and_then(|tail| tail.first_chunk::<16>())
        else {
            break;
        };
        let count = u16::from_le_bytes([header[2], header[3]]);
        let mut aux = offset + u32_at(header, 8);
        for _ in 0..count.min(512) {
            let Some(entry) = bytes.get(aux..).and_then(|tail| tail.first_chunk::<16>()) else {
                break;
            };
            if let Some(name) = string_bytes(strings, u32_at(entry, 8) as u64, STRING_LIMIT)
                .and_then(|name| name.strip_prefix(b"GLIBC_"))
                .filter(|name| !name.is_empty())
            {
                report.glibc_candidates.insert(budget.decode(name)?);
            }
            let next = u32_at(entry, 12);
            if next == 0 {
                break;
            }
            aux += next;
        }
        let next = u32_at(header, 12);
        if next == 0 {
            break;
        }
        offset += next;
    }
    Ok(())
}

fn gnu_properties(bytes: &[u8], align: u64) -> usize {
    let mut offset = 0;
    let align = if align >= 8 { 8 } else { 4 };
    let mut mask = 0;
    while let Some(note) = bytes
        .get(offset..)
        .and_then(|tail| tail.first_chunk::<12>())
    {
        offset += 12;
        let name_end = offset + u32_at(note, 0);
        let Some(name) = bytes.get(offset..name_end) else {
            break;
        };
        offset = name_end.next_multiple_of(align);
        let desc_end = offset + u32_at(note, 4);
        let Some(desc) = bytes.get(offset..desc_end) else {
            break;
        };
        offset = desc_end.next_multiple_of(align);
        if u32_at(note, 8) != 5
            || !name
                .strip_prefix(b"GNU")
                .is_some_and(|tail| tail.iter().all(|&b| b == 0))
        {
            continue;
        }
        let mut prop = 0;
        while let Some(header) = desc.get(prop..).and_then(|tail| tail.first_chunk::<8>()) {
            prop += 8;
            let end = prop + u32_at(header, 4);
            let Some(value) = desc.get(prop..end) else {
                break;
            };
            prop = end.next_multiple_of(8);
            if u32_at(header, 0) == 0xc000_0000 && value.len() >= 4 {
                mask |= u32_at(value, 0);
            }
        }
    }
    mask
}

fn u32_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}
