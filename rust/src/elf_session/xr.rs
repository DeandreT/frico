// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! XR session ELF structure and direct linkage checks; no dependency resolution.

use std::collections::BTreeSet;
use std::io;

use artifact_integrity::elf::{
    DT_NEEDED, DT_RPATH, DT_RUNPATH, DynamicEntry, EM_AARCH64, Header, PT_LOAD, Section, Segment,
    string_bytes,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Source, TextBudget, invalid};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const FACTORY: &str = "HmdDriverFactory";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Options {
    expect_shared_object: bool,
    parse_dynamic: bool,
    check_exports: Vec<String>,
    require_executable_entry: bool,
}

pub(super) fn inspect(source: &mut Source<'_>, options: Options) -> io::Result<Value> {
    let nbytes = source.len;
    if nbytes > MAX_FILE {
        return Err(invalid());
    }
    let not_elf = || {
        json!({
            "ok": false, "code": "not_elf", "detail": "missing ELF magic or file < 64 bytes"
        })
    };
    if nbytes < Header::SIZE as u64 {
        return Ok(not_elf());
    }
    let data = source.read(0, Header::SIZE)?;
    if !data.starts_with(b"\x7fELF") {
        return Ok(not_elf());
    }
    let Some(header) = Header::decode(&data).filter(|header| header.ident_version == 1) else {
        return Ok(json!({
            "ok": false, "code": "wrong_elf_format", "detail": format!(
                "expected ELF64 LSB v1, got class={} data={} ver={}", data[4], data[5], data[6]
            )
        }));
    };
    let machine = match header.machine {
        3 => "x86".into(),
        40 => "ARM32".into(),
        62 => "x86_64".into(),
        EM_AARCH64 => "AArch64".into(),
        243 => "RISC-V".into(),
        other => format!("machine({other})"),
    };
    let report = |code: &str, detail: String| json!({"ok": false, "code": code, "machine": machine, "detail": detail});
    if header.version != 1 {
        return Ok(report(
            "wrong_elf_format",
            format!("expected ELF e_version=1, got {}", header.version),
        ));
    }
    if header.machine != EM_AARCH64 {
        let mut wrong = report(
            "wrong_elf_arch",
            format!("expected AArch64 (183), got {machine} ({})", header.machine),
        );
        wrong["e_machine"] = json!(header.machine);
        return Ok(wrong);
    }
    let e_type = header.kind;
    if options.expect_shared_object && e_type != 3 {
        return Ok(report(
            "wrong_elf_type",
            format!("expected ET_DYN (3), got e_type={e_type}"),
        ));
    }
    if !options.expect_shared_object && !matches!(e_type, 2 | 3) {
        return Ok(report(
            "wrong_elf_type",
            format!("expected ET_EXEC/ET_DYN, got e_type={e_type}"),
        ));
    }

    let bad = |detail| report("invalid_elf_structure", detail);
    let short = |detail| report("truncated_elf", detail);
    if usize::from(header.size) < Header::SIZE {
        return Ok(bad(format!(
            "invalid ELF64 header size e_ehsize={}",
            header.size
        )));
    }
    let ph = header.programs;
    if ph.offset < Header::SIZE as u64
        || usize::from(ph.stride) < Segment::SIZE
        || !(1..=4096).contains(&ph.count)
    {
        return Ok(bad(format!(
            "missing or invalid ELF64 program header table (e_phoff={}, e_phentsize={}, e_phnum={})",
            ph.offset, ph.stride, ph.count
        )));
    }
    let end = end_of(ph.offset, ph.byte_len());
    if end > u128::from(nbytes) {
        return Ok(short(format!(
            "ELF64 program header table truncated ({end} > {nbytes} bytes)"
        )));
    }
    let programs = source.read(ph.offset, ph.byte_len() as usize)?;
    let mut load_count = 0;
    let mut entry_file_backed = false;
    for (i, raw) in programs.chunks_exact(usize::from(ph.stride)).enumerate() {
        let ph = Segment::decode(raw).ok_or_else(invalid)?;
        let end = end_of(ph.offset, ph.file_size);
        if ph.file_size > 0 && end > u128::from(nbytes) {
            return Ok(short(format!(
                "ELF64 program segment {i} (type={}) truncated ({end} > {nbytes} bytes)",
                ph.kind
            )));
        }
        if ph.kind != PT_LOAD {
            continue;
        }
        if ph.file_size > ph.memory_size {
            return Ok(bad(format!(
                "ELF64 PT_LOAD segment {i} has p_filesz ({}) > p_memsz ({})",
                ph.file_size, ph.memory_size
            )));
        }
        if ph.offset > nbytes {
            return Ok(short(format!(
                "ELF64 PT_LOAD segment {i} offset past EOF ({} > {nbytes})",
                ph.offset
            )));
        }
        load_count += u32::from(ph.file_size != 0);
        entry_file_backed |= ph.flags & 1 != 0
            && ph.file_size >= 4
            && header
                .entry
                .checked_sub(ph.address)
                .is_some_and(|offset| offset <= ph.file_size - 4);
    }
    if load_count == 0 {
        return Ok(bad(
            "ELF64 image has no file-backed loadable PT_LOAD segment".into(),
        ));
    }
    if options.require_executable_entry
        && (header.entry == 0 || header.entry % 4 != 0 || !entry_file_backed)
    {
        return Ok(report("invalid_elf_entry",
            "AArch64 entry must be nonzero, aligned, and backed by four bytes in an executable PT_LOAD.".into()
        ));
    }

    let mut sections = Vec::new();
    let sh = header.sections;
    if sh.offset != 0 || sh.count != 0 {
        if sh.offset < Header::SIZE as u64
            || usize::from(sh.stride) < Section::SIZE
            || sh.count == 0
        {
            return Ok(bad(format!(
                "invalid ELF64 section header table (e_shoff={}, e_shentsize={}, e_shnum={})",
                sh.offset, sh.stride, sh.count
            )));
        }
        let end = end_of(sh.offset, sh.byte_len());
        if end > u128::from(nbytes) {
            return Ok(short(format!(
                "ELF64 section header table truncated ({end} > {nbytes} bytes)"
            )));
        }
        let table = source.read(sh.offset, sh.byte_len() as usize)?;
        for (i, raw) in table.chunks_exact(usize::from(sh.stride)).enumerate() {
            let section = Section::decode(raw).ok_or_else(invalid)?;
            let end = end_of(section.offset, section.size);
            if section.kind != 8 && section.size > 0 && end > u128::from(nbytes) {
                return Ok(short(format!(
                    "ELF64 section {i} (type={}) truncated ({end} > {nbytes} bytes)",
                    section.kind
                )));
            }
            sections.push(section);
        }
    }

    let mut detail = DynamicEvidence::new(&options.check_exports);
    if options.parse_dynamic {
        detail.inspect(source, &sections)?;
    }
    let mut result = json!({
        "ok": true, "code": "ok", "machine": machine, "e_type": e_type, "size_bytes": nbytes,
        "pt_load_segments": load_count, "dt_needed": detail.needed, "dt_rpaths": detail.rpaths,
        "has_hmd_driver_factory": detail.factory
    });
    if !options.check_exports.is_empty() {
        let (present, missing): (Vec<_>, Vec<_>) = options
            .check_exports
            .iter()
            .partition(|name| detail.present.contains(name.as_str()));
        result["present_exports"] = json!(present);
        result["missing_exports"] = json!(missing);
    }
    Ok(result)
}

fn end_of(offset: u64, size: u64) -> u128 {
    u128::from(offset) + u128::from(size)
}

struct DynamicEvidence<'a> {
    needed: Vec<String>,
    rpaths: Vec<String>,
    names: BTreeSet<&'a str>,
    present: BTreeSet<&'a str>,
    factory: bool,
    max_name: usize,
    budget: TextBudget,
}

impl<'a> DynamicEvidence<'a> {
    fn new(names: &'a [String]) -> Self {
        Self {
            needed: Vec::new(),
            rpaths: Vec::new(),
            names: names.iter().map(String::as_str).collect(),
            present: BTreeSet::new(),
            factory: false,
            max_name: names
                .iter()
                .map(String::len)
                .fold(FACTORY.len(), usize::max),
            budget: TextBudget::default(),
        }
    }

    fn inspect(&mut self, source: &mut Source<'_>, sections: &[Section]) -> io::Result<()> {
        for section in sections
            .iter()
            .filter(|section| matches!(section.kind, 6 | 11) && section.size > 0)
        {
            let Some(strings) = sections.get(section.link as usize) else {
                continue;
            };
            // Preserve the legacy slice semantics even for a link to SHT_NOBITS.
            let start = source.len.min(strings.offset);
            let len = (source.len - start).min(strings.size);
            let strings = source.read(start, len as usize)?;
            let bytes = source.read(section.offset, section.size as usize)?;
            let stride = usize::try_from(section.entry_size).unwrap_or(usize::MAX);
            if section.kind == 6 {
                self.dependencies(&bytes, &strings, stride)?;
            } else {
                self.symbols(&bytes, &strings, stride);
            }
        }
        Ok(())
    }

    fn dependencies(&mut self, bytes: &[u8], strings: &[u8], stride: usize) -> io::Result<()> {
        for entry in DynamicEntry::entries(bytes, stride) {
            if !matches!(entry.tag, DT_NEEDED | DT_RPATH | DT_RUNPATH) {
                continue;
            }
            let Some(name) = self
                .budget
                .read_string(strings, entry.value)?
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if entry.tag == DT_NEEDED {
                self.needed.push(self.budget.decode(name)?);
            } else {
                for path in name
                    .split(|byte| *byte == b':')
                    .filter(|part| !part.is_empty())
                {
                    self.rpaths.push(self.budget.decode(path)?);
                }
            }
        }
        Ok(())
    }

    fn symbols(&mut self, bytes: &[u8], strings: &[u8], stride: usize) {
        for entry in bytes
            .chunks(stride.max(24))
            .map_while(<[u8]>::first_chunk::<24>)
        {
            if !matches!(entry[4] >> 4, 1 | 2) || entry[6..8] == [0, 0] {
                continue;
            }
            let offset = u32::from_le_bytes(entry[..4].try_into().unwrap());
            let Some(name) = string_bytes(strings, u64::from(offset), self.max_name + 1)
                .filter(|s| !s.is_empty() && s.len() <= self.max_name)
            else {
                continue;
            };
            let name = String::from_utf8_lossy(name);
            self.factory |= name == FACTORY;
            if let Some(found) = self.names.take(name.as_ref()) {
                self.present.insert(found);
            }
        }
    }
}
