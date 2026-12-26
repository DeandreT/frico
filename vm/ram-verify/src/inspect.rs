// SPDX-License-Identifier: MIT
//! Read only ELF program headers and the file-backed dynamic string table.
use crate::elf::*;
use std::ffi::CStr;

fn string(bytes: &[u8]) -> Option<&str> {
    let s = CStr::from_bytes_until_nul(bytes).ok()?.to_str().ok()?;
    (!s.is_empty() && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic())).then_some(s)
}

pub(super) fn inspect(data: &[u8]) -> Option<String> {
    let h = Header::decode(data)?;
    let p = h.programs;
    if data.len() > 32 << 20
        || h.machine != EM_AARCH64
        || h.ident_version != 1
        || h.version != 1
        || h.size != 64
        || !matches!(h.kind, 2 | 3)
        || p.stride != 56
        || !(1..=128).contains(&p.count)
    {
        return None;
    }
    let mut loads = Vec::new();
    let mut interp = None;
    let mut dynamic = None;
    for chunk in data[p.range(data.len())?]
        .as_chunks::<{ Segment::SIZE }>()
        .0
    {
        let s = Segment::decode(chunk)?;
        let file = &data[s.file_range(data.len())?];
        match s.kind {
            PT_LOAD if s.file_size <= s.memory_size => loads.push((s.address, file, s.flags)),
            PT_INTERP if interp.is_none() && file.len() <= 512 => {
                let name = string(file)?;
                if name.len() + 1 != file.len() {
                    return None;
                }
                interp = Some(name);
            }
            PT_DYNAMIC
                if dynamic.is_none() && file.len() <= 65536 && file.len().is_multiple_of(16) =>
            {
                dynamic = Some(file)
            }
            PT_LOAD | PT_INTERP | PT_DYNAMIC => return None,
            _ => (),
        }
    }
    if !loads
        .iter()
        .any(|(_, file, flags)| flags & 1 != 0 && !file.is_empty())
    {
        return None;
    }
    let mut report = crate::digest(data);
    let entry = h.entry != 0
        && h.entry.is_multiple_of(4)
        && loads.iter().any(|(start, file, flags)| {
            flags & 1 != 0
                && h.entry
                    .checked_sub(*start)
                    .is_some_and(|off| off.saturating_add(4) <= file.len() as u64)
        });
    if h.entry != 0 && !entry {
        return None;
    }
    if dynamic.is_some() {
        if h.kind != 3 {
            return None;
        }
        report.push_str(if entry { "\nentry yes" } else { "\nentry no" });
    }
    if let Some(i) = interp {
        report.push_str(&format!("\ninterp {i}"));
    }
    let Some(d) = dynamic else {
        return (interp.is_none() && entry && h.kind == 2).then(|| format!("{report}\nstatic"));
    };
    let entries: Vec<_> = DynamicEntry::entries(d, 16).collect();
    if entries.len() * 16 == d.len() {
        return None;
    }
    let unique = |tag| {
        let mut it = entries.iter().filter(|e| e.tag == tag);
        let v = it.next()?.value;
        it.next().is_none().then_some(v)
    };
    let addr = unique(5)?;
    let len = usize::try_from(unique(10)?).ok()?;
    let mut tables = loads.iter().filter_map(|(start, file, _)| {
        let off = usize::try_from(addr.checked_sub(*start)?).ok()?;
        file.get(off..off.checked_add(len)?)
    });
    let table = tables.next()?;
    if tables.next().is_some() || table.first() != Some(&0) {
        return None;
    }
    for e in entries {
        let kind = match e.tag {
            DT_NEEDED => "need",
            14 => "soname",
            0x6fff_fffb if e.value & 0x0800_0000 != 0 => {
                report.push_str("\npie yes");
                continue;
            }
            DT_RUNPATH => "run",
            DT_RPATH => "rpath",
            _ => continue,
        };
        let value = string(table.get(usize::try_from(e.value).ok()?..)?)?;
        report.push_str(&format!("\n{kind} {value}"));
        if report.len() > 16384 {
            return None;
        }
    }
    Some(report)
}

#[test]
fn bounded_elf() {
    let mut b = [0u8; 512];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (i, v) in [
        (16, 3u16),
        (18, 183),
        (20, 1),
        (24, 4),
        (32, 64),
        (52, 64),
        (54, 56),
        (56, 3),
        (64, 1),
        (68, 5),
        (96, 512),
        (104, 512),
        (120, 2),
        (128, 256),
        (152, 64),
        (176, 3),
        (184, 336),
        (208, 8),
        (256, 5),
        (264, 400),
        (272, 10),
        (280, 16),
        (288, 1),
        (296, 1),
    ] {
        b[i..i + 2].copy_from_slice(&v.to_le_bytes());
    }
    b[336..343].copy_from_slice(b"/lib/ld");
    b[401..408].copy_from_slice(b"libc.so");
    assert!(
        inspect(&b)
            .unwrap()
            .ends_with("\ninterp /lib/ld\nneed libc.so")
    );
    let mut library = b;
    library[288] = 14;
    assert!(inspect(&library).unwrap().ends_with("\nsoname libc.so"));
    for i in [0, 18, 24, 54, 343, 304, 296, 264] {
        let mut bad = b;
        bad[i] = 255;
        assert!(inspect(&bad).is_none(), "{i}");
    }
}
