// SPDX-License-Identifier: MIT
use crate::{EXE, Frame, RtSender, Summary};
use std::fs::Metadata;
use std::ops::Range;
use std::os::unix::fs::MetadataExt;

pub(super) struct Record {
    pid: u32,
    tid: u32,
    at: u64,
    kind: Kind,
}

enum Kind {
    Exec(bool),
    Fork,
    Exit,
    Map {
        memory: Range<u64>,
        offset: u64,
        exact: bool,
    },
    Generate {
        code: u32,
        rt: bool,
        cpu: bool,
        frames: Vec<u64>,
    },
    Deliver(u32),
}

fn word(b: &[u8], index: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(index..index + 4)?.try_into().ok()?,
    ))
}

fn wide(b: &[u8], index: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(index..index + 8)?.try_into().ok()?,
    ))
}

fn name(b: &[u8]) -> Option<&[u8]> {
    b.get(..b.iter().position(|v| *v == 0)?)
}

pub(super) fn read(
    mut data: &[u8],
    delivery: bool,
    leaf: u64,
    meta: &Metadata,
    sender: Option<&RtSender>,
    events: &mut Vec<Record>,
) -> Option<()> {
    while !data.is_empty() {
        let tag = word(data, 0)?;
        let header = word(data, 4)?;
        let len = (header >> 16) as usize;
        if len < 24 || !len.is_multiple_of(8) || events.len() >= 4096 {
            return None;
        }
        let body = data.get(8..len)?;
        data = &data[len..];
        let pid = word(body, 0)?;
        if tag == 9 {
            events.push(sample(body, delivery, leaf, sender)?);
            continue;
        }
        // sample_id_all appends TID and TIME to sideband records.
        let (b, suffix) = body.split_at(body.len() - 16);
        let at = wide(suffix, 8)?;
        let mut tid = word(b, 4)?;
        let kind = match tag {
            3 => {
                if header & (1 << 13) == 0 {
                    continue;
                }
                Kind::Exec(name(b.get(8..)?)? == b"vrcompositor")
            }
            4 | 7 => {
                tid = word(b, 8)?;
                wide(b, 16)?;
                if tag == 4 { Kind::Exit } else { Kind::Fork }
            }
            10 if header & (1 << 14) == 0 => {
                let start = wide(b, 8)?;
                let end = start.checked_add(wide(b, 16)?)?;
                let exact = name(b.get(64..)?)? == EXE.as_bytes()
                    && word(b, 32)? == libc::major(meta.dev())
                    && word(b, 36)? == libc::minor(meta.dev())
                    && wide(b, 40)? == meta.ino()
                    && word(b, 56)? & libc::PROT_EXEC as u32 != 0;
                Kind::Map {
                    memory: start..end,
                    offset: wide(b, 24)?,
                    exact,
                }
            }
            // Includes LOST, LOST_SAMPLES, THROTTLE and unknown formats.
            _ => return None,
        };
        events.push(Record { pid, tid, at, kind });
    }
    Some(())
}

fn sample(b: &[u8], delivery: bool, leaf: u64, sender: Option<&RtSender>) -> Option<Record> {
    let pid = word(b, 0)?;
    let tid = word(b, 4)?;
    let at = wide(b, 8)?;
    let count = wide(b, 16)?;
    if count > 256 || pid == 0 || tid == 0 {
        return None;
    }
    let mut cursor = 24;
    let mut user = false;
    let mut kernel = false;
    let mut previous = 0;
    let mut matched = false;
    let mut cpu = false;
    let mut frames = Vec::new();
    for index in 0..count {
        let pc = wide(b, cursor)?;
        cursor += 8;
        if pc >= u64::MAX - 4094 {
            // Only the initial kernel segment is authoritative. Never
            // resume kernel matching from a user-supplied frame value.
            kernel = index == 0 && pc == (-128i64) as u64;
            if user {
                return None;
            }
            user = pc == (-512i64) as u64; // PERF_CONTEXT_USER
        } else if kernel {
            matched |= sender
                .is_some_and(|s| s.send_signal_locked.contains(&previous) && pc == s.soft_return);
            cpu |= sender.is_some_and(|s| {
                s.send_signal_locked.contains(&previous) && Some(pc) == s.cpu_return
            });
            previous = pc;
        } else if user && !delivery && frames.len() < 12 {
            frames.push(pc);
        }
    }
    let size = word(b, cursor)? as usize;
    cursor += 4;
    let raw = b.get(cursor..cursor + size)?;
    cursor += size;
    if cursor + 8 != b.len() || wide(b, cursor)? != leaf || word(raw, 8)? != 24 {
        return None;
    }
    let code = word(raw, 16)?;
    let kind = if delivery {
        Kind::Deliver(code)
    } else {
        let target = word(raw, 36)?;
        if word(raw, 40)? != 1
            || word(raw, 44)? != 0
            || !matches!(code, 0 | 128)
            || target != if code == 128 { tid } else { pid }
        {
            return None;
        }
        Kind::Generate {
            code,
            rt: code == 128 && matched && !cpu,
            cpu: code == 128 && cpu && !matched,
            frames,
        }
    };
    Some(Record { pid, tid, at, kind })
}

fn only(mut iter: impl Iterator<Item = u64>) -> Option<u64> {
    let value = iter.next()?;
    iter.next().is_none().then_some(value)
}

// Join by monotonic time, never by read order across the per-CPU rings.
pub(super) fn resolve(all: &[Record], window: Range<u64>, site: &Range<u64>) -> Option<Summary> {
    let mut signals = all
        .iter()
        .filter(|e| matches!(e.kind, Kind::Generate { .. } | Kind::Deliver(_)));
    let (a, b) = (signals.next()?, signals.next()?);
    let (g, d) = if a.at < b.at { (a, b) } else { (b, a) };
    let (
        Kind::Generate {
            code,
            rt,
            cpu,
            frames,
        },
        Kind::Deliver(received),
    ) = (&g.kind, &d.kind)
    else {
        return None;
    };
    if signals.next().is_some() || code != received || g.pid != d.pid || g.at >= d.at {
        return None;
    }
    let process = || all.iter().filter(|e| e.pid == g.pid);
    let exec = only(
        process()
            .filter(|e| matches!(e.kind, Kind::Exec(_)))
            .map(|e| e.at),
    )?;
    if !process().any(|e| e.tid == g.pid && matches!(e.kind, Kind::Exec(true))) {
        return None;
    }
    let mut leader_exit = None;
    for tid in [g.pid, g.tid, d.tid] {
        let thread = || process().filter(|e| e.tid == tid);
        let born = only(
            thread()
                .filter(|e| matches!(e.kind, Kind::Fork))
                .map(|e| e.at),
        )?;
        let exit = only(
            thread()
                .filter(|e| matches!(e.kind, Kind::Exit))
                .map(|e| e.at),
        )?;
        if tid == g.pid {
            leader_exit = Some(exit);
        }
        // A queued group signal survives its sender. Only a distinct
        // nonleader sender may exit between generation and delivery.
        let required_through = if tid == g.pid || tid == d.tid {
            d.at
        } else {
            g.at
        };
        if !window.contains(&born)
            || !window.contains(&exit)
            || born >= g.at
            || required_through >= exit
            || (tid == g.pid && born >= exec)
            || (tid != g.pid && born <= exec)
        {
            return None;
        }
    }
    let mut maps = process().filter(|e| matches!(e.kind, Kind::Map { exact: true, .. }));
    let mapping = maps.next()?;
    if maps.next().is_some() || mapping.at <= exec || mapping.at >= g.at {
        return None;
    }
    let Kind::Map { memory, offset, .. } = &mapping.kind else {
        return None;
    };
    for record in process() {
        if let Kind::Map {
            memory: other,
            exact: false,
            ..
        } = &record.kind
            && record.at >= exec
            && record.at <= g.at
            && other.start < memory.end
            && memory.start < other.end
        {
            return None;
        }
    }
    let mut frame = Frame::Unknown;
    for (index, pc) in frames.iter().enumerate() {
        // ARM64 unwinding can emit a terminal zero link register.
        if *pc == 0 {
            break;
        }
        // AArch64 caller entries are return PCs; match the BL instruction.
        let address = if index == 0 { *pc } else { pc.checked_sub(4)? };
        if address % 4 == 0
            && memory.contains(&address)
            && site.contains(&offset.checked_add(address - memory.start)?)
        {
            frame = if index == 0 { Frame::Pc } else { Frame::Caller };
            break;
        }
    }
    Some(Summary {
        pid: g.pid,
        timing: crate::Timing {
            cpu_soft: *cpu,
            armed: window.start,
            exec,
            generated: g.at,
            delivered: d.at,
            leader_exit: leader_exit?,
            closed: window.end,
        },
        restart: false,
        different: g.tid != d.tid,
        kernel: *code == 128,
        rt: *rt,
        frame,
    })
}

#[cfg(test)]
mod tests;
