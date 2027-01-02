// SPDX-License-Identifier: MIT
use crate::{EXE, Frame, LifetimeIssue, Refusal, RtSender, Summary};
use std::fs::Metadata;
use std::ops::Range;
use std::os::unix::fs::MetadataExt;

#[cfg(feature = "diagnostics")]
const LAUNCHER: &[u8] = b"/opt/steamvr/bin/linuxarm64/vrcompositor-launcher";
#[cfg(feature = "diagnostics")]
mod transition;
#[cfg(feature = "diagnostics")]
pub(super) use transition::resolve_replacement;

pub(super) struct Record {
    pid: u32,
    tid: u32,
    at: u64,
    kind: Kind,
}

enum Kind {
    LauncherExec,
    #[cfg(feature = "diagnostics")]
    LauncherMap {
        memory: Range<u64>,
        offset: u64,
    },
    #[cfg(feature = "diagnostics")]
    Conflict,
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
    (meta, launcher): (&Metadata, Option<&Metadata>),
    sender: Option<&RtSender>,
    events: &mut Vec<Record>,
) -> Result<(), Refusal> {
    use Refusal::Decode;
    while !data.is_empty() {
        let tag = word(data, 0).ok_or(Decode)?;
        let header = word(data, 4).ok_or(Decode)?;
        let len = (header >> 16) as usize;
        if len < 24 || !len.is_multiple_of(8) {
            return Err(Decode);
        }
        if events.len() >= 4096 {
            return Err(Refusal::Capacity);
        }
        let body = data.get(8..len).ok_or(Decode)?;
        data = &data[len..];
        let pid = word(body, 0).ok_or(Decode)?;
        if tag == 9 {
            events.push(sample(body, delivery, leaf, sender).ok_or(Decode)?);
            continue;
        }
        // sample_id_all appends TID and TIME to sideband records.
        let (b, suffix) = body.split_at(body.len() - 16);
        let at = wide(suffix, 8).ok_or(Decode)?;
        let mut tid = word(b, 4).ok_or(Decode)?;
        // Exec and executable mappings describe current. Fork sideband
        // instead carries the parent's sample ID and the child's body.
        if launcher.is_some()
            && (tag == 10 || (tag == 3 && header & (1 << 13) != 0))
            && (word(suffix, 0) != Some(pid) || word(suffix, 4) != Some(tid))
        {
            return Err(Decode);
        }
        let kind = match tag {
            3 => {
                if header & (1 << 13) == 0 {
                    continue;
                }
                let comm = name(b.get(8..).ok_or(Decode)?).ok_or(Decode)?;
                if launcher.is_some() && comm == b"vrcompositor-la" {
                    Kind::LauncherExec
                } else {
                    Kind::Exec(comm == b"vrcompositor")
                }
            }
            4 | 7 => {
                tid = word(b, 8).ok_or(Decode)?;
                wide(b, 16).ok_or(Decode)?;
                if tag == 4 { Kind::Exit } else { Kind::Fork }
            }
            10 if header & (1 << 14) == 0 => {
                let start = wide(b, 8).ok_or(Decode)?;
                let end = start
                    .checked_add(wide(b, 16).ok_or(Decode)?)
                    .ok_or(Decode)?;
                let path = name(b.get(64..).ok_or(Decode)?).ok_or(Decode)?;
                let matches = |m: &Metadata| {
                    word(b, 32) == Some(libc::major(m.dev()))
                        && word(b, 36) == Some(libc::minor(m.dev()))
                        && wide(b, 40) == Some(m.ino())
                };
                let prot = word(b, 56).ok_or(Decode)?;
                let offset = wide(b, 24).ok_or(Decode)?;
                let memory = start..end;
                let exact =
                    path == EXE.as_bytes() && matches(meta) && prot & libc::PROT_EXEC as u32 != 0;
                #[cfg(not(feature = "diagnostics"))]
                {
                    Kind::Map {
                        memory,
                        offset,
                        exact,
                    }
                }
                #[cfg(feature = "diagnostics")]
                if let Some(first) = launcher {
                    let target = path == EXE.as_bytes();
                    let proxy = path == LAUNCHER;
                    if memory.is_empty()
                        || !start.is_multiple_of(4096)
                        || !end.is_multiple_of(4096)
                        || !offset.is_multiple_of(4096)
                        || end > 1 << 52
                        || target != matches(meta)
                        || proxy != matches(first)
                        || ((target || proxy)
                            && (prot != (libc::PROT_EXEC | libc::PROT_READ) as u32
                                || word(b, 60) != Some(libc::MAP_PRIVATE as u32)))
                    {
                        Kind::Conflict
                    } else if proxy {
                        Kind::LauncherMap { memory, offset }
                    } else {
                        Kind::Map {
                            memory,
                            offset,
                            exact,
                        }
                    }
                } else {
                    Kind::Map {
                        memory,
                        offset,
                        exact,
                    }
                }
            }
            10 if launcher.is_some() => return Err(Decode),
            2 | 13 => return Err(Refusal::Loss), // LOST, LOST_SAMPLES
            5 | 6 => return Err(Refusal::Coverage), // THROTTLE, UNTHROTTLE
            _ => return Err(Decode),
        };
        events.push(Record { pid, tid, at, kind });
    }
    Ok(())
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

fn only(
    mut iter: impl Iterator<Item = u64>,
    missing: LifetimeIssue,
    multiple: LifetimeIssue,
) -> Result<u64, LifetimeIssue> {
    let value = iter.next().ok_or(missing)?;
    if iter.next().is_some() {
        return Err(multiple);
    }
    Ok(value)
}

// Join by monotonic time, never by read order across the per-CPU rings.
pub(super) fn resolve(
    all: &[Record],
    window: Range<u64>,
    site: &Range<u64>,
    detail: &mut Option<LifetimeIssue>,
) -> Result<Summary, Refusal> {
    use LifetimeIssue::*;
    use Refusal::{Mapping, SignalPair};
    let mut signals = all
        .iter()
        .filter(|e| matches!(e.kind, Kind::Generate { .. } | Kind::Deliver(_)));
    let (a, b) = (
        signals.next().ok_or(SignalPair)?,
        signals.next().ok_or(SignalPair)?,
    );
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
        return Err(SignalPair);
    };
    if signals.next().is_some() || code != received || g.pid != d.pid || g.at >= d.at {
        return Err(SignalPair);
    }
    let process = || all.iter().filter(|e| e.pid == g.pid);
    let mut lifetime = |issue| {
        *detail = Some(issue);
        Refusal::Lifetime
    };
    let exec = only(
        process()
            .filter(|e| matches!(e.kind, Kind::Exec(_) | Kind::LauncherExec))
            .map(|e| e.at),
        MissingExec,
        MultipleExecs,
    )
    .map_err(&mut lifetime)?;
    if !process().any(|e| e.tid == g.pid && matches!(e.kind, Kind::Exec(true))) {
        return Err(lifetime(WrongLeaderExec));
    }
    let mut leader_exit = None;
    for tid in [g.pid, g.tid, d.tid] {
        let thread = || process().filter(|e| e.tid == tid);
        let born = only(
            thread()
                .filter(|e| matches!(e.kind, Kind::Fork))
                .map(|e| e.at),
            MissingBirth,
            MultipleBirths,
        )
        .map_err(&mut lifetime)?;
        let exit = only(
            thread()
                .filter(|e| matches!(e.kind, Kind::Exit))
                .map(|e| e.at),
            MissingExit,
            MultipleExits,
        )
        .map_err(&mut lifetime)?;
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
        if !window.contains(&born) || !window.contains(&exit) {
            return Err(lifetime(OutsideWindow));
        }
        if born >= g.at {
            return Err(lifetime(BirthOrder));
        }
        if required_through >= exit {
            return Err(lifetime(ExitOrder));
        }
        if tid != g.pid && born < exec {
            return Err(lifetime(ThreadBeforeExec));
        }
        if born == exec || (tid == g.pid && born > exec) {
            return Err(lifetime(BirthOrder));
        }
    }
    let mut maps = process().filter(|e| matches!(e.kind, Kind::Map { exact: true, .. }));
    let mapping = maps.next().ok_or(Mapping)?;
    if maps.next().is_some() || mapping.at <= exec || mapping.at >= g.at {
        return Err(Mapping);
    }
    let Kind::Map { memory, offset, .. } = &mapping.kind else {
        return Err(Mapping);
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
            return Err(Mapping);
        }
    }
    let mut frame = Frame::Unknown;
    for (index, pc) in frames.iter().enumerate() {
        // ARM64 unwinding can emit a terminal zero link register.
        if *pc == 0 {
            break;
        }
        // AArch64 caller entries are return PCs; match the BL instruction.
        let address = if index == 0 {
            *pc
        } else {
            pc.checked_sub(4).ok_or(Mapping)?
        };
        if address % 4 == 0
            && memory.contains(&address)
            && site.contains(&offset.checked_add(address - memory.start).ok_or(Mapping)?)
        {
            frame = if index == 0 { Frame::Pc } else { Frame::Caller };
            break;
        }
    }
    Ok(Summary {
        pid: g.pid,
        timing: crate::Timing {
            cpu_soft: *cpu,
            armed: window.start,
            exec,
            generated: g.at,
            delivered: d.at,
            leader_exit: leader_exit.ok_or_else(|| lifetime(MissingExit))?,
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
