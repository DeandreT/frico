// SPDX-License-Identifier: MIT
use super::{Kind, Range, Record, Refusal, Summary, resolve};
use crate::replacement::Evidence;

fn check_map(memory: &Range<u64>, offset: u64, load: &Range<u64>) -> bool {
    memory.start != 0
        && memory.start.is_multiple_of(4096)
        && offset == load.start
        && memory.end.checked_sub(memory.start) == Some(load.end - load.start)
}

// PERF_RECORD_EXIT ends one task. The pinned process can still be draining
// workers, including ones the signal-pair resolver does not otherwise join.
fn teardown_exit(events: &[Record], r: &Record, mapped: u64, leader_exit: u64) -> bool {
    if r.tid == 0 || r.tid == r.pid || !matches!(r.kind, Kind::Exit) {
        return false;
    }
    let worker = || events.iter().filter(|e| e.tid == r.tid);
    let mut births = worker().filter(|e| matches!(e.kind, Kind::Fork));
    let Some(birth) = births.next() else {
        return false;
    };
    births.next().is_none()
        && mapped < birth.at
        && birth.at < leader_exit
        && worker().filter(|e| matches!(e.kind, Kind::Exit)).count() == 1
        && worker().all(|e| e.pid == r.pid && e.at >= birth.at)
}

pub(crate) fn resolve_replacement(
    mut events: Vec<Record>,
    window: Range<u64>,
    site: &Range<u64>,
    pid: u32,
    live: [Range<u64>; 2],
    evidence: Evidence,
) -> Result<Summary, Refusal> {
    use Kind::*;
    use Refusal::{Lifetime, Mapping};
    let process = || events.iter().filter(|r| r.pid == pid);
    let one = |kind: fn(&Kind) -> bool, error| {
        let mut iter = process().filter(|r| kind(&r.kind));
        let record = iter.next().ok_or(error)?;
        if iter.next().is_some() || record.tid != pid {
            return Err(error);
        }
        Ok(record)
    };
    let launcher = one(|k| matches!(k, LauncherExec), Lifetime)?;
    let compositor = one(|k| matches!(k, Exec(_)), Lifetime)?;
    let first = one(|k| matches!(k, LauncherMap { .. }), Mapping)?;
    let second = one(|k| matches!(k, Map { exact: true, .. }), Mapping)?;
    let LauncherMap {
        memory: a,
        offset: x,
    } = &first.kind
    else {
        unreachable!()
    };
    let Map {
        memory: b,
        offset: y,
        ..
    } = &second.kind
    else {
        unreachable!()
    };
    let text_end = match evidence {
        Evidence::Strict(loads) => {
            if !check_map(a, *x, &loads[0]) || !check_map(b, *y, &loads[1]) {
                return Err(Mapping);
            }
            None
        }
        Evidence::Trimmed(images) => {
            for ((layout, base), (memory, offset)) in images.into_iter().zip([(a, *x), (b, *y)]) {
                if offset != 0
                    || memory.start != base
                    || base.checked_add(layout.reservation) != Some(memory.end)
                {
                    return Err(Mapping);
                }
            }
            let (image, base) = images[1];
            if site.end > image.text {
                return Err(Mapping);
            }
            Some(base.checked_add(image.text).ok_or(Mapping)?)
        }
    };
    let mut births = process().filter(|r| r.tid == pid && matches!(r.kind, Fork));
    let born = births.next().ok_or(Lifetime)?.at;
    let leader_exit = process()
        .find(|r| r.tid == pid && matches!(r.kind, Exit))
        .ok_or(Lifetime)?
        .at;
    if births.next().is_some()
        || !(born < launcher.at
            && launcher.at < first.at
            && first.at < live[0].start
            && live[0].start < live[0].end
            && live[0].end < compositor.at
            && compositor.at < second.at
            && second.at < live[1].start
            && live[1].start < live[1].end)
    {
        return Err(Lifetime);
    }
    for r in &events {
        if matches!(r.kind, Generate { .. } | Deliver(_)) && (r.pid != pid || r.at <= live[1].end) {
            return Err(Refusal::SignalPair);
        }
        if r.pid != pid {
            continue;
        }
        if r.at < born
            || (r.at > leader_exit
                && (!window.contains(&r.at) || !teardown_exit(&events, r, second.at, leader_exit)))
        {
            return Err(Lifetime);
        }
        // A nonleader exec can assume the leader's TID before COMM_EXEC.
        // Require a single-threaded launcher, including during replacement.
        if r.tid != pid && r.at <= second.at {
            return Err(Lifetime);
        }
        match &r.kind {
            Conflict => return Err(Mapping),
            Map {
                exact: false,
                memory,
                ..
            } => {
                let (reference, mapped) = if r.at < compositor.at {
                    (a, first.at)
                } else {
                    (b, second.at)
                };
                if r.at <= mapped || (memory.start < reference.end && reference.start < memory.end)
                {
                    return Err(Mapping);
                }
            }
            _ => {}
        }
    }
    // Check overlaps against the full reservation above. Only the surviving
    // file bytes, excluding last-page padding, can participate in attribution.
    if let Some(end) = text_end {
        for r in &mut events {
            if r.pid == pid
                && let Map {
                    exact: true,
                    memory,
                    ..
                } = &mut r.kind
            {
                memory.end = end;
            }
        }
    }
    // Only the proven launcher COMM is exempt from the single-exec rule.
    // Keep every signal, thread, and compositor mapping for strict resolution.
    events.retain(|r| r.pid != pid || !matches!(r.kind, LauncherExec));
    let summary = resolve(&events, window, site, &mut None)?;
    summary.timing_for(pid, live[1].end).ok_or(Lifetime)?;
    Ok(summary)
}
