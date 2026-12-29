// SPDX-License-Identifier: MIT
//! PRESENT2: single-caller prefixes, never service or completion evidence.
#[cfg(test)]
pub(crate) mod tests;

const VERSION: u64 = 0xa2 << 56;
const CLOSED: u64 = 1 << 55;
const OVERLAP: u64 = 1 << 53;
const LOST: u64 = 1 << 21;
const WINDOWS: u64 = 0x3ffff << 24;
const CAPS: u64 = 7 << 42;
const FLAGS: [&str; 21] = [
    "wait",
    "returned",
    "zero",
    "timeout",
    "error",
    "entryrt",
    "returnrt",
    "interrupted",
    "cpu10",
    "cpu50",
    "cpu90",
    "counter",
    "read",
    "changed",
    "broken",
    "switch",
    "policy",
    "equal",
    "poll",
    "rt",
    "other",
];

pub(crate) fn snapshot() -> String {
    super::capture(|run, uid| super::read_slots(run, uid, c"frico-present-v2", classify))
}

fn threshold(bits: u64) -> Option<&'static str> {
    match bits & 7 {
        0 => Some("?"),
        1 => Some("10"),
        3 => Some("50"),
        7 => Some("90"),
        _ => None,
    }
}

fn classify(word: u64) -> String {
    project(word).unwrap_or_else(|| "invalid".into())
}

fn project(word: u64) -> Option<String> {
    let allowed = CLOSED | OVERLAP | CAPS | WINDOWS | ((1 << 22) - 1);
    let reason = word & (CAPS | LOST | OVERLAP);
    if word & !allowed != VERSION
        || reason.count_ones() > 1
        || (reason != 0) != (word & CLOSED != 0)
    {
        return None;
    }
    if reason == LOST || reason == OVERLAP {
        return (word & WINDOWS == 0)
            .then(|| if reason == LOST { "lost" } else { "overlap" }.into());
    }
    let has = |i: u32| word & (1u64 << i) != 0;
    let groups = has(17) || has(18);
    // A single owner cannot enter a second call while its first is pending.
    let pending_wait = has(0) && !has(1);
    let pending_read = has(11) && !has(12);
    if (!has(0) && (has(1) || has(2) || has(5)))
        || (!has(1) && [3, 4, 6, 7, 8, 9, 10, 18, 43].into_iter().any(has))
        || (has(3) && has(4))
        || (has(2) && has(3) && !has(18))
        || (has(12) && !has(11))
        || (!has(12) && (has(13) || has(14) || has(17) || has(44)))
        || (pending_wait && pending_read)
        || ((pending_wait || pending_read) && (has(43) || has(44)))
        || groups != (has(19) || has(20))
        || (has(15) && !groups)
        || (has(16) && !(has(19) && has(20)))
    {
        return None;
    }
    threshold(word >> 8)?;
    let budget = if has(42) {
        "time"
    } else if has(43) {
        "waits"
    } else if has(44) {
        "reads"
    } else {
        "unknown"
    };
    let flags = FLAGS
        .iter()
        .enumerate()
        .filter_map(|(i, &name)| has(i as u32).then_some(name))
        .collect::<Vec<_>>();
    let mut levels = Vec::new();
    for (i, kind) in [has(17), has(18), has(17) && has(18)]
        .into_iter()
        .enumerate()
    {
        for (j, sample) in [has(20), has(19)].into_iter().enumerate() {
            let level = threshold(word >> (24 + 6 * i + 3 * j))?;
            if level != "?" && !(kind && sample) {
                return None;
            }
            levels.push(level);
        }
    }
    if flags.is_empty() {
        return Some(format!("unknown/{budget}"));
    }
    Some(format!(
        "observed/{budget}/{}/{}",
        flags.join("-"),
        levels.join("/")
    ))
}
