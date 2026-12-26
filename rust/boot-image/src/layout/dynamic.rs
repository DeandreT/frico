// SPDX-License-Identifier: MIT
//! Phoenix Linux scans static children, then dynamic allocations, then /memreserve/.

use super::{Error, MAX_DTB, PAGE64, PHYS_LIMIT, Result, Span, normalize_spans, require};
use crate::fdt::DynamicReservation;

// Sweep disjoint banks and sorted static children once. Keep each uncovered
// header fragment with the full gap in which an allocation could straddle it.
fn exposed(ram: &[Span], early: &[Span], header: &[Span]) -> Vec<(Span, Span)> {
    let mut result = Vec::new();
    let mut header = header;
    let mut gap = |lo: u64, hi: u64| {
        if lo >= hi {
            return;
        }
        while let Some(&span) = header.first() {
            if span.0 >= hi {
                break;
            }
            if span.1 > lo {
                result.push((Span(lo, hi), Span(lo.max(span.0), hi.min(span.1))));
            }
            if span.1 > hi {
                break;
            }
            header = &header[1..];
        }
    };
    let mut early = early;
    for &Span(start, end) in ram {
        let mut cursor = start.max(PAGE64);
        while let Some(&span) = early.first() {
            if span.0 >= end {
                break;
            }
            gap(cursor, span.0);
            cursor = cursor.max(span.1);
            if cursor >= end {
                break;
            }
            early = &early[1..];
        }
        gap(cursor, end);
    }
    result
}

pub(super) fn check(
    ram: &[Span],
    early: &[Span],
    header: &[Span],
    requests: &[DynamicReservation],
) -> Result<()> {
    if header.is_empty() || requests.is_empty() {
        return Ok(());
    }
    let fragments = exposed(ram, &normalize_spans(early), &normalize_spans(header));
    // Overlapping windows can visit the same fragments repeatedly. Bound total
    // visits across the tree; never merge windows to invent a larger placement.
    let mut budget = MAX_DTB / 4;
    for request in requests {
        for &window in &request.windows {
            // MEMBLOCK_ALLOC_NOLEAKTRACE (1) substitutes the runtime limit.
            let window = if window.1 == 1 {
                Span(0, PHYS_LIMIT)
            } else {
                window
            };
            let first = fragments.partition_point(|(_, h)| h.1 <= window.0);
            for &(gap, h) in &fragments[first..] {
                if h.0 >= window.1 {
                    break;
                }
                budget = budget
                    .checked_sub(1)
                    .ok_or(Error("handoff DTB: dynamic reservation comparison limit"))?;
                // [s,s+size) intersects h iff s < h.end and s+size > h.start.
                let lo = gap
                    .0
                    .max(window.0)
                    .max(h.0.saturating_sub(request.size - 1));
                let start = lo
                    .checked_next_multiple_of(request.alignment)
                    .ok_or(Error("handoff DTB: invalid dynamic alignment"))?;
                let end = gap.1.min(window.1);
                require(
                    start >= h.1 || end.saturating_sub(start) < request.size,
                    "handoff DTB: dynamic allocation may overlap header-only reservation",
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_aligned_allocations_in_one_window_can_collide() {
        let base = PHYS_LIMIT - 0x10000;
        let bank = Span(base, PHYS_LIMIT);
        let possible = |windows: &[Span], header, size| {
            let request = DynamicReservation {
                size,
                alignment: 0x4000,
                windows: windows.to_vec(),
            };
            check(&[bank], &[], &[header], &[request]).is_err()
        };
        let last = Span(PHYS_LIMIT - 1, PHYS_LIMIT);
        assert!(possible(&[bank], last, 0xc000));
        assert!(possible(&[Span(0, 1)], last, 0xc000));
        assert!(!possible(&[Span(0, 2)], last, 0xc000));
        assert!(possible(&[Span(0, 2), bank], last, 0xc000));
        assert!(!possible(&[Span(base + 0x4001, PHYS_LIMIT)], last, 0xc000));
        assert!(!possible(
            &[Span(base, base + 0x8000), Span(base + 0x8000, PHYS_LIMIT)],
            last,
            0xc000
        ));
        assert!(!possible(&[bank], Span(base - 1, base), 0xc000));
        assert!(!possible(
            &[bank],
            Span(base + 0x1000, base + 0x4000),
            0x1000
        ));
        assert!(possible(
            &[bank],
            Span(base + 0x1000, base + 0x4001),
            0x1000
        ));
        assert!(!possible(&[Span(0, PHYS_LIMIT)], last, PHYS_LIMIT));
    }

    #[test]
    fn bound_repeated_window_visits_across_requests() {
        let bank = Span(0x1000, 0x2000);
        let header: Vec<_> = (0x1000..0x1800)
            .step_by(2)
            .map(|n| Span(n, n + 1))
            .collect();
        let request = || DynamicReservation {
            size: 0x2000,
            alignment: 1,
            windows: vec![bank; 257],
        };
        assert!(check(&[bank], &[], &header, &[request()]).is_ok());
        assert!(check(&[bank], &[], &header, &[request(), request()]).is_err());
    }

    #[test]
    fn gaps_and_covered_header_bytes_do_not_join_banks() {
        let banks = [Span(0x1000, 0x4000), Span(0x6000, 0xa000)];
        let header = [Span(0, 0x9000)];
        let early = [Span(0x2000, 0x7000)];
        assert_eq!(
            exposed(&banks, &early, &header),
            [
                (Span(0x1000, 0x2000), Span(0x1000, 0x2000)),
                (Span(0x7000, 0xa000), Span(0x7000, 0x9000)),
            ]
        );
        let request = DynamicReservation {
            size: 0x4000,
            alignment: 1,
            windows: vec![Span(0, PHYS_LIMIT)],
        };
        assert!(check(&banks, &early, &header, &[request]).is_ok());
    }
}
