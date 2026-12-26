// SPDX-License-Identifier: MIT
//! Synthetic inventory contract. Neither an archive reader nor launch authority.
use super::{HOST, PROBE};
type Row = (String, u32, u64, String);
const OLD: &str = "d639f7d9937bdaeba3dc71ff840cab4bea2347fcf33b29384d3e28917bf3adf4";
const PE: &str = "1bdb1b6fbcab5c42d04bab543d3a5ce4bdfd314152cb3c112d48ac3abb91d56b";
const BRIDGE: &str = "573cb146a12cd83f5c9d05848aeda5034e85d6cf218914b39a41a73fd6ba68af";

// Inputs to a future comparison must come from authenticated independent
// readbacks. The supervisor pin must be approved before examining the candidate.
fn delta(base: &[Row], candidate: &[Row], init: (u64, &str), fresh: &str) -> bool {
    if base.len() != 1846 || candidate.len() != base.len() || init.1 == OLD || init.0 == 0 {
        return false;
    }
    let mut found = [0; 4];
    for (a, b) in base.iter().zip(candidate) {
        if a.0 != b.0 || a.1 != b.1 {
            return false;
        }
        let pin = |mode, size, h: &str| a.1 == mode && a.2 == size && a.3 == h;
        let ok = match a.0.as_str() {
            "init" => {
                found[0] += 1;
                pin(0o100755, 5214752, OLD) && (b.2, b.3.as_str()) == init
            }
            "challenge" => {
                found[1] += 1;
                a.1 == 0o100400 && a.2 == 8 && b.2 == 8 && a.3 != fresh && b.3 == fresh
            }
            "probe.exe" => {
                found[2] += 1;
                a == b && pin(0o100755, 31744, PE)
            }
            path if path == &HOST[1..] => {
                found[3] += 1;
                a == b && pin(0o100755, 1055424, BRIDGE)
            }
            _ => a == b,
        };
        if !ok {
            return false;
        }
    }
    found == [1; 4]
}

#[test]
fn synthetic_preflight() {
    assert_eq!(PROBE, "/probe.exe");
    let mut base: Vec<Row> = (0..1846)
        .map(|i| (format!("synthetic/{i}"), 0o100644, 1, "unchanged".into()))
        .collect();
    base[0] = ("challenge".into(), 0o100400, 8, "old-label".into());
    base[1] = (HOST[1..].into(), 0o100755, 1055424, BRIDGE.into());
    base[2] = ("init".into(), 0o100755, 5214752, OLD.into());
    base[3] = ("probe.exe".into(), 0o100755, 31744, PE.into());
    let mut candidate = base.clone();
    candidate[0].3 = "different-label".into();
    candidate[2].2 = 5214761;
    candidate[2].3 = "review-pin".into();
    let ok = |rows: &[Row]| delta(&base, rows, (5214761, "review-pin"), "different-label");
    assert!(ok(&candidate));
    assert!(!ok(&base));
    assert!(!ok(&candidate[1..]));
    for i in [0, 1, 2, 3, 4, 1845] {
        let mut bad = candidate.clone();
        bad[i].1 ^= 1;
        assert!(!ok(&bad));
        let mut bad = candidate.clone();
        bad[i].2 += 1;
        assert!(!ok(&bad));
        let mut bad = candidate.clone();
        bad[i].3.push('x');
        assert!(!ok(&bad));
        let mut bad = candidate.clone();
        bad[i].0.push('x');
        assert!(!ok(&bad));
    }
    candidate.swap(42, 43);
    assert!(!ok(&candidate));
}
