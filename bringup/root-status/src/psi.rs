// SPDX-License-Identifier: MIT
//! Fixed system PSI totals. No triggers, averages on the wire or per-task data.
use std::fs::File;
use std::io::Read;

pub(super) fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn total(row: &str, kind: &str) -> Option<u64> {
    let mut fields = row.split(' ');
    if fields.next()? != kind {
        return None;
    }
    for prefix in ["avg10=", "avg60=", "avg300="] {
        let (whole, fraction) = fields.next()?.strip_prefix(prefix)?.split_once('.')?;
        let n = decimal(whole)?;
        if n > 100
            || (n == 100 && fraction != "00")
            || fraction.len() != 2
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
    }
    let value = decimal(fields.next()?.strip_prefix("total=")?)?;
    fields.next().is_none().then_some(value)
}

fn totals(input: impl Read, cpu: bool) -> Option<(u64, Option<u64>)> {
    let mut text = String::new();
    if input.take(257).read_to_string(&mut text).ok()? > 256 {
        return None;
    }
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let some = total(lines.next()?, "some")?;
    match lines.next() {
        None if cpu => Some((some, None)),
        Some(line) if lines.next().is_none() => {
            let full = total(line, "full")?;
            (full <= some).then_some((some, Some(full)))
        }
        _ => None,
    }
}

fn project<R: Read>(
    mut open: impl FnMut(&str) -> Option<R>,
    mut now: impl FnMut() -> Option<u64>,
) -> Option<String> {
    let start = now()?;
    let (cpu, _) = totals(open("/proc/pressure/cpu")?, true)?;
    let (mem, Some(mem_full)) = totals(open("/proc/pressure/memory")?, false)? else {
        return None;
    };
    let (io, Some(io_full)) = totals(open("/proc/pressure/io")?, false)? else {
        return None;
    };
    let end = now()?;
    (end >= start).then(|| format!("{start} {end} {cpu} {mem} {mem_full} {io} {io_full}"))
}

fn monotonic_us() -> Option<u64> {
    clock_us(libc::CLOCK_MONOTONIC)
}

pub(super) fn clock_us(clock: libc::clockid_t) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable and only consumed on success.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    u64::try_from(ts.tv_sec)
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(u64::try_from(ts.tv_nsec).ok()? / 1000)
}

pub(super) fn snapshot() -> String {
    project(|path| File::open(path).ok(), monotonic_us).unwrap_or_else(|| "unavailable".into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    const SOME: &str = "some avg10=0.00 avg60=0.01 avg300=2.00 total=12\n";
    const FULL: &str = "full avg10=0.00 avg60=0.00 avg300=0.00 total=3\n";

    pub(crate) fn fixture() -> String {
        let mut clock = [100, 110].into_iter();
        project(
            |path| {
                let row = match path {
                    "/proc/pressure/cpu" => SOME.to_owned(),
                    "/proc/pressure/memory" => format!("{SOME}{FULL}"),
                    "/proc/pressure/io" => format!("{SOME}{FULL}").replace("12", "17"),
                    _ => unreachable!(),
                };
                Some(std::io::Cursor::new(row))
            },
            || clock.next(),
        )
        .unwrap()
    }

    #[test]
    fn fixed_projection_and_gaps() {
        assert_eq!(fixture(), "100 110 12 12 3 17 3");
        let valid = format!("{SOME}{FULL}");
        assert_eq!(totals(valid.as_bytes(), true), Some((12, Some(3))));
        assert_eq!(totals(SOME.as_bytes(), false), None);
        for missing in 0..3 {
            let mut i = 0;
            assert!(
                project(
                    |_| {
                        i += 1;
                        (i != missing + 1).then_some(valid.as_bytes())
                    },
                    || Some(1)
                )
                .is_none()
            );
        }
        let mut clock = [2, 1].into_iter();
        assert!(project(|_| Some(valid.as_bytes()), || clock.next()).is_none());
        assert!(project(|_| Some(valid.as_bytes()), || None).is_none());
    }

    #[test]
    fn reject_malformed_or_partial() {
        for bad in [
            format!("{SOME}{SOME}"),
            format!("{FULL}{SOME}"),
            format!("{SOME}{FULL}{FULL}"),
            SOME.trim_end().into(),
            SOME.replace("12", "-1"),
            SOME.replace("12", "18446744073709551616"),
            SOME.replace("0.01", "100.01"),
            SOME.replace("avg60", "avg10"),
            SOME.replace("12", "1 total=2"),
            format!("{SOME}{}", "x".repeat(257)),
            format!("{SOME}{FULL}").replace("total=3", "total=13"),
        ] {
            assert!(totals(bad.as_bytes(), true).is_none());
        }
        let zero = SOME.replace("12", "0");
        assert_eq!(totals(zero.as_bytes(), true), Some((0, None)));
    }
}
