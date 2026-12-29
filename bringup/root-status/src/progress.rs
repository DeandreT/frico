// SPDX-License-Identifier: MIT
//! On-request interface totals only. Never send the interface index or wall time.
use crate::psi::{clock_us, decimal};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

const COUNTERS: [&str; 6] = [
    "statistics/rx_bytes",
    "statistics/tx_bytes",
    "statistics/rx_errors",
    "statistics/tx_errors",
    "statistics/rx_dropped",
    "statistics/tx_dropped",
];

fn field(input: impl Read) -> Option<u64> {
    let mut text = String::new();
    if input.take(22).read_to_string(&mut text).ok()? > 21 {
        return None;
    }
    decimal(text.strip_suffix('\n')?)
}

fn read(name: &str) -> Option<u64> {
    field(
        File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(format!("/sys/class/net/wlan0/{name}"))
            .ok()?,
    )
}

#[derive(Default)]
struct State {
    origin: Option<i128>,
    index: Option<u64>,
}

impl State {
    fn sample(
        &mut self,
        mut get: impl FnMut(&str) -> Option<u64>,
        mut clock: impl FnMut(libc::clockid_t) -> Option<u64>,
    ) -> Option<String> {
        let start = clock(libc::CLOCK_MONOTONIC)?;
        // BOOTTIME includes suspend, as does realtime. Only send a relative offset.
        let real = clock(libc::CLOCK_REALTIME)?;
        let offset = i128::from(real) - i128::from(clock(libc::CLOCK_BOOTTIME)?);
        let index = get("ifindex")?;
        let changes = get("carrier_changes")?;
        let carrier = match get("carrier") {
            Some(0) => "0",
            Some(1) => "1",
            None => "?",
            _ => return None,
        };
        let mut values = String::new();
        for name in COUNTERS {
            values.push_str(&format!(" {}", get(name)?));
        }
        if get("carrier_changes")? != changes || get("ifindex")? != index {
            return None;
        }
        let end = clock(libc::CLOCK_MONOTONIC)?;
        if end < start {
            return None;
        }
        let shift = offset - *self.origin.get_or_insert(offset);
        let replaced = u8::from(self.index.replace(index).is_some_and(|old| old != index));
        Some(format!(
            "{start} {end} {shift} {replaced} {carrier} {changes}{values}"
        ))
    }
}

pub(super) fn sampler() -> impl FnMut() -> String {
    let mut state = State::default();
    move || {
        state
            .sample(read, clock_us)
            .unwrap_or_else(|| "unavailable".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_fields() {
        assert_eq!(field(&b"18446744073709551615\n"[..]), Some(u64::MAX));
        for bad in [
            "",
            "1",
            "00\n",
            "-1\n",
            "1\n2\n",
            "18446744073709551616\n",
            "18446744073709551615\nx",
        ] {
            assert_eq!(field(bad.as_bytes()), None);
        }
    }

    #[test]
    fn samples_are_lazy_and_hide_identity() {
        let mut state = State::default();
        let mut sample = |index, real, changed| {
            let mut clocks = [20, real, 10, 30].into_iter();
            let mut changes = [1, changed].into_iter();
            state.sample(
                |name| match name {
                    "ifindex" => Some(index),
                    "carrier_changes" => changes.next(),
                    "carrier" => None,
                    _ => Some(8),
                },
                |_| clocks.next(),
            )
        };
        assert_eq!(sample(777, 900, 1).unwrap(), "20 30 0 0 ? 1 8 8 8 8 8 8");
        assert_eq!(sample(778, 800, 1).unwrap(), "20 30 -100 1 ? 1 8 8 8 8 8 8");
        assert_eq!(sample(778, 800, 2), None);
    }
}
