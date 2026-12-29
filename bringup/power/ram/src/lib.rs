// SPDX-License-Identifier: MIT AND Unlicense
// Frico interfaces and reporting: MIT. Ported pico4-fan control policy: Unlicense.
//! Awake, early-profile subset of overpressure/packages a78867170d00,
//! phoenix/pico4-power/pico4-fan. Callers own shutdown and board admission.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Worker, open_phoenix_uart};

mod consumer;
pub use consumer::consume_reports;

mod wire;
use wire::Fan;
pub use wire::Link;

use std::collections::VecDeque;
use std::time::Duration;

pub const PERIOD: Duration = Duration::from_millis(200);
const REFRESH: Duration = Duration::from_secs(10);
const TABLE: [(i32, u8); 6] = [
    (90_000, 75),
    (85_000, 60),
    (70_000, 45),
    (60_000, 30),
    (55_000, 30),
    (50_000, 30),
];

// Each Phoenix TSENS channel has a mainline and a stock name (pico4-fan).
const CHANNELS: [[&str; 2]; 14] = [
    ["cpu0-thermal", "cpu-0-0-usr"],
    ["cpu1-thermal", "cpu-0-1-usr"],
    ["cpu2-thermal", "cpu-0-2-usr"],
    ["cpu3-thermal", "cpu-0-3-usr"],
    ["cpu4-top-thermal", "cpu-1-0-usr"],
    ["cpu5-top-thermal", "cpu-1-1-usr"],
    ["cpu6-top-thermal", "cpu-1-2-usr"],
    ["cpu7-top-thermal", "cpu-1-3-usr"],
    ["cpu4-bottom-thermal", "cpu-1-4-usr"],
    ["cpu5-bottom-thermal", "cpu-1-5-usr"],
    ["cpu6-bottom-thermal", "cpu-1-6-usr"],
    ["cpu7-bottom-thermal", "cpu-1-7-usr"],
    ["gpu-top-thermal", "gpuss-0-usr"],
    ["gpu-bottom-thermal", "gpuss-1-usr"],
];

fn channel(name: &str) -> Option<usize> {
    let name = name.trim();
    CHANNELS.iter().position(|pair| pair.contains(&name))
}

fn table(mean: i32, last: Option<u8>) -> u8 {
    let lowest = TABLE.len() - 1;
    for (i, &(threshold, duty)) in TABLE.iter().enumerate() {
        if mean >= threshold {
            if i == lowest {
                return last.unwrap_or(duty);
            }
            return if i > 0 && last.is_some_and(|value| value > duty) {
                TABLE[i - 1].1
            } else {
                duty
            };
        }
    }
    TABLE[lowest].1
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Fault {
    Silent,
    Stalled,
}

#[derive(Debug)]
pub struct Report {
    pub current_zones: usize,
    pub hottest_now_mc: Option<i32>,
    pub hottest_mean_mc: Option<i32>,
    pub boosting: bool,
    pub target: u8,
    /// Last acknowledged duty and cycle time. Not a measurement of rotation.
    pub acknowledged: Option<(u8, Duration)>,
    /// Last successful RPM sample and cycle time; cleared on query failure.
    pub rpm: Option<(u16, Duration)>,
    pub fault: Option<Fault>,
    pub hot_warning: bool,
    /// Intent only. An independent battery emergency must never wait for this.
    pub request_power_off: bool,
}

#[derive(Default)]
pub struct Controller {
    zones: Vec<(usize, VecDeque<i32>)>,
    target: Option<u8>,
    boosting: bool,
    acknowledged: Option<(u8, Duration)>,
    failed_at: Option<Duration>,
    queried_at: Option<Duration>,
    rpm: Option<(u16, Duration)>,
    silent: bool,
    zeros: u32,
    hot_since: Option<Duration>,
    warned_at: Option<Duration>,
}

impl Controller {
    /// Supply thermal_zone indices and their type strings once, in zone order.
    pub fn discover<'a>(zones: impl IntoIterator<Item = (usize, &'a str)>) -> Self {
        Self {
            zones: zones
                .into_iter()
                .filter(|(_, name)| channel(name).is_some())
                .map(|(index, _)| (index, VecDeque::with_capacity(50)))
                .collect(),
            ..Self::default()
        }
    }

    /// One awake cycle. `now` is monotonic; readings are millidegrees Celsius.
    /// The caller schedules cycles independently of the sender and battery guard.
    pub fn cycle(
        &mut self,
        now: Duration,
        mut read_mc: impl FnMut(usize) -> Option<i32>,
        link: &mut impl Link,
    ) -> Report {
        let mut current_zones = 0;
        let mut hottest = None;
        let mut mean = None;
        for (id, history) in &mut self.zones {
            if let Some(t) = read_mc(*id).filter(|t| (1..200_000).contains(t)) {
                hottest = hottest.max(Some(t));
                if t <= 110_000 {
                    current_zones += 1;
                    if history.len() == 50 {
                        history.pop_front();
                    }
                    history.push_back(t);
                }
            }
            if !history.is_empty() {
                mean = mean.max(Some(history.iter().sum::<i32>() / history.len() as i32));
            }
        }
        self.boosting = hottest >= Some(95_000) || self.boosting && mean >= Some(90_000);
        let target = match mean {
            Some(t) if !self.boosting => table(t, self.target),
            _ => 100,
        };
        self.target = Some(target);
        let due =
            |at: Option<Duration>, interval| at.is_none_or(|t| now.saturating_sub(t) >= interval);
        let mut fan = Fan(link);
        if self
            .acknowledged
            .is_none_or(|(d, at)| d != target || due(Some(at), REFRESH))
            && due(self.failed_at, Duration::from_secs(1))
        {
            self.silent = !fan.set(target);
            if self.silent {
                self.failed_at = Some(now);
            } else {
                self.acknowledged = Some((target, now));
                self.failed_at = None;
            }
        }
        if due(self.queried_at, REFRESH) {
            self.queried_at = Some(now);
            self.rpm = fan.rpm().map(|rpm| (rpm, now));
            // Like the pinned daemon, the last transaction determines link health.
            self.silent = self.rpm.is_none();
            if let Some((rpm, _)) = self.rpm {
                if rpm == 0 && self.acknowledged.is_some_and(|(d, _)| d >= 30) {
                    self.zeros = self.zeros.saturating_add(1);
                } else {
                    self.zeros = 0;
                }
            }
        }
        let fault = if self.silent {
            Some(Fault::Silent)
        } else if self.zeros >= 3 {
            Some(Fault::Stalled)
        } else {
            None
        };
        let hot_warning = if mean >= Some(95_100) {
            let start = *self.hot_since.get_or_insert(now);
            now.saturating_sub(start) >= Duration::from_secs(120)
                && due(self.warned_at, Duration::from_secs(30))
        } else {
            self.hot_since = None;
            false
        };
        if hot_warning {
            self.warned_at = Some(now);
        }
        Report {
            current_zones,
            hottest_now_mc: hottest,
            hottest_mean_mc: mean,
            boosting: self.boosting,
            target,
            acknowledged: self.acknowledged,
            rpm: self.rpm,
            fault,
            hot_warning,
            request_power_off: hot_warning && fault.is_some(),
        }
    }
}
