// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! The policy shared by physical PID 1, the isolated fixture, and offline tests.

use std::time::Duration;

// These canonical Linux thermal names match rust/src/hardware/sysfs.rs.
pub const TSENS: [&str; 14] = [
    "cpu0-thermal",
    "cpu1-thermal",
    "cpu2-thermal",
    "cpu3-thermal",
    "cpu4-top-thermal",
    "cpu5-top-thermal",
    "cpu6-top-thermal",
    "cpu7-top-thermal",
    "cpu4-bottom-thermal",
    "cpu5-bottom-thermal",
    "cpu6-bottom-thermal",
    "cpu7-bottom-thermal",
    "gpu-top-thermal",
    "gpu-bottom-thermal",
];
pub const PMIC: [&str; 3] = ["pm8150-thermal", "pm8150b-thermal", "pm8150l-thermal"];
pub const BATTERY_COMPATIBLE: &str = "pico,phoenix-pm8150b-battery";
pub const DT_MAX: usize = 4096;
pub const ATTR_MAX: usize = 256;
pub const SAMPLE_PERIOD: Duration = Duration::from_millis(200);
pub const FIRST_SAMPLE_LIMIT: Duration = Duration::from_secs(1);
pub const SAMPLE_FRESHNESS: Duration = Duration::from_millis(750);
pub const HARD_DEADLINE: Duration = Duration::from_secs(15);
pub const OUTPUT_BUDGET: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Requested,
    Deadline,
    Clock,
    Mount,
    IncompatibleBoard,
    BlockDevice,
    SampleStalled,
    SamplerLost,
    ThermalScan,
    MissingThermal,
    InvalidThermal,
    DuplicateThermal,
    TsensHot,
    PmicHot,
    MissingBattery,
    InvalidBattery,
    BatteryHot,
    BatteryLow,
    NoUdc,
    Gadget,
    FixtureInvalid,
}

impl Stop {
    pub fn code(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Deadline => "deadline",
            Self::Clock => "clock",
            Self::Mount => "mount",
            Self::IncompatibleBoard => "incompatible_board",
            Self::BlockDevice => "block_device",
            Self::SampleStalled => "sample_stalled",
            Self::SamplerLost => "sampler_lost",
            Self::ThermalScan => "thermal_scan",
            Self::MissingThermal => "missing_thermal",
            Self::InvalidThermal => "invalid_thermal",
            Self::DuplicateThermal => "duplicate_thermal",
            Self::TsensHot => "tsens_hot",
            Self::PmicHot => "pmic_hot",
            Self::MissingBattery => "missing_battery",
            Self::InvalidBattery => "invalid_battery",
            Self::BatteryHot => "battery_hot",
            Self::BatteryLow => "battery_low",
            Self::NoUdc => "no_udc",
            Self::Gadget => "gadget",
            Self::FixtureInvalid => "fixture_invalid",
        }
    }
}

pub fn compatible_tokens(raw: &[u8]) -> Option<impl Iterator<Item = &str>> {
    let text = std::str::from_utf8(raw.strip_suffix(&[0])?).ok()?;
    if text.is_empty()
        || raw.len() > DT_MAX
        || text
            .split('\0')
            .any(|token| token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()))
    {
        return None;
    }
    Some(text.split('\0'))
}

pub fn is_phoenix(raw: &[u8]) -> bool {
    let Some(tokens) = compatible_tokens(raw) else {
        return false;
    };
    let mut phoenix = false;
    let mut sm8250 = false;
    for token in tokens {
        let lower = token.to_ascii_lowercase();
        if [
            "qemu", "virt", "sm8650", "deckard", "kona-mtp", "goldfish", "ranchu",
        ]
        .iter()
        .any(|foreign| lower.contains(foreign))
        {
            return false;
        }
        phoenix |= token == "pico,phoenix";
        sm8250 |= token == "qcom,sm8250";
    }
    phoenix && sm8250
}

pub fn attribute(raw: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(raw).ok()?.trim();
    if value.is_empty() || raw.len() > ATTR_MAX || value.contains(['\0', '\r', '\n']) {
        return None;
    }
    Some(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charge {
    Charging,
    Discharging,
    NotCharging,
    Full,
}

impl Charge {
    pub fn check(
        capacity: Option<&[u8]>,
        status: Option<&[u8]>,
        temperature: Option<&[u8]>,
    ) -> Result<Self, Stop> {
        let (Some(capacity), Some(status), Some(temperature)) = (capacity, status, temperature)
        else {
            return Err(Stop::MissingBattery);
        };
        let capacity = number(capacity, 0..=100).ok_or(Stop::InvalidBattery)?;
        let temperature = number(temperature, -500..=1000).ok_or(Stop::InvalidBattery)?;
        let charge = match attribute(status) {
            Some("Charging") => Charge::Charging,
            Some("Discharging") => Charge::Discharging,
            Some("Not charging") => Charge::NotCharging,
            Some("Full") => Charge::Full,
            _ => return Err(Stop::InvalidBattery),
        };
        if temperature >= 580 {
            return Err(Stop::BatteryHot);
        }
        if capacity <= 4 {
            return Err(Stop::BatteryLow);
        }
        Ok(charge)
    }
}

fn number(raw: &[u8], range: std::ops::RangeInclusive<i32>) -> Option<i32> {
    let value = attribute(raw)?.parse().ok()?;
    range.contains(&value).then_some(value)
}

#[derive(Default)]
pub struct Temperatures {
    tsens: [bool; TSENS.len()],
    pmic: [bool; PMIC.len()],
}

impl Temperatures {
    pub fn add(
        &mut self,
        name: &str,
        temperature: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<(), Stop> {
        let (zones, index, limit, cutoff, hot) =
            if let Some(index) = TSENS.iter().position(|zone| *zone == name) {
                (&mut self.tsens[..], index, 110_000, 80_000, Stop::TsensHot)
            } else if let Some(index) = PMIC.iter().position(|zone| *zone == name) {
                (&mut self.pmic[..], index, 200_000, 95_000, Stop::PmicHot)
            } else {
                return Ok(());
            };
        if zones[index] {
            return Err(Stop::DuplicateThermal);
        }
        let value = temperature()
            .and_then(|raw| number(&raw, 1..=limit))
            .ok_or(Stop::InvalidThermal)?;
        if value >= cutoff {
            return Err(hot);
        }
        zones[index] = true;
        Ok(())
    }

    pub fn finish(self) -> Result<(), Stop> {
        if self.tsens.into_iter().chain(self.pmic).all(|seen| seen) {
            Ok(())
        } else {
            Err(Stop::MissingThermal)
        }
    }
}

pub fn clock_stop(now: Duration, started: Duration, last_sample: Option<Duration>) -> Option<Stop> {
    if now >= HARD_DEADLINE - OUTPUT_BUDGET {
        return Some(Stop::Deadline);
    }
    let expires = last_sample.map_or(started + FIRST_SAMPLE_LIMIT, |last| last + SAMPLE_FRESHNESS);
    (now >= expires).then_some(Stop::SampleStalled)
}

pub fn gadget_window(now: Duration, last_sample: Option<Duration>, stopping: bool) -> bool {
    !stopping
        && now + Duration::from_millis(100) < HARD_DEADLINE
        && last_sample.is_some_and(|last| sample_is_fresh(last, now))
}

pub fn sample_is_fresh(start: Duration, now: Duration) -> bool {
    now.checked_sub(start)
        .is_some_and(|age| age < SAMPLE_FRESHNESS)
}

#[derive(Default)]
pub enum Declaration {
    #[default]
    Absent,
    Disabled,
    Enabled,
}

impl Declaration {
    pub fn observe(&mut self, enabled: bool) {
        if enabled {
            *self = Self::Enabled;
        } else if matches!(self, Self::Absent) {
            *self = Self::Disabled;
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Disabled => "declared_disabled",
            Self::Enabled => "declared",
        }
    }
}

pub fn dt_node_enabled(parent_enabled: bool, status: Option<&[u8]>) -> Option<bool> {
    if !parent_enabled {
        return Some(false);
    }
    match status {
        None | Some(b"okay\0" | b"ok\0") => Some(true),
        Some(b"disabled\0" | b"reserved\0" | b"fail\0") => Some(false),
        Some(raw) => {
            let text = std::str::from_utf8(raw.strip_suffix(b"\0")?).ok()?;
            text.strip_prefix("fail-")
                .filter(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_graphic()))
                .map(|_| false)
        }
    }
}

pub fn ncm_status(flags: Option<u32>) -> &'static str {
    match flags {
        Some(flags) if flags & 1 != 0 => "unexpected_up", // Linux IFF_UP
        Some(_) => "registered_down",
        None => "not_observed",
    }
}
