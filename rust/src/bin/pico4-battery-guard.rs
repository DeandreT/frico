// SPDX-License-Identifier: MIT
//! Phoenix system service. The PM8150B driver owns JEITA and charge limits.

use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use device_tools::hardware::sysfs::{
    BATTERY_EMPTY_PCT, BATTERY_LOW_SCREEN_OFF_PCT, BATTERY_TEMP_NOTICE_DECIDEG_C,
    BATTERY_TEMP_OVERHEAT_DECIDEG_C,
};

const POLL: Duration = Duration::from_secs(5);
const OFF_DELAY: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Battery {
    level: Option<u8>,
    temp: Option<i64>,
    charging: Option<bool>,
    screen_off: bool,
}

impl Battery {
    fn read(class: &Path) -> Self {
        let dir = class.join("power_supply/battery");
        let value = |name| fs::read_to_string(dir.join(name)).ok();
        Self {
            level: value("capacity")
                .and_then(|s| s.trim().parse().ok())
                .filter(|&n| n <= 100),
            temp: value("temp").and_then(|s| s.trim().parse().ok()),
            charging: match value("status").as_deref().map(str::trim) {
                Some("Charging") => Some(true),
                Some("Discharging" | "Not charging" | "Full") => Some(false),
                _ => None,
            },
            screen_off: fs::read_to_string(class.join("backlight/pico4-panel/bl_power"))
                .is_ok_and(|s| matches!(s.trim(), "1" | "2" | "3" | "4")),
        }
    }
}

#[derive(Default)]
struct Guard {
    off_level: Option<u8>,
    low_since: Option<Instant>,
    hot: bool,
    missing: bool,
}

impl Guard {
    fn check(&mut self, b: Battery, now: Instant) -> Option<&'static str> {
        // Each critical reading stands alone, including on a weak USB supply.
        // A failed gauge poll makes temp return ENODATA until a later poll.
        if let Some(temp) = b.temp {
            if temp > BATTERY_TEMP_OVERHEAT_DECIDEG_C {
                return Some("battery above 59 C");
            }
            let hot = temp >= BATTERY_TEMP_NOTICE_DECIDEG_C;
            if hot && !self.hot {
                eprintln!("Battery at or above 58 C");
            }
            self.hot = hot;
        }
        if b.level.is_some_and(|n| n < BATTERY_EMPTY_PCT) {
            return Some("empty battery");
        }
        let missing = b.temp.is_none() || b.level.is_none() || b.charging.is_none();
        if missing != self.missing {
            eprintln!("Battery telemetry incomplete: {missing}");
            self.missing = missing;
        }
        if !b.screen_off {
            self.off_level = None;
            self.low_since = None;
            return None;
        }
        if b.charging == Some(true) {
            self.low_since = None;
        }
        let level = b.level?;
        let initial = *self.off_level.get_or_insert(level);
        if level > BATTERY_LOW_SCREEN_OFF_PCT {
            self.low_since = None;
            return None;
        }
        if b.charging? {
            return None;
        }
        if level < initial || now.duration_since(*self.low_since.get_or_insert(now)) >= OFF_DELAY {
            return Some("low battery with panel off");
        }
        None
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let dry = match (args.next(), args.next()) {
        (None, _) => false,
        (Some(s), None) if s == "--dry-run" => true,
        _ => return ExitCode::from(2),
    };
    if !dry
        && !fs::read("/sys/firmware/devicetree/base/compatible")
            .is_ok_and(|bytes| bytes.split(|&c| c == 0).any(|name| name == b"pico,phoenix"))
    {
        eprintln!("Expected a PICO 4 Phoenix device tree");
        return ExitCode::FAILURE;
    }
    let mut guard = Guard::default();
    loop {
        if let Some(reason) = guard.check(Battery::read(Path::new("/sys/class")), Instant::now()) {
            eprintln!("Battery guard: {reason}");
            if !dry
                && Command::new("/usr/bin/systemctl")
                    .args(["--no-block", "poweroff"])
                    .status()
                    .is_ok_and(|status| status.success())
            {
                return ExitCode::SUCCESS;
            }
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_critical_readings() {
        let mut guard = Guard::default();
        let now = Instant::now();
        for charging in [None, Some(true), Some(false)] {
            let sample = |level, temp| Battery {
                charging,
                level,
                temp,
                screen_off: false,
            };
            assert_eq!(guard.check(sample(None, None), now), None);
            assert_eq!(guard.check(sample(Some(1), Some(590)), now), None);
            assert_eq!(
                guard.check(sample(None, Some(591)), now),
                Some("battery above 59 C")
            );
            assert_eq!(
                guard.check(sample(Some(0), None), now),
                Some("empty battery")
            );
        }
    }

    #[test]
    fn off_delay_restarts_on_charging_and_wake() {
        let mut guard = Guard::default();
        let start = Instant::now();
        let mut check = |sec, level, screen_off, charging| {
            guard.check(
                Battery {
                    level: Some(level),
                    temp: None,
                    charging: Some(charging),
                    screen_off,
                },
                start + Duration::from_secs(sec),
            )
        };
        assert_eq!(check(0, 4, true, false), None);
        assert_eq!(check(59, 4, true, false), None);
        assert_eq!(check(60, 4, true, true), None);
        assert_eq!(check(65, 4, true, false), None);
        assert_eq!(check(120, 4, false, false), None);
        assert_eq!(check(130, 4, true, false), None);
        assert_eq!(check(189, 4, true, false), None);
        assert!(check(190, 4, true, false).is_some());
        assert_eq!(check(191, 5, false, false), None);
        assert_eq!(check(192, 5, true, false), None);
        assert!(check(193, 4, true, false).is_some());
    }
}
