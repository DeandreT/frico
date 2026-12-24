// SPDX-License-Identifier: MIT

use super::offline::Tree;
use super::tree::processes;
use super::{BATTERY_GUARD, Check, integer, quoted, shown, trim_python};

use crate::hardware::sysfs::{
    BATTERY_EMPTY_PCT, BATTERY_LOW_SCREEN_OFF_PCT, BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C,
    BATTERY_TEMP_NOTICE_DECIDEG_C, BATTERY_TEMP_OVERHEAT_DECIDEG_C,
};

const MIN_TEMP: i128 = BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C as i128;
const NOTICE: i128 = BATTERY_TEMP_NOTICE_DECIDEG_C as i128;
const HOT: i128 = BATTERY_TEMP_OVERHEAT_DECIDEG_C as i128;
const EMPTY: i128 = BATTERY_EMPTY_PCT as i128;
const LOW: i128 = BATTERY_LOW_SCREEN_OFF_PCT as i128;

const STATUS: [&str; 4] = ["Charging", "Discharging", "Not charging", "Full"];

fn decicelsius(value: i128) -> String {
    let magnitude = value.unsigned_abs();
    format!(
        "{}{}.{:01}",
        if value < 0 { "-" } else { "" },
        magnitude / 10,
        magnitude % 10
    )
}

pub(super) fn check(root: &Tree, live: bool, warnings: &mut Vec<String>) -> Check {
    let read = |name, complete: bool| {
        root.text(
            &format!("sys/class/power_supply/battery/{name}"),
            64,
            !complete,
        )
    };
    let capacity = integer(read("capacity", true).as_deref());
    let temperature = integer(read("temp", true).as_deref());
    let status = read("status", true);
    let status = status
        .as_deref()
        .map(trim_python)
        .filter(|value| !value.is_empty());
    let health = read("health", false);
    let health = health
        .as_deref()
        .map(trim_python)
        .filter(|value| !value.is_empty());
    let mut errors = Vec::new();

    if !capacity.is_some_and(|value| (0..=100).contains(&value)) {
        errors.push(format!(
            "missing or invalid /sys/class/power_supply/battery/capacity ({})",
            capacity.map_or_else(|| "None".to_owned(), |number| number.to_string())
        ));
    }
    let valid_status = status.filter(|s| STATUS.contains(s));
    if valid_status.is_none() {
        errors.push(format!(
            "missing or invalid /sys/class/power_supply/battery/status ({})",
            shown(status)
        ));
    }
    if let Some(value) = capacity.filter(|value| *value < EMPTY) {
        errors.push(format!(
            "battery capacity {value}% < upstream empty shutdown threshold ({EMPTY}%)"
        ));
    }

    match temperature {
        None => errors.push("missing or invalid /sys/class/power_supply/battery/temp (upstream battery-guard silently skips >59.0 C overheat shutdown when temp is absent)".into()),
        Some(value) if value < MIN_TEMP => errors.push(format!("battery temp {} C is below the plausible minimum (-50.0 C)", decicelsius(value))),
        Some(value) if value > HOT => errors.push(format!("battery temp {} C > upstream overheat shutdown threshold (59.0 C)", decicelsius(value))),
        Some(value) if value >= NOTICE => warnings.push(format!("Battery temperature {} C reached upstream hot notice threshold (58.0 C; shutdown above 59.0 C).", decicelsius(value))),
        _ => {}
    }
    if let Some(value) = health.filter(|value| *value != "Good") {
        warnings.push(format!(
            "Battery JEITA health reports {} (non-Good thermal zone).",
            quoted(value)
        ));
    }

    let backlight = root.text("sys/class/backlight/pico4-panel/bl_power", 64, true);
    let backlight = backlight.as_deref().map(trim_python);
    if backlight.is_none() {
        warnings.push("Missing /sys/class/backlight/pico4-panel/bl_power: battery-guard treats screen as on (<=4% screen-off shutdown disabled).".into());
    }
    if let (Some(value), Some(status)) = (
        capacity.filter(|value| *value <= LOW),
        valid_status.filter(|status| *status != "Charging"),
    ) {
        if matches!(backlight, None | Some("0")) {
            warnings.push(format!("Battery capacity {value}% is at/below {LOW}% while not charging (upstream battery-guard shuts down if screen turns off)."));
        } else {
            errors.push(format!(
                "battery capacity {value}% <= {LOW}% with screen off (bl_power={}) and status={}",
                shown(backlight),
                quoted(status)
            ));
        }
    }
    if live {
        let candidates = processes(root, BATTERY_GUARD);
        if !candidates.iter().any(|(_, dry_run)| !dry_run) {
            errors.push(if let Some((pid, _)) = candidates.first() {
                format!("battery-guard is running only in --dry-run mode (pid={pid}); shutdown guard inactive")
            } else {
                format!("no active {BATTERY_GUARD} process found in /proc")
            });
        }
    }
    let id = "battery_protection";
    if let (true, Some(capacity), Some(status), Some(temperature)) =
        (errors.is_empty(), capacity, valid_status, temperature)
    {
        let (guard, note) = if live {
            (" & guard", "")
        } else {
            ("", " (static-only; live battery-guard daemon NOT checked)")
        };
        Check::pass(
            id,
            format!(
                "Battery telemetry{guard} verified (capacity={capacity}%, status={status}, temp={} C, health={}){note}.",
                decicelsius(temperature),
                health.unwrap_or("unspecified")
            ),
        )
    } else {
        Check::block(
            id,
            errors.join("; "),
            Some(
                "Ensure pico4-pm8150b-battery exposes readable capacity/status/temp within safe limits and pico4-battery-guard.service is actively running (not --dry-run).",
            ),
        )
    }
}
