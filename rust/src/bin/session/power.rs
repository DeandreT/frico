// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Read-only thermal, cooling, and battery telemetry gates.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::Check;
use super::board::outcome;
use super::devices;
use super::root::{Links, Root, quote, strict_int};
use super::services::{Service, Source};

const ZONES: [&str; 14] = [
    "cpu0-thermal",
    "cpu1-thermal",
    "cpu2-thermal",
    "cpu3-thermal",
    "cpu4-bottom-thermal",
    "cpu4-top-thermal",
    "cpu5-bottom-thermal",
    "cpu5-top-thermal",
    "cpu6-bottom-thermal",
    "cpu6-top-thermal",
    "cpu7-bottom-thermal",
    "cpu7-top-thermal",
    "gpu-bottom-thermal",
    "gpu-top-thermal",
];
const FAN_STATE: &str = "/run/pico4-fan/state.json";

fn read_int(root: &Root, path: &str, prefix: bool) -> Option<i64> {
    strict_int(&root.text(path, 64, prefix)?)
}

fn py_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::Bool(value)) => if *value { "True" } else { "False" }.to_owned(),
        Some(Value::String(value)) => quote(value),
        Some(other) => other.to_string(),
    }
}

pub(super) fn thermal(root: &Root) -> Check {
    let class = "/sys/class/thermal";
    let mut seen = BTreeSet::new();
    let mut invalid = Vec::new();
    let mut hot = Vec::new();
    let mut hottest: Option<(i64, String)> = None;
    for name in root
        .names(class)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.starts_with("thermal_zone"))
    {
        let dir = format!("{class}/{name}");
        let zone = root
            .text(&format!("{dir}/type"), 256, true)
            .unwrap_or_default();
        let zone = zone.trim();
        if !ZONES.contains(&zone) {
            continue;
        }
        let temp = read_int(root, &format!("{dir}/temp"), true);
        if let Some(value) = temp.filter(|value| (1..=110_000).contains(value)) {
            seen.insert(zone.to_owned());
            if hottest.as_ref().is_none_or(|(prev, _)| value > *prev) {
                hottest = Some((value, zone.to_owned()));
            }
            if value >= 95_100 {
                hot.push(format!("{zone}={:.1} C", value as f64 / 1000.0));
            }
        } else {
            invalid.push(format!(
                "{zone}={}",
                temp.map_or("None".to_owned(), |t| t.to_string())
            ));
        }
    }
    let mut errors = Vec::new();
    let missing: Vec<_> = ZONES.into_iter().filter(|z| !seen.contains(*z)).collect();
    if !missing.is_empty() {
        errors.push(format!(
            "missing or unreadable CPU/GPU TSENS zone(s) ({}/14 readable; missing: {}{})",
            seen.len(),
            missing[..missing.len().min(4)].join(", "),
            if missing.len() > 4 { "..." } else { "" }
        ));
    }
    if !invalid.is_empty() {
        errors.push(format!(
            "out-of-range/unreadable TSENS zone(s): {}",
            invalid.join(", ")
        ));
    }
    if !hot.is_empty() {
        errors.push(format!(
            "CPU/GPU sensor at/above upstream overheat threshold (95.1 C): {}",
            hot.join(", ")
        ));
    }
    let result = outcome(errors, || {
        let description = hottest.map_or_else(String::new, |(temp, zone)| {
            format!("{zone}={:.1} C", temp as f64 / 1000.0)
        });
        format!("All 14 CPU/GPU TSENS zones readable below 95.1 C (hottest {description}).")
    });
    Check::new(
        "thermal_zones",
        result,
        "Verify qcom-tsens exposes all 14 CPU/GPU thermal zones in 1..110000 mdegC below 95.1 C.",
    )
}

fn fan_state(root: &Root) -> Result<Map<String, Value>, String> {
    let entry = root
        .lookup(FAN_STATE, Links::Reject)
        .map_err(|e| format!("missing or unsafe {FAN_STATE} ({})", e.1))?;
    let raw = entry
        .read(32768, false)
        .map_err(|err| format!("unreadable {FAN_STATE} ({err})"))?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(state)) => Ok(state),
        Ok(_) => Err(format!("{FAN_STATE} root JSON must be an object")),
        Err(err) => Err(format!("invalid JSON in {FAN_STATE}: {err}")),
    }
}

fn check_state(state: &Map<String, Value>, pid: Option<u32>, now: f64, errors: &mut Vec<String>) {
    match state
        .get("time")
        .and_then(Value::as_f64)
        .filter(|time| time.is_finite())
    {
        None => errors.push("state.json missing finite numeric 'time' timestamp".to_owned()),
        Some(written) if !now.is_finite() || !(now - 5.0..=now + 5.0).contains(&written) => errors
            .push(format!(
                "state.json timestamp {written} outside +/-5.0 s freshness window"
            )),
        Some(_) => {}
    }
    let state_pid = state.get("pid").and_then(Value::as_i64);
    let unit = Service::Fan.unit();
    match (state_pid, pid) {
        (Some(value), Some(pid)) if value > 0 && value != i64::from(pid) => errors.push(format!(
            "state.json pid={value} does not match live {unit} pid={pid}"
        )),
        (Some(value), _) if value > 0 => {}
        _ => errors.push(format!(
            "state.json has invalid pid={}",
            py_value(state.get("pid"))
        )),
    }
    match state.get("sleep") {
        None => {
            errors.push("state.json missing required 'sleep' field (expected false)".to_owned())
        }
        Some(Value::Bool(false)) => {}
        other => errors.push(format!(
            "state.json must report sleep=false (got {})",
            py_value(other)
        )),
    }
    match state.get("error") {
        None => errors.push("state.json missing required 'error' field (expected null)".to_owned()),
        Some(Value::Null) => {}
        other => errors.push(format!(
            "pico4-fan reports MCU/UART error: {}",
            py_value(other)
        )),
    }
    let duty = state.get("duty").and_then(Value::as_i64);
    if !duty.is_some_and(|duty| (0..=100).contains(&duty)) {
        errors.push(format!(
            "state.json has invalid acknowledged duty={} (expected int 0..100)",
            py_value(state.get("duty"))
        ));
    }
    if let Some(rpm) = state.get("rpm") {
        if !rpm.is_null() && !rpm.as_i64().is_some_and(|rpm| rpm >= 0) {
            errors.push(format!(
                "state.json has invalid rpm={}",
                py_value(Some(rpm))
            ));
        } else if let Some(duty) = duty.filter(|&duty| duty >= 30)
            && !rpm.as_i64().is_some_and(|rpm| rpm > 0)
        {
            errors.push(format!(
                "fan stall or missing positive rpm at duty={duty}% (>= 30%): rpm={}",
                py_value(Some(rpm))
            ));
        }
    } else {
        errors.push("state.json missing required 'rpm' field".to_owned());
    }
    if let Some(target) = state.get("target").filter(|target| !target.is_null())
        && !target
            .as_i64()
            .is_some_and(|target| (0..=100).contains(&target))
    {
        errors.push(format!(
            "state.json has invalid target duty={}",
            py_value(Some(target))
        ));
    }
    if let Some(boost) = state.get("boost").filter(|value| !value.is_boolean()) {
        errors.push(format!(
            "state.json has non-boolean boost={}",
            py_value(Some(boost))
        ));
    }
    if let Some(profile) = state.get("profile")
        && !profile.as_str().is_some_and(|s| !s.trim().is_empty())
    {
        errors.push(format!(
            "state.json has invalid profile={}",
            py_value(Some(profile))
        ));
    }
    if let Some(reason) = state.get("reason") {
        match reason.as_str().map(str::trim) {
            Some("sleep" | "failsafe") => errors.push(format!(
                "pico4-fan is in non-normal state reason={}",
                py_value(Some(reason))
            )),
            Some(s) if !s.is_empty() => {}
            _ => errors.push(format!(
                "state.json has invalid reason={}",
                py_value(Some(reason))
            )),
        }
    }
}

pub(super) fn fan(root: &Root, now: f64, source: Source) -> Check {
    let mut errors = Vec::new();
    let uart = devices::uart(root, false)
        .map_err(|err| errors.push(err))
        .ok();
    let pid = Service::Fan
        .observe(root, source)
        .map_err(|err| errors.push(err))
        .ok();
    let state = fan_state(root).map_err(|err| errors.push(err)).ok();
    if let Some(state) = &state {
        check_state(state, pid, now, &mut errors);
    }
    Check::new(
        "cooling_fan_protection",
        outcome(errors, || {
            let field = |name| py_value(state.as_ref().and_then(|state| state.get(name)));
            let uart = uart.expect("uart evidence present when errors empty");
            format!(
                "Observed active pico4-fan.service (pid={}), fresh state.json (duty={}%, rpm={}, error=null, sleep=false), and bound GD32 UART1 /dev/ttyHS1 ({}:{}) without opening serial node (observation only; does not prove physical airflow/cooling).",
                pid.unwrap_or_default(),
                field("duty"),
                field("rpm"),
                uart.major,
                uart.minor,
            )
        }),
        "Outside this unprivileged session, ensure system-managed pico4-fan.service runs /usr/bin/pico4-fan run (no --dry-run/--no-state) with fresh /run/pico4-fan/state.json, error=null, sleep=false, valid duty 0..100, and positive rpm when duty>=30%.",
    )
}

const BATTERY: &str = "/sys/class/power_supply/battery";
const HOT_LIMIT: i64 = 590;

fn valid_status(status: Option<&str>) -> bool {
    matches!(
        status,
        Some("Charging" | "Discharging" | "Not charging" | "Full")
    )
}

pub(super) enum Sample {
    Dangerous,
    Unavailable,
    Protected(f64),
}

// The gauge temperature is cached by the driver. Never count repeated reads
// as independent confirmations. One explicit shutdown value suffices.
pub(super) fn sample(root: &Root, source: Source, now: impl FnOnce() -> f64) -> Sample {
    let temp = read_int(root, &format!("{BATTERY}/temp"), false);
    if temp.is_some_and(|t| t > HOT_LIMIT) {
        return Sample::Dangerous;
    }
    let cap = read_int(root, &format!("{BATTERY}/capacity"), false);
    if cap == Some(0) {
        return Sample::Dangerous;
    }
    let status = root.text(&format!("{BATTERY}/status"), 64, false);
    if !matches!(cap, Some(1..=100))
        || !matches!(temp, Some(-500..=HOT_LIMIT))
        || !valid_status(status.as_deref().map(str::trim))
        || Service::Battery.observe(root, source).is_err()
    {
        return Sample::Unavailable;
    }
    let Ok(pid) = Service::Fan.observe(root, source) else {
        return Sample::Unavailable;
    };
    let Ok(state) = fan_state(root) else {
        return Sample::Unavailable;
    };
    let mut errors = Vec::new();
    check_state(&state, Some(pid), now(), &mut errors);
    match state.get("time").and_then(Value::as_f64) {
        Some(stamp) if errors.is_empty() => Sample::Protected(stamp),
        _ => Sample::Unavailable,
    }
}

pub(super) fn battery(root: &Root, source: Source) -> (Check, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let pid = Service::Battery
        .observe(root, source)
        .map_err(|err| errors.push(err))
        .ok();
    let dir = BATTERY;
    let cap = read_int(root, &format!("{dir}/capacity"), false);
    let raw_status = root.text(&format!("{dir}/status"), 64, false);
    let status = raw_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let valid = valid_status(status);
    let temp = read_int(root, &format!("{dir}/temp"), false);
    match cap {
        Some(0) => errors.push("battery capacity 0% < upstream empty shutdown threshold (1%, applies even while charging)".to_owned()),
        Some(1..=100) => {}
        _ => errors.push(format!("missing or invalid {dir}/capacity ({})", cap.map_or("None".to_owned(), |c| c.to_string()))),
    }
    if !valid {
        errors.push(format!(
            "missing or invalid {dir}/status ({})",
            status.map_or("None".to_owned(), quote)
        ));
    }
    match temp {
        None => errors.push(format!("missing or invalid {dir}/temp (upstream battery-guard silently skips >59.0 C shutdown when temp is absent)")),
        Some(t) if t < -500 => errors.push(format!("battery temp {:.1} C is below the plausible minimum (-50.0 C)", t as f64 / 10.0)),
        Some(t) if t > HOT_LIMIT => errors.push(format!("battery temp {:.1} C > upstream overheat shutdown threshold (59.0 C, applies even while charging)", t as f64 / 10.0)),
        Some(t) if t >= 580 => warnings.push(format!("Battery temp {:.1} C reached upstream hot notice threshold (58.0 C; shutdown above 59.0 C).", t as f64 / 10.0)),
        Some(_) => {}
    }
    let raw_backlight = root.text("/sys/class/backlight/pico4-panel/bl_power", 64, true);
    let backlight = raw_backlight.as_deref().map(str::trim);
    if backlight.is_none() {
        warnings.push("Missing /sys/class/backlight/pico4-panel/bl_power (upstream battery-guard treats panel as on).".to_owned());
    }
    if let Some(cap) = cap.filter(|&cap| cap <= 4)
        && valid
        && status != Some("Charging")
    {
        if let Some(bl) = backlight.filter(|&bl| bl != "0") {
            errors.push(format!(
                "battery capacity {cap}% <= 4% with screen off (bl_power={}) and status={}",
                quote(bl),
                quote(status.unwrap_or_default())
            ));
        } else {
            warnings.push(format!("Battery capacity {cap}% is at/below 4% while not charging (upstream battery-guard shuts down if screen turns off)."));
        }
    }
    let result = outcome(errors, || {
        format!(
            "Observed active pico4-battery-guard.service (pid={}) and battery telemetry (capacity={}%, status={}, temp={:.1} C) (observation only; does not prove physical battery safety).",
            pid.unwrap_or_default(),
            cap.unwrap_or_default(),
            status.unwrap_or_default(),
            temp.unwrap_or_default() as f64 / 10.0
        )
    });
    (
        Check::new(
            "battery_protection",
            result,
            "Outside this unprivileged session, ensure system-managed pico4-battery-guard.service runs /usr/libexec/pico4/battery-guard (no --dry-run) and PM8150B battery capacity (1..100%), status, and temp (-50.0 to 59.0 C) are readable.",
        ),
        warnings,
    )
}
