// SPDX-License-Identifier: MIT
//! Read-only battery and panel backlight telemetry from the confined root.

use std::os::fd::BorrowedFd;

use crate::common::FricoError;

use super::{
    BATTERY_EMPTY_PCT, BATTERY_LOW_SCREEN_OFF_PCT, BATTERY_TEMP_NOTICE_DECIDEG_C,
    BATTERY_TEMP_OVERHEAT_DECIDEG_C, BacklightSummary, BatteryChargeStatus, BatteryHealth,
    BatterySummary, HardwareIssue, MAX_SYSFS_ATTR_BYTES, SysfsDirOpen, SysfsRead, open_in_root_dir,
    parse_i64_attr, parse_trimmed_utf8, read_in_root_file,
};

/// Minimum physically plausible battery temperature in tenths of degrees Celsius (-50.0 C).
const BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C: i64 = -500;

fn parse_u64_attr(read: SysfsRead) -> Option<u64> {
    parse_trimmed_utf8(read).and_then(|s| s.parse::<u64>().ok())
}

pub(super) fn inspect_backlight(
    root_fd: BorrowedFd<'_>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<BacklightSummary, FricoError> {
    let present = matches!(
        open_in_root_dir(root_fd, "sys/class/backlight/pico4-panel")?,
        SysfsDirOpen::Opened(_)
    );
    if !present {
        warnings.push(HardwareIssue::new(
            "backlight_node_missing",
            "sys/class/backlight/pico4-panel is absent; upstream battery-guard treats panel as on and disables <=4% screen-off shutdown.",
        ));
        return Ok(BacklightSummary {
            present: false,
            bl_power: None,
            panel_on: None,
            brightness: None,
            max_brightness: None,
        });
    }

    let bl_power = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/bl_power",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let panel_on = bl_power.map(|v| v == 0);
    if bl_power.is_none() {
        warnings.push(HardwareIssue::new(
            "backlight_bl_power_unreadable",
            "sys/class/backlight/pico4-panel/bl_power is missing or invalid; upstream battery-guard falls back to treating panel as on.",
        ));
    }

    let brightness = parse_u64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/brightness",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let max_brightness = parse_u64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/max_brightness",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    if brightness
        .zip(max_brightness)
        .is_some_and(|(b, max_b)| max_b == 0 || b > max_b)
    {
        warnings.push(HardwareIssue::new(
            "backlight_brightness_out_of_range",
            "Panel backlight brightness exceeds max_brightness or max_brightness is zero.",
        ));
    }

    Ok(BacklightSummary {
        present: true,
        bl_power,
        panel_on,
        brightness,
        max_brightness,
    })
}

fn parse_battery_status(raw: Option<String>) -> Option<BatteryChargeStatus> {
    match raw.as_deref() {
        Some("Charging") => Some(BatteryChargeStatus::Charging),
        Some("Discharging") => Some(BatteryChargeStatus::Discharging),
        Some("Not charging") => Some(BatteryChargeStatus::NotCharging),
        Some("Full") => Some(BatteryChargeStatus::Full),
        _ => None,
    }
}

fn parse_battery_health(raw: Option<String>) -> Option<BatteryHealth> {
    let text = raw?;
    Some(match text.as_str() {
        "Good" => BatteryHealth::Good,
        "Overheat" => BatteryHealth::Overheat,
        "Cold" => BatteryHealth::Cold,
        "Warm" => BatteryHealth::Warm,
        "Cool" => BatteryHealth::Cool,
        "Over voltage" => BatteryHealth::OverVoltage,
        "Dead" => BatteryHealth::Dead,
        "Unknown" => BatteryHealth::Unknown,
        _ => BatteryHealth::OtherRedacted,
    })
}

pub(super) fn inspect_battery(
    root_fd: BorrowedFd<'_>,
    panel_on: Option<bool>,
    blockers: &mut Vec<HardwareIssue>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<BatterySummary, FricoError> {
    let present = matches!(
        open_in_root_dir(root_fd, "sys/class/power_supply/battery")?,
        SysfsDirOpen::Opened(_)
    );
    if !present {
        blockers.push(HardwareIssue::new(
            "battery_supply_unavailable",
            "sys/class/power_supply/battery is missing or unreadable under the supplied root.",
        ));
        return Ok(BatterySummary {
            supply_present: false,
            capacity_pct: None,
            status: None,
            temp_decideg_c: None,
            health: None,
            voltage_uv: None,
            current_ua: None,
            empty_threshold_pct: BATTERY_EMPTY_PCT,
            low_screen_off_threshold_pct: BATTERY_LOW_SCREEN_OFF_PCT,
            temp_notice_decideg_c: BATTERY_TEMP_NOTICE_DECIDEG_C,
            temp_overheat_decideg_c: BATTERY_TEMP_OVERHEAT_DECIDEG_C,
            is_empty: false,
            is_overheat: false,
            is_hot_notice: false,
        });
    }

    let capacity_raw = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/capacity",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let capacity_pct = capacity_raw.and_then(|v| {
        if (0..=100).contains(&v) {
            u8::try_from(v).ok()
        } else {
            None
        }
    });
    if capacity_pct.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_capacity_invalid",
            "PM8150B battery capacity is missing, unreadable, or outside 0..=100%.",
        ));
    }

    let status = parse_battery_status(parse_trimmed_utf8(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/status",
        MAX_SYSFS_ATTR_BYTES,
    )?));
    if status.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_status_invalid",
            "PM8150B battery status is missing or not a recognized power_supply charge status.",
        ));
    }

    let temp_raw = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/temp",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let temp_decideg_c = temp_raw.filter(|&t| t >= BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C);
    if temp_decideg_c.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_temp_invalid",
            "PM8150B battery temperature is missing, unreadable, or below plausible physical range.",
        ));
    }

    let health = parse_battery_health(parse_trimmed_utf8(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/health",
        MAX_SYSFS_ATTR_BYTES,
    )?));
    let voltage_uv = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/voltage_now",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let current_ua = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/current_now",
        MAX_SYSFS_ATTR_BYTES,
    )?);

    let is_empty = capacity_pct.is_some_and(|c| c <= BATTERY_EMPTY_PCT);
    if is_empty {
        blockers.push(HardwareIssue::new(
            "battery_empty_threshold",
            "Battery capacity is at or below the 1% upstream empty shutdown threshold.",
        ));
    } else if capacity_pct.is_some_and(|c| c <= BATTERY_LOW_SCREEN_OFF_PCT)
        && status != Some(BatteryChargeStatus::Charging)
    {
        if panel_on == Some(false) {
            warnings.push(HardwareIssue::new(
                "battery_low_screen_off_condition",
                "Battery capacity is <=4% while not charging and panel is off (upstream battery-guard shutdown condition).",
            ));
        } else {
            warnings.push(HardwareIssue::new(
                "battery_low_capacity",
                "Battery capacity is <=4% while not charging (upstream screen-off shutdown threshold).",
            ));
        }
    }

    let is_overheat = temp_decideg_c.is_some_and(|t| t > BATTERY_TEMP_OVERHEAT_DECIDEG_C);
    let is_hot_notice = temp_decideg_c.is_some_and(|t| {
        (BATTERY_TEMP_NOTICE_DECIDEG_C..=BATTERY_TEMP_OVERHEAT_DECIDEG_C).contains(&t)
    });
    if is_overheat {
        blockers.push(HardwareIssue::new(
            "battery_overheat_threshold",
            "Battery temperature exceeded the 59.0 C upstream overheat shutdown threshold.",
        ));
    } else if is_hot_notice {
        warnings.push(HardwareIssue::new(
            "battery_hot_notice",
            "Battery temperature reached the 58.0 C advisory notice threshold (shutdown above 59.0 C).",
        ));
    }

    if health.is_some_and(|h| h != BatteryHealth::Good) {
        warnings.push(HardwareIssue::new(
            "battery_health_non_good",
            "Battery power_supply health is outside the Good JEITA band.",
        ));
    }

    Ok(BatterySummary {
        supply_present: true,
        capacity_pct,
        status,
        temp_decideg_c,
        health,
        voltage_uv,
        current_ua,
        empty_threshold_pct: BATTERY_EMPTY_PCT,
        low_screen_off_threshold_pct: BATTERY_LOW_SCREEN_OFF_PCT,
        temp_notice_decideg_c: BATTERY_TEMP_NOTICE_DECIDEG_C,
        temp_overheat_decideg_c: BATTERY_TEMP_OVERHEAT_DECIDEG_C,
        is_empty,
        is_overheat,
        is_hot_notice,
    })
}
