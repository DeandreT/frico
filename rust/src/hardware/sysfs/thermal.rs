// SPDX-License-Identifier: MIT
//! Read-only TSENS, PMIC and step-throttle telemetry from the confined root.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::BorrowedFd;

use crate::common::FricoError;

use super::{
    HardwareIssue, MAX_SYSFS_ATTR_BYTES, PMIC_THERMAL_ZONES, PMIC_WARN_MC, REQUIRED_TSENS_ZONES,
    STEP_THROTTLE_ZONES, TSENS_MAX_VALID_MC, TSENS_MIN_VALID_MC, TSENS_OVERHEAT_MC, TSENS_WARN_MC,
    ThermalSummary, ThermalZoneReading, list_in_root_dir, parse_i64_attr, parse_trimmed_utf8,
    read_in_root_file,
};

fn is_thermal_zone_entry(name: &str) -> bool {
    name.strip_prefix("thermal_zone").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 6 && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

fn canonical_required_zone(raw_type: &str) -> Option<&'static str> {
    REQUIRED_TSENS_ZONES
        .iter()
        .copied()
        .find(|&candidate| candidate == raw_type)
}

fn canonical_pmic_zone(raw_type: &str) -> Option<&'static str> {
    PMIC_THERMAL_ZONES
        .iter()
        .copied()
        .find(|&candidate| candidate == raw_type)
}

fn is_step_throttle_zone(raw_type: &str) -> bool {
    STEP_THROTTLE_ZONES.contains(&raw_type)
}

pub(super) fn inspect_thermal_zones(
    root_fd: BorrowedFd<'_>,
    blockers: &mut Vec<HardwareIssue>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<ThermalSummary, FricoError> {
    let (present, entries, truncated) = list_in_root_dir(root_fd, "sys/class/thermal")?;
    if !present {
        blockers.push(HardwareIssue::new(
            "thermal_class_unavailable",
            "sys/class/thermal is missing or unreadable under the supplied root.",
        ));
        return Ok(ThermalSummary {
            thermal_class_present: false,
            required_zone_count: REQUIRED_TSENS_ZONES.len(),
            readable_required_zone_count: 0,
            missing_required_zones: REQUIRED_TSENS_ZONES.to_vec(),
            invalid_required_zones: Vec::new(),
            overheating_required_zones: Vec::new(),
            min_cpu_gpu_temp_mc: None,
            max_cpu_gpu_temp_mc: None,
            hottest_required_zone: None,
            required_zones: Vec::new(),
            pmic_zones: Vec::new(),
            missing_pmic_zones: PMIC_THERMAL_ZONES.to_vec(),
            step_throttle_zone_count: 0,
            unknown_zone_count: 0,
            overheat_threshold_mc: TSENS_OVERHEAT_MC,
            valid_range_mc: (TSENS_MIN_VALID_MC, TSENS_MAX_VALID_MC),
            truncated_directory_scan: false,
        });
    }

    if truncated {
        warnings.push(HardwareIssue::new(
            "thermal_scan_truncated",
            "sys/class/thermal directory scan reached the bounded entry limit; some zones may have been skipped.",
        ));
    }

    let mut matched_required: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut invalid_required_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut matched_pmic: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut matched_step: BTreeSet<&'static str> = BTreeSet::new();
    let mut unknown_zone_count: usize = 0;

    for entry_name in entries {
        if !is_thermal_zone_entry(&entry_name) {
            continue;
        }
        let type_rel = format!("sys/class/thermal/{entry_name}/type");
        let temp_rel = format!("sys/class/thermal/{entry_name}/temp");
        let Some(zone_type) =
            parse_trimmed_utf8(read_in_root_file(root_fd, &type_rel, MAX_SYSFS_ATTR_BYTES)?)
        else {
            unknown_zone_count = unknown_zone_count.saturating_add(1);
            continue;
        };
        let temp_val = parse_i64_attr(read_in_root_file(root_fd, &temp_rel, MAX_SYSFS_ATTR_BYTES)?);

        if let Some(req_name) = canonical_required_zone(&zone_type) {
            match temp_val {
                Some(t) if (TSENS_MIN_VALID_MC..=TSENS_MAX_VALID_MC).contains(&t) => {
                    if matched_required.contains_key(req_name) {
                        invalid_required_set.insert(req_name);
                    } else {
                        matched_required.insert(req_name, t);
                    }
                }
                _ => {
                    invalid_required_set.insert(req_name);
                }
            }
        } else if let Some(pmic_name) = canonical_pmic_zone(&zone_type) {
            if let Some(t) = temp_val.filter(|&t| (TSENS_MIN_VALID_MC..=200_000).contains(&t)) {
                matched_pmic.entry(pmic_name).or_insert(t);
            }
        } else if is_step_throttle_zone(&zone_type) {
            if let (Some(canonical_step), Some(_)) = (
                STEP_THROTTLE_ZONES
                    .iter()
                    .copied()
                    .find(|&s| s == zone_type),
                temp_val,
            ) {
                matched_step.insert(canonical_step);
            }
        } else {
            unknown_zone_count = unknown_zone_count.saturating_add(1);
        }
    }

    let mut missing_required_zones = Vec::new();
    let mut invalid_required_zones = Vec::new();
    let mut overheating_required_zones = Vec::new();
    let mut required_zones = Vec::new();
    let mut min_temp: Option<i64> = None;
    let mut max_temp: Option<i64> = None;
    let mut hottest_zone: Option<&'static str> = None;
    let mut any_warm = false;

    for &zone in &REQUIRED_TSENS_ZONES {
        if invalid_required_set.contains(zone) {
            invalid_required_zones.push(zone);
            continue;
        }
        let Some(&temp_mc) = matched_required.get(zone) else {
            missing_required_zones.push(zone);
            continue;
        };
        let overheat = temp_mc >= TSENS_OVERHEAT_MC;
        if overheat {
            overheating_required_zones.push(zone);
        } else if temp_mc >= TSENS_WARN_MC {
            any_warm = true;
        }
        min_temp = Some(min_temp.map_or(temp_mc, |cur| cur.min(temp_mc)));
        if max_temp.is_none_or(|cur| temp_mc > cur) {
            max_temp = Some(temp_mc);
            hottest_zone = Some(zone);
        }
        required_zones.push(ThermalZoneReading {
            name: zone,
            temp_mc,
            threshold_exceeded: overheat,
        });
    }

    let mut pmic_zones = Vec::new();
    let mut missing_pmic_zones = Vec::new();
    let mut any_pmic_hot = false;
    for &zone in &PMIC_THERMAL_ZONES {
        if let Some(&temp_mc) = matched_pmic.get(zone) {
            let hot = temp_mc >= PMIC_WARN_MC;
            if hot {
                any_pmic_hot = true;
            }
            pmic_zones.push(ThermalZoneReading {
                name: zone,
                temp_mc,
                threshold_exceeded: hot,
            });
        } else {
            missing_pmic_zones.push(zone);
        }
    }

    if !missing_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "missing_required_tsens_zones",
            "One or more of the 14 required CPU/GPU TSENS thermal zones are missing.",
        ));
    }
    if !invalid_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "invalid_tsens_reading",
            "One or more required CPU/GPU TSENS thermal zones are unreadable, out of valid range (1..=110000 mC), or duplicated.",
        ));
    }
    if !overheating_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "tsens_overheat_threshold_reached",
            "At least one CPU/GPU TSENS sensor reached or exceeded the 95.1 C upstream overheat threshold.",
        ));
    } else if any_warm {
        warnings.push(HardwareIssue::new(
            "tsens_elevated_temperature",
            "At least one CPU/GPU TSENS sensor is at or above 80.0 C (approaching throttle/overheat thresholds).",
        ));
    }
    if !missing_pmic_zones.is_empty() {
        warnings.push(HardwareIssue::new(
            "pmic_thermal_zones_incomplete",
            "One or more PM8150/PM8150B/PM8150L PMIC die thermal zones are absent or unreadable.",
        ));
    }
    if any_pmic_hot {
        warnings.push(HardwareIssue::new(
            "pmic_temperature_elevated",
            "At least one PMIC die thermal zone reached or exceeded 95.0 C.",
        ));
    }

    Ok(ThermalSummary {
        thermal_class_present: true,
        required_zone_count: REQUIRED_TSENS_ZONES.len(),
        readable_required_zone_count: required_zones.len(),
        missing_required_zones,
        invalid_required_zones,
        overheating_required_zones,
        min_cpu_gpu_temp_mc: min_temp,
        max_cpu_gpu_temp_mc: max_temp,
        hottest_required_zone: hottest_zone,
        required_zones,
        pmic_zones,
        missing_pmic_zones,
        step_throttle_zone_count: matched_step.len(),
        unknown_zone_count,
        overheat_threshold_mc: TSENS_OVERHEAT_MC,
        valid_range_mc: (TSENS_MIN_VALID_MC, TSENS_MAX_VALID_MC),
        truncated_directory_scan: truncated,
    })
}
