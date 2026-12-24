// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::time::Duration;

use frico_diag_init::policy::{
    Charge, Declaration, FIRST_SAMPLE_LIMIT, HARD_DEADLINE, OUTPUT_BUDGET, PMIC, SAMPLE_FRESHNESS,
    Stop, TSENS, Temperatures, clock_stop, dt_node_enabled, gadget_window, is_phoenix, ncm_status,
    sample_is_fresh,
};

#[test]
fn identity_requires_exact_nul_delimited_phoenix_and_soc_without_conflicts() {
    assert!(is_phoenix(b"pico,phoenix\0qcom,sm8250\0"));
    for rejected in [
        b"linux,dummy-virt\0".as_slice(),
        b"pico,phoenix\0qcom,sm8250",
        b"pico,phoenix\0qcom,sm8250\0qcom,kona-mtp\0",
        b"pico,phoenix-other\0qcom,sm8250\0",
        b"pico,phoenix\0qcom,sm8250\0\0",
        b"pico,phoenix \0qcom,sm8250\0",
        b"pico,phoenix\0\xff\0qcom,sm8250\0",
    ] {
        assert!(!is_phoenix(rejected));
    }
}

#[test]
fn required_zones_are_exact_complete_and_unique() {
    let mut input = Temperatures::default();
    input
        .add("cpu0-extra", || {
            panic!("must not obtain unknown temperatures")
        })
        .unwrap();
    assert_eq!(input.finish(), Err(Stop::MissingThermal));
    let mut input = Temperatures::default();
    for name in TSENS.into_iter().chain(PMIC) {
        input.add(name, || Some(b"35000\n".to_vec())).unwrap();
    }
    assert_eq!(input.add(PMIC[1], || None), Err(Stop::DuplicateThermal));
    let mut input = Temperatures::default();
    for name in TSENS.into_iter().chain(PMIC) {
        input.add(name, || Some(b"35000\n".to_vec())).unwrap();
    }
    assert_eq!(input.finish(), Ok(()));
}

#[test]
fn thermal_thresholds_and_malformed_samples_stop_conservatively() {
    let mut input = Temperatures::default();
    assert_eq!(
        input.add(TSENS[13], || Some(b"80000".to_vec())),
        Err(Stop::TsensHot)
    );
    assert_eq!(
        input.add(PMIC[2], || Some(b"95000".to_vec())),
        Err(Stop::PmicHot)
    );
    for bad in [
        b"0".as_slice(),
        b"garbled",
        b"35000\n40000",
        b"35000\0",
        &[b'0'; 257],
    ] {
        assert_eq!(
            input.add(TSENS[0], || Some(bad.to_vec())),
            Err(Stop::InvalidThermal)
        );
    }
    assert_eq!(input.add(PMIC[0], || None), Err(Stop::InvalidThermal));
    assert_eq!(input.add(TSENS[0], || Some(b"79999".to_vec())), Ok(()));
    assert_eq!(input.add(PMIC[0], || Some(b"94999".to_vec())), Ok(()));
}

#[test]
fn battery_requires_pack_temperature_and_capacity_even_when_charging() {
    let valid = |capacity: &'static [u8], temp: &'static [u8]| {
        Charge::check(Some(capacity), Some(b"Charging\n"), Some(temp))
    };
    assert_eq!(valid(b"5", b"579"), Ok(Charge::Charging));
    assert_eq!(valid(b"4", b"350"), Err(Stop::BatteryLow));
    assert_eq!(valid(b"52", b"580"), Err(Stop::BatteryHot));
    assert_eq!(valid(b"101", b"350"), Err(Stop::InvalidBattery));
    assert_eq!(valid(b"52", b"35\n40"), Err(Stop::InvalidBattery));
    assert_eq!(
        Charge::check(None, Some(b"Charging"), Some(b"350")),
        Err(Stop::MissingBattery)
    );
    assert_eq!(
        Charge::check(Some(b"52"), Some(b"Charging"), None),
        Err(Stop::MissingBattery)
    );
    assert_eq!(
        Charge::check(Some(b"52"), Some(b"Unknown"), Some(b"350")),
        Err(Stop::InvalidBattery)
    );
}

#[test]
fn absolute_cutoff_and_sampler_deadlines_do_not_extend_each_other() {
    let start = Duration::from_secs(1);
    assert_eq!(clock_stop(start, start, None), None);
    assert_eq!(
        clock_stop(start + FIRST_SAMPLE_LIMIT, start, None),
        Some(Stop::SampleStalled)
    );
    assert_eq!(
        clock_stop(start + SAMPLE_FRESHNESS, start, Some(start)),
        Some(Stop::SampleStalled)
    );
    let limit = HARD_DEADLINE - OUTPUT_BUDGET;
    assert_eq!(clock_stop(limit, limit, Some(limit)), Some(Stop::Deadline));
}

#[test]
fn gadget_requires_a_fresh_complete_sample_and_ncm_stays_down() {
    let now = Duration::from_secs(1);
    assert!(!gadget_window(now, None, false));
    assert!(!gadget_window(
        now,
        Some(now.saturating_sub(SAMPLE_FRESHNESS)),
        false
    ));
    assert!(!gadget_window(now, Some(now), true));
    assert!(!gadget_window(HARD_DEADLINE, Some(HARD_DEADLINE), false));
    assert!(gadget_window(now, Some(now), false));
    assert_eq!(ncm_status(None), "not_observed");
    assert_eq!(ncm_status(Some(0x80)), "registered_down");
    assert_eq!(ncm_status(Some(0x81)), "unexpected_up");
}

#[test]
fn a_slow_sweep_cannot_renew_its_early_values_at_completion() {
    let start = Duration::from_secs(1);
    let completed = start + SAMPLE_FRESHNESS;
    assert!(sample_is_fresh(start, completed - Duration::from_millis(1)));
    assert!(!sample_is_fresh(start, completed));
    assert!(!sample_is_fresh(start, start - Duration::from_millis(1)));
    assert!(!gadget_window(completed, Some(start), false));
    assert_eq!(
        clock_stop(completed, start, Some(start)),
        Some(Stop::SampleStalled)
    );
}

#[test]
fn dt_reports_disabled_declarations_including_disabled_ancestors() {
    let mut report = Declaration::default();
    assert_eq!(report.label(), "absent");
    let parent = dt_node_enabled(true, Some(b"disabled\0")).unwrap();
    report.observe(dt_node_enabled(parent, Some(b"okay\0")).unwrap());
    assert_eq!(report.label(), "declared_disabled");
    report.observe(dt_node_enabled(true, None).unwrap());
    report.observe(dt_node_enabled(true, Some(b"fail-board\0")).unwrap());
    assert_eq!(report.label(), "declared");
    assert_eq!(dt_node_enabled(true, Some(b"okay")), None);
    assert_eq!(dt_node_enabled(true, Some(b"surprise\0")), None);
}
