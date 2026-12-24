// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::common::FricoError;
use crate::hardware::sysfs::{PMIC_THERMAL_ZONES, REQUIRED_TSENS_ZONES, STEP_THROTTLE_ZONES};

use super::{Check, FOREIGN, TARGET, blocking, list, quoted};

const CONFIG_PIN: &str = "1a11b02cfcce1f6b937b1b2958fd9e9a9c0b5c0b26cc0da6f2bb6323b0f981e3";
const DTB_PIN: &str = "d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69";
const KCONFIG: [(&str, &[&str]); 4] = [
    (
        "soc_thermal_throttling",
        &[
            "CONFIG_THERMAL",
            "CONFIG_THERMAL_OF",
            "CONFIG_THERMAL_DEFAULT_GOV_STEP_WISE",
            "CONFIG_CPU_THERMAL",
            "CONFIG_DEVFREQ_THERMAL",
            "CONFIG_QCOM_TSENS",
            "CONFIG_QCOM_SPMI_TEMP_ALARM",
        ],
    ),
    (
        "pm8150b_battery_jeita",
        &[
            "CONFIG_POWER_SUPPLY",
            "CONFIG_BATTERY_PICO4_PM8150B",
            "CONFIG_SPMI",
            "CONFIG_SPMI_MSM_PMIC_ARB",
            "CONFIG_MFD_SPMI_PMIC",
            "CONFIG_REGMAP_SPMI",
        ],
    ),
    (
        "usb_c_pd_thermal",
        &[
            "CONFIG_TYPEC",
            "CONFIG_TYPEC_TCPM",
            "CONFIG_TYPEC_QCOM_PMIC",
        ],
    ),
    (
        "gd32_fan_uart_and_panel_backlight",
        &[
            "CONFIG_SERIAL_QCOM_GENI",
            "CONFIG_DRM_PANEL_PICO4_LS026B3SA",
            "CONFIG_BACKLIGHT_CLASS_DEVICE",
        ],
    ),
];
const JEITA: [(&str, usize); 6] = [
    ("reg", 4),
    ("qcom,jeita-hard-thresholds", 2),
    ("qcom,jeita-soft-thresholds", 2),
    ("qcom,jeita-soft-hys-thresholds", 2),
    ("qcom,jeita-soft-fv-uv", 2),
    ("pico,float-voltage-max-uv", 1),
];
const TERMINATION: [&str; 3] = [
    "qcom,chg-term-src",
    "qcom,chg-term-current-ma",
    "qcom,auto-recharge-soc",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KernelRequest {
    config: Option<ConfigInput>,
    devicetree: Option<DevicetreeInput>,
    verify_pinned_hashes: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigInput {
    report: ConfigEvidence,
    symbols: BTreeMap<String, String>,
    thermal_delay_ms: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfigEvidence {
    path: String,
    sha256: String,
    size_bytes: u64,
    arch: Option<String>,
    kernel_version: Option<String>,
    evidence_kind: String,
    is_resolved_dotconfig: bool,
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicetreeInput {
    report: DevicetreeEvidence,
    nodes: Vec<Node>,
    serial1_alias: String,
    node_refs: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DevicetreeEvidence {
    path: String,
    sha256: String,
    size_bytes: u64,
    source_kind: String,
    root_model: Option<String>,
    root_compatibles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    path: String,
    name: String,
    label: Option<String>,
    enabled: bool,
    compatibles: Vec<String>,
    trip_type: Option<String>,
    temperature: Option<u32>,
    cells: BTreeMap<String, Vec<u32>>,
}

#[derive(Serialize)]
struct Evidence {
    config: Option<ConfigEvidence>,
    devicetree: Option<DevicetreeEvidence>,
}

#[derive(Serialize)]
pub(crate) struct KernelReport {
    schema_version: u8,
    audit_kind: &'static str,
    passed: bool,
    kernel_protections_sufficient_alone: bool,
    userspace_daemons_still_required: [&'static str; 2],
    real_hardware_safety_verified: bool,
    evidence: Evidence,
    checks: Vec<Check>,
    blocking_reasons: Vec<String>,
    warnings: Vec<String>,
}

pub(crate) fn assess(request: KernelRequest) -> Result<KernelReport, FricoError> {
    if request.config.is_none() && request.devicetree.is_none() {
        return Err(FricoError::new(
            "MISSING_POWER_ARTIFACT",
            "Supply at least one of config_path or dtb_path",
        ));
    }
    let mut checks = Vec::new();
    let mut warnings = Vec::new();
    if let Some(cfg) = &request.config {
        config(
            cfg,
            request.verify_pinned_hashes,
            &mut checks,
            &mut warnings,
        );
    }
    if let Some(dt) = &request.devicetree {
        devicetree(dt, request.verify_pinned_hashes, &mut checks, &mut warnings);
    }
    let blocking_reasons = blocking(&checks);
    Ok(KernelReport {
        schema_version: 1,
        audit_kind: "kernel-power-prerequisites",
        passed: blocking_reasons.is_empty(),
        kernel_protections_sufficient_alone: false,
        userspace_daemons_still_required: ["pico4-fan", "battery-guard"],
        real_hardware_safety_verified: false,
        evidence: Evidence {
            config: request.config.map(|input| input.report),
            devicetree: request.devicetree.map(|input| input.report),
        },
        checks,
        blocking_reasons,
        warnings,
    })
}

fn config(cfg: &ConfigInput, pins: bool, checks: &mut Vec<Check>, warnings: &mut Vec<String>) {
    let report = &cfg.report;
    if pins && report.sha256 != CONFIG_PIN {
        checks.push(Check::block(
            "kernel_config_pin",
            format!(
                "Config SHA-256 {} != pinned phoenix/7.2-15 {CONFIG_PIN}.",
                report.sha256
            ),
            Some("Supply the pinned phoenix/7.2-15 config or omit --verify-pinned-hashes."),
        ));
    }
    if !report.is_resolved_dotconfig {
        let name = Path::new(&report.path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        warnings.push(format!(
            "Kernel config {name} is {}, not a Kbuild-resolved .config.",
            report.evidence_kind
        ));
    }
    let enabled =
        |symbol: &str| matches!(cfg.symbols.get(symbol).map(String::as_str), Some("m" | "y"));
    for (group, symbols) in KCONFIG {
        let id = format!("kconfig_{group}");
        let missing: Vec<_> = symbols
            .iter()
            .copied()
            .filter(|symbol| !enabled(symbol))
            .collect();
        if missing.is_empty() {
            checks.push(Check::pass(
                id,
                format!(
                    "All {} required symbols enabled ({}).",
                    symbols.len(),
                    symbols.join(", ")
                ),
            ));
        } else {
            checks.push(Check::block(id, format!("Missing or disabled required Kconfig symbols: {}.", missing.join(", ")),
                Some("Resolve against phoenix/7.2-15 / SM8250 power & thermal Kconfig prerequisites.")));
        }
    }
    if let Some(delay) = cfg.thermal_delay_ms.filter(|d| *d > 0) {
        warnings.push(format!("CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS={delay} ms: forced hw_protection_shutdown waits {:.0} s if orderly_poweroff stalls at 110 C SoC / 145 C PMIC critical trip.", delay as f64 / 1000.0));
    }
    if cfg
        .symbols
        .get("CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE")
        .is_some_and(|value| value == "y")
    {
        warnings.push("CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y: CPUs default to uncapped performance governor at boot unless userspace applies vr-performance or cpufreq caps.".into());
    }
    if enabled("CONFIG_SENSORS_PWM_FAN") {
        warnings.push("CONFIG_SENSORS_PWM_FAN=y is enabled in config, but PICO 4 has no pwm-fan DT node; active fan control requires userspace pico4-fan over GD32 UART1 (/dev/ttyHS1).".into());
    }
}

fn devicetree(
    dt: &DevicetreeInput,
    pins: bool,
    checks: &mut Vec<Check>,
    warnings: &mut Vec<String>,
) {
    if pins && dt.report.sha256 != DTB_PIN {
        checks.push(Check::block("devicetree_pin",
            format!("DTB SHA-256 {} != pinned phoenix/7.2-15 {DTB_PIN}.", dt.report.sha256),
            Some("Supply the pinned phoenix/7.2-15 sm8250-pico4-phoenix.dtb or omit --verify-pinned-hashes.")));
    }
    let compatibles = &dt.report.root_compatibles;
    let missing: Vec<_> = TARGET
        .into_iter()
        .filter(|name| !compatibles.iter().any(|c| c == name))
        .collect();
    let foreign: Vec<_> = compatibles
        .iter()
        .filter(|c| FOREIGN.iter().any(|part| c.to_lowercase().contains(part)))
        .collect();
    if missing.is_empty() && foreign.is_empty() {
        checks.push(Check::pass(
            "dt_board_identity",
            format!(
                "Verified PICO 4 DT root compatibles: {}.",
                compatibles.join(", ")
            ),
        ));
    } else {
        checks.push(Check::block(
            "dt_board_identity",
            format!(
                "Invalid PICO 4 DT root compatibles={} (missing={}, forbidden={}).",
                list(compatibles),
                list(missing),
                list(foreign)
            ),
            Some("Use sm8250-pico4-phoenix.dtb matching pico,phoenix and qcom,sm8250."),
        ));
    }
    checks.push(thermal(dt));
    let has_compatible = |node: &Node, name| node.compatibles.iter().any(|c| c == name);
    checks.push(jeita(dt.nodes.iter().find(|node| {
        node.enabled && has_compatible(node, "pico,phoenix-pm8150b-battery")
    })));
    let refers_to = |label| dt.node_refs.iter().any(|name| name == label);
    let contains_name = |name| dt.nodes.iter().any(|node| node.name == name);
    let typec = refers_to("pm8150b_typec")
        || dt
            .nodes
            .iter()
            .any(|node| node.enabled && has_compatible(node, "qcom,pm8150b-typec"));
    let caps = contains_name("caps-0") && contains_name("caps-1");
    checks.push(if typec && caps {
        Check::pass("dt_usbc_pd_thermal", "Verified qcom,pm8150b-typec with 5 V/9 V sink capability sets for PD charger thermal stepping.")
    } else {
        Check::block("dt_usbc_pd_thermal", format!("PM8150B Type-C PD contract/thermal node incomplete (pm8150b_typec={}, caps-0/1={}).", boolean(typec), boolean(caps)),
            Some("Ensure pm8150b_typec is enabled with stock 5 V / 9 V sink capability sets."))
    });
    let uart = !dt.serial1_alias.is_empty()
        && (refers_to("uart1")
            || dt.nodes.iter().any(|node| {
                node.enabled
                    && (node.path == dt.serial1_alias || node.label.as_deref() == Some("uart1"))
            }));
    let panel = dt
        .nodes
        .iter()
        .any(|node| node.enabled && has_compatible(node, "pico,phoenix-ls026b3sa"));
    checks.push(if uart && panel {
        Check::pass("dt_gd32_uart_and_panel", format!("Verified GD32 fan UART (serial1 -> {}) and LS026B3SA panel node.", dt.serial1_alias))
    } else {
        Check::block("dt_gd32_uart_and_panel", format!("Missing required fan UART or panel node (serial1/uart1={}, ls026b3sa={}).", boolean(uart), boolean(panel)),
            Some("Ensure serial1=&uart1 (/dev/ttyHS1 for GD32 fan) and pico,phoenix-ls026b3sa panel are enabled."))
    });
    if !dt.nodes.iter().any(|node| has_compatible(node, "pwm-fan")) {
        warnings.push("No kernel 'pwm-fan' DT node present (expected on PICO 4): active cooling is userspace-only via pico4-fan.".into());
    }
    if !dt.nodes.iter().any(|node| {
        let name = node.name.to_lowercase();
        name.contains("bcl") || name.contains("limits-dcvs")
    }) {
        warnings.push("No PMIC BCL (limits-dcvs battery current/voltage limiter) nodes present in devicetree (documented upstream gap on phoenix/7.2-15).".into());
    }
}

fn boolean(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

fn thermal(dt: &DevicetreeInput) -> Check {
    let mut declared = Vec::new();
    let mut trips = Vec::new();
    let mut maps = Vec::new();
    for node in &dt.nodes {
        let Some(path) = node.path.strip_prefix("/thermal-zones/") else {
            continue;
        };
        let parts: Vec<_> = path.split('/').collect();
        match parts.as_slice() {
            [_] => declared.push(node.name.as_str()),
            [zone, "trips", _]
                if node.trip_type.as_deref() == Some("critical") && node.temperature.is_some() =>
            {
                trips.push(*zone)
            }
            [zone, "cooling-maps", _] => maps.push(*zone),
            _ => {}
        }
    }
    let mut errors = Vec::new();
    let missing_fan: Vec<_> = REQUIRED_TSENS_ZONES
        .into_iter()
        .filter(|name| !declared.contains(name))
        .collect();
    let missing_pmic: Vec<_> = PMIC_THERMAL_ZONES
        .into_iter()
        .filter(|name| !declared.contains(name))
        .collect();
    let missing_trips: Vec<_> = REQUIRED_TSENS_ZONES
        .into_iter()
        .chain(PMIC_THERMAL_ZONES)
        .filter(|name| declared.contains(name) && !trips.contains(name))
        .collect();
    for (label, names) in [
        ("missing CPU/GPU zones", missing_fan),
        ("missing PMIC zones", missing_pmic),
        ("missing critical trip on", missing_trips),
    ] {
        if !names.is_empty() {
            errors.push(format!("{label}: {}", names.join(", ")));
        }
    }
    if errors.is_empty() {
        let found = STEP_THROTTLE_ZONES
            .iter()
            .filter(|name| maps.contains(name))
            .count();
        Check::pass(
            "dt_thermal_zones",
            format!(
                "Verified 14 CPU/GPU TSENS zones, 3 PMIC zones (pm8150/b/l), critical trips, and {found}/{} subsystem step-throttle cooling maps.",
                STEP_THROTTLE_ZONES.len()
            ),
        )
    } else {
        if dt.report.source_kind == "dts" {
            errors.push("(unpreprocessed .dts omits included sm8250/pm8150*.dtsi zones)".into());
        }
        Check::block(
            "dt_thermal_zones",
            errors.join("; "),
            Some(
                "Compile sm8250-pico4-phoenix.dtb with sm8250.dtsi and pm8150{,b,l}.dtsi thermal zones.",
            ),
        )
    }
}

fn jeita(node: Option<&Node>) -> Check {
    let id = "dt_pm8150b_battery_jeita";
    let Some(node) = node else {
        return Check::block(
            id,
            format!(
                "Missing enabled {} node in devicetree.",
                quoted("pico,phoenix-pm8150b-battery")
            ),
            Some("Include PM8150B battery@4000 node with JEITA and charge-termination properties."),
        );
    };
    let cells = |property: &str| node.cells.get(property).map_or(&[][..], Vec::as_slice);
    let mut errors = Vec::new();
    for (property, expected) in JEITA {
        let count = cells(property).len();
        if count != expected {
            errors.push(format!(
                "{property} (got {count} cells, expected {expected})"
            ));
        }
    }
    let count = cells("qcom,jeita-fv-ranges").len();
    if count == 0 || count % 3 != 0 {
        errors.push(format!(
            "qcom,jeita-fv-ranges (got {count} cells, expected non-empty multiple of 3)"
        ));
    }
    for prop in TERMINATION {
        if cells(prop).len() != 1 {
            errors.push(format!("{prop} (missing/invalid)"));
        }
    }
    if let (true, Some(fv), Some(soc)) = (
        errors.is_empty(),
        cells("pico,float-voltage-max-uv").first(),
        cells("qcom,auto-recharge-soc").first(),
    ) {
        Check::pass(
            id,
            format!(
                "Verified pico,phoenix-pm8150b-battery JEITA & charge-end properties (float_max={fv} uV, auto_recharge_soc={soc}%, fv_ranges={}).",
                count / 3
            ),
        )
    } else {
        Check::block(
            id,
            format!(
                "Incomplete battery@4000 JEITA/termination properties (driver falls back silently to bootloader settings): {}.",
                errors.join(", ")
            ),
            Some("Restore all stock JEITA and charge-termination DT properties on battery@4000."),
        )
    }
}
