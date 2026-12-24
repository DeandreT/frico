// SPDX-License-Identifier: MIT

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::FricoError;
use crate::hardware::sysfs::{
    PMIC_THERMAL_ZONES, REQUIRED_TSENS_ZONES, TSENS_MAX_VALID_MC, TSENS_MIN_VALID_MC,
    TSENS_OVERHEAT_MC,
};

use super::offline::Tree;
use super::{
    Check, FAN, FOREIGN, POWERKEY, TARGET, battery, blocking, integer, list, python_value, quoted,
    trim_python,
};

const FAN_REMEDIATION: &str = "Start pico4-fan.service and confirm acknowledged MCU duty, zero MCU errors, and non-zero RPM when >=30%.";
const FAN_STALE: f64 = 5.0;
const STALL_DUTY: i64 = 30;
const ZONE_COUNT: usize = REQUIRED_TSENS_ZONES.len();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TreeRequest {
    target_root: PathBuf,
    now: f64,
    check_staged_helpers: bool,
    check_live_daemons: bool,
}

#[derive(Serialize)]
pub(crate) struct TreeReport {
    schema_version: u8,
    audit_kind: &'static str,
    assessment_mode: &'static str,
    live_daemons_checked: bool,
    static_prerequisites_ok: bool,
    target_root: PathBuf,
    launch_allowed: bool,
    status: &'static str,
    simulated_or_offline_only: bool,
    real_hardware_safety_verified: bool,
    checks: Vec<Check>,
    blocking_reasons: Vec<String>,
    warnings: Vec<String>,
}

pub(crate) fn assess(request: TreeRequest) -> Result<TreeReport, FricoError> {
    if !request.now.is_finite() {
        return Err(FricoError::new(
            "INVALID_POWER_TIME",
            "--now must be a finite Unix timestamp",
        ));
    }
    let root = Tree::open(&request.target_root)?;
    let live = request.check_live_daemons;
    let mut warnings = Vec::new();
    let mut checks = vec![board(&root)];
    if request.check_staged_helpers {
        checks.push(staged(&root, &mut warnings));
    }
    if root.exists("usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf")
        && (!live
            || !processes(&root, POWERKEY)
                .iter()
                .any(|(_, dry_run)| !dry_run))
    {
        checks.push(Check::block("powerkey_logind_conflict", "50-pico4-power-key.conf ignores hardware power key in logind while active pico4-powerkey is unverified/not running.", Some("Remove 50-pico4-power-key.conf or start pico4-powerkey.service.")));
    }
    checks.push(thermal(&root));
    checks.push(fan(&root, request.now, live));
    checks.push(battery::check(&root, live, &mut warnings));
    let static_prerequisites_ok = checks.iter().all(|check| check.ok);
    if !live {
        checks.push(Check::block("live_daemons", "Static-only assessment (check_live_daemons=False): live pico4-fan and battery-guard daemons were not verified; session launch is NOT authorized.", Some("Re-run with check_live_daemons=True (omit --no-live-daemons) to verify live daemons.")));
    }
    let blocking_reasons = blocking(&checks);
    let launch_allowed = live && blocking_reasons.is_empty();
    let status = match (live, static_prerequisites_ok) {
        (true, true) => "offline-tree-prerequisites-satisfied",
        (true, false) => "blocked-unmet-prerequisites",
        (false, true) => "static-only-unverified-daemons",
        (false, false) => "static-only-blocked-unmet-prerequisites",
    };
    Ok(TreeReport {
        schema_version: 1,
        audit_kind: "offline-target-power-gate",
        assessment_mode: if live {
            "full-offline-tree"
        } else {
            "static-only"
        },
        live_daemons_checked: live,
        static_prerequisites_ok,
        target_root: request.target_root,
        launch_allowed,
        status,
        simulated_or_offline_only: true,
        real_hardware_safety_verified: false,
        checks,
        blocking_reasons,
        warnings,
    })
}

fn board(root: &Tree) -> Check {
    let id = "board_identity";
    let Some(raw) = root
        .text("proc/device-tree/compatible", 4096, true)
        .filter(|raw| !raw.is_empty())
    else {
        return Check::block(
            id,
            "Missing or unreadable /proc/device-tree/compatible in target tree.",
            Some("Assess only a PICO 4 (pico,phoenix / qcom,sm8250) target tree."),
        );
    };
    let tokens: Vec<_> = raw
        .split('\0')
        .map(trim_python)
        .filter(|token| !token.is_empty())
        .collect();
    let missing: Vec<_> = TARGET
        .into_iter()
        .filter(|name| !tokens.contains(name))
        .collect();
    let foreign: Vec<_> = tokens
        .iter()
        .filter(|name| {
            let name = name.to_lowercase();
            FOREIGN.iter().any(|foreign| name.contains(foreign))
        })
        .collect();
    if missing.is_empty() && foreign.is_empty() {
        Check::pass(
            id,
            format!(
                "Verified PICO 4 SM8250 DT compatible ({}).",
                tokens.join(", ")
            ),
        )
    } else {
        Check::block(
            id,
            format!(
                "Target DT compatible {} rejected (missing={}, forbidden={}).",
                list(&tokens),
                list(missing),
                list(foreign)
            ),
            Some("Refuse launch on non-PICO-4, downstream Android 4.19, or QEMU/VM targets."),
        )
    }
}

fn staged(root: &Tree, warnings: &mut Vec<String>) -> Check {
    if root
        .regular("usr/lib/systemd/system-sleep/pico4-fan", false)
        .is_none()
    {
        warnings.push("Missing /usr/lib/systemd/system-sleep/pico4-fan: suspending while pico4-fan runs will not stop the fan during sleep.".into());
    }
    let paths = [FAN, super::BATTERY_GUARD];
    let missing: Vec<_> = paths
        .into_iter()
        .filter(|path| !root.executable(&path[1..]))
        .collect();
    if missing.is_empty() {
        Check::pass(
            "staged_power_helpers",
            "Executable /usr/bin/pico4-fan and /usr/libexec/pico4/battery-guard present.",
        )
    } else {
        Check::block(
            "staged_power_helpers",
            format!(
                "Missing executable safety-critical power helper(s): {}.",
                missing.join(", ")
            ),
            Some(
                "Stage verified pico4-power package helpers before launching an immersive session.",
            ),
        )
    }
}

fn watched_zone(name: &str) -> bool {
    match name.as_bytes() {
        [
            b'c',
            b'p',
            b'u',
            b'-',
            b'0',
            b'-',
            b'0'..=b'3',
            b'-',
            b'u',
            b's',
            b'r',
        ]
        | [
            b'c',
            b'p',
            b'u',
            b'-',
            b'1',
            b'-',
            b'0'..=b'7',
            b'-',
            b'u',
            b's',
            b'r',
        ]
        | [
            b'g',
            b'p',
            b'u',
            b's',
            b's',
            b'-',
            b'0'..=b'1',
            b'-',
            b'u',
            b's',
            b'r',
        ] => true,
        _ => REQUIRED_TSENS_ZONES.contains(&name),
    }
}

fn thermal(root: &Tree) -> Check {
    let mut valid: Vec<(String, i128)> = Vec::new();
    let mut invalid = Vec::new();
    let mut hot = Vec::new();
    let mut pmic = std::collections::BTreeSet::new();
    let entries = root.entries("sys/class/thermal");
    for entry in entries
        .iter()
        .filter(|name| name.starts_with("thermal_zone"))
    {
        let dir = format!("sys/class/thermal/{entry}");
        let Some(name) = root.text(&format!("{dir}/type"), 256, true) else {
            continue;
        };
        let name = trim_python(&name);
        let temp = root.text(&format!("{dir}/temp"), 64, true);
        let temp = integer(temp.as_deref());
        if watched_zone(name) {
            if let Some(value) = temp.filter(|t| {
                (i128::from(TSENS_MIN_VALID_MC)..=i128::from(TSENS_MAX_VALID_MC)).contains(t)
            }) {
                if let Some((_, old)) = valid.iter_mut().find(|(zone, _)| zone == name) {
                    *old = value;
                } else {
                    valid.push((name.to_owned(), value));
                }
                if value >= i128::from(TSENS_OVERHEAT_MC) {
                    hot.push(format!("{name}={:.1} C", f64::from(value as i32) / 1000.0));
                }
            } else {
                invalid.push(format!(
                    "{name}={}",
                    temp.map_or_else(|| "None".into(), |t| t.to_string())
                ));
            }
        } else if PMIC_THERMAL_ZONES.contains(&name) && temp.is_some() {
            pmic.insert(name.to_owned());
        }
    }
    let mut errors = Vec::new();
    if valid.len() < ZONE_COUNT {
        errors.push(format!("expected {ZONE_COUNT} readable CPU/GPU TSENS zones (found {}; missing sensors force pico4-fan failsafe)", valid.len()));
    }
    if !invalid.is_empty() {
        errors.push(format!(
            "unreadable/out-of-range TSENS sensors: {}",
            invalid.join(", ")
        ));
    }
    if !hot.is_empty() {
        errors.push(format!(
            "CPU/GPU sensor already at/above upstream overheat threshold (95.1 C): {}",
            hot.join(", ")
        ));
    }
    if let (true, Some((name, temperature))) =
        (errors.is_empty(), valid.iter().rev().max_by_key(|(_, t)| t))
    {
        Check::pass(
            "thermal_zones",
            format!(
                "All {} CPU/GPU TSENS zones readable (hottest {name}={:.1} C; PMIC zones observed={}).",
                valid.len(),
                f64::from(*temperature as i32) / 1000.0,
                pmic.len()
            ),
        )
    } else {
        Check::block(
            "thermal_zones",
            errors.join("; "),
            Some(
                "Verify qcom-tsens driver, sm8250-pico4-phoenix.dtb thermal zones, and safe pre-launch temperature.",
            ),
        )
    }
}

fn script_args<'a>(argv: &'a [&str], script: &str) -> Option<&'a [&'a str]> {
    let (first, rest) = argv.split_first()?;
    if *first == script {
        return Some(rest);
    }
    let interpreter = first.rsplit('/').next()?;
    if !matches!(interpreter, "python" | "python3")
        && !interpreter.strip_prefix("python3.").is_some_and(|tail| {
            !tail.is_empty() && tail.chars().all(|character| character.is_ascii_digit())
        })
    {
        return None;
    }
    for (idx, arg) in rest.iter().enumerate() {
        if *arg == script {
            return Some(&rest[idx + 1..]);
        }
        if !arg.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty() && flags.chars().all(|flag| "BEIOPSsduvqx".contains(flag))
        }) {
            return None;
        }
    }
    None
}

fn cmdline(raw: &str) -> Vec<&str> {
    raw.split('\0').filter(|arg| !arg.is_empty()).collect()
}

pub(super) fn processes(root: &Tree, script: &str) -> Vec<(u64, bool)> {
    root.entries("proc")
        .into_iter()
        .filter_map(|name| {
            if !name.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let pid = name.parse().ok()?;
            let raw = root.text(&format!("proc/{name}/cmdline"), 4096, true)?;
            let argv = cmdline(&raw);
            let args = script_args(&argv, script)?;
            Some((pid, args.contains(&"--dry-run")))
        })
        .collect()
}

fn fan_command(raw: &str) -> Result<(), String> {
    let argv = cmdline(raw);
    let Some(mut args) = script_args(&argv, FAN) else {
        return Err(format!("cmdline does not invoke {FAN} ({})", list(&argv)));
    };
    while let Some((&arg, tail)) = args.split_first() {
        if matches!(arg, "--device" | "--thermal") {
            args = tail.get(1..).ok_or_else(|| {
                format!(
                    "pico4-fan global option {} missing value ({})",
                    quoted(arg),
                    list(&argv)
                )
            })?;
        } else if arg.starts_with("--device=") || arg.starts_with("--thermal=") {
            args = tail;
        } else if arg != "run" {
            return Err(format!(
                "pico4-fan subcommand is {}, expected 'run' ({})",
                quoted(arg),
                list(&argv)
            ));
        } else if tail.contains(&"--dry-run") {
            return Err("pico4-fan is running in --dry-run mode (MCU control inactive)".into());
        } else if tail.contains(&"--no-state") {
            return Err("pico4-fan is running with --no-state (state heartbeat disabled)".into());
        } else {
            return Ok(());
        }
    }
    Err(format!(
        "pico4-fan cmdline missing 'run' subcommand ({})",
        list(&argv)
    ))
}

fn fan(root: &Tree, now: f64, live: bool) -> Check {
    let mut errors = Vec::new();
    let id = "cooling_fan_daemon";
    if !root.exists("sys/class/tty/ttyHS1") {
        errors.push("missing /sys/class/tty/ttyHS1 (GD32 MCU UART1 not bound)".to_owned());
    }
    if !root.exists("dev/ttyHS1") {
        errors.push("missing /dev/ttyHS1 device node".to_owned());
    }
    let detail = if live {
        fan_state(root, now, &mut errors)
    } else {
        "Static GD32 UART1 (/sys/class/tty/ttyHS1, /dev/ttyHS1) present (static-only; live pico4-fan daemon NOT checked).".into()
    };
    if errors.is_empty() {
        Check::pass(id, detail)
    } else {
        Check::block(id, errors.join("; "), Some(FAN_REMEDIATION))
    }
}

fn json_error(text: &str, error: &serde_json::Error) -> String {
    let line = error.line().max(1);
    let column = if error.is_eof() {
        error.column() + 1
    } else {
        error.column().max(1)
    };
    let message = error.to_string();
    let reason = if message.starts_with("key must be a string") {
        "Expecting property name enclosed in double quotes"
    } else if message.starts_with("expected `:`") {
        "Expecting ':' delimiter"
    } else if message.starts_with("expected `,` or") {
        "Expecting ',' delimiter"
    } else if message.starts_with("trailing characters") {
        "Extra data"
    } else {
        "Expecting value"
    };
    let offset = text
        .split_inclusive('\n')
        .take(line - 1)
        .map(|part| part.chars().count())
        .sum::<usize>()
        + column
        - 1;
    format!("{reason}: line {line} column {column} (char {offset})")
}

fn optional_integer(value: Option<&Value>) -> Option<i64> {
    value.and_then(Value::as_i64)
}

fn fan_state(root: &Tree, now: f64, errors: &mut Vec<String>) -> String {
    let Some(raw) = root.text("run/pico4-fan/state.json", 32768, true) else {
        errors
            .push("missing or unreadable /run/pico4-fan/state.json (pico4-fan not running)".into());
        return String::new();
    };
    let object = match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(object)) => object,
        Ok(_) => {
            errors.push("invalid JSON in /run/pico4-fan/state.json: expected a JSON object".into());
            return String::new();
        }
        Err(error) => {
            errors.push(format!(
                "invalid JSON in /run/pico4-fan/state.json: {}",
                json_error(&raw, &error)
            ));
            return String::new();
        }
    };
    match object.get("time").and_then(Value::as_f64) {
        None => errors.push("state.json missing numeric 'time' timestamp".into()),
        Some(time) if !(now - FAN_STALE..=now + FAN_STALE).contains(&time) => errors.push(format!(
            "state.json timestamp is stale or invalid (upstream STATE_STALE={FAN_STALE:.1} s)"
        )),
        _ => {}
    }
    let pid = object.get("pid");
    if let Some(pid) = optional_integer(pid).filter(|pid| *pid > 0) {
        if let Some(raw) = root
            .text(&format!("proc/{pid}/cmdline"), 4096, true)
            .filter(|raw| !raw.is_empty())
        {
            if let Err(reason) = fan_command(&raw) {
                errors.push(format!("pid {pid}: {reason}"));
            }
        } else {
            errors.push(format!("pico4-fan pid {pid} is not alive in /proc"));
        }
    } else {
        errors.push(format!("state.json has invalid pid={}", python_value(pid)));
    }
    match object.get("sleep") {
        None => errors.push("state.json missing required 'sleep' field (expected false)".into()),
        Some(Value::Bool(false)) => {}
        present => errors.push(format!(
            "pico4-fan state must report sleep=false (got {})",
            python_value(present)
        )),
    }
    match object.get("error") {
        None => errors.push("state.json missing required 'error' field (expected null)".into()),
        Some(Value::Null) => {}
        present => errors.push(format!(
            "pico4-fan reports MCU/UART error: {}",
            python_value(present)
        )),
    }
    let duty = object.get("duty");
    let duty_int = optional_integer(duty);
    if !duty_int.is_some_and(|duty| (0..=100).contains(&duty)) {
        errors.push(format!(
            "pico4-fan has no acknowledged MCU duty (duty={})",
            python_value(duty)
        ));
    }
    let rpm = object.get("rpm");
    match rpm {
        None => errors.push("state.json missing required 'rpm' field".into()),
        Some(value) => {
            let speed = optional_integer(rpm);
            if !value.is_null() && !speed.is_some_and(|rpm| rpm >= 0) {
                errors.push(format!("state.json has invalid rpm={}", python_value(rpm)));
            } else if let Some(duty) = duty_int.filter(|duty| *duty >= STALL_DUTY) {
                match speed {
                    Some(0) => errors.push(format!(
                        "fan stall detected: duty={duty}% (>= {STALL_DUTY}%) with rpm=0"
                    )),
                    None => errors.push(format!(
                        "missing or non-positive rpm at duty={duty}% (>= {STALL_DUTY}%): {}",
                        python_value(rpm)
                    )),
                    _ => {}
                }
            }
        }
    }
    let profile = object.get("profile");
    let profile = match profile {
        Some(Value::String(profile)) => profile.clone(),
        _ => python_value(profile),
    };
    format!(
        "Active pico4-fan verified (pid={}, profile={profile}, duty={}%, rpm={}, error=None, sleep=False).",
        python_value(pid),
        python_value(duty),
        python_value(rpm)
    )
}
