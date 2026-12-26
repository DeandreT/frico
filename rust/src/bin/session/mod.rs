// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Unprivileged standalone Monado lifecycle and preflight report.

mod assets;
mod board;
mod devices;
mod drm;
mod firmware;
mod guard;
mod kernel;
mod power;
mod root;
mod services;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use self::root::Root;

type Environment = BTreeMap<String, String>;

const WRAPPER: &str = "/usr/libexec/pico4/monado-service";
const TURNIP: &str = "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json";
const OPENXR: &str = "/usr/share/openxr/1/openxr_monado.json";
const BASALT: &str = "/usr/lib/libbasalt.so";
const VIO: &str = "/usr/share/pico4-basalt/pico4-vio.json";
const CALIBRATION: &str = "/usr/share/qcom/pico4/calibration";
const FAN: &str = "/usr/bin/pico4-fan";
const GUARD: &str = "/usr/libexec/pico4/battery-guard";
const NOTE: &str = "SIMULATED_ENABLE=false and QWERTY_ENABLE=false disable explicit simulated/qwerty \
builders, but released pico4-monado (built with XRT_BUILD_DRIVER_SIMULATED=ON) retains an unconditional \
fallback simulated_prober if PICO 4 probing fails at runtime.";

#[derive(Debug, Serialize)]
struct Check {
    check: &'static str,
    ok: bool,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<&'static str>,
}

impl Check {
    fn new(id: &'static str, result: Result<String, String>, help: &'static str) -> Self {
        match result {
            Ok(detail) => Self {
                check: id,
                ok: true,
                detail,
                remediation: None,
            },
            Err(detail) => Self {
                check: id,
                ok: false,
                detail,
                remediation: Some(help),
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u8,
    ready: bool,
    proves_runtime_rendering_or_tracking: bool,
    proves_physical_thermal_or_battery_safety: bool,
    upstream_simulated_fallback_note: &'static str,
    exec_wrapper: &'static str,
    launch_env: Environment,
    checks: Vec<Check>,
    warnings: Vec<String>,
}

impl Report {
    fn write_text(&self, out: &mut impl io::Write) -> io::Result<()> {
        let status = if self.ready {
            "READY (prerequisites only)"
        } else {
            "BLOCKED"
        };
        writeln!(
            out,
            "Frico PICO 4 Standalone Monado (Basalt) Preflight: {status}"
        )?;
        for check in &self.checks {
            let mark = if check.ok { "OK  " } else { "FAIL" };
            writeln!(out, "  [{mark}] {}: {}", check.check, check.detail)?;
            if let Some(help) = check.remediation {
                writeln!(out, "         -> {help}")?;
            }
        }
        for warning in &self.warnings {
            writeln!(out, "  [WARN] {warning}")?;
        }
        writeln!(out, "  Note: {NOTE}")?;
        if self.ready {
            writeln!(out, "  Exec wrapper: {WRAPPER}")?;
        }
        Ok(())
    }

    fn exec_spec(&self) -> Option<Command> {
        self.ready.then(|| {
            let mut command = Command::new(WRAPPER);
            command.env_clear().envs(&self.launch_env);
            command
        })
    }
}

struct Observations<'a> {
    uid: u32,
    machine: &'a str,
    pid: u32,
    now: f64,
    service: services::Source,
}

fn inspect(root: &Root, env: &Environment, obs: Observations<'_>) -> Report {
    let mut checks = board::guards(root, env, &obs);
    let board_ok = checks
        .iter()
        .any(|check| check.check == "board_identity" && check.ok);
    let services = if matches!(obs.service, services::Source::Installed)
        && (!board_ok || obs.machine != "aarch64" || obs.uid == 0)
    {
        services::Source::Blocked
    } else {
        obs.service
    };
    checks.push(assets::runtime(root));
    checks.push(assets::slpi(root));
    checks.push(assets::gpu(root));
    let (hardware, calib) = assets::tracking(root, env);
    checks.push(hardware);
    checks.push(power::thermal(root));
    checks.push(power::fan(root, obs.now, services));
    let (battery, warnings) = power::battery(root, services);
    checks.push(battery);

    let mut launch_env: Environment = [
        "PATH",
        "DBUS_SESSION_BUS_ADDRESS",
        "LANG",
        "LC_ALL",
        "PICO4_LOG",
    ]
    .into_iter()
    .filter_map(|key| {
        env.get(key)
            .filter(|value| !value.is_empty())
            .map(|value| (key.to_owned(), value.clone()))
    })
    .collect();
    launch_env
        .entry("PATH".to_owned())
        .or_insert_with(|| "/usr/local/bin:/usr/bin".to_owned());
    if let Some(xdg) = env
        .get("XDG_RUNTIME_DIR")
        .and_then(|xdg| root::normalize(xdg.trim()))
    {
        launch_env.insert("XDG_RUNTIME_DIR".to_owned(), xdg);
    }
    launch_env.extend(
        [
            ("VK_DRIVER_FILES", TURNIP),
            ("PICO4_SLAM", "1"),
            ("PICO4_SLAM_BACKEND", "basalt"),
            ("PICO4_SLAM_VIO_CONFIG", VIO),
            ("VIT_SYSTEM_LIBRARY_PATH", BASALT),
            (
                "PICO4_CALIBRATION_DIR",
                calib.as_deref().unwrap_or(CALIBRATION),
            ),
            ("XR_RUNTIME_JSON", OPENXR),
            ("SIMULATED_ENABLE", "false"),
            ("QWERTY_ENABLE", "false"),
            ("XRT_NO_STDIN", "1"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned())),
    );
    Report {
        schema_version: 1,
        ready: checks.iter().all(|check| check.ok),
        proves_runtime_rendering_or_tracking: false,
        proves_physical_thermal_or_battery_safety: false,
        upstream_simulated_fallback_note: NOTE,
        exec_wrapper: WRAPPER,
        launch_env,
        checks,
        warnings,
    }
}

#[derive(Default)]
struct Args {
    check: bool,
    dry_run: bool,
    json: bool,
    forward: Vec<OsString>,
}

const USAGE: &str =
    "usage: pico4-monado-standalone [-h] [--check] [--dry-run] [--format {text,json}] ...";

fn parse(mut words: impl Iterator<Item = OsString>) -> Result<Option<Args>, String> {
    let mut args = Args::default();
    while let Some(word) = words.next() {
        let opt = word.to_string_lossy();
        if opt == "--" {
            args.forward.extend(words);
            break;
        }
        if opt == "-" || !opt.starts_with('-') {
            args.forward.push(word);
            args.forward.extend(words);
            break;
        }
        let (name, value) = opt
            .split_once('=')
            .map_or((opt.as_ref(), None), |(k, v)| (k, Some(v)));
        let mut matches = ["--help", "--check", "--dry-run", "--format"]
            .into_iter()
            .filter(|flag| flag.starts_with(name) && name.starts_with("--"));
        let flag = if name == "-h" {
            "--help"
        } else {
            matches.next().unwrap_or("")
        };
        if flag.is_empty() {
            return Err(format!("unrecognized arguments: {opt}"));
        }
        if matches.next().is_some() {
            return Err(format!("ambiguous option: {opt}"));
        }
        if flag == "--format" {
            let value = value
                .map(OsString::from)
                .or_else(|| words.next())
                .ok_or_else(|| "argument --format: expected one argument".to_owned())?;
            match value.to_str() {
                Some("text") => args.json = false,
                Some("json") => args.json = true,
                _ => {
                    return Err(format!(
                        "argument --format: invalid choice: {value:?} (choose from 'text', 'json')"
                    ));
                }
            }
        } else {
            if value.is_some() {
                return Err(format!(
                    "argument {flag}: ignored explicit argument {value:?}"
                ));
            }
            match flag {
                "--help" => return Ok(None),
                "--check" => args.check = true,
                "--dry-run" => args.dry_run = true,
                _ => return Err(format!("unrecognized arguments: {opt}")),
            }
        }
    }
    Ok(Some(args))
}

#[derive(Serialize)]
struct CliReport<'a> {
    #[serde(flatten)]
    report: &'a Report,
    forwarded_args: Vec<String>,
}

fn report_only(report: &Report, args: &Args, mut output: impl io::Write) -> io::Result<()> {
    if args.json {
        let record = CliReport {
            report,
            forwarded_args: args
                .forward
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        };
        serde_json::to_writer_pretty(&mut output, &record)?;
        writeln!(output)?;
    } else {
        report.write_text(&mut output)?;
        if args.dry_run && report.ready {
            let words: Vec<_> = args
                .forward
                .iter()
                .map(|arg| arg.to_string_lossy())
                .collect();
            writeln!(
                output,
                "{}",
                format!("  Dry-run command: {WRAPPER} {}", words.join(" ")).trim_end()
            )?;
        }
    }
    Ok(())
}

pub(super) fn installed_main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(Some(args)) => args,
        Ok(None) => {
            println!(
                "{USAGE}\n\nUnprivileged preflight and standalone launcher for PICO 4 open Monado (Basalt 6DoF).\n\n\
                      options:\n  -h, --help           show this help message and exit\n  \
                      --check              Run read-only prerequisite checks and exit without launching\n  \
                      --dry-run            Run prerequisite checks and print launch command/env without exec\n  \
                      --format {{text,json}}\n\nForward optional arguments after --."
            );
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("{USAGE}\npico4-monado-standalone: error: {err}");
            return ExitCode::from(2);
        }
    };
    // Fixture roots and observers exist only on the internal test interface.
    let root = match Root::open(Path::new("/")) {
        Ok(root) => root,
        Err(err) => {
            eprintln!("Cannot inspect installed root: {err}");
            return ExitCode::from(2);
        }
    };
    let env = std::env::vars_os()
        .filter_map(|(name, value)| {
            Some((
                name.into_string().ok()?,
                value.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    let report = inspect(
        &root,
        &env,
        Observations {
            uid: rustix::process::geteuid().as_raw(),
            machine: std::env::consts::ARCH,
            pid: std::process::id(),
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(f64::NAN, |d| d.as_secs_f64()),
            service: services::Source::Installed,
        },
    );
    if args.check || args.dry_run {
        return if report_only(&report, &args, io::stdout().lock()).is_ok() && report.ready {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        };
    }
    let Some(mut command) = report.exec_spec() else {
        let _ = report.write_text(&mut io::stderr().lock());
        return ExitCode::from(2);
    };
    command.args(args.forward);
    match guard::in_unit(&root) {
        Some(true) => return guard::launch(root, command),
        Some(false) => {}
        None => {
            eprintln!("Cannot determine standalone session unit membership");
            return ExitCode::from(2);
        }
    }
    let err = command.exec();
    eprintln!("ERROR: failed to exec {WRAPPER}: {err}");
    ExitCode::from(126)
}

#[cfg(test)]
mod tests;
