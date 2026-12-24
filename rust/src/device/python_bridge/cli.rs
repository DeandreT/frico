// SPDX-License-Identifier: MIT
//! Output and status contract of the installed `frico assess` command.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{AssessmentReport, FricoError, legacy_summary, project_assessment};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Format {
    Text,
    Json,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Output {
    Text(String),
    Assessment(Value),
    Stop {
        status: &'static str,
        stop_code: &'static str,
        stop_reason: &'static str,
    },
    Error {
        status: &'static str,
        reason: &'static str,
    },
}

#[derive(Serialize)]
pub(super) struct ResultEnvelope {
    exit_code: u8,
    output: Output,
}

pub(super) fn saved(
    assessed: Result<(Value, AssessmentReport), FricoError>,
    format: Format,
) -> Result<ResultEnvelope, FricoError> {
    let (probe, report) = match assessed {
        Ok(report) => report,
        Err(error) => return Ok(refusal(&error, format)),
    };
    let output = match format {
        Format::Text => Output::Text(render_text(&report)),
        Format::Json => Output::Assessment(project_assessment(&probe, &report)?),
    };
    // An incompatible target is still a completed report at the Python entry point.
    Ok(ResultEnvelope {
        exit_code: 0,
        output,
    })
}

fn render_text(report: &AssessmentReport) -> String {
    let python_bool = |value| if value { "True" } else { "False" };
    let mut lines = vec![
        "Frico Offline Compatibility Gate Assessment".to_owned(),
        "===========================================".to_owned(),
        format!("Overall Status   : {}", report.overall_status.as_str()),
        format!("Observed Boot    : {}", report.observed_boot_state.as_str()),
        format!(
            "OEM Unlock Flag  : {}",
            report.oem_unlock_allowed.unwrap_or("unknown")
        ),
        format!("RAM Boot Ready   : {}", python_bool(report.ram_boot_ready)),
        format!(
            "Native Boot Ready: {}",
            python_bool(report.native_boot_ready)
        ),
        format!("Summary          : {}", legacy_summary(report)),
    ];
    report.append_recovery_text(&mut lines, "Recovery Evidence ");
    report.append_gate_text(&mut lines);
    lines.join("\n")
}

fn refusal(error: &FricoError, format: Format) -> ResultEnvelope {
    let code = error.code();
    let is_stop = matches!(
        code,
        "INVALID_PROBE_JSON"
            | "INVALID_BACKUP_VERIFY_JSON"
            | "INVALID_RECOVERY_MANIFEST"
            | "UNSAFE_RECOVERY_PATH"
            | "RECOVERY_REFERENCE_MISMATCH"
    );
    let reason = match code {
        "MISSING_PROBE_SECTIONS" => {
            "Probe report is missing required identity, properties, or runtime_observed objects."
        }
        "INVALID_IDENTITY_PROPS" => "Probe identity properties must map names to strings.",
        "INVALID_BOOT_PROPS" => "Probe boot properties must map names to strings.",
        "INVALID_RUNTIME_FIELD" => "Probe runtime metadata has an invalid type.",
        "INVALID_DEVICE_TREE" => "Probe device-tree metadata has an invalid type.",
        _ => error.reason(),
    };
    let output = match format {
        Format::Text if is_stop => Output::Text(format!("Assessment error ({code}): {reason}")),
        Format::Text => Output::Text(format!("Assessment error: {reason}")),
        Format::Json if is_stop => Output::Stop {
            status: "SAFETY_STOP",
            stop_code: code,
            stop_reason: reason,
        },
        Format::Json => Output::Error {
            status: "ERROR",
            reason,
        },
    };
    ResultEnvelope {
        exit_code: 2,
        output,
    }
}
