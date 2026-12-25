// SPDX-License-Identifier: MIT
//! Versioned transport and legacy report projection for the Python entry points.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::{FricoError, MAX_JSON_BYTES, TextRender, parse_strict_json};

use super::{
    AssessArgs, AssessmentReport, GateEvidence, GateStatus, evaluate_probe, matrix,
    parse_kernel_version,
};

mod adb_policy;
mod cli;
mod identity_intake;
mod steam_launch;

const PROTOCOL: &str = "frico.assessment.bridge.v1";

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Probe {
        probe: Value,
        backup_verification: Option<Value>,
        recovery_manifest: Option<PathBuf>,
    },
    Saved {
        probe_json: PathBuf,
        backup_verify_json: Option<PathBuf>,
        recovery_manifest: Option<PathBuf>,
        format: Option<cli::Format>,
    },
    Matrix {
        format: cli::Format,
    },
    Recovery {
        recovery_manifest: PathBuf,
    },
    KernelVersion {
        release: String,
    },
    BackupVerification {
        directory: PathBuf,
        format: crate::backup::BackupFormat,
    },
    VerifyArchiveAt {
        inputs: crate::backup::python::ArchiveAt,
    },
    VerifyExportReadbackAt {
        inputs: crate::backup::python::ExportReadbackAt,
    },
    AssessPowerTree {
        inputs: crate::power::tree::TreeRequest,
    },
    AuditPowerKernel {
        inputs: Box<crate::power::kernel::KernelRequest>,
    },
    AuditPowerOverlay {
        inputs: crate::power::overlay::OverlayRequest,
    },
    PowerMatrixFindings {
        inputs: crate::power::matrix::MatrixRequest,
    },
    ClassifyIntakeIdentity {
        inputs: identity_intake::IdentityInput,
    },
    EvaluateAdbPolicy {
        inputs: adb_policy::Input,
    },
    EvaluateSteamLaunch {
        inputs: Box<steam_launch::Input>,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
enum Report {
    Legacy(Value),
    SavedCli(cli::ResultEnvelope),
    Matrix(matrix::MatrixReport),
    PowerTree(crate::power::tree::TreeReport),
    PowerKernel(Box<crate::power::kernel::KernelReport>),
    PowerOverlay(crate::power::overlay::OverlayReport),
    PowerMatrix(crate::power::matrix::MatrixFindings),
    IntakeIdentity(identity_intake::IdentityReport),
    AdbPolicy(adb_policy::Report),
    SteamLaunch(steam_launch::Report),
}

#[derive(Serialize)]
pub struct Response {
    protocol: &'static str,
    result: Report,
}

impl TextRender for Response {
    fn render_text(&self) -> String {
        serde_json::to_string(&self.result).unwrap_or_default()
    }
}

fn invalid_request() -> FricoError {
    FricoError::new(
        "INVALID_ASSESSMENT_REQUEST",
        "Invalid assessment bridge request.",
    )
}

fn projection_error() -> FricoError {
    FricoError::new(
        "ASSESSMENT_REPORT_ERROR",
        "Unable to render the assessment report.",
    )
}

/// No input paths or probe payload are passed on the process command line.
pub fn run(input: impl Read) -> Result<Response, FricoError> {
    let mut raw = Vec::new();
    input
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| invalid_request())?;
    if raw.len() as u64 > MAX_JSON_BYTES {
        return Err(invalid_request());
    }
    let request = parse_strict_json(&raw, "INVALID_ASSESSMENT_REQUEST")?;
    if matches!(
        &request,
        Request::AssessPowerTree { .. }
            | Request::AuditPowerKernel { .. }
            | Request::AuditPowerOverlay { .. }
            | Request::PowerMatrixFindings { .. }
    ) && raw.len() > 128 * 1024
    {
        return Err(invalid_request());
    }
    let result = match request {
        Request::EvaluateSteamLaunch { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::SteamLaunch(inputs.evaluate(raw.len())?),
            });
        }
        Request::EvaluateAdbPolicy { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::AdbPolicy(inputs.evaluate(raw.len())?),
            });
        }
        Request::ClassifyIntakeIdentity { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::IntakeIdentity(inputs.evaluate(raw.len())?),
            });
        }
        Request::AssessPowerTree { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::PowerTree(crate::power::tree::assess(inputs)?),
            });
        }
        Request::AuditPowerKernel { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::PowerKernel(Box::new(crate::power::kernel::assess(*inputs)?)),
            });
        }
        Request::AuditPowerOverlay { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::PowerOverlay(crate::power::overlay::assess(inputs)?),
            });
        }
        Request::PowerMatrixFindings { inputs } => {
            return Ok(Response {
                protocol: PROTOCOL,
                result: Report::PowerMatrix(crate::power::matrix::evaluate(inputs)),
            });
        }
        Request::Probe {
            probe,
            backup_verification,
            recovery_manifest,
        } => assessment(&probe, backup_verification.as_ref(), recovery_manifest)?,
        Request::Saved {
            probe_json,
            backup_verify_json,
            recovery_manifest,
            format,
        } => {
            let assessed = assess_saved(
                &AssessArgs {
                    probe_json,
                    backup_verify_json,
                },
                recovery_manifest.as_deref(),
            );
            if let Some(format) = format {
                return Ok(Response {
                    protocol: PROTOCOL,
                    result: Report::SavedCli(cli::saved(assessed, format)?),
                });
            }
            let (probe, report) = assessed?;
            project_assessment(&probe, &report)?
        }
        Request::Matrix { format } => {
            let matrix = matrix::report()?;
            return Ok(Response {
                protocol: PROTOCOL,
                result: match format {
                    cli::Format::Text => Report::Legacy(json!(matrix.render_text())),
                    cli::Format::Json => Report::Matrix(matrix),
                },
            });
        }
        Request::Recovery { recovery_manifest } => {
            serde_json::to_value(super::recovery::verify_manifest(&recovery_manifest)?)
                .map_err(|_| projection_error())?
        }
        Request::KernelVersion { release } => json!(parse_kernel_version(&release)),
        Request::BackupVerification { directory, format } => {
            serde_json::to_value(crate::backup::python::verify(directory, format)?)
                .map_err(|_| projection_error())?
        }
        Request::VerifyArchiveAt { inputs } => {
            serde_json::to_value(crate::backup::python::verify_archive_at(inputs)?)
                .map_err(|_| projection_error())?
        }
        Request::VerifyExportReadbackAt { inputs } => {
            serde_json::to_value(crate::backup::python::verify_export_readback_at(inputs)?)
                .map_err(|_| projection_error())?
        }
    };
    Ok(Response {
        protocol: PROTOCOL,
        result: Report::Legacy(result),
    })
}

fn known(raw: Option<&str>, labels: &[&str]) -> Option<String> {
    raw.map(|value| {
        if labels.iter().any(|label| value.eq_ignore_ascii_case(label)) {
            value.to_owned()
        } else {
            "unrecognized".to_owned()
        }
    })
}

/// Preserve the Python v1 field layout, but never reintroduce raw input strings into the report.
/// Verdicts come from the same evaluator as `device assess`; this only reshapes its evidence.
fn assessment(
    probe: &Value,
    backup: Option<&Value>,
    recovery: Option<PathBuf>,
) -> Result<Value, FricoError> {
    let report = evaluate_probe(probe, backup, recovery.as_deref())?;
    project_assessment(probe, &report)
}

fn assess_saved(
    args: &AssessArgs,
    recovery: Option<&Path>,
) -> Result<(Value, AssessmentReport), FricoError> {
    let (probe, backup) = super::read_assessment_inputs(args, true)?;
    if backup.as_ref().is_some_and(|value| !value.is_object()) {
        return Err(super::invalid_backup_schema());
    }
    let report = evaluate_probe(&probe, backup.as_ref(), recovery)?;
    Ok((probe, report))
}

fn legacy_summary(report: &AssessmentReport) -> String {
    format!(
        "{} hard blocker(s), {} warning(s), {} unknown(s). Native Steam Frame OS boot is NOT ready.",
        report.blocked_gates.len(),
        report.warning_gates.len(),
        report.unknown_gates.len(),
    )
}

fn project_assessment(probe: &Value, report: &AssessmentReport) -> Result<Value, FricoError> {
    let mut output = serde_json::to_value(report).map_err(|_| projection_error())?;
    let root = output.as_object_mut().ok_or_else(projection_error)?;
    root.remove("target_compatible");
    root.remove("privacy_guarantees");
    root.insert("summary".to_owned(), json!(legacy_summary(report)));
    let emitted = root
        .get_mut("gates")
        .and_then(Value::as_array_mut)
        .ok_or_else(projection_error)?;
    let identity = &probe["properties"]["identity"];
    let dt = &probe["runtime_observed"]["device_tree"];
    for (gate, node) in report.gates.iter().zip(emitted) {
        let evidence = &mut node["evidence"];
        match &gate.evidence {
            GateEvidence::TargetIdentity(record) if gate.status == GateStatus::Pass => {
                *evidence = json!({
                    "identity_status": record.re_evaluated_status,
                    "matched_signals": record.matched_signals,
                    "manufacturer": known(identity["ro.product.manufacturer"].as_str(), &["pico", "bytedance", "pico interactive"]),
                    "brand": known(identity["ro.product.brand"].as_str(), &["pico", "bytedance", "pico interactive"]),
                    "model": known(identity["ro.product.model"].as_str(), &["pico 4", "pico4", "a8110"]),
                    "device": known(identity["ro.product.device"].as_str(), &["phoenix", "picoa8110", "a8110", "pico4"]),
                    "board_platform": known(identity["ro.board.platform"].as_str(), &["kona", "sm8250", "sxr2130p", "qrb5165", "qcom"]),
                    "a8110_edition_disambiguated": record.a8110_edition_disambiguated,
                });
            }
            GateEvidence::TargetIdentity(record) => {
                *evidence = json!({
                    "reported_status": record.reported_status,
                    "reported_allowed_is_true": record.reported_allowed_is_true,
                    "re_evaluated_status": record.re_evaluated_status,
                    "re_evaluated_allowed": record.re_evaluated_allowed,
                    "re_evaluated_reason": record.re_evaluated_reason,
                });
            }
            GateEvidence::CpuArchitecture(record) => {
                let abilist = identity["ro.product.cpu.abilist"]
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|value| {
                        if record.cpu_abilist_valid {
                            value
                                .split(',')
                                .map(str::trim)
                                .filter(|entry| !entry.is_empty())
                                .map(str::to_ascii_lowercase)
                                .collect::<Vec<_>>()
                                .join(",")
                        } else {
                            "unrecognized".to_owned()
                        }
                    });
                *evidence = json!({
                    "cpu_abi": record.cpu_abi, "cpu_abilist": abilist, "uname_m": record.uname_m,
                });
                if gate.status == GateStatus::Warn {
                    evidence["isa_features_verified"] = json!(false);
                }
            }
            GateEvidence::Bootloader(record) => {
                *evidence = json!({
                    "ro.boot.flash.locked": record.flash_locked.filter(|value| *value != "unrecognized"),
                    "ro.boot.vbmeta.device_state": record.vbmeta_device_state.filter(|value| *value != "unrecognized"),
                    "ro.boot.verifiedbootstate": record.verified_boot_state.filter(|value| *value != "unrecognized"),
                    "sys.oem_unlock_allowed": record.oem_unlock_allowed,
                    "ro.build.ab_update": record.ab_update,
                    "ro.boot.slot_suffix": record.slot_suffix,
                    "ro.boot.dynamic_partitions": record.dynamic_partitions,
                    "state_classification": record.state_classification,
                });
            }
            GateEvidence::KernelAndRust(record) => {
                *evidence = json!({
                    "kernel_release": record.parsed_version.map(|[major, minor, patch]| format!("{major}.{minor}.{patch}")),
                    "rust_required_for_existing_upstream_drivers": false,
                    "config_rust_verified": false,
                });
                if let Some(version) = record.parsed_version {
                    evidence["parsed_version"] = json!(version);
                }
                if gate.status == GateStatus::Blocked {
                    evidence["min_rust_kernel"] = json!(record.min_rust_kernel);
                }
            }
            GateEvidence::MemoryHeadroom(record) => {
                *evidence = if gate.status == GateStatus::Unknown {
                    json!({"mem_total_mib": record.mem_total_mib, "meminfo_status": record.meminfo_status})
                } else {
                    json!({"mem_total_mib": record.mem_total_mib, "steam_frame_reference_mib": record.steam_frame_reference_mib})
                };
            }
            GateEvidence::DisplayAndGpu(record) => {
                let compatibles: Vec<_> = dt["compatible"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| {
                        known(
                            entry.as_str(),
                            &[
                                "pico,phoenix",
                                "qcom,sm8250",
                                "qcom,sxr2130p",
                                "qcom,kona-mtp",
                            ],
                        )
                    })
                    .collect();
                *evidence = json!({
                    "device_tree_compatible_status": record.device_tree_compatible_status,
                    "device_tree_compatible": compatibles,
                    "device_tree_model": known(dt["model"].as_str(), &["pico 4", "pico4", "a8110"]),
                    "frico_hardware_verified": false,
                });
            }
            GateEvidence::BackupAndRecovery(_) => {
                if let Some(evidence) = evidence.as_object_mut() {
                    evidence.remove("backup_report_provided");
                }
            }
            _ => {}
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_completed_incompatible_assessment_without_rust_only_fields() {
        let request = br#"{"operation":"probe","probe":{
            "schema_version":"frico.probe.v1","identity":{"allowed":false},
            "properties":{},"runtime_observed":{}
        }}"#;
        let response = run(&request[..]).expect("incompatible report is a valid assessment");
        assert_eq!(response.protocol, PROTOCOL);
        assert_eq!(response.exit_code(), 0);
        let Report::Legacy(result) = response.result else {
            panic!("expected legacy report")
        };
        assert_eq!(result["gates"][0]["status"], "BLOCKED");
        assert_eq!(result["device_installation_allowed"], false);
        assert!(result.get("target_compatible").is_none());
    }

    #[test]
    fn rejects_duplicate_keys_before_evaluation() {
        let request =
            br#"{"operation":"probe","probe":{"identity":{"allowed":false,"allowed":true}}}"#;
        let err = run(&request[..]).err().expect("duplicate key must fail");
        assert_eq!(err.code(), "INVALID_ASSESSMENT_REQUEST");
    }

    #[test]
    fn matrix_refuses_paths_and_descriptors() {
        for request in [
            br#"{"operation":"matrix","format":"text","probe_json":"fixture.json"}"#.as_slice(),
            br#"{"operation":"matrix","format":"text","input_fd":3}"#.as_slice(),
        ] {
            let err = run(request).err().expect("matrix has no input file");
            assert_eq!(err.code(), "INVALID_ASSESSMENT_REQUEST");
        }
    }

    #[test]
    fn power_operation_refuses_host_paths_and_unrecognized_roles() {
        let host = br#"{"operation":"assess_power_tree","inputs":{
            "target_root":"/sys","now":1,"check_staged_helpers":true,"check_live_daemons":true
        }}"#;
        assert_eq!(
            run(&host[..]).err().expect("must refuse host root").code(),
            "UNSAFE_POWER_ROOT"
        );
        let descriptor = br#"{"operation":"assess_power_tree","inputs":{
            "target_root":"/sys","now":1,"check_staged_helpers":true,"check_live_daemons":true,"root_fd":3
        }}"#;
        assert_eq!(
            run(&descriptor[..])
                .err()
                .expect("must refuse injected descriptor")
                .code(),
            "INVALID_ASSESSMENT_REQUEST"
        );
        let mut oversized = host.to_vec();
        oversized.resize(128 * 1024 + 1, b' ');
        assert_eq!(
            run(&oversized[..])
                .err()
                .expect("must refuse oversized power request")
                .code(),
            "INVALID_ASSESSMENT_REQUEST"
        );
    }
}
