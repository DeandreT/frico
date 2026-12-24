// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline PICO 4 device identity verification and Steam Frame OS readiness gate evaluator.
//!
//! Consumes sanitized `frico.probe.v1` JSON reports (and optional `frico.backup.v1`
//! verification reports) strictly offline and read-only. Never contacts hardware or ADB,
//! never trusts precomputed identity flags without re-evaluation, never echoes raw paths
//! or untrusted device strings, and never grants boot or installation authorization.

mod gates;
mod identity;
pub mod matrix;
pub mod python_bridge;
mod recovery;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;
use serde_json::Value;

use crate::common::{FricoError, MAX_JSON_BYTES, TextRender, parse_bounded_json};

pub use gates::parse_kernel_version;
pub use identity::{IdentityStatus, IdentityVerdict, classify_target_identity};
pub use recovery::{RecoveryChecklistEvidence, RecoveryEvidence, ScopedRecoveryEvidence};

pub const PROBE_SCHEMA_VERSION: &str = "frico.probe.v1";
pub const ASSESSMENT_SCHEMA_VERSION: &str = "frico.assessment.v1";
pub const BACKUP_SCHEMA_VERSION: &str = "frico.backup.v1";
pub const RUST_BACKUP_VERIFY_SCHEMA_VERSION: &str = "frico.rs.backup.verify.v1";
pub const MIN_RUST_KERNEL: (u32, u32) = (6, 1);
const STEAM_FRAME_REFERENCE_MIB: u64 = 16_384;

/// CLI arguments for `frico-rs device assess <PROBE_JSON> [--backup-verify-json <JSON>]`.
#[derive(Debug, Clone, Args)]
pub struct AssessArgs {
    /// Path to a sanitized `frico.probe.v1` JSON report.
    pub probe_json: PathBuf,
    /// Optional path to a `frico.backup.v1` or allowlist `frico.rs.backup.verify.v1` JSON report.
    #[arg(long)]
    pub backup_verify_json: Option<PathBuf>,
}

/// CLI wrapper preserving the original in-memory and file-based assessment interfaces.
#[derive(Debug, Clone, Args)]
pub struct AssessCliArgs {
    #[command(flatten)]
    pub assessment: AssessArgs,
    /// Verify listed local recovery references read-only; does not establish restore capability.
    #[arg(long)]
    pub recovery_manifest: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedBootState {
    Locked,
    Unlocked,
    Unknown,
}

impl ObservedBootState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Unlocked => "unlocked",
            Self::Unknown => "unknown",
        }
    }
}

/// Status of an individual compatibility readiness gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateStatus {
    Pass,
    Warn,
    Blocked,
    Unknown,
}

impl GateStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Blocked => "BLOCKED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Aggregate assessment posture across all readiness gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OverallStatus {
    BlockedOnPrerequisites,
    ProceedWithCautions,
}

impl OverallStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedOnPrerequisites => "BLOCKED_ON_PREREQUISITES",
            Self::ProceedWithCautions => "PROCEED_WITH_CAUTIONS",
        }
    }
}

/// Explicit privacy and non-mutation invariants of the offline assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PrivacyGuarantees {
    pub raw_input_paths_emitted: bool,
    pub raw_device_strings_emitted: bool,
    pub live_device_probed: bool,
    pub authorization_granted: bool,
}

/// Structured evidence for a single compatibility gate (canonical values only; never raw untrusted text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum GateEvidence {
    TargetIdentity(TargetIdentityEvidence),
    CpuArchitecture(CpuArchitectureEvidence),
    Bootloader(BootloaderEvidence),
    KernelAndRust(KernelAndRustEvidence),
    MemoryHeadroom(MemoryHeadroomEvidence),
    DisplayAndGpu(DisplayAndGpuEvidence),
    TrackingAndFirmware(TrackingAndFirmwareEvidence),
    OsArtifactLicensing(OsArtifactLicensingEvidence),
    BackupAndRecovery(BackupAndRecoveryEvidence),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetIdentityEvidence {
    pub reported_status: &'static str,
    pub reported_allowed_is_true: bool,
    pub re_evaluated_status: IdentityStatus,
    pub re_evaluated_allowed: bool,
    pub matched_signals: Vec<&'static str>,
    pub a8110_edition_disambiguated: Option<bool>,
    pub canonical_vendor_matched: bool,
    pub canonical_platform_matched: bool,
    #[serde(skip)]
    pub(crate) re_evaluated_reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpuArchitectureEvidence {
    pub cpu_abi: Option<&'static str>,
    pub cpu_abilist_valid: bool,
    pub uname_m: Option<&'static str>,
    pub isa_features_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootloaderEvidence {
    pub flash_locked: Option<&'static str>,
    pub vbmeta_device_state: Option<&'static str>,
    pub verified_boot_state: Option<&'static str>,
    pub oem_unlock_allowed: Option<&'static str>,
    pub ab_update: Option<&'static str>,
    pub slot_suffix: Option<&'static str>,
    pub dynamic_partitions: Option<&'static str>,
    pub state_classification: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelAndRustEvidence {
    pub kernel_release_parsed: bool,
    pub parsed_version: Option<[u32; 3]>,
    pub min_rust_kernel: &'static str,
    pub rust_required_for_existing_upstream_drivers: bool,
    pub config_rust_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryHeadroomEvidence {
    pub mem_total_mib: Option<i64>,
    pub meminfo_status: Option<&'static str>,
    pub steam_frame_reference_mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisplayAndGpuEvidence {
    pub device_tree_compatible_status: Option<&'static str>,
    pub device_tree_compatible_count: usize,
    pub device_tree_matches_pico4_family: bool,
    pub device_tree_model_present: bool,
    pub frico_hardware_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrackingAndFirmwareEvidence {
    pub frico_hardware_verified: bool,
    pub vendor_blobs_redistributable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsArtifactLicensingEvidence {
    pub frico_license: &'static str,
    pub proprietary_redistribution_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupAndRecoveryEvidence {
    pub backup_report_provided: bool,
    pub shared_file_backup_verified: bool,
    pub shared_file_backup_scope: &'static str,
    pub full_os_backup_available: bool,
    pub app_saves_and_settings_backed_up: bool,
    pub stock_os_recovery_path_verified: bool,
    pub verifying_files_implies_install_readiness: bool,
    pub device_installation_allowed: bool,
    pub unsatisfied_prerequisites: Vec<&'static str>,
}

/// Structured outcome for one port readiness gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateResult {
    pub gate_id: &'static str,
    pub title: &'static str,
    pub status: GateStatus,
    pub summary: String,
    pub evidence: GateEvidence,
    pub next_action: &'static str,
}

/// Complete offline device compatibility assessment report (`frico.assessment.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssessmentReport {
    pub schema_version: &'static str,
    pub overall_status: OverallStatus,
    pub target_compatible: bool,
    pub observed_boot_state: ObservedBootState,
    pub already_unlocked: bool,
    pub oem_unlock_allowed: Option<&'static str>,
    pub ram_boot_ready: bool,
    pub native_boot_ready: bool,
    pub device_installation_allowed: bool,
    pub recovery_evidence: Option<RecoveryEvidence>,
    pub summary: String,
    pub privacy_guarantees: PrivacyGuarantees,
    pub blocked_gates: Vec<&'static str>,
    pub warning_gates: Vec<&'static str>,
    pub unknown_gates: Vec<&'static str>,
    pub gates: Vec<GateResult>,
    pub next_gating_actions: Vec<&'static str>,
}

impl TextRender for AssessmentReport {
    fn render_text(&self) -> String {
        let mut lines = Vec::with_capacity(8 + self.gates.len() * 3);
        lines.push("Frico Offline Device Compatibility Assessment".to_string());
        lines.push("=============================================".to_string());
        lines.push(format!(
            "Overall Status        : {}",
            self.overall_status.as_str()
        ));
        lines.push(format!(
            "Target Compatible     : {}",
            self.target_compatible
        ));
        lines.push(format!(
            "Observed Boot         : {}",
            self.observed_boot_state.as_str()
        ));
        lines.push(format!(
            "OEM Unlock Flag       : {}",
            self.oem_unlock_allowed.unwrap_or("unknown")
        ));
        lines.push(format!("RAM Boot Ready        : {}", self.ram_boot_ready));
        lines.push(format!(
            "Native Boot Ready     : {}",
            self.native_boot_ready
        ));
        lines.push(format!(
            "Device Install Allowed: {}",
            self.device_installation_allowed
        ));
        lines.push(format!("Summary               : {}", self.summary));
        self.append_recovery_text(&mut lines, "Recovery Evidence     ");
        self.append_gate_text(&mut lines);
        lines.join("\n")
    }

    fn exit_code(&self) -> u8 {
        if self.target_compatible { 0 } else { 2 }
    }
}

impl AssessmentReport {
    fn append_recovery_text(&self, lines: &mut Vec<String>, label: &str) {
        if let Some(evidence) = &self.recovery_evidence {
            lines.push(format!(
                "{label}: {} listed file(s) matched",
                evidence.matched_file_count()
            ));
            if let RecoveryEvidence::Scoped(scoped) = evidence {
                for (label, roles) in [
                    ("Requested roles", &scoped.requested_partition_roles),
                    ("Matched roles", &scoped.matched_partition_roles),
                    ("Missing roles", &scoped.missing_partition_roles),
                ] {
                    let value = if roles.is_empty() {
                        "none".to_owned()
                    } else {
                        roles.join(", ")
                    };
                    lines.push(format!("  {label}: {value}"));
                }
                let mut references = Vec::new();
                if scoped.stock_archive_reference_matched {
                    references.push("stock_archive");
                }
                if scoped.gpt_layout_reference_matched {
                    references.push("gpt_layout");
                }
                if !references.is_empty() {
                    lines.push(format!(
                        "  Matched archive/layout references: {}",
                        references.join(", ")
                    ));
                }
            }
        }
    }

    fn append_gate_text(&self, lines: &mut Vec<String>) {
        lines.push(String::new());
        lines.push("Gates:".to_string());
        for gate in &self.gates {
            lines.push(format!("  [{:<7}] {}", gate.status.as_str(), gate.title));
            lines.push(format!("            {}", gate.summary));
            lines.push(format!("            Next: {}", gate.next_action));
        }
    }
}

/// Assess a sanitized `frico.probe.v1` JSON file and optional `frico.backup.v1` verification file.
pub fn assess(args: &AssessArgs) -> Result<AssessmentReport, FricoError> {
    assess_with_recovery_manifest(args, None)
}

/// Assess a sanitized report with an optional confined local recovery manifest.
pub fn assess_with_recovery_manifest(
    args: &AssessArgs,
    recovery_manifest: Option<&Path>,
) -> Result<AssessmentReport, FricoError> {
    let (probe, backup) = read_assessment_inputs(args, false)?;
    evaluate_probe(&probe, backup.as_ref(), recovery_manifest)
}

fn read_assessment_inputs(
    args: &AssessArgs,
    python_cli: bool,
) -> Result<(Value, Option<Value>), FricoError> {
    let read = |path: &Path, code| {
        parse_bounded_json(path, MAX_JSON_BYTES, code).map_err(|err| {
            if python_cli {
                FricoError::new(code, "Assessment input could not be read as strict JSON.")
            } else {
                err
            }
        })
    };
    let probe = read(&args.probe_json, "INVALID_PROBE_JSON")?;
    let backup = args
        .backup_verify_json
        .as_deref()
        .map(|path| read(path, "INVALID_BACKUP_VERIFY_JSON"))
        .transpose()?;
    Ok((probe, backup))
}

fn invalid_backup_schema() -> FricoError {
    FricoError::new(
        "INVALID_BACKUP_VERIFY_SCHEMA",
        "Backup verification JSON must be a JSON object.",
    )
}

/// Evaluate an in-memory `frico.probe.v1` JSON value against Frico readiness gates.
pub fn assess_probe_value(
    probe: &Value,
    backup_verification: Option<&Value>,
) -> Result<AssessmentReport, FricoError> {
    evaluate_probe(probe, backup_verification, None)
}

fn evaluate_probe(
    probe: &Value,
    backup_verification: Option<&Value>,
    recovery_manifest: Option<&Path>,
) -> Result<AssessmentReport, FricoError> {
    let parsed = parse_probe_document(probe)?;
    if backup_verification.is_some_and(|bv| !bv.is_object()) {
        return Err(invalid_backup_schema());
    }

    let id_gate = gates::evaluate_target_identity_gate(&parsed);
    let cpu_gate = gates::evaluate_cpu_architecture_gate(&parsed);
    let target_compatible =
        id_gate.status == GateStatus::Pass && cpu_gate.status != GateStatus::Blocked;
    let (boot_gate, observed_boot_state, oem_unlock_allowed) =
        gates::evaluate_bootloader_gate(&parsed.boot_props, target_compatible);
    let kernel_gate = gates::evaluate_kernel_gate(parsed.kernel_release.as_deref());
    let mem_gate =
        gates::evaluate_memory_gate(parsed.mem_total_mib, parsed.meminfo_status.as_deref());
    let display_gate = gates::evaluate_display_gpu_gate(&parsed);
    let tracking_gate = gates::evaluate_tracking_firmware_gate();
    let license_gate = gates::evaluate_licensing_gate();
    let recovery_evidence = recovery_manifest
        .map(recovery::verify_manifest)
        .transpose()?;
    let backup_gate = gates::evaluate_backup_gate(backup_verification, recovery_evidence.as_ref());

    let gates = vec![
        id_gate,
        cpu_gate,
        boot_gate,
        kernel_gate,
        mem_gate,
        display_gate,
        tracking_gate,
        license_gate,
        backup_gate,
    ];

    let blocked_gates: Vec<&'static str> = gates
        .iter()
        .filter(|g| g.status == GateStatus::Blocked)
        .map(|g| g.gate_id)
        .collect();
    let warning_gates: Vec<&'static str> = gates
        .iter()
        .filter(|g| g.status == GateStatus::Warn)
        .map(|g| g.gate_id)
        .collect();
    let unknown_gates: Vec<&'static str> = gates
        .iter()
        .filter(|g| g.status == GateStatus::Unknown)
        .map(|g| g.gate_id)
        .collect();
    let next_gating_actions: Vec<&'static str> = gates
        .iter()
        .filter(|g| matches!(g.status, GateStatus::Blocked | GateStatus::Unknown))
        .map(|g| g.next_action)
        .collect();

    let overall_status = if blocked_gates.is_empty() {
        OverallStatus::ProceedWithCautions
    } else {
        OverallStatus::BlockedOnPrerequisites
    };

    let summary = if !target_compatible {
        format!(
            "Target identity or ARM64 architecture gate blocked ({} blocker(s)). \
             Native Steam Frame OS boot and device installation are disallowed.",
            blocked_gates.len()
        )
    } else if !blocked_gates.is_empty() {
        format!(
            "{} hard blocker(s), {} warning(s), {} unknown(s). \
             Native Steam Frame OS boot and device installation are NOT ready.",
            blocked_gates.len(),
            warning_gates.len(),
            unknown_gates.len()
        )
    } else {
        "No hard blockers recorded in probe snapshot; physical board bring-up still required."
            .to_string()
    };

    Ok(AssessmentReport {
        schema_version: ASSESSMENT_SCHEMA_VERSION,
        overall_status,
        target_compatible,
        observed_boot_state,
        already_unlocked: observed_boot_state == ObservedBootState::Unlocked,
        oem_unlock_allowed,
        ram_boot_ready: false,
        native_boot_ready: false,
        device_installation_allowed: false,
        recovery_evidence,
        summary,
        privacy_guarantees: PrivacyGuarantees {
            raw_input_paths_emitted: false,
            raw_device_strings_emitted: false,
            live_device_probed: false,
            authorization_granted: false,
        },
        blocked_gates,
        warning_gates,
        unknown_gates,
        gates,
        next_gating_actions,
    })
}

struct ParsedProbe {
    reported_allowed_is_bool: bool,
    reported_allowed: bool,
    reported_status: &'static str,
    identity_props: BTreeMap<String, String>,
    boot_props: BTreeMap<String, String>,
    kernel_release: Option<String>,
    machine_arch: Option<String>,
    mem_total_mib: Option<i64>,
    meminfo_status: Option<String>,
    dt_compatible_status: Option<String>,
    dt_compatible: Vec<String>,
    dt_model: Option<String>,
}

fn parse_probe_document(probe: &Value) -> Result<ParsedProbe, FricoError> {
    let root = probe.as_object().ok_or_else(|| {
        FricoError::new(
            "INVALID_PROBE_SCHEMA",
            "Probe report root must be a JSON object.",
        )
    })?;

    match root.get("schema_version").and_then(Value::as_str) {
        Some(PROBE_SCHEMA_VERSION) => {}
        _ => {
            return Err(FricoError::new(
                "UNSUPPORTED_PROBE_SCHEMA",
                "Unsupported or missing probe schema_version (expected frico.probe.v1).",
            ));
        }
    }

    let identity = root.get("identity").and_then(Value::as_object);
    let properties = root.get("properties").and_then(Value::as_object);
    let runtime = root.get("runtime_observed").and_then(Value::as_object);
    let (Some(identity), Some(properties), Some(runtime)) = (identity, properties, runtime) else {
        return Err(FricoError::new(
            "MISSING_PROBE_SECTIONS",
            "Probe report must contain object fields 'identity', 'properties', and 'runtime_observed'.",
        ));
    };

    let identity_props = parse_str_map(properties, "identity", "INVALID_IDENTITY_PROPS")?;
    let boot_props = parse_str_map(properties, "boot_and_os", "INVALID_BOOT_PROPS")?;

    let kernel_release = parse_opt_str(runtime, "kernel_release", "INVALID_RUNTIME_FIELD")?;
    let machine_arch = parse_opt_str(runtime, "machine_arch", "INVALID_RUNTIME_FIELD")?;
    let meminfo_status = parse_opt_str(runtime, "meminfo_status", "INVALID_RUNTIME_FIELD")?;
    let mem_total_mib = parse_opt_i64(runtime, "mem_total_mib", "INVALID_RUNTIME_FIELD")?;

    let (dt_compatible_status, dt_compatible, dt_model) = parse_device_tree(runtime)?;

    let (reported_allowed_is_bool, reported_allowed) = match identity.get("allowed") {
        Some(Value::Bool(v)) => (true, *v),
        _ => (false, false),
    };
    let reported_status = match identity.get("status") {
        Some(Value::String(s)) => gates::canonical_identity_status_label(s),
        _ => "invalid_status",
    };

    Ok(ParsedProbe {
        reported_allowed_is_bool,
        reported_allowed,
        reported_status,
        identity_props,
        boot_props,
        kernel_release,
        machine_arch,
        mem_total_mib,
        meminfo_status,
        dt_compatible_status,
        dt_compatible,
        dt_model,
    })
}

fn parse_str_map(
    container: &serde_json::Map<String, Value>,
    key: &str,
    code: &'static str,
) -> Result<BTreeMap<String, String>, FricoError> {
    let Some(raw) = container.get(key) else {
        return Ok(BTreeMap::new());
    };
    let obj = raw.as_object().ok_or_else(|| {
        FricoError::new(
            code,
            "Probe property section must be a JSON object of string values.",
        )
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            FricoError::new(
                code,
                "Probe property section must map string keys to string values.",
            )
        })?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

fn parse_opt_str(
    container: &serde_json::Map<String, Value>,
    key: &str,
    code: &'static str,
) -> Result<Option<String>, FricoError> {
    match container.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(FricoError::new(
            code,
            "Expected string or null for runtime metadata field.",
        )),
    }
}

fn parse_opt_i64(
    container: &serde_json::Map<String, Value>,
    key: &str,
    code: &'static str,
) -> Result<Option<i64>, FricoError> {
    match container.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let val = n.as_i64().ok_or_else(|| {
                FricoError::new(code, "Expected integer or null for mem_total_mib.")
            })?;
            Ok(Some(val))
        }
        Some(_) => Err(FricoError::new(
            code,
            "Expected integer or null for mem_total_mib.",
        )),
    }
}

type ParsedDeviceTree = (Option<String>, Vec<String>, Option<String>);

fn parse_device_tree(
    runtime: &serde_json::Map<String, Value>,
) -> Result<ParsedDeviceTree, FricoError> {
    let Some(raw_dt) = runtime.get("device_tree") else {
        return Ok((None, Vec::new(), None));
    };
    if raw_dt.is_null() {
        return Ok((None, Vec::new(), None));
    }
    let dt_obj = raw_dt.as_object().ok_or_else(|| {
        FricoError::new(
            "INVALID_DEVICE_TREE",
            "Probe field runtime_observed.device_tree must be a JSON object or null.",
        )
    })?;

    let compat_status = parse_opt_str(dt_obj, "compatible_status", "INVALID_DEVICE_TREE")?;
    let dt_model = parse_opt_str(dt_obj, "model", "INVALID_DEVICE_TREE")?;

    let dt_compatible = match dt_obj.get("compatible") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    FricoError::new(
                        "INVALID_DEVICE_TREE",
                        "Probe field device_tree.compatible must be an array of strings.",
                    )
                })?;
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            return Err(FricoError::new(
                "INVALID_DEVICE_TREE",
                "Probe field device_tree.compatible must be an array of strings.",
            ));
        }
    };

    Ok((compat_status, dt_compatible, dt_model))
}
