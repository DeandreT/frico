// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Readiness gate evaluators and canonical privacy-safe evidence mappers for `device::assess`.

use std::collections::BTreeMap;

use serde_json::Value;

use super::identity::{
    CONFLICTING_SOCS, IdentityStatus, classify_target_identity, dt_matches_pico4_family,
    get_norm_prop, is_arm64_abi, is_arm64_machine_arch, is_valid_arm64_abilist,
};
use super::{
    BACKUP_SCHEMA_VERSION, BackupAndRecoveryEvidence, BootloaderEvidence, CpuArchitectureEvidence,
    DisplayAndGpuEvidence, GateEvidence, GateResult, GateStatus, KernelAndRustEvidence,
    MIN_RUST_KERNEL, MemoryHeadroomEvidence, ObservedBootState, OsArtifactLicensingEvidence,
    ParsedProbe, RecoveryEvidence, STEAM_FRAME_REFERENCE_MIB, TargetIdentityEvidence,
    TrackingAndFirmwareEvidence,
};

/// Parse Linux `uname -r` numeric prefix into `[major, minor, patch]`.
#[must_use]
pub fn parse_kernel_version(release: &str) -> Option<[u32; 3]> {
    let trimmed = release.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let (major, pos) = parse_leading_u32(bytes, 0)?;
    if bytes.get(pos) != Some(&b'.') {
        return None;
    }
    let (minor, pos) = parse_leading_u32(bytes, pos + 1)?;
    let patch = if bytes.get(pos) == Some(&b'.') {
        parse_leading_u32(bytes, pos + 1).map_or(0, |(v, _)| v)
    } else {
        0
    };
    Some([major, minor, patch])
}

pub(super) fn evaluate_target_identity_gate(parsed: &ParsedProbe) -> GateResult {
    let observed = classify_target_identity(
        &parsed.identity_props,
        &parsed.dt_compatible,
        parsed.dt_model.as_deref(),
        parsed.machine_arch.as_deref(),
    );

    let vendor_matched = observed
        .matched_signals
        .contains(&"vendor:pico_or_bytedance");
    let platform_matched = observed
        .matched_signals
        .contains(&"platform:qcom_xr2_sm8250_family");
    let uses_a8110 = observed.matched_signals.contains(&"model:a8110");

    if parsed.reported_allowed
        && parsed.reported_status == IdentityStatus::ConfirmedPico4Candidate.as_str()
        && observed.allowed
        && observed.status == IdentityStatus::ConfirmedPico4Candidate
    {
        let summary = if uses_a8110 {
            "Observed fields match standard PICO 4 (A8110 family) candidate criteria; \
             A8110/Phoenix identifiers alone do not disambiguate Pro or Enterprise editions."
                .to_string()
        } else {
            "Observed fields match standard PICO 4 candidate criteria with no detected conflicts."
                .to_string()
        };
        let next_action = if uses_a8110 {
            "Confirm physical headset is standard consumer PICO 4 (not Pro/Enterprise) and keep sanitized properties as reference."
        } else {
            "Retain sanitized observed hardware properties as the local reference."
        };
        GateResult {
            gate_id: "target_identity",
            title: "Target Identity (Standard PICO 4)",
            status: GateStatus::Pass,
            summary,
            evidence: GateEvidence::TargetIdentity(TargetIdentityEvidence {
                reported_status: parsed.reported_status,
                reported_allowed_is_true: true,
                re_evaluated_status: observed.status,
                re_evaluated_allowed: observed.allowed,
                matched_signals: observed.matched_signals,
                a8110_edition_disambiguated: if uses_a8110 { Some(false) } else { None },
                canonical_vendor_matched: vendor_matched,
                canonical_platform_matched: platform_matched,
                re_evaluated_reason: observed.reason,
            }),
            next_action,
        }
    } else {
        let summary = if !parsed.reported_allowed_is_bool {
            "Reported identity.allowed is not a JSON boolean; refusing to trust non-boolean flags."
                .to_string()
        } else if !parsed.reported_allowed
            || parsed.reported_status != IdentityStatus::ConfirmedPico4Candidate.as_str()
        {
            format!(
                "Probe report did not authorize target identity (reported status='{}').",
                parsed.reported_status
            )
        } else {
            format!(
                "Independent identity re-evaluation failed ({}): {}",
                observed.status.as_str(),
                observed.reason
            )
        };
        GateResult {
            gate_id: "target_identity",
            title: "Target Identity (Standard PICO 4)",
            status: GateStatus::Blocked,
            summary,
            evidence: GateEvidence::TargetIdentity(TargetIdentityEvidence {
                reported_status: parsed.reported_status,
                reported_allowed_is_true: parsed.reported_allowed,
                re_evaluated_status: observed.status,
                re_evaluated_allowed: observed.allowed,
                matched_signals: observed.matched_signals,
                a8110_edition_disambiguated: None,
                canonical_vendor_matched: vendor_matched,
                canonical_platform_matched: platform_matched,
                re_evaluated_reason: observed.reason,
            }),
            next_action: "Stop port activity for this report; verify a fresh sanitized probe from a standard PICO 4.",
        }
    }
}

pub(super) fn evaluate_cpu_architecture_gate(parsed: &ParsedProbe) -> GateResult {
    let abi = get_norm_prop(&parsed.identity_props, "ro.product.cpu.abi");
    let abilist_raw = get_norm_prop(&parsed.identity_props, "ro.product.cpu.abilist");
    let arch = parsed
        .machine_arch
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let abilist_ok = abilist_raw.is_empty() || is_valid_arm64_abilist(&abilist_raw, &abi);
    let arch_ok = arch.is_empty() || is_arm64_machine_arch(&arch);

    let evidence = GateEvidence::CpuArchitecture(CpuArchitectureEvidence {
        cpu_abi: canonical_abi_label(&abi),
        cpu_abilist_valid: abilist_ok,
        uname_m: canonical_arch_label(&arch),
        isa_features_verified: false,
    });

    if is_arm64_abi(&abi) && abilist_ok && arch_ok {
        GateResult {
            gate_id: "cpu_architecture",
            title: "CPU Architecture (AArch64 Base Only)",
            status: GateStatus::Warn,
            summary: "Observed AArch64 base architecture, which alone does not verify ARMv8/ARMv9 \
                      ISA extensions, page size, or Steam Frame OS userspace compatibility."
                .to_string(),
            evidence,
            next_action: "Verify CPU ISA features and userspace minimum architecture/page-size requirements offline.",
        }
    } else {
        GateResult {
            gate_id: "cpu_architecture",
            title: "CPU Architecture (AArch64 Base Only)",
            status: GateStatus::Blocked,
            summary: "Observed CPU ABI or machine architecture is missing, mismatched, or not ARM64 Little Endian."
                .to_string(),
            evidence,
            next_action: "Verify target hardware reports consistent ARM64 Little Endian ABI and uname -m.",
        }
    }
}

pub(super) fn evaluate_bootloader_gate(
    boot_props: &BTreeMap<String, String>,
    target_compatible: bool,
) -> (GateResult, ObservedBootState, Option<&'static str>) {
    let prop = |key| boot_props.get(key).map_or("", String::as_str);
    let flash_locked = prop("ro.boot.flash.locked");
    let vbmeta_state = prop("ro.boot.vbmeta.device_state");
    let vboot_state = prop("ro.boot.verifiedbootstate");
    let oem_unlock = match prop("sys.oem_unlock_allowed") {
        "0" => Some("0"),
        "1" => Some("1"),
        _ => None,
    };
    let ab_update = get_norm_prop(boot_props, "ro.build.ab_update");
    let slot_suffix = get_norm_prop(boot_props, "ro.boot.slot_suffix");
    let dynamic_partitions = get_norm_prop(boot_props, "ro.boot.dynamic_partitions");

    let has_locked = flash_locked == "1"
        || vbmeta_state == "locked"
        || matches!(vboot_state, "green" | "yellow");
    let has_unlocked = flash_locked == "0" || vbmeta_state == "unlocked" || vboot_state == "orange";
    let has_unexpected = !matches!(flash_locked, "" | "0" | "1")
        || !matches!(vbmeta_state, "" | "locked" | "unlocked")
        || !matches!(vboot_state, "" | "green" | "yellow" | "orange");

    let mut observed = ObservedBootState::Unknown;
    let (status, state_classification, summary, next_action) = if !target_compatible {
        (
            GateStatus::Blocked,
            "unconfirmed_target",
            "The report does not confirm a standard PICO 4 candidate; its boot state is not assessed.",
            "Use a sanitized report with consistent standard PICO 4 and ARM64 identity evidence.",
        )
    } else if has_unexpected {
        (
            GateStatus::Blocked,
            "unrecognized_state",
            "Bootloader or Verified Boot properties contain an unrecognized or error state.",
            "Check the sanitized boot properties for unsupported values.",
        )
    } else if has_locked && has_unlocked {
        (
            GateStatus::Blocked,
            "conflicting_signals",
            "The report contains conflicting locked and unlocked boot properties.",
            "Resolve the conflicting boot properties before drawing a conclusion.",
        )
    } else if has_locked {
        if (flash_locked, vbmeta_state) == ("1", "locked")
            && matches!(vboot_state, "green" | "yellow")
        {
            observed = ObservedBootState::Locked;
        }
        (
            GateStatus::Blocked,
            "locked_or_verified_boot",
            "The report contains locked bootloader or active Verified Boot indicators.",
            "Use host-side kernel and userspace checks.",
        )
    } else if flash_locked == "0" && vbmeta_state == "unlocked" && vboot_state == "orange" {
        observed = ObservedBootState::Unlocked;
        (
            GateStatus::Warn,
            "consistent_unlocked_not_sufficient",
            "The probe reports an already-unlocked bootloader. This observation does not verify a non-mutating way to boot Linux or authorize a device change.",
            "Review local recovery references and independently establish a non-mutating Linux boot path before considering on-device diagnostics.",
        )
    } else if has_unlocked {
        (
            GateStatus::Blocked,
            "partial_unlock_signal",
            "The reported unlock indicators are incomplete.",
            "Check all three boot properties in the sanitized probe report.",
        )
    } else {
        (
            GateStatus::Blocked,
            "absent_lock_state",
            "The report has no bootloader lock properties.",
            "Check whether the sanitized probe report contains the three boot properties.",
        )
    };

    let gate = GateResult {
        gate_id: "bootloader_authorization",
        title: "Bootloader & Verified Boot Gate",
        status,
        summary: summary.to_string(),
        evidence: GateEvidence::Bootloader(BootloaderEvidence {
            flash_locked: canonical_binary_flag(flash_locked),
            vbmeta_device_state: canonical_vbmeta_state(vbmeta_state),
            verified_boot_state: canonical_vboot_state(vboot_state),
            oem_unlock_allowed: oem_unlock,
            ab_update: canonical_bool_str(&ab_update),
            slot_suffix: canonical_slot_suffix(&slot_suffix),
            dynamic_partitions: canonical_bool_str(&dynamic_partitions),
            state_classification,
        }),
        next_action,
    };
    (gate, observed, oem_unlock)
}

pub(super) fn evaluate_kernel_gate(kernel_release: Option<&str>) -> GateResult {
    let parsed = kernel_release.and_then(parse_kernel_version);
    match parsed {
        None => GateResult {
            gate_id: "kernel_and_rust_support",
            title: "Kernel Baseline & New-Module Rust Readiness",
            status: GateStatus::Unknown,
            summary: "Kernel release was absent or unparseable; installed kernel version and CONFIG_RUST state are unknown."
                .to_string(),
            evidence: GateEvidence::KernelAndRust(KernelAndRustEvidence {
                kernel_release_parsed: false,
                parsed_version: None,
                min_rust_kernel: "6.1",
                rust_required_for_existing_upstream_drivers: false,
                config_rust_verified: false,
            }),
            next_action: "Confirm live kernel version; existing upstream drivers do not require Rust, while new Frico kernel modules require Linux >= 6.1 with CONFIG_RUST=y.",
        },
        Some(ver) if (ver[0], ver[1]) < MIN_RUST_KERNEL => GateResult {
            gate_id: "kernel_and_rust_support",
            title: "Kernel Baseline & New-Module Rust Readiness",
            status: GateStatus::Blocked,
            summary: format!(
                "Observed kernel {}.{}.{} predates modern SM8250 DRM/board support and Linux >= 6.1 CONFIG_RUST.",
                ver[0], ver[1], ver[2]
            ),
            evidence: GateEvidence::KernelAndRust(KernelAndRustEvidence {
                kernel_release_parsed: true,
                parsed_version: Some(ver),
                min_rust_kernel: "6.1",
                rust_required_for_existing_upstream_drivers: false,
                config_rust_verified: false,
            }),
            next_action: "Target a modern SM8250 ARM64 kernel (>= 6.1) and verify CONFIG_RUST=y for any newly written Frico kernel modules.",
        },
        Some(ver) => GateResult {
            gate_id: "kernel_and_rust_support",
            title: "Kernel Baseline & New-Module Rust Readiness",
            status: GateStatus::Unknown,
            summary: format!(
                "Observed kernel {}.{}.{} is >= 6.1, but live CONFIG_RUST state is unknown from a read-only probe.",
                ver[0], ver[1], ver[2]
            ),
            evidence: GateEvidence::KernelAndRust(KernelAndRustEvidence {
                kernel_release_parsed: true,
                parsed_version: Some(ver),
                min_rust_kernel: "6.1",
                rust_required_for_existing_upstream_drivers: false,
                config_rust_verified: false,
            }),
            next_action: "Audit a Kbuild-resolved .config via board/ before writing any new Rust kernel module.",
        },
    }
}

pub(super) fn evaluate_memory_gate(
    mem_total_mib: Option<i64>,
    meminfo_status: Option<&str>,
) -> GateResult {
    let status_label =
        meminfo_status.and_then(|s| canonical_proc_status(&s.trim().to_ascii_lowercase()));
    let evidence = GateEvidence::MemoryHeadroom(MemoryHeadroomEvidence {
        mem_total_mib,
        meminfo_status: status_label,
        steam_frame_reference_mib: STEAM_FRAME_REFERENCE_MIB,
    });

    match mem_total_mib {
        None | Some(..=0) => GateResult {
            gate_id: "memory_headroom",
            title: "Memory Headroom vs. Steam Frame (16 GB)",
            status: GateStatus::Unknown,
            summary: "MemTotal was unavailable or non-positive in the probe report.".to_string(),
            evidence,
            next_action: "Confirm live RAM capacity (standard PICO 4 ships with 8 GB RAM).",
        },
        Some(mib) if mib < 6000 => GateResult {
            gate_id: "memory_headroom",
            title: "Memory Headroom vs. Steam Frame (16 GB)",
            status: GateStatus::Blocked,
            summary: format!(
                "Observed {mib} MiB RAM is below expected standard PICO 4 8 GB class."
            ),
            evidence,
            next_action: "Verify hardware memory configuration before planning standalone workloads.",
        },
        Some(mib) if mib < 12_288 => {
            let gib_tenths = (mib * 10 + 512) / 1024;
            GateResult {
                gate_id: "memory_headroom",
                title: "Memory Headroom vs. Steam Frame (16 GB)",
                status: GateStatus::Warn,
                summary: format!(
                    "Observed {mib} MiB RAM (~{}.{} GiB), half of Steam Frame's 16 GB RAM class.",
                    gib_tenths / 10,
                    gib_tenths % 10
                ),
                evidence,
                next_action: "Plan for 8 GB memory limits and evaluate zstd zram configuration on hardware.",
            }
        }
        Some(mib) => GateResult {
            gate_id: "memory_headroom",
            title: "Memory Headroom vs. Steam Frame (16 GB)",
            status: GateStatus::Pass,
            summary: format!("Observed {mib} MiB RAM meets Steam Frame memory class."),
            evidence,
            next_action: "No memory blocker identified.",
        },
    }
}

pub(super) fn evaluate_display_gpu_gate(parsed: &ParsedProbe) -> GateResult {
    let dt_comp_norm: Vec<String> = parsed
        .dt_compatible
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let dt_comp_text = dt_comp_norm.join(" ");
    let status_label = parsed
        .dt_compatible_status
        .as_deref()
        .and_then(|s| canonical_proc_status(&s.trim().to_ascii_lowercase()));

    GateResult {
        gate_id: "display_and_gpu",
        title: "Display & GPU Stack (Adreno 6xx + Dual 2160x2160 LCD)",
        status: GateStatus::Blocked,
        summary: "Physical PICO 4 display hardware, panel revisions, and live Adreno 650/Turnip scanout are unverified by offline probes."
            .to_string(),
        evidence: GateEvidence::DisplayAndGpu(DisplayAndGpuEvidence {
            device_tree_compatible_status: status_label,
            device_tree_compatible_count: dt_comp_norm.len(),
            device_tree_matches_pico4_family: !dt_comp_norm.is_empty()
                && dt_matches_pico4_family(&dt_comp_norm)
                && !CONFLICTING_SOCS.iter().any(|c| dt_comp_text.contains(c)),
            device_tree_model_present: parsed
                .dt_model
                .as_deref()
                .is_some_and(|m| !m.trim().is_empty()),
            frico_hardware_verified: false,
        }),
        next_action: "Verify physical panel/GPU behavior only after an authorized boot and rollback path exists.",
    }
}

pub(super) fn evaluate_tracking_firmware_gate() -> GateResult {
    GateResult {
        gate_id: "tracking_controllers_firmware",
        title: "6DoF Tracking, Controllers & Vendor Firmware",
        status: GateStatus::Blocked,
        summary: "Physical tracking cameras, IMU, controllers, and owner-supplied vendor firmware are unverified offline; Frico never redistributes proprietary blobs."
            .to_string(),
        evidence: GateEvidence::TrackingAndFirmware(TrackingAndFirmwareEvidence {
            frico_hardware_verified: false,
            vendor_blobs_redistributable: false,
        }),
        next_action: "Keep proprietary firmware out of Frico; verify tracking and controllers only on owner-authorized hardware.",
    }
}

pub(super) fn evaluate_licensing_gate() -> GateResult {
    GateResult {
        gate_id: "os_artifact_licensing",
        title: "Steam Frame OS Artifacts & Licensing Compliance",
        status: GateStatus::Warn,
        summary: "Official SteamOS recovery artifacts contain proprietary Valve components and cannot be bundled by MIT-licensed Frico."
            .to_string(),
        evidence: GateEvidence::OsArtifactLicensing(OsArtifactLicensingEvidence {
            frico_license: "MIT",
            proprietary_redistribution_allowed: false,
        }),
        next_action: "Obtain upstream OS artifacts lawfully on your own host and inspect them read-only offline.",
    }
}

fn is_clean_rust_tree_verification(tree: &Value, expected_files: u64, expected_bytes: u64) -> bool {
    let Some(obj) = tree.as_object() else {
        return false;
    };
    if obj.get("verified").and_then(Value::as_bool) != Some(true)
        || obj.get("verified_files").and_then(Value::as_u64) != Some(expected_files)
        || obj.get("verified_bytes").and_then(Value::as_u64) != Some(expected_bytes)
    {
        return false;
    }
    let Some(checks) = obj.get("checks").and_then(Value::as_object) else {
        return false;
    };
    const ZERO_CHECK_KEYS: [&str; 6] = [
        "missing_count",
        "unexpected_count",
        "size_mismatch_count",
        "hash_mismatch_count",
        "unsafe_entry_count",
        "permission_issue_count",
    ];
    ZERO_CHECK_KEYS
        .iter()
        .all(|key| checks.get(*key).and_then(Value::as_u64) == Some(0))
}

fn is_verified_rust_allowlist_backup(map: &serde_json::Map<String, Value>) -> bool {
    if map.get("schema_version").and_then(Value::as_str)
        != Some(super::RUST_BACKUP_VERIFY_SCHEMA_VERSION)
        || map.get("backup_format").and_then(Value::as_str) != Some("frico_allowlist_backup_v1")
        || map.get("manifest_schema_version").and_then(Value::as_str)
            != Some("frico.backup.manifest.v1")
        || map.get("status").and_then(Value::as_str) != Some("verified")
        || map.get("verified").and_then(Value::as_bool) != Some(true)
    {
        return false;
    }
    let Some(file_count) = map
        .get("file_count")
        .and_then(Value::as_u64)
        .filter(|&count| count > 0)
    else {
        return false;
    };
    let Some(total_bytes) = map.get("total_bytes").and_then(Value::as_u64) else {
        return false;
    };
    let Some(coverage) = map.get("coverage").and_then(Value::as_object) else {
        return false;
    };
    if coverage
        .get("is_frico_allowlist_backup")
        .and_then(Value::as_bool)
        != Some(true)
        || coverage.get("full_os_backup").and_then(Value::as_bool) != Some(false)
        || coverage
            .get("implies_install_readiness")
            .and_then(Value::as_bool)
            != Some(false)
    {
        return false;
    }
    let Some(archive) = map.get("archive") else {
        return false;
    };
    if !is_clean_rust_tree_verification(archive, file_count, total_bytes) {
        return false;
    }
    match map.get("restored") {
        None | Some(Value::Null) => true,
        Some(restored) => is_clean_rust_tree_verification(restored, file_count, total_bytes),
    }
}

pub(super) fn evaluate_backup_gate(
    backup_verification: Option<&Value>,
    recovery_evidence: Option<&RecoveryEvidence>,
) -> GateResult {
    let shared_backup_verified =
        backup_verification
            .and_then(Value::as_object)
            .is_some_and(|map| {
                let is_python_v1 = map.get("verified").and_then(Value::as_bool) == Some(true)
                    && map.get("schema_version").and_then(Value::as_str)
                        == Some(BACKUP_SCHEMA_VERSION)
                    && map.get("operation").and_then(Value::as_str) == Some("verify")
                    && map
                        .get("file_count")
                        .and_then(Value::as_u64)
                        .is_some_and(|count| count > 0);
                is_python_v1 || is_verified_rust_allowlist_backup(map)
            });

    let mut unsatisfied = Vec::with_capacity(3);
    if !shared_backup_verified {
        unsatisfied.push(
            "No offline-verified private host backup of allowlisted shared media/documents/downloads recorded.",
        );
    }
    unsatisfied.push(
        "App installs, app-private saves (Android/data, /data/data), device settings, accounts, keys, and calibration are NOT covered by partial shared-file backup.",
    );
    unsatisfied
        .push("An independent stock restore method and full OS backup coverage are unverified.");

    let shared_summary = if shared_backup_verified {
        "Partial owner shared-file backup verification was recorded."
    } else {
        "No verified partial shared-file backup was recorded."
    };
    let (recovery_summary, next_action) = match recovery_evidence {
        None => (
            "No local recovery manifest was checked.",
            "Use --recovery-manifest to check owner-selected stock archive, layout, or partition references.",
        ),
        Some(RecoveryEvidence::Scoped(evidence)) if evidence.scope_complete => (
            "All requested partition roles matched their recorded file sizes and digests.",
            "Establish stock provenance and a usable restore method independently.",
        ),
        Some(RecoveryEvidence::Scoped(_)) => (
            "Requested partition evidence is partial.",
            "Supply independently recorded evidence for the missing requested roles.",
        ),
        Some(RecoveryEvidence::Checklist(evidence)) if evidence.checklist_complete => (
            "All recovery checklist roles matched their recorded file sizes and digests.",
            "Independently establish stock provenance, complete backup coverage, and a usable restore method.",
        ),
        Some(RecoveryEvidence::Checklist(_)) => (
            "All listed recovery files matched, but the recovery checklist is partial.",
            "Review the archive, layout, and missing partition roles before relying on this recovery evidence.",
        ),
    };

    GateResult {
        gate_id: "pre_install_backup_and_recovery",
        title: "Pre-Install Owner Backup & Stock OS Recovery Prerequisites",
        status: GateStatus::Blocked,
        summary: format!(
            "{shared_summary} {recovery_summary} Device installation remains blocked."
        ),
        evidence: GateEvidence::BackupAndRecovery(BackupAndRecoveryEvidence {
            backup_report_provided: backup_verification.is_some(),
            shared_file_backup_verified: shared_backup_verified,
            shared_file_backup_scope: "partial_owner_shared_files_only",
            full_os_backup_available: false,
            app_saves_and_settings_backed_up: false,
            stock_os_recovery_path_verified: false,
            verifying_files_implies_install_readiness: false,
            device_installation_allowed: false,
            unsatisfied_prerequisites: unsatisfied,
        }),
        next_action,
    }
}

pub(super) fn canonical_identity_status_label(raw: &str) -> &'static str {
    match raw {
        "confirmed_pico4_candidate" => "confirmed_pico4_candidate",
        "pico_other_variant" => "pico_other_variant",
        "non_pico_device" => "non_pico_device",
        "unverified_identity" => "unverified_identity",
        _ => "unrecognized_status",
    }
}

fn parse_leading_u32(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    let slice = std::str::from_utf8(&bytes[start..end]).ok()?;
    let value = slice.parse::<u32>().ok()?;
    Some((value, end))
}

fn canonical_abi_label(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "arm64-v8a" => "arm64-v8a",
        "aarch64" => "aarch64",
        "armeabi-v7a" => "armeabi-v7a",
        "armeabi" => "armeabi",
        _ => "unrecognized",
    })
}

fn canonical_arch_label(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "aarch64" => "aarch64",
        "arm64" => "arm64",
        _ => "unrecognized",
    })
}

fn canonical_binary_flag(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "0" => "0",
        "1" => "1",
        _ => "unrecognized",
    })
}

fn canonical_vbmeta_state(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "locked" => "locked",
        "unlocked" => "unlocked",
        _ => "unrecognized",
    })
}

fn canonical_vboot_state(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "green" => "green",
        "yellow" => "yellow",
        "orange" => "orange",
        "red" => "red",
        _ => "unrecognized",
    })
}

fn canonical_bool_str(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "true" => "true",
        "false" => "false",
        _ => "unrecognized",
    })
}

fn canonical_slot_suffix(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "_a" => "_a",
        "_b" => "_b",
        "a" => "a",
        "b" => "b",
        _ => "unrecognized",
    })
}

fn canonical_proc_status(raw: &str) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw {
        "ok" => "ok",
        "permission_denied" => "permission_denied",
        "unavailable" => "unavailable",
        "not_found" => "not_found",
        "error" => "error",
        _ => "unrecognized",
    })
}
