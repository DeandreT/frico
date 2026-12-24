// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Synthetic offline integration tests for `device_tools::device` and `frico-rs device assess`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use device_tools::common::TextRender;
use device_tools::device::{
    ASSESSMENT_SCHEMA_VERSION, AssessArgs, AssessmentReport, GateStatus, IdentityStatus,
    OverallStatus, assess, assess_probe_value, assess_with_recovery_manifest,
    classify_target_identity, parse_kernel_version,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn sample_probe_json() -> Value {
    json!({
        "schema_version": "frico.probe.v1",
        "mode": "read_only_adb_first_probe",
        "target_selection": "explicit_usb_verified_redacted",
        "privacy_guarantees": {
            "serial_emitted": false,
            "privileged_escalation_attempted": false,
            "mutating_commands_executed": false
        },
        "identity": {
            "status": "confirmed_pico4_candidate",
            "allowed": true,
            "matched_signals": [
                "vendor:pico_or_bytedance",
                "model:pico4",
                "codename:phoenix",
                "abi:arm64",
                "platform:qcom_xr2_sm8250_family"
            ],
            "reason": "Standard PICO 4 candidate verified."
        },
        "properties": {
            "identity": {
                "ro.product.manufacturer": "Pico",
                "ro.product.brand": "Pico",
                "ro.product.model": "PICO 4",
                "ro.product.device": "phoenix",
                "ro.product.name": "Phoenix_ovs",
                "ro.board.platform": "kona",
                "ro.hardware": "qcom",
                "ro.boot.hardware": "qcom",
                "ro.product.cpu.abi": "arm64-v8a",
                "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi"
            },
            "boot_and_os": {
                "ro.boot.flash.locked": "1",
                "ro.boot.vbmeta.device_state": "locked",
                "ro.boot.verifiedbootstate": "green",
                "sys.oem_unlock_allowed": "0",
                "ro.build.ab_update": "true",
                "ro.boot.slot_suffix": "_a",
                "ro.boot.dynamic_partitions": "true"
            }
        },
        "runtime_observed": {
            "kernel_release": "4.19.81-perf+",
            "machine_arch": "aarch64",
            "mem_total_mib": 7727,
            "meminfo_status": "ok",
            "device_tree": {
                "compatible_status": "ok",
                "compatible": ["pico,phoenix", "qcom,sxr2130p", "qcom,sm8250"],
                "model_status": "ok",
                "model": "PICO 4"
            }
        }
    })
}

fn sample_backup_verify_json() -> Value {
    json!({
        "schema_version": "frico.backup.v1",
        "operation": "verify",
        "verified": true,
        "file_count": 3,
        "total_bytes": 12345,
        "implies_install_readiness": false
    })
}

fn gate_status(report: &AssessmentReport, gate_id: &str) -> GateStatus {
    report
        .gates
        .iter()
        .find(|g| g.gate_id == gate_id)
        .expect("expected gate to be present")
        .status
}

fn gate_json_evidence(report: &AssessmentReport, gate_id: &str) -> Value {
    let serialized = serde_json::to_value(report).expect("AssessmentReport should serialize");
    let gates = serialized["gates"].as_array().expect("gates array");
    gates
        .iter()
        .find(|g| g["gate_id"].as_str() == Some(gate_id))
        .expect("expected gate in serialized JSON")["evidence"]
        .clone()
}

fn write_json(path: &Path, value: &Value) {
    let bytes = serde_json::to_vec_pretty(value).expect("serialize fixture JSON");
    fs::write(path, bytes).expect("write fixture JSON");
}

#[test]
fn scoped_recovery_manifest_matches_exact_requested_roles() {
    let workspace = TempDir::new().expect("fixture directory");
    let root = workspace.path().canonicalize().expect("canonical fixture");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private directory fixture");
    let probe = root.join("probe.json");
    write_json(&probe, &sample_probe_json());
    let args = AssessArgs {
        probe_json: probe,
        backup_verify_json: None,
    };
    let recovery = root.join("reference.fixture");
    fs::write(&recovery, b"abc").expect("write reference fixture");
    let manifest = root.join("manifest.json");
    let mut doc = json!({
        "schema_version": "frico.recovery.manifest.v2",
        "requested_partition_roles": ["recovery", "boot"],
        "files": [{
            "role": "recovery",
            "path": "reference.fixture",
            "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }]
    });
    write_json(&manifest, &doc);
    for path in [&manifest, &recovery] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private fixture file");
    }
    let assessment =
        assess_with_recovery_manifest(&args, Some(&manifest)).expect("scoped manifest assesses");
    let report = serde_json::to_value(&assessment).expect("serialize assessment");
    let evidence = &report["recovery_evidence"];
    assert_eq!(evidence["matched_partition_roles"], json!(["recovery"]));
    assert_eq!(evidence["missing_partition_roles"], json!(["boot"]));
    assert_eq!(evidence["scope_complete"], json!(false));
    assert!(evidence.get("checklist_complete").is_none());
    assert_eq!(
        gate_status(&assessment, "pre_install_backup_and_recovery"),
        GateStatus::Blocked
    );
    assert!(!assessment.device_installation_allowed);
    assert!(!assessment.privacy_guarantees.authorization_granted);

    doc["files"][0]["role"] = json!("recovery_a");
    write_json(&manifest, &doc);
    let err = assess_with_recovery_manifest(&args, Some(&manifest))
        .expect_err("slotted evidence cannot satisfy an unsuffixed request");
    assert_eq!(err.code(), "INVALID_RECOVERY_MANIFEST");
}

#[test]
fn valid_locked_stock_pico4_and_a8110_probes_assess_honestly() {
    assert_eq!(parse_kernel_version("4.19.81-perf+"), Some([4, 19, 81]));
    assert_eq!(parse_kernel_version("6.12.2-test1"), Some([6, 12, 2]));
    assert_eq!(parse_kernel_version("6.1"), Some([6, 1, 0]));
    assert_eq!(parse_kernel_version("6.1.foo"), Some([6, 1, 0]));
    assert_eq!(parse_kernel_version("unknown"), None);
    assert_eq!(parse_kernel_version(""), None);

    let report = assess_probe_value(&sample_probe_json(), None).expect("valid probe assesses");
    assert_eq!(report.schema_version, ASSESSMENT_SCHEMA_VERSION);
    assert_eq!(report.overall_status, OverallStatus::BlockedOnPrerequisites);
    assert!(report.target_compatible);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        report.observed_boot_state,
        device_tools::device::ObservedBootState::Locked
    );
    assert!(!report.already_unlocked);
    assert!(!report.native_boot_ready);
    assert!(!report.device_installation_allowed);
    assert!(!report.privacy_guarantees.raw_input_paths_emitted);
    assert!(!report.privacy_guarantees.raw_device_strings_emitted);
    assert!(!report.privacy_guarantees.live_device_probed);
    assert!(!report.privacy_guarantees.authorization_granted);

    assert_eq!(gate_status(&report, "target_identity"), GateStatus::Pass);
    assert_eq!(gate_status(&report, "cpu_architecture"), GateStatus::Warn);
    assert_eq!(
        gate_status(&report, "bootloader_authorization"),
        GateStatus::Blocked
    );
    assert_eq!(
        gate_status(&report, "kernel_and_rust_support"),
        GateStatus::Blocked
    );
    assert_eq!(gate_status(&report, "memory_headroom"), GateStatus::Warn);
    assert_eq!(gate_status(&report, "display_and_gpu"), GateStatus::Blocked);
    assert_eq!(
        gate_status(&report, "tracking_controllers_firmware"),
        GateStatus::Blocked
    );
    assert_eq!(
        gate_status(&report, "os_artifact_licensing"),
        GateStatus::Warn
    );
    assert_eq!(
        gate_status(&report, "pre_install_backup_and_recovery"),
        GateStatus::Blocked
    );

    // Stock A8110 / PICOA8110 / Phoenix_ovs + qcom,kona-mtp passes but flags edition ambiguity.
    let mut a8110 = sample_probe_json();
    a8110["properties"]["identity"]["ro.product.model"] = json!("A8110");
    a8110["properties"]["identity"]["ro.product.device"] = json!("PICOA8110");
    a8110["properties"]["identity"]["ro.product.name"] = json!("Phoenix_ovs");
    a8110["runtime_observed"]["device_tree"]["compatible"] = json!(["qcom,kona-mtp"]);
    a8110["runtime_observed"]["device_tree"]["model"] =
        json!("Qualcomm Technologies, Inc. Kona MTP");

    let a8110_report = assess_probe_value(&a8110, None).expect("A8110 probe assesses");
    assert!(a8110_report.target_compatible);
    assert_eq!(a8110_report.exit_code(), 0);
    assert_eq!(
        gate_status(&a8110_report, "target_identity"),
        GateStatus::Pass
    );
    let id_ev = gate_json_evidence(&a8110_report, "target_identity");
    assert_eq!(id_ev["a8110_edition_disambiguated"], json!(false));
}

#[test]
fn unlocked_modern_kernel_stays_gated_and_conflicting_boot_fails_closed() {
    let mut unlocked = sample_probe_json();
    unlocked["properties"]["boot_and_os"]["ro.boot.flash.locked"] = json!("0");
    unlocked["properties"]["boot_and_os"]["ro.boot.vbmeta.device_state"] = json!("unlocked");
    unlocked["properties"]["boot_and_os"]["ro.boot.verifiedbootstate"] = json!("orange");
    unlocked["runtime_observed"]["kernel_release"] = json!("6.12.0-sm8250+");

    let report = assess_probe_value(&unlocked, None).expect("unlocked modern probe assesses");
    assert!(report.target_compatible);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        gate_status(&report, "bootloader_authorization"),
        GateStatus::Warn
    );
    assert_eq!(
        gate_status(&report, "kernel_and_rust_support"),
        GateStatus::Unknown
    );
    assert_eq!(report.overall_status, OverallStatus::BlockedOnPrerequisites);
    assert!(!report.native_boot_ready);
    assert!(!report.device_installation_allowed);

    let fail_closed_boot_cases = [
        ("1", "unlocked", "green"),
        ("0", "locked", "green"),
        ("0", "unlocked", "green"),
        ("0", "unlocked", "yellow"),
        ("0", "unlocked", "red"),
        ("0", "", ""),
        ("", "unlocked", ""),
        ("", "", "orange"),
        ("0", "unlocked", ""),
        ("maybe", "unlocked", "orange"),
        ("0", "UNLOCKED", "orange"),
        ("", "", ""),
    ];
    for (flash_locked, vbmeta_state, vboot_state) in fail_closed_boot_cases {
        let mut rep = sample_probe_json();
        rep["properties"]["boot_and_os"]["ro.boot.flash.locked"] = json!(flash_locked);
        rep["properties"]["boot_and_os"]["ro.boot.vbmeta.device_state"] = json!(vbmeta_state);
        rep["properties"]["boot_and_os"]["ro.boot.verifiedbootstate"] = json!(vboot_state);
        let assessed = assess_probe_value(&rep, None).expect("boot case assesses");
        assert_eq!(
            gate_status(&assessed, "bootloader_authorization"),
            GateStatus::Blocked,
            "expected BLOCKED for ({flash_locked}, {vbmeta_state}, {vboot_state})"
        );
        assert!(!assessed.native_boot_ready);
        assert!(!assessed.already_unlocked);
        assert_eq!(
            assessed.observed_boot_state,
            device_tools::device::ObservedBootState::Unknown
        );
        assert!(!assessed.device_installation_allowed);
    }
}

#[test]
fn unlocked_stock_candidate_recognized_without_oem_eligibility() {
    use device_tools::device::ObservedBootState;

    let mut probe = sample_probe_json();
    let identity = &mut probe["properties"]["identity"];
    identity["ro.product.model"] = json!("A8110");
    identity["ro.product.device"] = json!("PICOA8110");
    identity["ro.product.name"] = json!("Phoenix_ovs");
    probe["runtime_observed"]["device_tree"] = json!({"compatible": ["qcom,kona-mtp"]});
    probe["properties"]["boot_and_os"] = json!({
        "ro.build.display.id": "5.13.8",
        "ro.boot.flash.locked": "0",
        "ro.boot.vbmeta.device_state": "unlocked",
        "ro.boot.verifiedbootstate": "orange"
    });
    for flag in [None, Some("0"), Some("1")] {
        if let Some(flag) = flag {
            probe["properties"]["boot_and_os"]["sys.oem_unlock_allowed"] = json!(flag);
        }
        let report = assess_probe_value(&probe, None).expect("valid unlocked probe assesses");
        assert_eq!(report.observed_boot_state, ObservedBootState::Unlocked);
        assert!(report.already_unlocked);
        assert_eq!(report.oem_unlock_allowed, flag);
        assert!(!report.ram_boot_ready);
        assert!(!report.device_installation_allowed);
    }
    for sibling in ["PICO 4Pro", "PICO 4Enterprise"] {
        probe["runtime_observed"]["device_tree"]["model"] = json!(sibling);
        let report = assess_probe_value(&probe, None).expect("wrong sibling fails closed");
        assert_eq!(report.observed_boot_state, ObservedBootState::Unknown);
        assert!(!report.already_unlocked);
        assert_eq!(
            gate_status(&report, "bootloader_authorization"),
            GateStatus::Blocked
        );
    }
}

#[test]
fn spoofed_identity_sibling_variants_and_arch_mismatches_block_with_exit_2() {
    // Non-boolean or false identity.allowed must never be trusted.
    for bad_allowed in [
        json!("false"),
        json!("true"),
        json!(1),
        Value::Null,
        json!(false),
    ] {
        let mut rep = sample_probe_json();
        rep["identity"]["allowed"] = bad_allowed;
        let assessed = assess_probe_value(&rep, None).expect("non-bool allowed produces report");
        assert_eq!(
            gate_status(&assessed, "target_identity"),
            GateStatus::Blocked
        );
        assert!(!assessed.target_compatible);
        assert_eq!(assessed.exit_code(), 2);
        assert!(!assessed.native_boot_ready);
        assert!(!assessed.device_installation_allowed);
    }

    // Empty properties.identity with forged identity.allowed=true fails re-evaluation.
    let mut empty_id = sample_probe_json();
    empty_id["properties"]["identity"] = json!({});
    let assessed_empty = assess_probe_value(&empty_id, None).expect("empty id produces report");
    assert_eq!(
        gate_status(&assessed_empty, "target_identity"),
        GateStatus::Blocked
    );
    assert_eq!(
        gate_status(&assessed_empty, "cpu_architecture"),
        GateStatus::Blocked
    );
    assert!(!assessed_empty.target_compatible);
    assert_eq!(assessed_empty.exit_code(), 2);

    // Spoofed vendor/model/sibling/SoC/architecture cases (all claiming allowed=true in header).
    type SpoofCase = (&'static str, fn(&mut Value), IdentityStatus);
    let spoof_cases: &[SpoofCase] = &[
        (
            "non_pico_manufacturer",
            |v| {
                v["properties"]["identity"]["ro.product.manufacturer"] = json!("Acme");
                v["properties"]["identity"]["ro.product.brand"] = json!("Acme");
            },
            IdentityStatus::NonPicoDevice,
        ),
        (
            "conflicting_vendor_brand",
            |v| {
                v["properties"]["identity"]["ro.product.manufacturer"] = json!("Pico");
                v["properties"]["identity"]["ro.product.brand"] = json!("OtherCorp");
            },
            IdentityStatus::NonPicoDevice,
        ),
        (
            "missing_vendor_model_cannot_self_prove",
            |v| {
                let id_map = v["properties"]["identity"].as_object_mut().expect("obj");
                id_map.remove("ro.product.manufacturer");
                id_map.remove("ro.product.brand");
            },
            IdentityStatus::UnverifiedIdentity,
        ),
        (
            "pico4_ultra",
            |v| {
                v["properties"]["identity"]["ro.product.model"] = json!("PICO 4 Ultra");
                v["properties"]["identity"]["ro.board.platform"] = json!("sxr2230");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "pico4_enterprise_a8110_e",
            |v| {
                v["properties"]["identity"]["ro.product.model"] = json!("A8110-E");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "pico4_pro",
            |v| {
                v["properties"]["identity"]["ro.product.model"] = json!("PICO 4 Pro");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "pico_neo_3",
            |v| {
                v["properties"]["identity"]["ro.product.model"] = json!("PICO Neo 3");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "ambiguous_pico4_se",
            |v| {
                v["properties"]["identity"]["ro.product.model"] = json!("PICO 4 SE");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "conflicting_soc_sm8650",
            |v| {
                v["properties"]["identity"]["ro.board.platform"] = json!("sm8650");
            },
            IdentityStatus::PicoOtherVariant,
        ),
        (
            "wrong_abi_32bit",
            |v| {
                v["properties"]["identity"]["ro.product.cpu.abi"] = json!("armeabi-v7a");
                v["properties"]["identity"]["ro.product.cpu.abilist"] =
                    json!("armeabi-v7a,armeabi");
            },
            IdentityStatus::NonPicoDevice,
        ),
        (
            "wrong_abilist_order",
            |v| {
                v["properties"]["identity"]["ro.product.cpu.abilist"] =
                    json!("armeabi-v7a,arm64-v8a");
            },
            IdentityStatus::NonPicoDevice,
        ),
        (
            "wrong_runtime_arch_x86_64",
            |v| {
                v["runtime_observed"]["machine_arch"] = json!("x86_64");
            },
            IdentityStatus::NonPicoDevice,
        ),
        (
            "wrong_runtime_arch_big_endian",
            |v| {
                v["runtime_observed"]["machine_arch"] = json!("aarch64_be");
            },
            IdentityStatus::NonPicoDevice,
        ),
    ];

    for &(label, mutate, expected_status) in spoof_cases {
        let mut rep = sample_probe_json();
        mutate(&mut rep);
        let assessed = assess_probe_value(&rep, None).expect("spoofed case produces report");
        assert_eq!(
            gate_status(&assessed, "target_identity"),
            GateStatus::Blocked,
            "case {label} should block target_identity"
        );
        assert!(
            !assessed.target_compatible,
            "case {label} must not be target_compatible"
        );
        assert_eq!(assessed.exit_code(), 2, "case {label} must return exit 2");
        let id_ev = gate_json_evidence(&assessed, "target_identity");
        assert_eq!(
            id_ev["re_evaluated_status"],
            json!(expected_status.as_str()),
            "case {label} status mismatch"
        );
        assert!(!assessed.native_boot_ready);
        assert!(!assessed.device_installation_allowed);
    }

    // Direct unit check on classify_target_identity for empty map.
    let empty_props = BTreeMap::new();
    let verdict = classify_target_identity(&empty_props, &[], None, None);
    assert_eq!(verdict.status, IdentityStatus::UnverifiedIdentity);
    assert!(!verdict.allowed);
}

#[test]
fn malformed_schema_types_and_missing_files_return_sanitized_errors() {
    let mut bad_schema = sample_probe_json();
    bad_schema["schema_version"] = json!("wrong.v1");
    assert_eq!(
        assess_probe_value(&bad_schema, None)
            .expect_err("wrong schema")
            .code(),
        "UNSUPPORTED_PROBE_SCHEMA"
    );

    let mut bad_id_props = sample_probe_json();
    bad_id_props["properties"]["identity"] = json!(["not-an-object"]);
    assert_eq!(
        assess_probe_value(&bad_id_props, None)
            .expect_err("bad identity props")
            .code(),
        "INVALID_IDENTITY_PROPS"
    );

    let mut bad_boot_val = sample_probe_json();
    bad_boot_val["properties"]["boot_and_os"]["ro.boot.flash.locked"] = json!(0);
    assert_eq!(
        assess_probe_value(&bad_boot_val, None)
            .expect_err("non-string boot prop")
            .code(),
        "INVALID_BOOT_PROPS"
    );

    let mut bad_bool_mem = sample_probe_json();
    bad_bool_mem["runtime_observed"]["mem_total_mib"] = json!(true);
    assert_eq!(
        assess_probe_value(&bad_bool_mem, None)
            .expect_err("bool mem_total_mib")
            .code(),
        "INVALID_RUNTIME_FIELD"
    );

    let mut bad_float_mem = sample_probe_json();
    bad_float_mem["runtime_observed"]["mem_total_mib"] = json!(7727.5);
    assert_eq!(
        assess_probe_value(&bad_float_mem, None)
            .expect_err("float mem_total_mib")
            .code(),
        "INVALID_RUNTIME_FIELD"
    );

    let mut bad_dt_compat = sample_probe_json();
    bad_dt_compat["runtime_observed"]["device_tree"]["compatible"] = json!("pico,phoenix");
    assert_eq!(
        assess_probe_value(&bad_dt_compat, None)
            .expect_err("non-list dt compatible")
            .code(),
        "INVALID_DEVICE_TREE"
    );

    let mut bad_dt_obj = sample_probe_json();
    bad_dt_obj["runtime_observed"]["device_tree"] = json!("bad");
    assert_eq!(
        assess_probe_value(&bad_dt_obj, None)
            .expect_err("non-object dt")
            .code(),
        "INVALID_DEVICE_TREE"
    );

    let non_obj_backup = json!(["not-an-object"]);
    assert_eq!(
        assess_probe_value(&sample_probe_json(), Some(&non_obj_backup))
            .expect_err("non-object backup report")
            .code(),
        "INVALID_BACKUP_VERIFY_SCHEMA"
    );

    // File-based assess() error paths: missing file, symlinked probe, and duplicate JSON keys.
    let tmp = TempDir::new().expect("create temp dir");
    let tmp_root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let secret_dir = tmp_root.join("SENTINEL_PRIVATE_PATH_SEGMENT");
    fs::create_dir(&secret_dir).expect("create secret subdir");

    let missing = secret_dir.join("missing-probe.json");
    let err = assess(&AssessArgs {
        probe_json: missing,
        backup_verify_json: None,
    })
    .expect_err("missing probe path must error");
    assert!(!err.to_string().contains("SENTINEL_PRIVATE_PATH_SEGMENT"));

    let real_probe = secret_dir.join("real-probe.json");
    write_json(&real_probe, &sample_probe_json());
    let link_probe = secret_dir.join("link-probe.json");
    std::os::unix::fs::symlink(&real_probe, &link_probe).expect("create probe symlink");
    let sym_err = assess(&AssessArgs {
        probe_json: link_probe,
        backup_verify_json: None,
    })
    .expect_err("symlink probe path must fail closed");
    assert_eq!(sym_err.code(), "SYMLINK_PATH_REFUSED");
    assert!(
        !sym_err
            .to_string()
            .contains("SENTINEL_PRIVATE_PATH_SEGMENT")
    );

    let dup_probe = secret_dir.join("dup-keys.json");
    fs::write(
        &dup_probe,
        br#"{"schema_version":"frico.probe.v1","schema_version":"frico.probe.v1"}"#,
    )
    .expect("write duplicate key JSON");
    let dup_err = assess(&AssessArgs {
        probe_json: dup_probe,
        backup_verify_json: None,
    })
    .expect_err("duplicate JSON keys must fail closed");
    assert_eq!(dup_err.code(), "INVALID_PROBE_JSON");
    assert!(
        !dup_err
            .to_string()
            .contains("SENTINEL_PRIVATE_PATH_SEGMENT")
    );
}

#[test]
fn backup_gate_preserves_partial_vs_full_os_boundary_and_rejects_forged_reports() {
    let mut unlocked = sample_probe_json();
    unlocked["properties"]["boot_and_os"]["ro.boot.flash.locked"] = json!("0");
    unlocked["properties"]["boot_and_os"]["ro.boot.vbmeta.device_state"] = json!("unlocked");
    unlocked["properties"]["boot_and_os"]["ro.boot.verifiedbootstate"] = json!("orange");
    unlocked["runtime_observed"]["kernel_release"] = json!("6.12.0-sm8250+");

    // 1. Valid partial shared-file verification report: recorded as verified, but gate stays BLOCKED.
    let valid_backup = sample_backup_verify_json();
    let with_backup = assess_probe_value(&unlocked, Some(&valid_backup)).expect("assesses");
    assert_eq!(
        gate_status(&with_backup, "pre_install_backup_and_recovery"),
        GateStatus::Blocked
    );
    assert!(!with_backup.native_boot_ready);
    assert!(!with_backup.device_installation_allowed);
    let ev = gate_json_evidence(&with_backup, "pre_install_backup_and_recovery");
    assert_eq!(ev["backup_report_provided"], json!(true));
    assert_eq!(ev["shared_file_backup_verified"], json!(true));
    assert_eq!(
        ev["shared_file_backup_scope"],
        json!("partial_owner_shared_files_only")
    );
    assert_eq!(ev["full_os_backup_available"], json!(false));
    assert_eq!(ev["app_saves_and_settings_backed_up"], json!(false));
    assert_eq!(ev["stock_os_recovery_path_verified"], json!(false));
    assert_eq!(
        ev["verifying_files_implies_install_readiness"],
        json!(false)
    );
    assert_eq!(ev["device_installation_allowed"], json!(false));

    // 2. Valid sibling Rust allowlist verification report (archive-only and with clean restored tree).
    let sample_rust_allowlist = |with_restored: bool| {
        let tree = json!({
            "verified": true,
            "verified_files": 2,
            "verified_bytes": 40,
            "checks": {
                "missing_count": 0,
                "unexpected_count": 0,
                "size_mismatch_count": 0,
                "hash_mismatch_count": 0,
                "unsafe_entry_count": 0,
                "permission_issue_count": 0,
            }
        });
        let mut doc = json!({
            "schema_version": "frico.rs.backup.verify.v1",
            "backup_format": "frico_allowlist_backup_v1",
            "manifest_schema_version": "frico.backup.manifest.v1",
            "status": "verified",
            "verified": true,
            "file_count": 2,
            "total_bytes": 40,
            "archive": tree.clone(),
            "coverage": {
                "scope": "allowlisted_shared_owner_files_only",
                "is_frico_allowlist_backup": true,
                "full_os_backup": false,
                "private_internal_app_save_backup": false,
                "supports_stock_os_rollback": false,
                "implies_install_readiness": false,
                "restore_method": "offline_host_export_only_for_owner_controlled_transfer"
            }
        });
        if with_restored {
            doc["restored"] = tree;
        }
        doc
    };
    for rust_valid in [sample_rust_allowlist(false), sample_rust_allowlist(true)] {
        let assessed = assess_probe_value(&unlocked, Some(&rust_valid)).expect("assesses");
        assert_eq!(
            gate_status(&assessed, "pre_install_backup_and_recovery"),
            GateStatus::Blocked
        );
        assert!(!assessed.native_boot_ready);
        assert!(!assessed.device_installation_allowed);
        let rev = gate_json_evidence(&assessed, "pre_install_backup_and_recovery");
        assert_eq!(rev["shared_file_backup_verified"], json!(true));
        assert_eq!(
            rev["shared_file_backup_scope"],
            json!("partial_owner_shared_files_only")
        );
        assert_eq!(rev["device_installation_allowed"], json!(false));
    }

    // 3. Forged, zero-file, wrong-operation, snapshot, failed, or contradictory reports must NOT count.
    let mut rust_snapshot = sample_rust_allowlist(false);
    rust_snapshot["backup_format"] = json!("owner_shared_snapshot_v1");
    rust_snapshot["manifest_schema_version"] = json!("frico.owner_shared_snapshot.v1");
    rust_snapshot["coverage"]["is_frico_allowlist_backup"] = json!(false);

    let mut rust_bad_status = sample_rust_allowlist(false);
    rust_bad_status["status"] = json!("integrity_mismatch");

    let mut rust_zero_files = sample_rust_allowlist(false);
    rust_zero_files["file_count"] = json!(0);
    rust_zero_files["archive"]["verified_files"] = json!(0);

    let mut rust_bad_archive_check = sample_rust_allowlist(false);
    rust_bad_archive_check["archive"]["checks"]["hash_mismatch_count"] = json!(1);

    let mut rust_count_drift = sample_rust_allowlist(false);
    rust_count_drift["archive"]["verified_files"] = json!(1);

    let mut rust_bad_restored = sample_rust_allowlist(true);
    rust_bad_restored["restored"]["verified"] = json!(false);
    rust_bad_restored["restored"]["checks"]["hash_mismatch_count"] = json!(1);

    let mut rust_contradictory_cov = sample_rust_allowlist(false);
    rust_contradictory_cov["coverage"]["implies_install_readiness"] = json!(true);

    let invalid_backup_reports = [
        json!({"schema_version": "frico.backup.v1", "operation": "verify", "verified": "true", "file_count": 3}),
        json!({"schema_version": "frico.backup.v1", "operation": "verify", "verified": false, "file_count": 3}),
        json!({"schema_version": "frico.backup.v1", "operation": "verify", "verified": true, "file_count": 0}),
        json!({"schema_version": "frico.backup.v1", "operation": "plan", "verified": true, "file_count": 3}),
        json!({"schema_version": "frico.owner_shared_snapshot.v1", "operation": "verify-snapshot", "verified": true, "file_count": 3}),
        rust_snapshot,
        rust_bad_status,
        rust_zero_files,
        rust_bad_archive_check,
        rust_count_drift,
        rust_bad_restored,
        rust_contradictory_cov,
    ];
    for forged in invalid_backup_reports {
        let assessed = assess_probe_value(&unlocked, Some(&forged)).expect("assesses");
        assert_eq!(
            gate_status(&assessed, "pre_install_backup_and_recovery"),
            GateStatus::Blocked
        );
        let fev = gate_json_evidence(&assessed, "pre_install_backup_and_recovery");
        assert_eq!(fev["shared_file_backup_verified"], json!(false));
        assert!(!assessed.native_boot_ready);
        assert!(!assessed.device_installation_allowed);
    }
}

#[test]
fn privacy_sentinels_never_leak_into_json_or_text_output() {
    let sentinels = [
        "PA8110SENTINEL999",
        "SENTINEL_DIR_NAME",
        "alice_sentinel",
        "alice@sentinel.invalid",
        "192.0.2.77",
        "aa:bb:cc:dd:ee:ff",
        "CUSTOM_SECRET_STATUS",
    ];

    let tmp = TempDir::new().expect("tempdir");
    let tmp_root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let secret_dir = tmp_root.join("SENTINEL_DIR_NAME");
    fs::create_dir(&secret_dir).expect("mkdir");

    let mut probe = sample_probe_json();
    probe["identity"]["status"] = json!("CUSTOM_SECRET_STATUS");
    probe["properties"]["identity"]["ro.serialno"] = json!("PA8110SENTINEL999");
    probe["properties"]["identity"]["ro.product.model"] =
        json!("Pixel 9 PA8110SENTINEL999 alice@sentinel.invalid");
    probe["properties"]["identity"]["ro.product.cpu.abi"] = json!("x86_64 192.0.2.77");
    probe["properties"]["boot_and_os"]["ro.boot.flash.locked"] = json!("bad_aa:bb:cc:dd:ee:ff");
    probe["properties"]["boot_and_os"]["ro.boot.slot_suffix"] = json!("/home/alice_sentinel/slot");
    probe["runtime_observed"]["kernel_release"] = json!("4.19.81-alice_sentinel@192.0.2.77");
    probe["runtime_observed"]["meminfo_status"] = json!("/home/alice_sentinel/mem");
    probe["runtime_observed"]["device_tree"]["compatible"] =
        json!(["pico,phoenix", "/home/alice_sentinel/dt"]);
    probe["runtime_observed"]["device_tree"]["model"] = json!("PICO 4 aa:bb:cc:dd:ee:ff");

    let mut backup = sample_backup_verify_json();
    backup["private_note"] = json!("PA8110SENTINEL999 /home/alice_sentinel/backup");

    let probe_path = secret_dir.join("probe.json");
    let backup_path = secret_dir.join("backup.json");
    write_json(&probe_path, &probe);
    write_json(&backup_path, &backup);

    let report = assess(&AssessArgs {
        probe_json: probe_path,
        backup_verify_json: Some(backup_path),
    })
    .expect("privacy probe produces report");

    let json_text = serde_json::to_string_pretty(&report).expect("serialize JSON");
    let rendered_text = report.render_text();
    for sentinel in sentinels {
        assert!(
            !json_text.contains(sentinel),
            "sentinel {sentinel} leaked into JSON output"
        );
        assert!(
            !rendered_text.contains(sentinel),
            "sentinel {sentinel} leaked into text output"
        );
    }
}

#[test]
fn cli_device_assess_end_to_end_json_text_spoofed_and_error() {
    let bin = env!("CARGO_BIN_EXE_frico-rs");
    let tmp = TempDir::new().expect("tempdir");
    let tmp_root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let secret_dir = tmp_root.join("CLI_SENTINEL_DIR");
    fs::create_dir(&secret_dir).expect("mkdir");

    let probe_path = secret_dir.join("probe.json");
    let backup_path = secret_dir.join("backup-verify.json");
    write_json(&probe_path, &sample_probe_json());
    write_json(&backup_path, &sample_backup_verify_json());

    // 1. Valid PICO 4 probe + valid backup verify JSON -> exit 0, JSON report, install disallowed.
    let out_json = Command::new(bin)
        .args(["--format", "json", "device", "assess"])
        .arg(&probe_path)
        .arg("--backup-verify-json")
        .arg(&backup_path)
        .output()
        .expect("run frico-rs device assess --format json");
    assert_eq!(out_json.status.code(), Some(0));
    let stdout_json = String::from_utf8_lossy(&out_json.stdout);
    assert!(!stdout_json.contains("CLI_SENTINEL_DIR"));
    let parsed: Value = serde_json::from_str(&stdout_json).expect("valid JSON stdout");
    assert_eq!(parsed["schema_version"], json!(ASSESSMENT_SCHEMA_VERSION));
    assert_eq!(parsed["target_compatible"], json!(true));
    assert_eq!(parsed["native_boot_ready"], json!(false));
    assert_eq!(parsed["device_installation_allowed"], json!(false));
    assert_eq!(parsed["overall_status"], json!("BLOCKED_ON_PREREQUISITES"));

    // 2. Valid PICO 4 probe in text mode -> exit 0, clear non-ready output, no path leak.
    let out_text = Command::new(bin)
        .args(["--format", "text", "device", "assess"])
        .arg(&probe_path)
        .output()
        .expect("run frico-rs device assess --format text");
    assert_eq!(out_text.status.code(), Some(0));
    let stdout_text = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout_text.contains("Native Boot Ready     : false"));
    assert!(stdout_text.contains("Device Install Allowed: false"));
    assert!(!stdout_text.contains("CLI_SENTINEL_DIR"));

    // 3. Spoofed sibling headset -> exit 2 with target_compatible=false.
    let mut spoof = sample_probe_json();
    spoof["properties"]["identity"]["ro.product.model"] = json!("PICO 4 Ultra");
    let spoof_path = secret_dir.join("spoof.json");
    write_json(&spoof_path, &spoof);
    let out_spoof = Command::new(bin)
        .args(["--format", "json", "device", "assess"])
        .arg(&spoof_path)
        .output()
        .expect("run frico-rs device assess on spoofed probe");
    assert_eq!(out_spoof.status.code(), Some(2));
    let parsed_spoof: Value =
        serde_json::from_slice(&out_spoof.stdout).expect("valid JSON on mismatch report");
    assert_eq!(parsed_spoof["target_compatible"], json!(false));
    assert_eq!(parsed_spoof["native_boot_ready"], json!(false));
    assert_eq!(parsed_spoof["device_installation_allowed"], json!(false));

    // 4. Malformed JSON -> exit 2, SAFETY_STOP JSON envelope, and no host path leakage.
    let bad_path = secret_dir.join("malformed.json");
    fs::write(&bad_path, b"{not-valid-json").expect("write malformed");
    let out_bad = Command::new(bin)
        .args(["--format", "json", "device", "assess"])
        .arg(&bad_path)
        .output()
        .expect("run frico-rs device assess on malformed probe");
    assert_eq!(out_bad.status.code(), Some(2));
    let bad_json: Value =
        serde_json::from_slice(&out_bad.stdout).expect("valid JSON error envelope");
    assert_eq!(bad_json["status"], json!("SAFETY_STOP"));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_bad.stdout),
        String::from_utf8_lossy(&out_bad.stderr)
    );
    assert!(!combined.contains("CLI_SENTINEL_DIR"));
}
