// SPDX-License-Identifier: MIT
//! Synthetic offline integration tests for native Rust backup & snapshot verification.
//!
//! Uses exclusively temporary synthetic fixtures created at test runtime; never
//! touches live hardware, ADB, USB, network, or real user directories.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use device_tools::backup::{
    BACKUP_VERIFY_REPORT_SCHEMA_VERSION, BackupFormat, SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION, V1_MANIFEST_FILENAME, V1_MANIFEST_SCHEMA_VERSION,
    VerificationStatus, VerifyArgs, verify,
};
use device_tools::common::TextRender;
use rustix::fs::{CWD, Mode, mkfifoat};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set permissions");
}

struct PrivateTempDir {
    _dir: TempDir,
    path: PathBuf,
}

impl PrivateTempDir {
    fn path(&self) -> &Path {
        &self.path
    }
}

fn new_private_tempdir() -> PrivateTempDir {
    let dir = TempDir::new().expect("create tempdir");
    set_mode(dir.path(), 0o700);
    let path = dir.path().canonicalize().expect("canonicalize tempdir");
    PrivateTempDir { _dir: dir, path }
}

fn mkdir_private(path: &Path) {
    fs::create_dir_all(path).expect("create dir");
    set_mode(path, 0o700);
}

fn write_private_tree_file(root: &Path, relpath: &str, bytes: &[u8]) {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = relpath.split('/').collect();
    for dir_part in &parts[..parts.len() - 1] {
        cur.push(dir_part);
        if !cur.exists() {
            fs::create_dir(&cur).expect("create subdir");
        }
        set_mode(&cur, 0o700);
    }
    cur.push(parts[parts.len() - 1]);
    fs::write(&cur, bytes).expect("write payload file");
    set_mode(&cur, 0o600);
}

fn write_private_json(path: &Path, value: &Value) {
    let body = serde_json::to_vec_pretty(value).expect("serialize json");
    fs::write(path, body).expect("write manifest");
    set_mode(path, 0o600);
}

fn build_v1_archive(root: &Path, files: &[(&str, &[u8])]) {
    mkdir_private(root);
    let payload_root = root.join("files");
    mkdir_private(&payload_root);

    let mut manifest_files = Vec::with_capacity(files.len());
    let mut total_bytes = 0u64;
    for (relpath, bytes) in files {
        write_private_tree_file(&payload_root, relpath, bytes);
        let size = u64::try_from(bytes.len()).expect("size fits u64");
        total_bytes += size;
        manifest_files.push(json!({
            "relpath": relpath,
            "size": size,
            "sha256": sha256_hex(bytes),
        }));
    }

    let manifest = json!({
        "schema_version": V1_MANIFEST_SCHEMA_VERSION,
        "created_utc": "2026-01-01T00:00:00Z",
        "source_kind": "offline_export",
        "target_identity": null,
        "payload_root": "files",
        "file_count": files.len(),
        "total_bytes": total_bytes,
        "coverage": {
            "scope": "allowlisted_shared_owner_files_only",
            "full_os_backup": false,
            "implies_install_readiness": false,
        },
        "files": manifest_files,
    });
    write_private_json(&root.join(V1_MANIFEST_FILENAME), &manifest);
}

struct SnapshotFixtureFile<'a> {
    relpath: &'a str,
    bytes: &'a [u8],
    digest_status: &'a str,
    digest_verified: bool,
    transient_size_changed: Option<bool>,
    opaque_category: &'a str,
}

fn build_snapshot_archive(root: &Path, files: &[SnapshotFixtureFile<'_>]) {
    mkdir_private(root);
    let payload_root = root.join("files");
    mkdir_private(&payload_root);

    let mut manifest_files = Vec::with_capacity(files.len());
    let mut total_bytes = 0u64;
    let mut matched = 0usize;
    for item in files {
        write_private_tree_file(&payload_root, item.relpath, item.bytes);
        let size = u64::try_from(item.bytes.len()).expect("size fits u64");
        total_bytes += size;
        if item.digest_verified {
            matched += 1;
        }
        let mut entry = json!({
            "relpath": item.relpath,
            "size": size,
            "sha256": sha256_hex(item.bytes),
            "source_digest_status": item.digest_status,
            "source_sha256_verified": item.digest_verified,
            "category": item.opaque_category,
            "transfer_source": "adb_pull_binary_sync",
        });
        if let Some(transient) = item.transient_size_changed {
            entry["transient_size_changed"] = json!(transient);
        }
        manifest_files.push(entry);
    }

    let manifest = json!({
        "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "created_utc": "2026-01-01T00:00:00Z",
        "is_frico_allowlist_backup": false,
        "full_os_or_internal_data_backup": false,
        "implies_install_readiness": false,
        "source_root": "/storage/emulated/0",
        "payload_root": "files",
        "file_count": files.len(),
        "total_bytes": total_bytes,
        "source_sha256_verified_count": matched,
        "opaque_top_secret": "OPAQUE_TOP_SENTINEL_991",
        "category_summary": {
            "OPAQUE_SUMMARY_KEY_555": { "file_count": files.len() }
        },
        "files": manifest_files,
    });
    write_private_json(&root.join(SNAPSHOT_MANIFEST_FILENAME), &manifest);
}

fn build_exported_tree(dest: &Path, files: &[(&str, &[u8])]) {
    mkdir_private(dest);
    for (relpath, bytes) in files {
        write_private_tree_file(dest, relpath, bytes);
    }
}

fn assert_no_sensitive_leaks(haystack: &str, forbidden: &[&str]) {
    for needle in forbidden {
        assert!(
            !needle.is_empty() && !haystack.contains(needle),
            "sensitive marker leaked into output"
        );
    }
}

#[test]
fn verify_v1_allowlist_positive_edge_cases_and_restored() {
    let tmp = new_private_tempdir();
    let archive_dir = tmp.path().join("pico4-v1-archive");
    let restored_dir = tmp.path().join("pico4-v1-restored");

    let files: Vec<(&str, &[u8])> = vec![
        ("DCIM/Camera/my vacation photo.jpg", b"jpeg-payload-bytes"),
        (
            "Documents/it's \"quoted\" $(id) `uname`; test.txt",
            b"quoted-document",
        ),
        (
            "Pictures/Screenshots/スクリーンショット_2026.png",
            b"png-bytes-2026",
        ),
        ("download/sample.bin", b"\x00\x01\x02\x03"),
        ("Movies/empty.mp4", b""),
    ];
    build_v1_archive(&archive_dir, &files);
    build_exported_tree(&restored_dir, &files);

    let report_only = verify(&VerifyArgs {
        dir: archive_dir.clone(),
        restored: None,
    })
    .expect("v1 verify should succeed");

    assert_eq!(
        report_only.schema_version,
        BACKUP_VERIFY_REPORT_SCHEMA_VERSION
    );
    assert_eq!(
        report_only.backup_format,
        BackupFormat::FricoAllowlistBackupV1
    );
    assert_eq!(
        report_only.manifest_schema_version,
        V1_MANIFEST_SCHEMA_VERSION
    );
    assert_eq!(report_only.status, VerificationStatus::Verified);
    assert!(report_only.verified);
    assert_eq!(report_only.exit_code(), 0);
    assert_eq!(report_only.file_count, 5);
    assert_eq!(report_only.total_bytes, 51);
    assert!(report_only.archive.verified);
    assert_eq!(report_only.archive.verified_files, 5);
    assert_eq!(report_only.archive.verified_bytes, 51);
    assert!(report_only.restored.is_none());
    assert!(report_only.recorded_source_digests.is_none());
    assert!(report_only.coverage.is_frico_allowlist_backup);
    assert!(!report_only.coverage.full_os_backup);
    assert!(!report_only.coverage.private_internal_app_save_backup);
    assert!(!report_only.coverage.supports_stock_os_rollback);
    assert!(!report_only.coverage.implies_install_readiness);

    let report_both = verify(&VerifyArgs {
        dir: archive_dir.clone(),
        restored: Some(restored_dir.clone()),
    })
    .expect("v1 verify with restored should succeed");

    assert!(report_both.verified);
    assert_eq!(report_both.exit_code(), 0);
    let restored = report_both.restored.as_ref().expect("restored report");
    assert!(restored.verified);
    assert_eq!(restored.verified_files, 5);
    assert_eq!(restored.verified_bytes, 51);

    let json_text = serde_json::to_string(&report_both).expect("serialize report");
    let plain_text = report_both.render_text();
    let archive_str = archive_dir.to_string_lossy();
    let restored_str = restored_dir.to_string_lossy();
    let sample_hash = sha256_hex(b"jpeg-payload-bytes");
    let forbidden = [
        archive_str.as_ref(),
        restored_str.as_ref(),
        "my vacation photo.jpg",
        "スクリーンショット_2026.png",
        "sample.bin",
        "DCIM",
        EMPTY_SHA256,
        sample_hash.as_str(),
    ];
    assert_no_sensitive_leaks(&json_text, &forbidden);
    assert_no_sensitive_leaks(&plain_text, &forbidden);
}

#[test]
fn verify_snapshot_positive_autodetect_restored_warnings_and_privacy() {
    let tmp = new_private_tempdir();
    let snapshot_dir = tmp.path().join("pico4-snapshot-archive");
    let restored_dir = tmp.path().join("pico4-snapshot-restored");

    let fixture_files = [
        SnapshotFixtureFile {
            relpath: ".nomedia",
            bytes: b"",
            digest_status: "matched",
            digest_verified: true,
            transient_size_changed: None,
            opaque_category: "OPAQUE_CAT_HIDDEN_101",
        },
        SnapshotFixtureFile {
            relpath: "owner_private_note_xyz.txt",
            bytes: b"top-level-shared-note",
            digest_status: "matched",
            digest_verified: true,
            transient_size_changed: Some(false),
            opaque_category: "OPAQUE_CAT_TOP_102",
        },
        SnapshotFixtureFile {
            relpath: ".hidden_dir/.secret_cfg.json",
            bytes: b"{\"k\":1}",
            digest_status: "matched",
            digest_verified: true,
            transient_size_changed: None,
            opaque_category: "OPAQUE_CAT_CFG_103",
        },
        SnapshotFixtureFile {
            relpath: "Android/data/com.example.privatepkg/files/save_slot_1.bin",
            bytes: b"external-app-save-bytes",
            digest_status: "changed_on_device_after_pull",
            digest_verified: false,
            transient_size_changed: Some(true),
            opaque_category: "OPAQUE_CAT_APP_772",
        },
        SnapshotFixtureFile {
            relpath: "Android/obb/com.example.privatepkg/main.obb",
            bytes: b"obb-data",
            digest_status: "matched",
            digest_verified: true,
            transient_size_changed: Some(false),
            opaque_category: "OPAQUE_CAT_OBB_104",
        },
    ];
    build_snapshot_archive(&snapshot_dir, &fixture_files);

    let export_pairs: Vec<(&str, &[u8])> =
        fixture_files.iter().map(|f| (f.relpath, f.bytes)).collect();
    build_exported_tree(&restored_dir, &export_pairs);

    let report = verify(&VerifyArgs {
        dir: snapshot_dir.clone(),
        restored: Some(restored_dir.clone()),
    })
    .expect("snapshot verify with restored should succeed");

    assert_eq!(report.backup_format, BackupFormat::OwnerSharedSnapshotV1);
    assert_eq!(
        report.manifest_schema_version,
        SNAPSHOT_MANIFEST_SCHEMA_VERSION
    );
    assert_eq!(report.status, VerificationStatus::Verified);
    assert!(report.verified);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.file_count, 5);
    assert_eq!(report.total_bytes, 59);
    assert!(report.archive.verified);
    assert!(report.restored.as_ref().expect("restored").verified);

    assert!(!report.coverage.is_frico_allowlist_backup);
    assert!(!report.coverage.full_os_backup);
    assert!(!report.coverage.private_internal_app_save_backup);
    assert!(!report.coverage.supports_stock_os_rollback);
    assert!(!report.coverage.implies_install_readiness);

    let digests = report
        .recorded_source_digests
        .as_ref()
        .expect("snapshot source digest summary");
    assert!(!digests.rechecked_against_device);
    assert_eq!(digests.matched_count, 4);
    assert_eq!(digests.changed_on_device_after_pull_count, 1);
    assert_eq!(digests.transient_size_changed_count, 1);
    assert!(!digests.all_source_digests_matched);
    assert_eq!(report.warnings.len(), 2);

    let json_text = serde_json::to_string(&report).expect("serialize report");
    let plain_text = report.render_text();
    let snap_str = snapshot_dir.to_string_lossy();
    let rest_str = restored_dir.to_string_lossy();
    let save_hash = sha256_hex(b"external-app-save-bytes");
    let forbidden = [
        snap_str.as_ref(),
        rest_str.as_ref(),
        "owner_private_note_xyz.txt",
        "com.example.privatepkg",
        "save_slot_1.bin",
        ".secret_cfg.json",
        "OPAQUE_TOP_SENTINEL_991",
        "OPAQUE_SUMMARY_KEY_555",
        "OPAQUE_CAT_APP_772",
        save_hash.as_str(),
    ];
    assert_no_sensitive_leaks(&json_text, &forbidden);
    assert_no_sensitive_leaks(&plain_text, &forbidden);
}

#[test]
fn rejects_missing_and_ambiguous_manifests() {
    let tmp = new_private_tempdir();

    let empty_dir = tmp.path().join("no-manifest");
    mkdir_private(&empty_dir);
    let err = verify(&VerifyArgs {
        dir: empty_dir,
        restored: None,
    })
    .expect_err("missing manifest must fail");
    assert_eq!(err.code(), "BACKUP_MANIFEST_MISSING");

    let both_dir = tmp.path().join("both-manifests");
    build_v1_archive(&both_dir, &[("DCIM/a.jpg", b"abc")]);
    write_private_json(
        &both_dir.join(SNAPSHOT_MANIFEST_FILENAME),
        &json!({ "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION }),
    );
    let err = verify(&VerifyArgs {
        dir: both_dir,
        restored: None,
    })
    .expect_err("ambiguous manifests must fail");
    assert_eq!(err.code(), "BACKUP_MANIFEST_AMBIGUOUS");
}

#[test]
fn rejects_invalid_v1_manifest_metadata_and_paths() {
    let sample_sha_owned = sha256_hex(b"abc");
    let sample_sha = sample_sha_owned.as_str();
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "empty_files",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 0,
                "total_bytes": 0,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [],
            }),
            "BACKUP_MANIFEST_EMPTY",
        ),
        (
            "wrong_schema",
            json!({
                "schema_version": "frico.backup.manifest.v99",
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "implies_install_true",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": true },
                "files": [{ "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "unknown_file_entry_key",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha, "extra": 1 }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "non_allowlisted_folder",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "Android/data/com.example/files/a.bin", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "depth_one_in_v1",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "root.txt", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "traversal_relpath",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/../evil.txt", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "backslash_relpath",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM\\evil.txt", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "bidi_relpath",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/safe\u{202e}gpj.exe", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "duplicate_relpath",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 2,
                "total_bytes": 6,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [
                    { "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha },
                    { "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha },
                ],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "file_dir_prefix_collision",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 2,
                "total_bytes": 6,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [
                    { "relpath": "DCIM/item", "size": 3, "sha256": sample_sha },
                    { "relpath": "DCIM/item/nested.jpg", "size": 3, "sha256": sample_sha },
                ],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "uppercase_sha256",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 3,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha.to_uppercase() }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
        (
            "total_bytes_mismatch",
            json!({
                "schema_version": V1_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "file_count": 1,
                "total_bytes": 999,
                "coverage": { "full_os_backup": false, "implies_install_readiness": false },
                "files": [{ "relpath": "DCIM/a.jpg", "size": 3, "sha256": sample_sha }],
            }),
            "BACKUP_MANIFEST_INVALID",
        ),
    ];

    for (label, manifest, expected_code) in cases {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join(label);
        mkdir_private(&dir);
        mkdir_private(&dir.join("files"));
        write_private_json(&dir.join(V1_MANIFEST_FILENAME), &manifest);

        let err = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect_err(label);
        assert_eq!(err.code(), expected_code, "case {label}");
    }
}

#[test]
fn rejects_invalid_snapshot_manifest_metadata_and_digests() {
    let sample_sha_owned = sha256_hex(b"abc");
    let sample_sha = sample_sha_owned.as_str();
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "empty_snapshot",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/storage/emulated/0",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": false,
                "implies_install_readiness": false,
                "file_count": 0,
                "total_bytes": 0,
                "files": [],
            }),
            "SNAPSHOT_MANIFEST_EMPTY",
        ),
        (
            "wrong_source_root",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/data/data",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": false,
                "implies_install_readiness": false,
                "file_count": 1,
                "total_bytes": 3,
                "files": [{
                    "relpath": "note.txt",
                    "size": 3,
                    "sha256": sample_sha,
                    "source_digest_status": "matched",
                    "source_sha256_verified": true,
                }],
            }),
            "SNAPSHOT_MANIFEST_INVALID",
        ),
        (
            "allowlist_flag_true",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/storage/emulated/0",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": true,
                "implies_install_readiness": false,
                "file_count": 1,
                "total_bytes": 3,
                "files": [{
                    "relpath": "note.txt",
                    "size": 3,
                    "sha256": sample_sha,
                    "source_digest_status": "matched",
                    "source_sha256_verified": true,
                }],
            }),
            "SNAPSHOT_MANIFEST_INVALID",
        ),
        (
            "contradictory_matched_false",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/storage/emulated/0",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": false,
                "implies_install_readiness": false,
                "file_count": 1,
                "total_bytes": 3,
                "files": [{
                    "relpath": "note.txt",
                    "size": 3,
                    "sha256": sample_sha,
                    "source_digest_status": "matched",
                    "source_sha256_verified": false,
                }],
            }),
            "SNAPSHOT_MANIFEST_INVALID",
        ),
        (
            "contradictory_changed_true",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/storage/emulated/0",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": false,
                "implies_install_readiness": false,
                "file_count": 1,
                "total_bytes": 3,
                "files": [{
                    "relpath": "note.txt",
                    "size": 3,
                    "sha256": sample_sha,
                    "source_digest_status": "changed_on_device_after_pull",
                    "source_sha256_verified": true,
                }],
            }),
            "SNAPSHOT_MANIFEST_INVALID",
        ),
        (
            "null_transient_size_changed",
            json!({
                "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                "payload_root": "files",
                "source_root": "/storage/emulated/0",
                "full_os_or_internal_data_backup": false,
                "is_frico_allowlist_backup": false,
                "implies_install_readiness": false,
                "file_count": 1,
                "total_bytes": 3,
                "files": [{
                    "relpath": "note.txt",
                    "size": 3,
                    "sha256": sample_sha,
                    "source_digest_status": "matched",
                    "source_sha256_verified": true,
                    "transient_size_changed": null,
                }],
            }),
            "SNAPSHOT_MANIFEST_INVALID",
        ),
    ];

    for (label, manifest, expected_code) in cases {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join(label);
        mkdir_private(&dir);
        mkdir_private(&dir.join("files"));
        write_private_json(&dir.join(SNAPSHOT_MANIFEST_FILENAME), &manifest);

        let err = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect_err(label);
        assert_eq!(err.code(), expected_code, "case {label}");
    }
}

#[test]
fn detects_archive_tamper_cases() {
    let base_files: Vec<(&str, &[u8])> = vec![
        ("DCIM/photo.jpg", b"original-bytes"),
        ("Documents/readme.txt", b"hello-world"),
    ];

    // 1. Modified byte (same length -> hash mismatch)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("modified");
        build_v1_archive(&dir, &base_files);
        fs::write(dir.join("files/DCIM/photo.jpg"), b"Original-bytes").expect("tamper byte");
        set_mode(&dir.join("files/DCIM/photo.jpg"), 0o600);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("tamper returns unverified report");
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::IntegrityMismatch);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.hash_mismatch_count, 1);
        assert_eq!(report.archive.checks.size_mismatch_count, 0);
    }

    // 2. Truncated file (size + hash mismatch)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("truncated");
        build_v1_archive(&dir, &base_files);
        fs::write(dir.join("files/DCIM/photo.jpg"), b"short").expect("truncate");
        set_mode(&dir.join("files/DCIM/photo.jpg"), 0o600);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("truncated report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.size_mismatch_count, 1);
        assert_eq!(report.archive.checks.hash_mismatch_count, 1);
    }

    // 3. Missing file
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("missing");
        build_v1_archive(&dir, &base_files);
        fs::remove_file(dir.join("files/Documents/readme.txt")).expect("remove");
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("missing report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.missing_count, 1);
    }

    // 4. Extra payload file + extra empty dir + extra top-level file
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("extras");
        build_v1_archive(&dir, &base_files);
        write_private_tree_file(&dir.join("files"), "DCIM/extra.jpg", b"sneaky");
        mkdir_private(&dir.join("files/Movies"));
        fs::write(dir.join("rogue.txt"), b"top-level").expect("top extra");
        set_mode(&dir.join("rogue.txt"), 0o600);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("extra entries report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.unexpected_count, 3);
    }

    // 5. Symlink added inside files/
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("symlink-payload");
        build_v1_archive(&dir, &base_files);
        symlink("/etc/hosts", dir.join("files/DCIM/escape.lnk")).expect("create symlink");
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("symlink report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.unsafe_entry_count, 1);
    }

    // 6. Hardlink alias on payload file (st_nlink == 2)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("hardlink-payload");
        build_v1_archive(&dir, &base_files);
        fs::hard_link(
            dir.join("files/DCIM/photo.jpg"),
            tmp.path().join("outside-hardlink"),
        )
        .expect("create hardlink");
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("hardlink report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.unsafe_entry_count, 1);
    }

    // 7. FIFO payload file (must fail closed without blocking!)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("fifo-payload");
        build_v1_archive(&dir, &base_files);
        let target = dir.join("files/DCIM/photo.jpg");
        fs::remove_file(&target).expect("remove regular");
        mkfifoat(CWD, &target, Mode::from_raw_mode(0o600)).expect("create fifo");
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("fifo payload report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.unsafe_entry_count, 1);
        assert_eq!(report.archive.checks.missing_count, 1);
    }

    // 8. Symlink, hardlink, and FIFO manifests must fail closed immediately
    {
        let tmp = new_private_tempdir();

        let sym_dir = tmp.path().join("symlink-manifest");
        build_v1_archive(&sym_dir, &base_files);
        let outside = tmp.path().join("outside-manifest.json");
        fs::rename(sym_dir.join(V1_MANIFEST_FILENAME), &outside).expect("move manifest");
        symlink(&outside, sym_dir.join(V1_MANIFEST_FILENAME)).expect("symlink manifest");
        let err = verify(&VerifyArgs {
            dir: sym_dir,
            restored: None,
        })
        .expect_err("symlink manifest must fail");
        assert_eq!(err.code(), "BACKUP_TAMPER_DETECTED");

        let hl_dir = tmp.path().join("hardlink-manifest");
        build_v1_archive(&hl_dir, &base_files);
        fs::hard_link(
            hl_dir.join(V1_MANIFEST_FILENAME),
            tmp.path().join("manifest-hardlink"),
        )
        .expect("hardlink manifest");
        let err = verify(&VerifyArgs {
            dir: hl_dir,
            restored: None,
        })
        .expect_err("hardlinked manifest must fail");
        assert_eq!(err.code(), "BACKUP_TAMPER_DETECTED");

        let fifo_dir = tmp.path().join("fifo-manifest");
        build_v1_archive(&fifo_dir, &base_files);
        fs::remove_file(fifo_dir.join(V1_MANIFEST_FILENAME)).expect("remove manifest");
        mkfifoat(
            CWD,
            fifo_dir.join(V1_MANIFEST_FILENAME),
            Mode::from_raw_mode(0o600),
        )
        .expect("create fifo manifest");
        let err = verify(&VerifyArgs {
            dir: fifo_dir,
            restored: None,
        })
        .expect_err("fifo manifest must fail without blocking");
        assert_eq!(err.code(), "BACKUP_TAMPER_DETECTED");
    }

    // 9. Missing files/ root directory
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("missing-files-root");
        build_v1_archive(&dir, &base_files);
        fs::remove_dir_all(dir.join("files")).expect("remove files root");
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("missing payload dir returns unverified report");
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.missing_count, 2);
    }
}

#[test]
fn detects_restored_tamper_and_layout_confusion() {
    let base_files: Vec<(&str, &[u8])> = vec![
        ("DCIM/photo.jpg", b"photo-bytes-01"),
        ("Documents/notes.txt", b"notes-bytes-02"),
    ];

    // 1. Modified byte in restored tree while archive remains clean
    {
        let tmp = new_private_tempdir();
        let archive_dir = tmp.path().join("archive");
        let restored_dir = tmp.path().join("restored");
        build_v1_archive(&archive_dir, &base_files);
        build_exported_tree(&restored_dir, &base_files);
        fs::write(restored_dir.join("DCIM/photo.jpg"), b"PHOTO-bytes-01").expect("tamper");
        set_mode(&restored_dir.join("DCIM/photo.jpg"), 0o600);

        let report = verify(&VerifyArgs {
            dir: archive_dir,
            restored: Some(restored_dir),
        })
        .expect("restored mismatch report");
        assert!(report.archive.verified);
        let restored = report.restored.as_ref().expect("restored report");
        assert!(!restored.verified);
        assert_eq!(restored.checks.hash_mismatch_count, 1);
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::IntegrityMismatch);
        assert_eq!(report.exit_code(), 2);
    }

    // 2. Confusing archive directory layout (files/ + manifest) as --restored
    {
        let tmp = new_private_tempdir();
        let archive_dir = tmp.path().join("archive-a");
        let copied_archive = tmp.path().join("archive-b-copy");
        build_v1_archive(&archive_dir, &base_files);
        build_v1_archive(&copied_archive, &base_files);

        let report = verify(&VerifyArgs {
            dir: archive_dir,
            restored: Some(copied_archive),
        })
        .expect("archive-shaped restored tree should fail cleanly");
        assert!(report.archive.verified);
        let restored = report.restored.as_ref().expect("restored report");
        assert!(!restored.verified);
        assert_eq!(restored.checks.missing_count, 2);
        assert!(restored.checks.unexpected_count >= 2);
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
    }

    // 3. Extra file, missing file, and symlink in restored tree
    {
        let tmp = new_private_tempdir();
        let archive_dir = tmp.path().join("archive");
        let restored_dir = tmp.path().join("restored");
        build_v1_archive(&archive_dir, &base_files);
        build_exported_tree(&restored_dir, &base_files);
        fs::remove_file(restored_dir.join("Documents/notes.txt")).expect("remove");
        write_private_tree_file(&restored_dir, "DCIM/extra.jpg", b"extra");
        symlink("/etc/hosts", restored_dir.join("DCIM/escape.lnk")).expect("symlink");

        let report = verify(&VerifyArgs {
            dir: archive_dir,
            restored: Some(restored_dir),
        })
        .expect("tampered restored report");
        let restored = report.restored.as_ref().expect("restored");
        assert!(!restored.verified);
        assert_eq!(restored.checks.missing_count, 1);
        assert_eq!(restored.checks.unexpected_count, 1);
        assert_eq!(restored.checks.unsafe_entry_count, 1);
        assert!(!report.verified);
        assert_eq!(report.exit_code(), 2);
    }
}

#[test]
fn refuses_restored_overlap_and_aliases() {
    let tmp = new_private_tempdir();
    let archive_dir = tmp.path().join("archive");
    let files: Vec<(&str, &[u8])> = vec![("DCIM/photo.jpg", b"distinct-bytes")];
    build_v1_archive(&archive_dir, &files);

    // Same directory
    let err = verify(&VerifyArgs {
        dir: archive_dir.clone(),
        restored: Some(archive_dir.clone()),
    })
    .expect_err("identical dir must fail");
    assert_eq!(err.code(), "OVERLAPPING_PATHS");

    // Source payload directory passed as --restored
    let err = verify(&VerifyArgs {
        dir: archive_dir.clone(),
        restored: Some(archive_dir.join("files")),
    })
    .expect_err("source payload as restored must fail");
    assert_eq!(err.code(), "OVERLAPPING_PATHS");

    // Parent directory containing archive passed as --restored
    let err = verify(&VerifyArgs {
        dir: archive_dir.clone(),
        restored: Some(tmp.path().to_path_buf()),
    })
    .expect_err("parent dir as restored must fail");
    assert_eq!(err.code(), "OVERLAPPING_PATHS");

    // Symlink to source payload passed as --restored
    let payload_symlink = tmp.path().join("payload-alias");
    symlink(archive_dir.join("files"), &payload_symlink).expect("create symlink");
    assert!(
        verify(&VerifyArgs {
            dir: archive_dir.clone(),
            restored: Some(payload_symlink),
        })
        .is_err(),
        "symlink alias to payload must fail"
    );

    // Hardlinked file from source payload inside distinct --restored directory
    let hardlinked_restored = tmp.path().join("hardlinked-restored");
    mkdir_private(&hardlinked_restored);
    mkdir_private(&hardlinked_restored.join("DCIM"));
    fs::hard_link(
        archive_dir.join("files/DCIM/photo.jpg"),
        hardlinked_restored.join("DCIM/photo.jpg"),
    )
    .expect("hardlink archive file into restored");
    let err = verify(&VerifyArgs {
        dir: archive_dir,
        restored: Some(hardlinked_restored),
    })
    .expect_err("hardlinked file aliasing archive must fail");
    assert_eq!(err.code(), "RESTORED_ALIAS_REFUSED");
}

#[test]
fn enforces_private_owner_permissions() {
    let files: Vec<(&str, &[u8])> = vec![("DCIM/photo.jpg", b"private-bytes")];

    // Non-private archive root (0755)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("pub-root");
        build_v1_archive(&dir, &files);
        set_mode(&dir, 0o755);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("permission report");
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::PermissionsNotPrivate);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.permission_issue_count, 1);
    }

    // Non-private manifest (0644)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("pub-manifest");
        build_v1_archive(&dir, &files);
        set_mode(&dir.join(V1_MANIFEST_FILENAME), 0o644);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("permission report");
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::PermissionsNotPrivate);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.permission_issue_count, 1);
    }

    // Non-private payload file (0640)
    {
        let tmp = new_private_tempdir();
        let dir = tmp.path().join("pub-payload");
        build_v1_archive(&dir, &files);
        set_mode(&dir.join("files/DCIM/photo.jpg"), 0o640);
        let report = verify(&VerifyArgs {
            dir,
            restored: None,
        })
        .expect("permission report");
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::PermissionsNotPrivate);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.archive.checks.permission_issue_count, 1);
    }

    // Non-private restored file (0644) while archive stays clean
    {
        let tmp = new_private_tempdir();
        let archive_dir = tmp.path().join("archive");
        let restored_dir = tmp.path().join("restored");
        build_v1_archive(&archive_dir, &files);
        build_exported_tree(&restored_dir, &files);
        set_mode(&restored_dir.join("DCIM/photo.jpg"), 0o644);

        let report = verify(&VerifyArgs {
            dir: archive_dir,
            restored: Some(restored_dir),
        })
        .expect("restored permission report");
        assert!(report.archive.verified);
        let restored = report.restored.as_ref().expect("restored");
        assert!(!restored.verified);
        assert_eq!(restored.checks.permission_issue_count, 1);
        assert!(!report.verified);
        assert_eq!(report.status, VerificationStatus::PermissionsNotPrivate);
        assert_eq!(report.exit_code(), 2);
    }
}

#[test]
fn refuses_unsafe_host_paths_and_symlink_ancestors() {
    let unsafe_paths = [
        PathBuf::from(""),
        PathBuf::from("   "),
        PathBuf::from("/"),
        PathBuf::from("/tmp"),
        PathBuf::from("/etc"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("../escape"),
        PathBuf::from("/tmp/bad\npath"),
    ];
    for bad in unsafe_paths {
        let err = verify(&VerifyArgs {
            dir: bad,
            restored: None,
        })
        .expect_err("unsafe host path must fail");
        assert_eq!(err.code(), "UNSAFE_PATH");
        assert!(!err.to_string().contains("/etc"));
        assert!(!err.to_string().contains("/var/tmp"));
    }

    let tmp = new_private_tempdir();
    let real_archive = tmp.path().join("real-archive");
    build_v1_archive(&real_archive, &[("DCIM/a.jpg", b"ok")]);
    let sym_archive = tmp.path().join("sym-archive");
    symlink(&real_archive, &sym_archive).expect("create symlink ancestor");

    let err = verify(&VerifyArgs {
        dir: sym_archive.clone(),
        restored: None,
    })
    .expect_err("symlinked backup dir must be refused");
    assert_no_sensitive_leaks(
        &err.to_string(),
        &[
            sym_archive.to_string_lossy().as_ref(),
            real_archive.to_string_lossy().as_ref(),
        ],
    );
}

#[test]
fn cli_backup_verify_json_text_and_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_frico-rs");
    let tmp = new_private_tempdir();
    let archive_dir = tmp.path().join("cli-archive");
    let restored_dir = tmp.path().join("cli-restored");

    let files = [SnapshotFixtureFile {
        relpath: "Android/data/com.example.cli/files/private_save.dat",
        bytes: b"cli-verified-payload",
        digest_status: "matched",
        digest_verified: true,
        transient_size_changed: None,
        opaque_category: "OPAQUE_CLI_CAT_888",
    }];
    build_snapshot_archive(&archive_dir, &files);
    build_exported_tree(
        &restored_dir,
        &[(
            "Android/data/com.example.cli/files/private_save.dat",
            b"cli-verified-payload",
        )],
    );

    // 1. Positive JSON with --restored -> exit 0
    let ok_json = Command::new(bin)
        .args(["--format", "json", "backup", "verify"])
        .arg(&archive_dir)
        .arg("--restored")
        .arg(&restored_dir)
        .output()
        .expect("run frico-rs json");
    assert_eq!(ok_json.status.code(), Some(0));
    let stdout = String::from_utf8(ok_json.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(ok_json.stderr).expect("utf8 stderr");
    let parsed: Value = serde_json::from_str(&stdout).expect("valid json output");
    assert_eq!(parsed["verified"], json!(true));
    assert_eq!(parsed["backup_format"], json!("owner_shared_snapshot_v1"));
    assert_eq!(
        parsed["coverage"]["implies_install_readiness"],
        json!(false)
    );
    assert_eq!(parsed["restored"]["verified"], json!(true));

    let archive_str = archive_dir.to_string_lossy();
    let restored_str = restored_dir.to_string_lossy();
    let forbidden = [
        archive_str.as_ref(),
        restored_str.as_ref(),
        "com.example.cli",
        "private_save.dat",
        "OPAQUE_CLI_CAT_888",
        "OPAQUE_TOP_SENTINEL_991",
    ];
    assert_no_sensitive_leaks(&stdout, &forbidden);
    assert_no_sensitive_leaks(&stderr, &forbidden);

    // 2. Positive text output -> exit 0
    let ok_text = Command::new(bin)
        .args(["--format", "text", "backup", "verify"])
        .arg(&archive_dir)
        .output()
        .expect("run frico-rs text");
    assert_eq!(ok_text.status.code(), Some(0));
    let text_out = String::from_utf8(ok_text.stdout).expect("utf8 text stdout");
    assert!(text_out.contains("owner_shared_snapshot_v1"));
    assert!(text_out.contains("implies_install_readiness=false"));
    assert_no_sensitive_leaks(&text_out, &forbidden);

    // 3. Tampered --restored -> exit 2 + structured JSON with verified=false
    fs::write(
        restored_dir.join("Android/data/com.example.cli/files/private_save.dat"),
        b"CLI-verified-payload",
    )
    .expect("tamper restored");
    set_mode(
        &restored_dir.join("Android/data/com.example.cli/files/private_save.dat"),
        0o600,
    );
    let bad_json = Command::new(bin)
        .args(["--format", "json", "backup", "verify"])
        .arg(&archive_dir)
        .arg("--restored")
        .arg(&restored_dir)
        .output()
        .expect("run frico-rs tampered");
    assert_eq!(bad_json.status.code(), Some(2));
    let bad_stdout = String::from_utf8(bad_json.stdout).expect("utf8 bad stdout");
    let bad_stderr = String::from_utf8(bad_json.stderr).expect("utf8 bad stderr");
    let bad_parsed: Value = serde_json::from_str(&bad_stdout).expect("valid tampered json");
    assert_eq!(bad_parsed["verified"], json!(false));
    assert_eq!(
        bad_parsed["restored"]["checks"]["hash_mismatch_count"],
        json!(1)
    );
    assert_no_sensitive_leaks(&bad_stdout, &forbidden);
    assert_no_sensitive_leaks(&bad_stderr, &forbidden);

    // 4. Hard refusal (confusing source payload with --restored) -> exit 2, zero path leaks
    let err_out = Command::new(bin)
        .args(["--format", "json", "backup", "verify"])
        .arg(&archive_dir)
        .arg("--restored")
        .arg(archive_dir.join("files"))
        .output()
        .expect("run frico-rs overlap refusal");
    assert_eq!(err_out.status.code(), Some(2));
    let err_stdout = String::from_utf8(err_out.stdout).expect("utf8 err stdout");
    let err_stderr = String::from_utf8(err_out.stderr).expect("utf8 err stderr");
    assert_no_sensitive_leaks(&err_stdout, &forbidden);
    assert_no_sensitive_leaks(&err_stderr, &forbidden);
}

#[test]
fn corrupt_snapshot_with_capture_change_warning_never_claims_local_match() {
    let tmp = new_private_tempdir();
    let snap_dir = tmp.path().join("corrupt-capture-changed-snap");
    let files = [SnapshotFixtureFile {
        relpath: "DCIM/changed.bin",
        bytes: b"original-manifest-bytes",
        digest_status: "changed_on_device_after_pull",
        digest_verified: false,
        transient_size_changed: Some(true),
        opaque_category: "OPAQUE_CORRUPT_CAT",
    }];
    build_snapshot_archive(&snap_dir, &files);
    // Corrupt local archived file bytes while keeping mode 0600.
    let target = snap_dir.join("files/DCIM/changed.bin");
    fs::write(&target, b"CORRUPTED-LOCAL-BYTES!!").expect("corrupt local payload");
    set_mode(&target, 0o600);

    let report = verify(&VerifyArgs {
        dir: snap_dir,
        restored: None,
    })
    .expect("corrupt snapshot returns structured failure report");
    assert_eq!(report.status, VerificationStatus::IntegrityMismatch);
    assert!(!report.verified);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.archive.checks.hash_mismatch_count, 1);
    assert_eq!(report.warnings.len(), 2);
    for warning in &report.warnings {
        assert!(
            !warning
                .to_ascii_lowercase()
                .contains("local snapshot files match"),
            "warning must not claim local files match on corrupt snapshot: {warning}"
        );
    }
    assert!(
        report.warnings[0].contains("changed_on_device_after_pull"),
        "warning must still report capture-time source change"
    );
}
