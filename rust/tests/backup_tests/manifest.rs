// SPDX-License-Identifier: MIT
//! Invalid, missing and ambiguous backup manifest cases.

use device_tools::backup::{
    SNAPSHOT_MANIFEST_FILENAME, SNAPSHOT_MANIFEST_SCHEMA_VERSION, V1_MANIFEST_FILENAME,
    V1_MANIFEST_SCHEMA_VERSION, VerifyArgs, verify,
};
use serde_json::{Value, json};

use super::{build_v1_archive, mkdir_private, new_private_tempdir, sha256_hex, write_private_json};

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
