// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use device_tools::common::{MAX_PATH_DEPTH, TextRender};
use device_tools::firmware::{
    self, EntryIssueKind, MAX_CHECKSUMS_BYTES, MAX_CHECKSUMS_LINES, VerifyArgs, VerifyManifestArgs,
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

struct CanonicalTempDir {
    _dir: TempDir,
    path: PathBuf,
}

impl CanonicalTempDir {
    fn path(&self) -> &Path {
        &self.path
    }
}

fn canonical_tempdir() -> CanonicalTempDir {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().canonicalize().expect("canonicalize tempdir");
    CanonicalTempDir { _dir: dir, path }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write synthetic fixture");
}

fn try_create_fifo(path: &Path) -> bool {
    Command::new("mkfifo")
        .arg(path)
        .status()
        .is_ok_and(|status| status.success())
}

fn frico_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_frico-rs"))
}

#[test]
fn verify_single_file_positive_uppercase_and_large_stream() {
    let tmp = canonical_tempdir();
    let small = tmp.path().join("slpi.mdt");
    let small_bytes = b"synthetic-slpi-header-v1";
    write_file(&small, small_bytes);
    let expected = sha256_hex(small_bytes);

    let rep = firmware::verify(&VerifyArgs {
        file: small.clone(),
        sha256: expected.clone(),
    })
    .expect("single-file verify succeeds");
    assert!(rep.verified);
    assert_eq!(rep.exit_code(), 0);
    assert_eq!(rep.checked_bytes, small_bytes.len() as u64);
    assert_eq!(rep.expected_sha256, expected);
    assert_eq!(rep.actual_sha256, expected);
    assert_eq!(rep.scope, "single_file_reference_sha256");
    assert!(!rep.signature_verified);
    assert!(rep.render_text().contains("VERIFIED"));

    // Uppercase hex input is accepted and normalized to lowercase.
    let rep_upper = firmware::verify(&VerifyArgs {
        file: small,
        sha256: expected.to_ascii_uppercase(),
    })
    .expect("uppercase hex succeeds");
    assert!(rep_upper.verified);
    assert_eq!(rep_upper.expected_sha256, expected);

    // Multi-chunk streaming check on a >2 MiB synthetic artifact.
    let large = tmp.path().join("large_adsp.bin");
    let large_bytes = vec![0xA5u8; 2_500_000];
    write_file(&large, &large_bytes);
    let large_sha = sha256_hex(&large_bytes);

    let rep_large = firmware::verify(&VerifyArgs {
        file: large,
        sha256: large_sha,
    })
    .expect("large streaming verify succeeds");
    assert!(rep_large.verified);
    assert_eq!(rep_large.checked_bytes, 2_500_000);
    assert_eq!(rep_large.exit_code(), 0);
}

#[test]
fn verify_single_file_mismatch_and_rejections() {
    let tmp = canonical_tempdir();
    let art = tmp.path().join("adsp.mdt");
    write_file(&art, b"synthetic-adsp-payload");

    let wrong_hex = "0".repeat(64);
    let rep = firmware::verify(&VerifyArgs {
        file: art.clone(),
        sha256: wrong_hex.clone(),
    })
    .expect("mismatch returns structured report");
    assert!(!rep.verified);
    assert_eq!(rep.exit_code(), 2);
    assert_eq!(rep.expected_sha256, wrong_hex);
    assert_ne!(rep.actual_sha256, wrong_hex);
    let rendered = rep.render_text();
    assert!(rendered.contains("MISMATCH"));
    assert!(!rendered.contains("VERIFIED"));

    // Invalid reference digest forms.
    for bad_hex in [
        "",
        "abcd",
        &format!("0x{}", "a".repeat(62)),
        &"g".repeat(64),
        &format!(" {}", "a".repeat(64)),
    ] {
        let err = firmware::verify(&VerifyArgs {
            file: art.clone(),
            sha256: bad_hex.to_string(),
        })
        .expect_err("invalid hex must fail");
        assert_eq!(err.code(), "firmware_invalid_sha256");
    }

    // Empty artifact rejected even if digest matches SHA-256("").
    let empty = tmp.path().join("empty.mdt");
    write_file(&empty, b"");
    let empty_err = firmware::verify(&VerifyArgs {
        file: empty,
        sha256: sha256_hex(b""),
    })
    .expect_err("empty artifact must fail");
    assert_eq!(empty_err.code(), "firmware_empty_artifact");

    // Missing artifact, directory, symlink leaf, symlink parent, traversal, and '//' rejected.
    let valid_hex = sha256_hex(b"synthetic-adsp-payload");
    assert!(
        firmware::verify(&VerifyArgs {
            file: tmp.path().join("missing.mdt"),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );

    let subdir = tmp.path().join("subdir");
    fs::create_dir(&subdir).expect("mkdir subdir");
    assert!(
        firmware::verify(&VerifyArgs {
            file: subdir.clone(),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );
    assert!(
        firmware::verify(&VerifyArgs {
            file: format!("{}/", subdir.display()).into(),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );

    let sym_leaf = tmp.path().join("link.mdt");
    symlink(&art, &sym_leaf).expect("symlink leaf");
    assert!(
        firmware::verify(&VerifyArgs {
            file: sym_leaf,
            sha256: valid_hex.clone(),
        })
        .is_err()
    );

    let sym_parent = tmp.path().join("link_dir");
    symlink(tmp.path(), &sym_parent).expect("symlink parent");
    assert!(
        firmware::verify(&VerifyArgs {
            file: sym_parent.join("adsp.mdt"),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );

    assert!(
        firmware::verify(&VerifyArgs {
            file: tmp.path().join("subdir/../adsp.mdt"),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );
    assert!(
        firmware::verify(&VerifyArgs {
            file: format!("//{}", art.display().to_string().trim_start_matches('/')).into(),
            sha256: valid_hex.clone(),
        })
        .is_err()
    );

    // Unsafe special node (FIFO) must be rejected promptly without blocking.
    let fifo = tmp.path().join("trap.fifo");
    if try_create_fifo(&fifo) {
        assert!(
            firmware::verify(&VerifyArgs {
                file: fifo,
                sha256: valid_hex,
            })
            .is_err()
        );
    }

    // Unreadable file rejected when permissions are enforced.
    let unreadable = tmp.path().join("unreadable.mdt");
    write_file(&unreadable, b"locked-data");
    fs::set_permissions(&unreadable, Permissions::from_mode(0o000)).expect("chmod 000");
    let enforced = fs::File::open(&unreadable).is_err();
    let res = firmware::verify(&VerifyArgs {
        file: unreadable.clone(),
        sha256: sha256_hex(b"locked-data"),
    });
    fs::set_permissions(&unreadable, Permissions::from_mode(0o644)).expect("restore perms");
    if enforced {
        assert!(res.is_err());
    }
}

#[test]
fn verify_manifest_positive_text_binary_spaces_large_and_unlisted_ignored() {
    let tmp = canonical_tempdir();
    let root = tmp.path().join("fw_root");
    fs::create_dir(&root).expect("mkdir fw_root");

    let b1 = b"slpi-header";
    let b2 = b"audio-with-spaces-payload";
    let b3 = b"nested-gpu-zap";
    let b4 = vec![0x5Au8; 2_200_000];

    write_file(&root.join("slpi.mdt"), b1);
    write_file(&root.join("vendor dir/pico 4 audio.bin"), b2);
    write_file(&root.join("nested/a650_zap.mdt"), b3);
    write_file(&root.join("large_blob.bin"), &b4);
    // Unlisted regular file and unlisted symlink must not be checked or fail verification.
    write_file(&root.join("unlisted_extra.bin"), b"ignored-unlisted");
    symlink(
        tmp.path().join("does-not-exist"),
        root.join("unlisted_dangling_link"),
    )
    .expect("create unlisted symlink");

    let manifest_text = format!(
        "{}  slpi.mdt\n{} *vendor dir/pico 4 audio.bin\n{}  ./nested/a650_zap.mdt\r\n{} *large_blob.bin\r\n",
        sha256_hex(b1),
        sha256_hex(b2),
        sha256_hex(b3).to_ascii_uppercase(),
        sha256_hex(&b4),
    );
    let sums = tmp.path().join("SHA256SUMS");
    write_file(&sums, manifest_text.as_bytes());

    let rep = firmware::verify_manifest(&VerifyManifestArgs {
        dir: root,
        checksums: sums,
    })
    .expect("valid manifest succeeds");

    assert!(rep.verified);
    assert_eq!(rep.exit_code(), 0);
    assert_eq!(rep.scope, "listed_manifest_entries_only");
    assert!(rep.listed_files_only);
    assert!(!rep.unlisted_files_checked);
    assert!(!rep.signature_verified);
    assert_eq!(rep.listed_entries, 4);
    assert_eq!(rep.text_mode_entries, 2);
    assert_eq!(rep.binary_mode_entries, 2);
    assert_eq!(rep.matched_entries, 4);
    assert_eq!(rep.mismatched_entries, 0);
    assert_eq!(rep.empty_entries, 0);
    assert_eq!(rep.unreadable_or_unsafe_entries, 0);
    assert_eq!(
        rep.checked_bytes,
        (b1.len() + b2.len() + b3.len() + b4.len()) as u64
    );
    assert!(rep.issues.is_empty());
    let text = rep.render_text();
    assert!(text.contains("VERIFIED"));
    assert!(text.contains("listed_manifest_entries_only"));
}

#[test]
fn verify_manifest_rejects_malformed_empty_bounds_escapes_and_duplicates() {
    let tmp = canonical_tempdir();
    let root = tmp.path().join("fw");
    write_file(&root.join("a.bin"), b"payload-a");
    let h = sha256_hex(b"payload-a");

    let check_err = |name: &str, content: &[u8]| -> &'static str {
        let p = tmp.path().join(name);
        write_file(&p, content);
        firmware::verify_manifest(&VerifyManifestArgs {
            dir: root.clone(),
            checksums: p,
        })
        .expect_err(name)
        .code()
    };

    // Empty, non-UTF-8, NUL, and malformed GNU lines.
    assert_eq!(check_err("empty.sums", b""), "firmware_empty_manifest");
    assert_eq!(
        check_err("bad_utf8.sums", &[0xFF, 0xFE, b'\n']),
        "firmware_invalid_utf8"
    );
    assert_eq!(
        check_err("nul.sums", format!("{h}  a\0.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("blank_line.sums", format!("{h}  a.bin\n\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("single_space.sums", format!("{h} a.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("tab_sep.sums", format!("{h}\ta.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("bad_marker.sums", format!("{h} ?a.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err(
            "bsd_style.sums",
            format!("SHA256 (a.bin) = {h}\n").as_bytes()
        ),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("escaped_gnu.sums", format!("\\{h}  a.bin\n").as_bytes()),
        "firmware_unsupported_escaped_entry"
    );
    assert_eq!(
        check_err("backslash.sums", format!("{h}  sub\\a.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );
    assert_eq!(
        check_err("bare_cr.sums", format!("{h}  a\rb.bin\n").as_bytes()),
        "firmware_malformed_manifest"
    );

    // Path escapes, traversal, non-canonical segments, and excessive depth.
    let deep_path = format!("{}leaf.bin", "d/".repeat(MAX_PATH_DEPTH));
    for (name, bad_rel) in [
        ("abs.sums", "/etc/passwd"),
        ("parent.sums", "../outside.bin"),
        ("mid_parent.sums", "sub/../outside.bin"),
        ("dot_parent.sums", "./../outside.bin"),
        ("double_slash.sums", "sub//a.bin"),
        ("mid_dot.sums", "sub/./a.bin"),
        ("dot_slash_only.sums", "./"),
        ("trailing_slash.sums", "sub/"),
        ("too_deep.sums", deep_path.as_str()),
    ] {
        let p = tmp.path().join(name);
        write_file(&p, format!("{h}  {bad_rel}\n").as_bytes());
        assert!(
            firmware::verify_manifest(&VerifyManifestArgs {
                dir: root.clone(),
                checksums: p,
            })
            .is_err(),
            "expected rejection for {name} ({bad_rel})"
        );
    }

    // Repeated canonical entries (exact duplicate and `./` alias).
    assert_eq!(
        check_err(
            "dup_exact.sums",
            format!("{h}  a.bin\n{h}  a.bin\n").as_bytes()
        ),
        "firmware_duplicate_entry"
    );
    assert_eq!(
        check_err(
            "dup_dot.sums",
            format!("{h}  a.bin\n{h} *./a.bin\n").as_bytes()
        ),
        "firmware_duplicate_entry"
    );

    // Line-count bound exceeded.
    let mut too_many_lines = String::with_capacity((MAX_CHECKSUMS_LINES + 1) * 76);
    for idx in 0..=MAX_CHECKSUMS_LINES {
        too_many_lines.push_str(&h);
        too_many_lines.push_str("  f");
        too_many_lines.push_str(&idx.to_string());
        too_many_lines.push('\n');
    }
    assert_eq!(
        check_err("too_many_lines.sums", too_many_lines.as_bytes()),
        "firmware_manifest_too_many_lines"
    );

    // Byte-size bound exceeded.
    let oversized = vec![b'a'; (MAX_CHECKSUMS_BYTES + 1) as usize];
    assert_eq!(
        check_err("oversized.sums", &oversized),
        "firmware_manifest_too_large"
    );

    // Unsafe root dir and unsafe checksums path.
    let good_sums = tmp.path().join("good.sums");
    write_file(&good_sums, format!("{h}  a.bin\n").as_bytes());

    let sym_dir = tmp.path().join("sym_fw");
    symlink(&root, &sym_dir).expect("symlink dir");
    assert!(
        firmware::verify_manifest(&VerifyManifestArgs {
            dir: sym_dir,
            checksums: good_sums.clone(),
        })
        .is_err()
    );

    let sym_sums = tmp.path().join("sym.sums");
    symlink(&good_sums, &sym_sums).expect("symlink sums");
    assert!(
        firmware::verify_manifest(&VerifyManifestArgs {
            dir: root,
            checksums: sym_sums,
        })
        .is_err()
    );
}

#[test]
fn verify_manifest_reports_mismatches_empty_missing_and_unsafe_nodes_by_line_and_index_only() {
    let tmp = canonical_tempdir();
    let root = tmp.path().join("fw");
    let outside = tmp.path().join("outside");
    fs::create_dir(&root).expect("mkdir fw");
    fs::create_dir(&outside).expect("mkdir outside");

    let ok_bytes = b"good-eleven";
    let bad_bytes = b"wrong-13bytes";
    write_file(&root.join("ok.bin"), ok_bytes);
    write_file(&root.join("bad.bin"), bad_bytes);
    write_file(&root.join("empty.bin"), b"");
    write_file(&outside.join("escaped.bin"), b"outside-secret");
    symlink(outside.join("escaped.bin"), root.join("sym_file.bin")).expect("symlink file");
    symlink(&outside, root.join("sym_sub")).expect("symlink subdir");
    fs::create_dir(root.join("dir_decoy.bin")).expect("mkdir decoy");

    let h_ok = sha256_hex(ok_bytes);
    let h_empty = sha256_hex(b"");
    let h_other = "f".repeat(64);
    let mut manifest = format!(
        "{h_ok}  ok.bin\n\
         {h_other}  bad.bin\n\
         {h_empty}  empty.bin\n\
         {h_other}  missing.bin\n\
         {h_other}  sym_file.bin\n\
         {h_other}  sym_sub/escaped.bin\n\
         {h_other}  dir_decoy.bin\n"
    );
    let mut expected_unsafe = 4usize;

    let fifo_path = root.join("pipe.bin");
    let has_fifo = try_create_fifo(&fifo_path);
    if has_fifo {
        let _ = writeln!(manifest, "{h_other}  pipe.bin");
        expected_unsafe += 1;
    }

    let unreadable_path = root.join("unreadable.bin");
    write_file(&unreadable_path, b"locked-manifest-item");
    fs::set_permissions(&unreadable_path, Permissions::from_mode(0o000)).expect("chmod 000");
    let perms_enforced = fs::File::open(&unreadable_path).is_err();
    if perms_enforced {
        let _ = writeln!(manifest, "{h_other}  unreadable.bin");
        expected_unsafe += 1;
    } else {
        fs::set_permissions(&unreadable_path, Permissions::from_mode(0o644)).expect("restore");
    }

    let sums = tmp.path().join("SHA256SUMS");
    write_file(&sums, manifest.as_bytes());

    let rep = firmware::verify_manifest(&VerifyManifestArgs {
        dir: root,
        checksums: sums,
    })
    .expect("manifest with artifact issues returns structured report");
    if perms_enforced {
        fs::set_permissions(&unreadable_path, Permissions::from_mode(0o644)).expect("restore");
    }

    assert!(!rep.verified);
    assert_eq!(rep.exit_code(), 2);
    assert_eq!(rep.matched_entries, 1);
    assert_eq!(rep.mismatched_entries, 1);
    assert_eq!(rep.empty_entries, 1);
    assert_eq!(rep.unreadable_or_unsafe_entries, expected_unsafe);
    assert_eq!(rep.checked_bytes, (ok_bytes.len() + bad_bytes.len()) as u64);

    assert_eq!(rep.issues[0].line, 2);
    assert_eq!(rep.issues[0].index, 1);
    assert_eq!(rep.issues[0].kind, EntryIssueKind::DigestMismatch);

    assert_eq!(rep.issues[1].line, 3);
    assert_eq!(rep.issues[1].index, 2);
    assert_eq!(rep.issues[1].kind, EntryIssueKind::EmptyArtifact);

    for (offset, expected_line) in [4usize, 5, 6, 7].into_iter().enumerate() {
        let issue = &rep.issues[2 + offset];
        assert_eq!(issue.line, expected_line);
        assert_eq!(issue.index, expected_line - 1);
        assert_eq!(issue.kind, EntryIssueKind::UnsafeOrMissing);
    }
    let mut next_line = 8usize;
    if has_fifo {
        let fifo_issue = &rep.issues[6];
        assert_eq!(fifo_issue.line, next_line);
        assert_eq!(fifo_issue.index, next_line - 1);
        assert_eq!(fifo_issue.kind, EntryIssueKind::UnsafeOrMissing);
        next_line += 1;
    }
    if perms_enforced {
        let unr_issue = rep.issues.last().expect("unreadable issue");
        assert_eq!(unr_issue.line, next_line);
        assert_eq!(unr_issue.index, next_line - 1);
        assert_eq!(unr_issue.kind, EntryIssueKind::UnsafeOrMissing);
    }

    let rendered = rep.render_text();
    assert!(rendered.contains("FAILED"));
    assert!(!rendered.contains("VERIFIED"));
}

#[test]
fn privacy_never_leaks_paths_filenames_or_contents_in_reports_errors_and_cli() {
    let tmp = canonical_tempdir();
    let secret_dir = tmp.path().join("SECRET_OWNER_DIR_9911");
    let secret_ok = secret_dir.join("PRIVATE_SERIAL_BLOB_42.mdt");
    let secret_bad = secret_dir.join("SECRET_MISMATCH_NAME_88.bin");
    let secret_sums = tmp.path().join("OWNER_PRIVATE_SUMS_55.txt");

    let ok_payload = b"OWNER_RAW_SECRET_PAYLOAD_66";
    let bad_payload = b"OWNER_TAMPERED_SECRET_77";
    write_file(&secret_ok, ok_payload);
    write_file(&secret_bad, bad_payload);

    let ok_sha = sha256_hex(ok_payload);
    let wrong_sha = "1".repeat(64);
    let manifest_body = format!(
        "{ok_sha}  PRIVATE_SERIAL_BLOB_42.mdt\n\
         {wrong_sha}  SECRET_MISMATCH_NAME_88.bin\n\
         {wrong_sha}  SECRET_MISSING_NAME_33.bin\n"
    );
    write_file(&secret_sums, manifest_body.as_bytes());

    let tmp_str = tmp.path().to_string_lossy().into_owned();
    let sentinels = [
        tmp_str.as_str(),
        "SECRET_OWNER_DIR_9911",
        "PRIVATE_SERIAL_BLOB_42",
        "SECRET_MISMATCH_NAME_88",
        "SECRET_MISSING_NAME_33",
        "OWNER_PRIVATE_SUMS_55",
        "OWNER_RAW_SECRET_PAYLOAD_66",
        "OWNER_TAMPERED_SECRET_77",
    ];
    let assert_no_leak = |label: &str, text: &str| {
        for s in sentinels {
            assert!(!text.contains(s), "{label} leaked sentinel {s}: {text}");
        }
    };

    // Library report & error privacy checks.
    let v_ok = firmware::verify(&VerifyArgs {
        file: secret_ok.clone(),
        sha256: ok_sha.clone(),
    })
    .expect("lib verify ok");
    assert_no_leak("verify json", &serde_json::to_string(&v_ok).expect("json"));
    assert_no_leak("verify text", &v_ok.render_text());

    let m_bad = firmware::verify_manifest(&VerifyManifestArgs {
        dir: secret_dir.clone(),
        checksums: secret_sums.clone(),
    })
    .expect("lib verify-manifest mismatch");
    assert!(!m_bad.verified);
    assert_no_leak(
        "manifest json",
        &serde_json::to_string(&m_bad).expect("json"),
    );
    assert_no_leak("manifest text", &m_bad.render_text());

    let err_missing = firmware::verify(&VerifyArgs {
        file: secret_dir.join("SECRET_MISSING_NAME_33.bin"),
        sha256: ok_sha.clone(),
    })
    .expect_err("missing error");
    assert_no_leak("error display", &err_missing.to_string());
    assert_no_leak("error debug", &format!("{err_missing:?}"));

    // CLI checks via CARGO_BIN_EXE_frico-rs across both formats and exit codes.
    let out_v_ok = frico_bin()
        .args(["--format", "json", "firmware", "verify"])
        .arg(&secret_ok)
        .args(["--sha256", &ok_sha])
        .output()
        .expect("run cli verify ok");
    assert_eq!(out_v_ok.status.code(), Some(0));
    let v_ok_stdout = String::from_utf8_lossy(&out_v_ok.stdout);
    let v_ok_stderr = String::from_utf8_lossy(&out_v_ok.stderr);
    assert_no_leak("cli verify ok stdout", &v_ok_stdout);
    assert_no_leak("cli verify ok stderr", &v_ok_stderr);
    let v_ok_json: serde_json::Value =
        serde_json::from_str(&v_ok_stdout).expect("valid cli verify ok json");
    assert_eq!(v_ok_json["verified"], serde_json::Value::Bool(true));
    assert_eq!(
        v_ok_json["signature_verified"],
        serde_json::Value::Bool(false)
    );

    let out_v_bad = frico_bin()
        .args(["--format", "json", "firmware", "verify"])
        .arg(&secret_bad)
        .args(["--sha256", &wrong_sha])
        .output()
        .expect("run cli verify mismatch");
    assert_eq!(out_v_bad.status.code(), Some(2));
    let v_bad_stdout = String::from_utf8_lossy(&out_v_bad.stdout);
    let v_bad_stderr = String::from_utf8_lossy(&out_v_bad.stderr);
    assert_no_leak("cli verify mismatch stdout", &v_bad_stdout);
    assert_no_leak("cli verify mismatch stderr", &v_bad_stderr);
    let v_bad_json: serde_json::Value =
        serde_json::from_str(&v_bad_stdout).expect("valid cli verify mismatch json");
    assert_eq!(v_bad_json["verified"], serde_json::Value::Bool(false));

    let out_m_bad = frico_bin()
        .args(["--format", "json", "firmware", "verify-manifest", "--dir"])
        .arg(&secret_dir)
        .arg("--checksums")
        .arg(&secret_sums)
        .output()
        .expect("run cli verify-manifest mismatch");
    assert_eq!(out_m_bad.status.code(), Some(2));
    let m_bad_stdout = String::from_utf8_lossy(&out_m_bad.stdout);
    let m_bad_stderr = String::from_utf8_lossy(&out_m_bad.stderr);
    assert_no_leak("cli manifest mismatch stdout", &m_bad_stdout);
    assert_no_leak("cli manifest mismatch stderr", &m_bad_stderr);
    let m_bad_json: serde_json::Value =
        serde_json::from_str(&m_bad_stdout).expect("valid cli manifest mismatch json");
    assert_eq!(m_bad_json["verified"], serde_json::Value::Bool(false));
    assert_eq!(
        m_bad_json["listed_files_only"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        m_bad_json["unlisted_files_checked"],
        serde_json::Value::Bool(false)
    );
    assert_eq!(m_bad_json["issues"][0]["line"], serde_json::json!(2));
    assert_eq!(m_bad_json["issues"][0]["index"], serde_json::json!(1));
    assert_eq!(m_bad_json["issues"][1]["line"], serde_json::json!(3));
    assert_eq!(m_bad_json["issues"][1]["index"], serde_json::json!(2));

    // CLI text mode positive check on clean manifest.
    let clean_sums = tmp.path().join("CLEAN_SUMS.txt");
    write_file(
        &clean_sums,
        format!("{ok_sha} *PRIVATE_SERIAL_BLOB_42.mdt\n").as_bytes(),
    );
    let out_m_ok = frico_bin()
        .args(["--format", "text", "firmware", "verify-manifest", "--dir"])
        .arg(&secret_dir)
        .arg("--checksums")
        .arg(&clean_sums)
        .output()
        .expect("run cli verify-manifest ok text");
    assert_eq!(out_m_ok.status.code(), Some(0));
    let m_ok_stdout = String::from_utf8_lossy(&out_m_ok.stdout);
    let m_ok_stderr = String::from_utf8_lossy(&out_m_ok.stderr);
    assert!(m_ok_stdout.contains("VERIFIED"));
    assert_no_leak("cli manifest ok stdout", &m_ok_stdout);
    assert_no_leak("cli manifest ok stderr", &m_ok_stderr);

    // CLI error exit code 2 without leaking paths.
    let out_err = frico_bin()
        .args(["--format", "json", "firmware", "verify"])
        .arg(secret_dir.join("SECRET_MISSING_NAME_33.bin"))
        .args(["--sha256", &ok_sha])
        .output()
        .expect("run cli verify missing");
    assert_eq!(out_err.status.code(), Some(2));
    assert_no_leak("cli err stdout", &String::from_utf8_lossy(&out_err.stdout));
    assert_no_leak("cli err stderr", &String::from_utf8_lossy(&out_err.stderr));
}
