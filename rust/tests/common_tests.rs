// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline synthetic-fixture tests for `device_tools::common`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tempfile::TempDir;

use device_tools::common::{
    FileDigest, FricoError, MAX_BACKUP_FILES, MAX_JSON_BYTES, MAX_MANIFEST_BYTES, MAX_PATH_DEPTH,
    TextRender, hash_open_regular_fd, open_confined_dir, open_confined_regular_ro,
    parse_bounded_json, parse_bounded_json_fd, read_bounded_bytes, validate_posix_relpath,
};

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct SampleDoc {
    name: String,
    count: u64,
    nested: BTreeMap<String, u64>,
}

struct DummyReport(u8);

impl TextRender for DummyReport {
    fn render_text(&self) -> String {
        String::from("ok")
    }

    fn exit_code(&self) -> u8 {
        self.0
    }
}

struct DefaultExitReport;

impl TextRender for DefaultExitReport {
    fn render_text(&self) -> String {
        String::from("default")
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set permissions");
}

fn canonical_tempdir() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path().canonicalize().expect("canonicalize tempdir");
    (tmp, root)
}

#[test]
fn constants_error_and_text_render_contract() {
    assert_eq!(MAX_JSON_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_MANIFEST_BYTES, 32 * 1024 * 1024);
    assert_eq!(MAX_BACKUP_FILES, 50_000);
    assert_eq!(MAX_PATH_DEPTH, 32);

    let err = FricoError::new("TEST_STOP", "Static sanitized reason.");
    assert_eq!(err.code(), "TEST_STOP");
    assert_eq!(
        err.to_string(),
        "SAFETY STOP [TEST_STOP]: Static sanitized reason."
    );
    let _: &dyn std::error::Error = &err;

    assert_eq!(DefaultExitReport.exit_code(), 0);
    assert_eq!(DummyReport(2).exit_code(), 2);
}

#[test]
fn validate_posix_relpath_accepts_clean_and_rejects_unsafe() {
    assert_eq!(
        validate_posix_relpath("DCIM/Camera/shot.jpg", 2, "BAD_PATH").expect("valid path"),
        vec!["DCIM", "Camera", "shot.jpg"]
    );
    assert_eq!(
        validate_posix_relpath("manifest.json", 1, "BAD_PATH").expect("depth 1 valid"),
        vec!["manifest.json"]
    );

    let too_long_seg = "a".repeat(256);
    let too_deep = (0..=MAX_PATH_DEPTH)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let too_long_total = (0..10)
        .map(|_| "a".repeat(110))
        .collect::<Vec<_>>()
        .join("/");

    for bad in [
        "",
        "/abs/file.txt",
        "dir/trailing/",
        "dir\\file.txt",
        "dir/sub//file.txt",
        "dir/./file.txt",
        "dir/../escape.txt",
        "..",
        ".",
        "dir/bad\0name.txt",
        "dir/bad\nname.txt",
        "dir/bad\x7fname.txt",
        "dir/bidi\u{202E}txt",
        &too_long_seg,
        &too_deep,
        &too_long_total,
    ] {
        let err = validate_posix_relpath(bad, 1, "BAD_PATH").expect_err("must reject unsafe path");
        assert_eq!(err.code(), "BAD_PATH");
    }

    let err =
        validate_posix_relpath("single.txt", 2, "MIN_DEPTH").expect_err("must enforce min_depth");
    assert_eq!(err.code(), "MIN_DEPTH");
}

#[test]
fn open_confined_dir_rejects_symlinks_traversal_non_dir_and_root() {
    let (_tmp, tmp_root) = canonical_tempdir();
    let real_dir = tmp_root.join("real");
    let nested = real_dir.join("child");
    fs::create_dir_all(&nested).expect("create dirs");
    let regular = real_dir.join("file.txt");
    fs::write(&regular, b"hello").expect("write file");

    let link_dir = tmp_root.join("link_dir");
    symlink(&real_dir, &link_dir).expect("symlink dir");

    assert!(open_confined_dir(&nested).is_ok());

    let sym_leaf_err = open_confined_dir(&link_dir).expect_err("symlink leaf refused");
    assert_eq!(sym_leaf_err.code(), "SYMLINK_PATH_REFUSED");

    let sym_parent_err =
        open_confined_dir(&link_dir.join("child")).expect_err("symlink ancestor refused");
    assert_eq!(sym_parent_err.code(), "SYMLINK_PATH_REFUSED");

    let trav_err = open_confined_dir(&nested.join("..")).expect_err("traversal refused");
    assert_eq!(trav_err.code(), "UNSAFE_PATH");

    let file_err = open_confined_dir(&regular).expect_err("regular file refused as dir");
    assert_eq!(file_err.code(), "UNSAFE_PATH");

    let missing_err =
        open_confined_dir(&tmp_root.join("does-not-exist")).expect_err("missing dir refused");
    assert_eq!(missing_err.code(), "PATH_NOT_FOUND");

    let root_err = open_confined_dir(Path::new("/")).expect_err("bare root refused");
    assert_eq!(root_err.code(), "UNSAFE_PATH");
}

#[test]
fn open_confined_regular_ro_enforces_symlinks_special_files_hardlinks_and_privacy() {
    let (_tmp, tmp_root) = canonical_tempdir();
    let root = tmp_root.join("private-root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).expect("create private tree");
    let target = sub.join("data.bin");
    fs::write(&target, b"0123456789").expect("write regular file");

    set_mode(&root, 0o700);
    set_mode(&sub, 0o700);
    set_mode(&target, 0o600);

    let dir_fd = open_confined_dir(&root).expect("open root");
    let (_fd, size) = open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, true)
        .expect("private single-link file succeeds");
    assert_eq!(size, 10);

    // Symlink leaf refused.
    let link_file = sub.join("link.bin");
    symlink(&target, &link_file).expect("symlink leaf");
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/link.bin", false, false)
        .expect_err("symlink leaf refused");
    assert_eq!(err.code(), "SYMLINK_PATH_REFUSED");

    // Symlink intermediate directory refused.
    let link_sub = root.join("link_sub");
    symlink(&sub, &link_sub).expect("symlink sub");
    let err = open_confined_regular_ro(dir_fd.as_fd(), "link_sub/data.bin", false, false)
        .expect_err("symlink intermediate refused");
    assert_eq!(err.code(), "SYMLINK_PATH_REFUSED");

    // Directory refused as regular file.
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub", false, false)
        .expect_err("directory refused as regular file");
    assert_eq!(err.code(), "UNSAFE_FILE_TYPE");

    // Special Unix domain socket refused.
    let sock_path = sub.join("sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/sock", false, false)
        .expect_err("socket refused");
    assert!(matches!(err.code(), "UNSAFE_FILE_TYPE" | "UNSAFE_PATH"));

    // Hardlink refused when require_single_link=true, allowed when false.
    let hard = sub.join("hard.bin");
    fs::hard_link(&target, &hard).expect("hardlink");
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, true)
        .expect_err("hardlink refused");
    assert_eq!(err.code(), "UNSAFE_HARDLINK");
    assert!(open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, false).is_ok());
    fs::remove_file(&hard).expect("remove hardlink");

    // Private permission checks on file, intermediate dir, and root dir.
    set_mode(&target, 0o644);
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, true)
        .expect_err("world-readable file refused");
    assert_eq!(err.code(), "PERMISSIONS_NOT_PRIVATE");
    set_mode(&target, 0o600);

    set_mode(&sub, 0o750);
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, true)
        .expect_err("group-readable intermediate dir refused");
    assert_eq!(err.code(), "PERMISSIONS_NOT_PRIVATE");
    set_mode(&sub, 0o700);

    set_mode(&root, 0o755);
    let err = open_confined_regular_ro(dir_fd.as_fd(), "sub/data.bin", true, true)
        .expect_err("world-readable root dir refused");
    assert_eq!(err.code(), "PERMISSIONS_NOT_PRIVATE");
    set_mode(&root, 0o700);
}

#[test]
fn streaming_sha256_and_bounded_reads_enforce_limits_and_vectors() {
    let (_tmp, tmp_root) = canonical_tempdir();
    let root = tmp_root.join("hash-root");
    fs::create_dir(&root).expect("create root");
    fs::write(root.join("empty.bin"), b"").expect("write empty");
    fs::write(root.join("hello.txt"), b"hello world\n").expect("write hello");

    // Multi-chunk (> 2 x 64 KiB) deterministic buffer to exercise streaming reads.
    let multi_chunk = vec![0xA5u8; 150_000];
    fs::write(root.join("multi.bin"), &multi_chunk).expect("write multi");

    let dir_fd = open_confined_dir(&root).expect("open root");

    let (empty_fd, _) =
        open_confined_regular_ro(dir_fd.as_fd(), "empty.bin", false, false).expect("open empty");
    assert_eq!(
        hash_open_regular_fd(empty_fd.as_fd(), Some(0)).expect("hash empty"),
        FileDigest {
            bytes: 0,
            sha256: String::from(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ),
        }
    );

    let (hello_fd, _) =
        open_confined_regular_ro(dir_fd.as_fd(), "hello.txt", false, false).expect("open hello");
    let expected_hello = FileDigest {
        bytes: 12,
        sha256: String::from("a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"),
    };
    // Calling twice verifies pread starts from offset 0 without mutating fd position.
    assert_eq!(
        hash_open_regular_fd(hello_fd.as_fd(), Some(12)).expect("hash hello exact"),
        expected_hello
    );
    assert_eq!(
        hash_open_regular_fd(hello_fd.as_fd(), None).expect("hash hello again"),
        expected_hello
    );
    let over_err =
        hash_open_regular_fd(hello_fd.as_fd(), Some(11)).expect_err("hash over limit must fail");
    assert_eq!(over_err.code(), "FILE_SIZE_LIMIT_EXCEEDED");

    // Streaming multi-chunk hash and bounded read checks.
    let (multi_fd, _) =
        open_confined_regular_ro(dir_fd.as_fd(), "multi.bin", false, false).expect("open multi");
    let multi_digest = hash_open_regular_fd(multi_fd.as_fd(), Some(150_000)).expect("hash multi");
    assert_eq!(multi_digest.bytes, 150_000);
    assert_eq!(multi_digest.sha256.len(), 64);
    assert!(
        multi_digest
            .sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    let bytes = read_bounded_bytes(hello_fd.as_fd(), 12, "READ_CAP").expect("bounded read");
    assert_eq!(bytes, b"hello world\n");
    let err = read_bounded_bytes(hello_fd.as_fd(), 11, "READ_CAP").expect_err("over cap fails");
    assert_eq!(err.code(), "READ_CAP");

    // Directory descriptor refused by both hash and bounded read.
    assert_eq!(
        hash_open_regular_fd(dir_fd.as_fd(), None)
            .expect_err("dir fd hash refused")
            .code(),
        "UNSAFE_FILE_TYPE"
    );
    assert_eq!(
        read_bounded_bytes(dir_fd.as_fd(), 1024, "READ_DIR")
            .expect_err("dir fd read refused")
            .code(),
        "READ_DIR"
    );
}

#[test]
fn parse_bounded_json_rejects_dup_keys_malformed_oversize_and_leaks_nothing() {
    let (_tmp, tmp_root) = canonical_tempdir();
    let root = tmp_root.join("secret-owner-path-xyz");
    fs::create_dir(&root).expect("create root");

    let valid_path = root.join("valid.json");
    fs::write(
        &valid_path,
        br#"{"name":"pico4","count":3,"nested":{"a":1,"b":2}}"#,
    )
    .expect("write valid json");
    let parsed: SampleDoc = parse_bounded_json(&valid_path, 4096, "JSON_BAD").expect("valid parse");
    assert_eq!(parsed.name, "pico4");
    assert_eq!(parsed.count, 3);
    assert_eq!(parsed.nested.get("b"), Some(&2));

    // Reject trailing '/', '/.', and alternate leading '//' before normalization.
    let valid_str = valid_path.to_str().expect("utf8 path");
    for bad_path in [
        format!("{valid_str}/"),
        format!("{valid_str}/."),
        format!("/{valid_str}"),
    ] {
        let err = parse_bounded_json::<SampleDoc>(Path::new(&bad_path), 4096, "JSON_BAD")
            .expect_err("non-canonical standalone JSON path must fail");
        assert_eq!(err.code(), "JSON_BAD");
    }

    let dir_fd = open_confined_dir(&root).expect("open root");
    let (valid_fd, _) =
        open_confined_regular_ro(dir_fd.as_fd(), "valid.json", false, false).expect("open valid");
    let parsed_fd: SampleDoc =
        parse_bounded_json_fd(valid_fd.as_fd(), 4096, "JSON_BAD").expect("valid fd parse");
    assert_eq!(parsed_fd, parsed);

    // Oversize rejected.
    let err = parse_bounded_json::<SampleDoc>(&valid_path, 10, "JSON_BIG")
        .expect_err("oversize json rejected");
    assert_eq!(err.code(), "JSON_BIG");
    assert!(!err.to_string().contains("secret-owner-path-xyz"));

    // Symlink JSON rejected.
    let sym_json = root.join("sym.json");
    symlink(&valid_path, &sym_json).expect("symlink json");
    let err = parse_bounded_json::<SampleDoc>(&sym_json, 4096, "JSON_BAD")
        .expect_err("symlink json rejected");
    assert_eq!(err.code(), "SYMLINK_PATH_REFUSED");

    // Duplicate keys at top-level, nested, array-element, and Unicode-escaped levels + malformed.
    let bad_payloads: &[(&str, &[u8])] = &[
        (
            "dup_top.json",
            br#"{"name":"a","name":"b","count":1,"nested":{}}"#,
        ),
        (
            "dup_nested.json",
            br#"{"name":"a","count":1,"nested":{"k":1,"k":2}}"#,
        ),
        (
            "dup_escape.json",
            br#"{"name":"a","count":1,"nested":{"a":1,"\u0061":2}}"#,
        ),
        ("dup_in_array.json", br#"[{"x":1,"x":2}]"#),
        (
            "trailing.json",
            br#"{"name":"a","count":1,"nested":{}}{"extra":true}"#,
        ),
        ("nan.json", br#"{"name":"a","count":NaN,"nested":{}}"#),
        ("bad_utf8.json", b"\xff\xfe{\"name\":\"secret_token_999\"}"),
        (
            "wrong_schema.json",
            br#"{"name":"SECRET_VALUE_999","count":"not_a_number","nested":{}}"#,
        ),
    ];

    for (fname, payload) in bad_payloads {
        let p = root.join(fname);
        fs::write(&p, payload).expect("write bad json");
        let err = parse_bounded_json::<serde_json::Value>(&p, 4096, "JSON_BAD")
            .and_then(|_| parse_bounded_json::<SampleDoc>(&p, 4096, "JSON_BAD"))
            .expect_err("malformed or duplicate-key JSON must fail");
        assert_eq!(err.code(), "JSON_BAD");
        let rendered = err.to_string();
        assert!(!rendered.contains("secret-owner-path-xyz"));
        assert!(!rendered.contains("SECRET_VALUE_999"));
        assert!(!rendered.contains("secret_token_999"));
    }

    // Excessive nesting (>128) rejected cleanly.
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let deep_path = root.join("deep.json");
    fs::write(&deep_path, deep.as_bytes()).expect("write deep json");
    let err = parse_bounded_json::<serde_json::Value>(&deep_path, 4096, "JSON_DEEP")
        .expect_err("deep nesting rejected");
    assert_eq!(err.code(), "JSON_DEEP");
}
