// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;

use artifact_integrity::confined::{BoundedReadError, open_dir_path};
use artifact_integrity::digest::Sha256Digest;
use artifact_integrity::staged_tree::{
    ExpectedEntry, ExpectedNode, MAX_NATIVE_FILES, TreeError, TreePolicy, verify_staged_tree,
};
use tempfile::tempdir;

fn perms(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn file<'a>(path: &'a str, contents: &[u8], mode: Option<u16>) -> ExpectedEntry<'a> {
    ExpectedEntry {
        path,
        node: ExpectedNode::File {
            mode,
            sha256: Sha256Digest::of(contents),
            size: contents.len() as u64,
        },
    }
}

#[test]
fn native_requires_exact_regular_shape_before_hashing() {
    let dir = tempdir().unwrap();
    perms(dir.path(), 0o700);
    fs::write(dir.path().join("a"), b"short").unwrap();
    fs::write(dir.path().join("b"), b"other").unwrap();
    let root = open_dir_path(dir.path()).unwrap();
    let expected = [
        file("b", b"not its contents", None),
        file("a", b"short", None),
    ];
    let report =
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1024).unwrap();
    assert_eq!(report.checked_files, 2);
    assert_eq!(report.mismatched_files, [0]);
    assert!(!report.matches());
    assert_eq!(report.canonical_tree_sha256, None);
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1),
        Err(TreeError::ReadFile {
            index: 0,
            error: BoundedReadError::TooLarge { size: 5 },
        }),
    );
    fs::remove_file(dir.path().join("b")).unwrap();
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1024),
        Err(TreeError::MissingEntry { index: 0 }),
    );
    symlink("a", dir.path().join("b")).unwrap();
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1024),
        Err(TreeError::EntryKind),
    );
    fs::remove_file(dir.path().join("b")).unwrap();
    let _socket = UnixListener::bind(dir.path().join("b")).unwrap();
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1024),
        Err(TreeError::EntryKind),
    );
    perms(dir.path(), 0o750);
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &expected, 1024),
        Err(TreeError::RootMode),
    );
}

#[test]
fn target_keeps_virtual_symlinks_directory_rules_and_exact_digest_encoding() {
    let dir = tempdir().unwrap();
    perms(dir.path(), 0o755);
    for subdir in ["usr", "usr/bin", "empty"] {
        let path = dir.path().join(subdir);
        fs::create_dir(&path).unwrap();
        perms(&path, 0o755);
    }
    let payload = dir.path().join("usr/bin/café");
    fs::write(&payload, b"data").unwrap();
    perms(&payload, 0o755);
    symlink("/usr/bin/café", dir.path().join("link")).unwrap();
    let expected = [
        file("usr/bin/café", b"data", Some(0o755)),
        ExpectedEntry {
            path: "link",
            node: ExpectedNode::Symlink {
                target: "/usr/bin/café",
            },
        },
    ];
    let root = open_dir_path(dir.path()).unwrap();
    let report =
        verify_staged_tree(root.as_fd(), TreePolicy::TargetOverlay, &expected, 1024).unwrap();
    assert!(report.matches());
    assert_eq!(
        (
            report.checked_files,
            report.checked_symlinks,
            report.checked_dirs
        ),
        (1, 1, 4)
    );
    let expected = format!(
        "link\tsymlink\t0777\t/usr/bin/café\nusr/bin/café\tfile\t0755\t{}\n",
        Sha256Digest::of(b"data")
    );
    assert_eq!(
        report.canonical_tree_sha256,
        Some(Sha256Digest::of(expected.as_bytes()))
    );

    let expected = [
        file("usr/bin/café", b"data", Some(0o755)),
        ExpectedEntry {
            path: "link",
            node: ExpectedNode::Symlink {
                target: "../outside",
            },
        },
    ];
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::TargetOverlay, &expected, 1024),
        Err(TreeError::InvalidEntry { index: 1 }),
    );
    let expected = [
        file("usr/bin/café", b"data", Some(0o755)),
        ExpectedEntry {
            path: "link",
            node: ExpectedNode::Symlink {
                target: "usr/bin/café",
            },
        },
    ];
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::TargetOverlay, &expected, 1024),
        Err(TreeError::LinkTarget { index: 1 }),
    );
}

#[test]
fn excess_entries_and_unlisted_names_are_refused_without_emitting_names() {
    let dir = tempdir().unwrap();
    perms(dir.path(), 0o700);
    let root = open_dir_path(dir.path()).unwrap();
    fs::write(dir.path().join("unlisted"), b"data").unwrap();
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &[], 1024),
        Err(TreeError::UnexpectedEntry),
    );
    for i in 0..MAX_NATIVE_FILES {
        fs::write(dir.path().join(i.to_string()), b"x").unwrap();
    }
    assert_eq!(
        verify_staged_tree(root.as_fd(), TreePolicy::NativeReports, &[], 1024),
        Err(TreeError::EntryLimit),
    );
}
