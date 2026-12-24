// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Offline byte-integrity verification for owner-supplied firmware artifacts
//! strictly against independent owner-supplied SHA-256 reference digests.
//!
//! This module is strictly read-only and confined to explicit roots. It does
//! not download, extract, modify, mount, parse, or cryptographically verify
//! signatures on firmware artifacts, and it never emits raw paths, filenames,
//! or file contents in reports or errors.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use clap::Args;
use serde::Serialize;

use crate::common::{self, FricoError, TextRender};

/// Maximum accepted byte size for an ordinary GNU `SHA256SUMS` manifest (4 MiB).
pub const MAX_CHECKSUMS_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum accepted line count in a GNU `SHA256SUMS` manifest.
pub const MAX_CHECKSUMS_LINES: usize = 10_000;

const SCOPE_SINGLE_FILE: &str = "single_file_reference_sha256";
const SCOPE_MANIFEST_LISTED_ONLY: &str = "listed_manifest_entries_only";

/// Arguments for `frico-rs firmware verify <FILE> --sha256 <HEX>`.
#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    /// Path to a local regular firmware artifact file to hash read-only.
    pub file: PathBuf,
    /// Independent owner-supplied 64-character hexadecimal SHA-256 reference digest.
    #[arg(long)]
    pub sha256: String,
}

/// Arguments for `frico-rs firmware verify-manifest --dir <DIR> --checksums <FILE>`.
#[derive(Debug, Clone, Args)]
pub struct VerifyManifestArgs {
    /// Explicit root directory containing the artifacts referenced by `--checksums`.
    #[arg(long)]
    pub dir: PathBuf,
    /// Path to an ordinary GNU `SHA256SUMS` file listing expected SHA-256 digests.
    #[arg(long)]
    pub checksums: PathBuf,
}

/// Byte-integrity verification report for a single artifact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub verified: bool,
    pub scope: &'static str,
    pub signature_verified: bool,
    pub checked_bytes: u64,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

impl TextRender for VerifyReport {
    fn render_text(&self) -> String {
        let status = if self.verified {
            "VERIFIED"
        } else {
            "MISMATCH"
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "firmware verify: {status} (bytes={}, scope={}, signature_verified={})",
            self.checked_bytes, self.scope, self.signature_verified
        );
        let _ = writeln!(out, "  expected_sha256: {}", self.expected_sha256);
        let _ = write!(out, "  actual_sha256  : {}", self.actual_sha256);
        out
    }

    fn exit_code(&self) -> u8 {
        if self.verified { 0 } else { 2 }
    }
}

/// Classification of a per-entry verification failure in a checksum manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryIssueKind {
    DigestMismatch,
    EmptyArtifact,
    UnsafeOrMissing,
    ReadError,
}

impl EntryIssueKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DigestMismatch => "digest_mismatch",
            Self::EmptyArtifact => "empty_artifact",
            Self::UnsafeOrMissing => "unsafe_or_missing",
            Self::ReadError => "read_error",
        }
    }
}

/// Privacy-safe record of a failed manifest entry identified solely by line and index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestEntryIssue {
    /// 1-based line number in the checksum manifest.
    pub line: usize,
    /// 0-based entry index in the checksum manifest.
    pub index: usize,
    pub kind: EntryIssueKind,
    pub error_code: &'static str,
}

/// Byte-integrity verification report for an ordinary GNU `SHA256SUMS` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestReport {
    pub verified: bool,
    pub scope: &'static str,
    pub listed_files_only: bool,
    pub unlisted_files_checked: bool,
    pub signature_verified: bool,
    pub listed_entries: usize,
    pub text_mode_entries: usize,
    pub binary_mode_entries: usize,
    pub matched_entries: usize,
    pub mismatched_entries: usize,
    pub empty_entries: usize,
    pub unreadable_or_unsafe_entries: usize,
    pub checked_bytes: u64,
    pub issues: Vec<ManifestEntryIssue>,
}

impl TextRender for ManifestReport {
    fn render_text(&self) -> String {
        let status = if self.verified { "VERIFIED" } else { "FAILED" };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "firmware verify-manifest: {status} (matched={}/{}, checked_bytes={})",
            self.matched_entries, self.listed_entries, self.checked_bytes
        );
        let _ = writeln!(
            out,
            "  scope: {} (listed_files_only={}, unlisted_files_checked={}, signature_verified={})",
            self.scope,
            self.listed_files_only,
            self.unlisted_files_checked,
            self.signature_verified
        );
        let _ = write!(
            out,
            "  counts: text_mode={}, binary_mode={}, mismatched={}, empty={}, unreadable_or_unsafe={}",
            self.text_mode_entries,
            self.binary_mode_entries,
            self.mismatched_entries,
            self.empty_entries,
            self.unreadable_or_unsafe_entries
        );
        for issue in &self.issues {
            let _ = write!(
                out,
                "\n  issue: line={} index={} kind={} code={}",
                issue.line,
                issue.index,
                issue.kind.as_str(),
                issue.error_code
            );
        }
        out
    }

    fn exit_code(&self) -> u8 {
        if self.verified { 0 } else { 2 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksumMarker {
    Text,
    Binary,
}

#[derive(Debug)]
struct ChecksumEntry {
    line: usize,
    index: usize,
    marker: ChecksumMarker,
    expected_bytes: [u8; 32],
    canonical_relpath: String,
}

/// Verify a single regular artifact file against an independent owner-supplied SHA-256 hex digest.
pub fn verify(args: &VerifyArgs) -> Result<VerifyReport, FricoError> {
    let (expected_bytes, expected_sha256) =
        parse_sha256_hex(&args.sha256, "firmware_invalid_sha256")?;
    let (file_fd, _) = open_standalone_regular_ro(&args.file, "firmware_invalid_file_path")?;
    let digest = common::hash_open_regular_fd(file_fd.as_fd(), None)?;
    if digest.bytes == 0 {
        return Err(FricoError::new(
            "firmware_empty_artifact",
            "artifact file is empty (0 bytes)",
        ));
    }
    let (actual_bytes, actual_sha256) =
        parse_sha256_hex(&digest.sha256, "firmware_invalid_computed_sha256")?;
    let matched = digests_equal(&expected_bytes, &actual_bytes);

    Ok(VerifyReport {
        verified: matched,
        scope: SCOPE_SINGLE_FILE,
        signature_verified: false,
        checked_bytes: digest.bytes,
        expected_sha256,
        actual_sha256,
    })
}

/// Verify all artifacts listed in an ordinary GNU `SHA256SUMS` manifest under an explicit root dir.
///
/// Manifest structure, size/line bounds, path confinement, and duplicate canonical
/// entries are validated strictly before opening any listed artifact. Unlisted files
/// in `--dir` are intentionally ignored (`listed_files_only = true`).
pub fn verify_manifest(args: &VerifyManifestArgs) -> Result<ManifestReport, FricoError> {
    validate_explicit_dir_path(&args.dir, "firmware_invalid_dir_path")?;
    let root_fd = common::open_confined_dir(&args.dir)?;

    let (manifest_fd, _) =
        open_standalone_regular_ro(&args.checksums, "firmware_invalid_checksums_path")?;
    let manifest_limit = MAX_CHECKSUMS_BYTES.min(common::MAX_MANIFEST_BYTES);
    let raw_manifest = common::read_bounded_bytes(
        manifest_fd.as_fd(),
        manifest_limit,
        "firmware_manifest_too_large",
    )?;
    let entries = parse_gnu_sha256sums(&raw_manifest)?;

    let mut text_mode_entries = 0usize;
    let mut binary_mode_entries = 0usize;
    let mut matched_entries = 0usize;
    let mut mismatched_entries = 0usize;
    let mut empty_entries = 0usize;
    let mut unreadable_or_unsafe_entries = 0usize;
    let mut checked_bytes = 0u64;
    let mut issues = Vec::new();

    for entry in &entries {
        match entry.marker {
            ChecksumMarker::Text => text_mode_entries += 1,
            ChecksumMarker::Binary => binary_mode_entries += 1,
        }

        let (file_fd, _) = match common::open_confined_regular_ro(
            root_fd.as_fd(),
            &entry.canonical_relpath,
            false,
            false,
        ) {
            Ok(opened) => opened,
            Err(err) => {
                unreadable_or_unsafe_entries += 1;
                issues.push(ManifestEntryIssue {
                    line: entry.line,
                    index: entry.index,
                    kind: EntryIssueKind::UnsafeOrMissing,
                    error_code: err.code(),
                });
                continue;
            }
        };

        let digest = match common::hash_open_regular_fd(file_fd.as_fd(), None) {
            Ok(d) => d,
            Err(err) => {
                unreadable_or_unsafe_entries += 1;
                issues.push(ManifestEntryIssue {
                    line: entry.line,
                    index: entry.index,
                    kind: EntryIssueKind::ReadError,
                    error_code: err.code(),
                });
                continue;
            }
        };

        if digest.bytes == 0 {
            empty_entries += 1;
            issues.push(ManifestEntryIssue {
                line: entry.line,
                index: entry.index,
                kind: EntryIssueKind::EmptyArtifact,
                error_code: "firmware_empty_artifact",
            });
            continue;
        }

        checked_bytes = checked_bytes.saturating_add(digest.bytes);
        let (actual_bytes, _) =
            parse_sha256_hex(&digest.sha256, "firmware_invalid_computed_sha256")?;
        if digests_equal(&entry.expected_bytes, &actual_bytes) {
            matched_entries += 1;
        } else {
            mismatched_entries += 1;
            issues.push(ManifestEntryIssue {
                line: entry.line,
                index: entry.index,
                kind: EntryIssueKind::DigestMismatch,
                error_code: "firmware_digest_mismatch",
            });
        }
    }

    let listed_entries = entries.len();
    let verified = listed_entries > 0 && matched_entries == listed_entries && issues.is_empty();

    Ok(ManifestReport {
        verified,
        scope: SCOPE_MANIFEST_LISTED_ONLY,
        listed_files_only: true,
        unlisted_files_checked: false,
        signature_verified: false,
        listed_entries,
        text_mode_entries,
        binary_mode_entries,
        matched_entries,
        mismatched_entries,
        empty_entries,
        unreadable_or_unsafe_entries,
        checked_bytes,
        issues,
    })
}

fn parse_sha256_hex(input: &str, code: &'static str) -> Result<([u8; 32], String), FricoError> {
    if input.len() != 64 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(FricoError::new(
            code,
            "expected exactly 64 ASCII hexadecimal characters for SHA-256",
        ));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(input, &mut bytes)
        .map_err(|_| FricoError::new(code, "invalid hexadecimal SHA-256 digest"))?;
    Ok((bytes, hex::encode(bytes)))
}

fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

fn validate_explicit_dir_path(path: &Path, code: &'static str) -> Result<(), FricoError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) || raw.starts_with(b"//") {
        return Err(FricoError::new(
            code,
            "directory path is empty, contains NUL, or uses alternate leading '//'",
        ));
    }
    if path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(FricoError::new(
            code,
            "directory path must not contain '..' traversal segments",
        ));
    }
    Ok(())
}

fn open_standalone_regular_ro(
    path: &Path,
    code: &'static str,
) -> Result<(OwnedFd, u64), FricoError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty()
        || raw.contains(&0)
        || raw.starts_with(b"//")
        || raw.ends_with(b"/")
        || raw == b"."
        || raw == b".."
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/..")
    {
        return Err(FricoError::new(
            code,
            "file path is empty, invalid, or refers to a directory",
        ));
    }
    if path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(FricoError::new(
            code,
            "file path must not contain '..' traversal segments",
        ));
    }
    let leaf = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| FricoError::new(code, "file path must end in a valid UTF-8 filename"))?;
    let leaf_parts = common::validate_posix_relpath(leaf, 1, code)?;
    if leaf_parts.len() != 1 {
        return Err(FricoError::new(code, "invalid single filename component"));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_fd = common::open_confined_dir(parent)?;
    common::open_confined_regular_ro(parent_fd.as_fd(), &leaf_parts[0], false, false)
}

fn parse_gnu_sha256sums(raw: &[u8]) -> Result<Vec<ChecksumEntry>, FricoError> {
    if raw.is_empty() {
        return Err(FricoError::new(
            "firmware_empty_manifest",
            "checksum manifest is empty",
        ));
    }
    if raw.contains(&0) {
        return Err(FricoError::new(
            "firmware_malformed_manifest",
            "checksum manifest contains NUL byte",
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        FricoError::new(
            "firmware_invalid_utf8",
            "checksum manifest is not valid UTF-8",
        )
    })?;

    let mut entries = Vec::new();
    let mut seen_canonical = HashSet::new();

    for (index, raw_line) in text.lines().enumerate() {
        if index >= MAX_CHECKSUMS_LINES {
            return Err(FricoError::new(
                "firmware_manifest_too_many_lines",
                "checksum manifest exceeds maximum line limit",
            ));
        }
        let line_no = index + 1;
        let entry = parse_gnu_sha256_line(raw_line, line_no, index)?;
        if !seen_canonical.insert(entry.canonical_relpath.clone()) {
            return Err(FricoError::new(
                "firmware_duplicate_entry",
                "checksum manifest contains duplicate canonical relative path",
            ));
        }
        entries.push(entry);
    }

    if entries.is_empty() {
        return Err(FricoError::new(
            "firmware_empty_manifest",
            "checksum manifest contains no entries",
        ));
    }
    Ok(entries)
}

fn parse_gnu_sha256_line(
    line: &str,
    line_no: usize,
    index: usize,
) -> Result<ChecksumEntry, FricoError> {
    if line.starts_with('\\') {
        return Err(FricoError::new(
            "firmware_unsupported_escaped_entry",
            "escaped GNU checksum lines are not supported",
        ));
    }
    let bytes = line.as_bytes();
    if bytes.len() < 67 {
        return Err(FricoError::new(
            "firmware_malformed_manifest",
            "checksum line does not match ordinary GNU SHA256SUMS format",
        ));
    }
    let hex_part = std::str::from_utf8(&bytes[..64]).map_err(|_| {
        FricoError::new(
            "firmware_malformed_manifest",
            "checksum digest prefix is not ASCII hexadecimal",
        )
    })?;
    let (expected_bytes, _) = parse_sha256_hex(hex_part, "firmware_malformed_manifest")?;

    if bytes[64] != b' ' {
        return Err(FricoError::new(
            "firmware_malformed_manifest",
            "expected GNU SHA256SUMS space separator after digest",
        ));
    }
    let marker = match bytes[65] {
        b' ' => ChecksumMarker::Text,
        b'*' => ChecksumMarker::Binary,
        _ => {
            return Err(FricoError::new(
                "firmware_malformed_manifest",
                "expected GNU SHA256SUMS text (' ') or binary ('*') mode marker",
            ));
        }
    };

    let raw_rel = &line[66..];
    if raw_rel.is_empty()
        || raw_rel.contains('\\')
        || raw_rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(FricoError::new(
            "firmware_malformed_manifest",
            "checksum entry path is empty, contains backslash, or contains control characters",
        ));
    }

    // Ordinary `find . -exec sha256sum` output prefixes `./`; strip leading `./`
    // before canonical relative-path validation so `a` and `./a` collide cleanly.
    let mut normalized = raw_rel;
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }

    let segments = common::validate_posix_relpath(normalized, 1, "firmware_invalid_relpath")?;
    let canonical_relpath = segments.join("/");

    Ok(ChecksumEntry {
        line: line_no,
        index,
        marker,
        expected_bytes,
        canonical_relpath,
    })
}
