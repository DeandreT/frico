// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! `frico.artifact.bridge.v1`: the JSON protocol behind `frico-rs artifact python-v1`.
//!
//! One request object on stdin, one response object on stdout, nothing on stderr.
//! Exit 0 with `{"protocol", "result"}` on success; exit 2 with `{"protocol", "error"}` where
//! `error.code` is a stable code and the remaining fields are typed details for the caller's own
//! message templates. Paths cross the boundary as hex of their raw bytes.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::digest::Sha256Digest;
use crate::file_bridge::{self, FileError, FileRequest};
use crate::overlay::{OverlayError, verify_overlay_manifest};
use crate::staged_tree_bridge::{self, ReportRequest};

pub const PROTOCOL: &str = "frico.artifact.bridge.v1";
/// Requests carry a path and a pin; anything larger is not a valid request.
pub const REQUEST_LIMIT: usize = 64 * 1024;

pub const EXIT_OK: u8 = 0;
pub const EXIT_REFUSED: u8 = 2;

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    VerifyOverlayManifest {
        overlay_dir_hex: String,
        expected_manifest_sha256: Option<String>,
    },
    NormalizePins {
        pins: Vec<String>,
    },
    HashFiles {
        files: Vec<FileRequest>,
    },
    ReadPinnedLockfile {
        path_hex: String,
        expected_sha256: String,
        max_bytes: u64,
    },
    VerifyStagedTree {
        root_hex: String,
        policy: staged_tree_bridge::Policy,
        files: Vec<ReportRequest>,
        max_file_bytes: u64,
    },
}

#[derive(Serialize)]
struct Success<T> {
    protocol: &'static str,
    result: T,
}

#[derive(Serialize)]
#[serde(untagged)]
enum FailureBody<'a> {
    Request { code: &'static str },
    Overlay(&'a OverlayError),
    File(&'a FileError),
    StagedTree(&'a staged_tree_bridge::Refusal),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Item<T> {
    Success { result: T },
    Failure { error: FileError },
}

#[derive(Serialize)]
struct Failure<'a> {
    protocol: &'static str,
    error: FailureBody<'a>,
}

/// A complete bridge response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeOutput {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
}

fn encode<T: Serialize>(exit_code: u8, body: &T) -> BridgeOutput {
    match serde_json::to_vec(body) {
        Ok(stdout) => BridgeOutput { exit_code, stdout },
        // Serializing these plain data types cannot fail; an empty reply fails closed in Python.
        Err(_) => BridgeOutput {
            exit_code: 70,
            stdout: Vec::new(),
        },
    }
}

fn invalid_request() -> BridgeOutput {
    encode(
        EXIT_REFUSED,
        &Failure {
            protocol: PROTOCOL,
            error: FailureBody::Request {
                code: "INVALID_REQUEST",
            },
        },
    )
}

fn success<T: Serialize>(result: T) -> BridgeOutput {
    encode(
        EXIT_OK,
        &Success {
            protocol: PROTOCOL,
            result,
        },
    )
}

fn refusal(error: FailureBody<'_>) -> BridgeOutput {
    encode(
        EXIT_REFUSED,
        &Failure {
            protocol: PROTOCOL,
            error,
        },
    )
}

/// Handle one request.
#[must_use]
pub fn run_python_v1(input: &[u8]) -> BridgeOutput {
    if input.len() > REQUEST_LIMIT {
        return invalid_request();
    }
    let Ok(request) = serde_json::from_slice::<Request>(input) else {
        return invalid_request();
    };
    match request {
        Request::VerifyOverlayManifest {
            overlay_dir_hex,
            expected_manifest_sha256,
        } => verify_overlay(&overlay_dir_hex, expected_manifest_sha256.as_deref()),
        Request::NormalizePins { pins } => success(
            pins.iter()
                .map(|pin| Sha256Digest::parse_pin(pin).ok())
                .collect::<Vec<_>>(),
        ),
        Request::HashFiles { files } => success(
            files
                .iter()
                .map(|file| match file_bridge::digest_file(file) {
                    Ok(result) => Item::Success { result },
                    Err(error) => Item::Failure { error },
                })
                .collect::<Vec<_>>(),
        ),
        Request::ReadPinnedLockfile {
            path_hex,
            expected_sha256,
            max_bytes,
        } => match file_bridge::read_pinned_lockfile(&path_hex, &expected_sha256, max_bytes) {
            Ok(result) => success(result),
            Err(error) => refusal(FailureBody::File(&error)),
        },
        Request::VerifyStagedTree {
            root_hex,
            policy,
            files,
            max_file_bytes,
        } => match staged_tree_bridge::verify(&root_hex, policy, &files, max_file_bytes) {
            Ok(report) => success(report),
            Err(error) => refusal(FailureBody::StagedTree(&error)),
        },
    }
}

fn verify_overlay(dir_hex: &str, expected_manifest_sha256: Option<&str>) -> BridgeOutput {
    let Ok(dir_bytes) = hex::decode(dir_hex) else {
        return invalid_request();
    };
    if dir_bytes.contains(&0) {
        return invalid_request();
    }
    let dir = Path::new(OsStr::from_bytes(&dir_bytes));
    match verify_overlay_manifest(dir, expected_manifest_sha256) {
        Ok(report) => success(report),
        Err(err) => refusal(FailureBody::Overlay(&err)),
    }
}

/// Serve one request from stdin to stdout and return the process exit code.
#[must_use]
pub fn serve_stdio() -> u8 {
    let mut input = Vec::new();
    let limit = u64::try_from(REQUEST_LIMIT)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if std::io::stdin()
        .lock()
        .take(limit)
        .read_to_end(&mut input)
        .is_err()
    {
        return 70;
    }
    let output = run_python_v1(&input);
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(&output.stdout)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 70;
    }
    output.exit_code
}
