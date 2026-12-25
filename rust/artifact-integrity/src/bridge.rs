// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! `frico.artifact.bridge.v1`: the JSON protocol behind `frico-rs artifact python-v1`.
//!
//! One request object on stdin, one response on stdout, nothing on stderr.
//! Exit 0 with `{"protocol", "result"}` on success; exit 2 with `{"protocol", "error"}` where
//! `error.code` is a stable code and the remaining fields are typed details for the caller's own
//! message templates. Paths cross the boundary as hex of their raw bytes.
//! `stage_pinned_package` streams candidate bytes, then the JSON response and
//! its big-endian u32 length. Discard all candidate bytes unless the final
//! response authenticates their exact length and digest.
//! The manifest pin frame carries a 64-byte ASCII digest followed by
//! the caller's already-read manifest bytes; it cannot request filesystem I/O.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::digest::Sha256Digest;
use crate::file_bridge::{self, FileError, FileRequest};
use crate::overlay::{OverlayError, verify_overlay_manifest};
use crate::staged_tree_bridge::{self, MAX_MANIFEST_PIN_FRAME_BYTES, TreeRequest};

mod held_vm_input;
mod static_elf;
pub use held_vm_input::serve_held_vm_input_stdio;
pub use static_elf::serve_static_elf_stdio;

pub const PROTOCOL: &str = "frico.artifact.bridge.v1";
/// Limit for ordinary JSON requests.
pub const REQUEST_LIMIT: usize = 64 * 1024;
const MANIFEST_PIN_PREFIX: &[u8] = b"frico.manifest-pin.v1\0";
const MANIFEST_PIN_BYTES: usize = 64;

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
    VerifyStagedTree(TreeRequest),
    InspectMesaZink(crate::mesa_zink::Facts),
    StagePinnedPackage {
        path_hex: String,
        expected_sha256: String,
        max_bytes: u64,
        #[serde(default)]
        reject_symlink_ancestry: bool,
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
    run_request(input, None)
}

fn run_request(input: &[u8], stream: Option<&mut dyn Write>) -> BridgeOutput {
    if let Some(frame) = input.strip_prefix(MANIFEST_PIN_PREFIX) {
        let verdict = frame
            .split_at_checked(MANIFEST_PIN_BYTES)
            .and_then(|(pin, bytes)| {
                staged_tree_bridge::check_manifest_pin(bytes, std::str::from_utf8(pin).ok()?)
            });
        return verdict.map_or_else(invalid_request, success);
    }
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
        Request::VerifyStagedTree(TreeRequest::NativeReports {
            root_hex,
            files,
            max_file_bytes,
        }) => match staged_tree_bridge::verify_reports(&root_hex, &files, max_file_bytes) {
            Ok(report) => success(report),
            Err(error) => refusal(FailureBody::StagedTree(&error)),
        },
        Request::VerifyStagedTree(TreeRequest::TargetOverlay {
            root_hex,
            manifest_sha256,
            expected_tree_sha256,
            file_limit,
        }) => match staged_tree_bridge::verify_target(
            &root_hex,
            &manifest_sha256,
            expected_tree_sha256.as_deref(),
            file_limit,
        ) {
            Ok(report) => success(report),
            Err(error) => refusal(FailureBody::StagedTree(&error)),
        },
        Request::VerifyStagedTree(TreeRequest::CleanBase {
            root_hex,
            manifest_sha256,
        }) => match staged_tree_bridge::verify_clean_base(&root_hex, &manifest_sha256) {
            Ok(report) => success(report),
            Err(error) => refusal(FailureBody::StagedTree(&error)),
        },
        Request::VerifyStagedTree(TreeRequest::GamescopeMaterialized {
            root_hex,
            manifest_sha256,
            variant,
            max_file_bytes,
        }) => match staged_tree_bridge::verify_gamescope(
            &root_hex,
            &manifest_sha256,
            variant,
            max_file_bytes,
        ) {
            Ok(report) => success(report),
            Err(error) => refusal(FailureBody::StagedTree(&error)),
        },
        Request::InspectMesaZink(facts) => match facts.decide() {
            Some(decision) => success(decision),
            None => invalid_request(),
        },
        Request::StagePinnedPackage {
            path_hex,
            expected_sha256,
            max_bytes,
            reject_symlink_ancestry,
        } => {
            let Some(stream) = stream else {
                return invalid_request();
            };
            let mut response = match file_bridge::stage_pinned_package(
                &path_hex,
                &expected_sha256,
                max_bytes,
                reject_symlink_ancestry,
                stream,
            ) {
                Ok(result) => success(result),
                Err(error) => refusal(FailureBody::File(&error)),
            };
            let size = u32::try_from(response.stdout.len()).expect("bounded package response");
            response.stdout.extend_from_slice(&size.to_be_bytes());
            response
        }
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
    let mut stdin = std::io::stdin().lock();
    if (&mut stdin)
        .take(MANIFEST_PIN_PREFIX.len() as u64)
        .read_to_end(&mut input)
        .is_err()
    {
        return 70;
    }
    let limit = if input.starts_with(MANIFEST_PIN_PREFIX) {
        MANIFEST_PIN_PREFIX.len() + MANIFEST_PIN_BYTES + MAX_MANIFEST_PIN_FRAME_BYTES
    } else {
        REQUEST_LIMIT
    };
    if stdin
        .take((limit + 1 - input.len()) as u64)
        .read_to_end(&mut input)
        .is_err()
    {
        return 70;
    }
    let mut stdout = std::io::stdout().lock();
    let output = run_request(&input, Some(&mut stdout));
    if stdout
        .write_all(&output.stdout)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 70;
    }
    output.exit_code
}

/// Hash one complete metadata-only tree stream, without inspecting the filesystem.
#[must_use]
pub fn serve_tree_digest_stdio() -> u8 {
    let output = match crate::tree_digest::read_digest(std::io::stdin().lock()) {
        Ok(digest) => success(digest),
        Err(_) => refusal(FailureBody::Request {
            code: "INVALID_TREE_DIGEST_STREAM",
        }),
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn manifest_pin_frame_hashes_only_the_bounded_buffer() {
        let manifest = b"synthetic manifest bytes".repeat(3000);
        assert!(manifest.len() > REQUEST_LIMIT);
        let observed = Sha256Digest::of(&manifest).to_hex();
        let wrong = "0".repeat(MANIFEST_PIN_BYTES);
        for (pin, matched) in [(observed.as_str(), true), (wrong.as_str(), false)] {
            let request = [MANIFEST_PIN_PREFIX, pin.as_bytes(), &manifest].concat();
            let response = run_python_v1(&request);
            assert_eq!(response.exit_code, EXIT_OK);
            let body: serde_json::Value = serde_json::from_slice(&response.stdout).unwrap();
            assert_eq!(body["result"]["manifest_sha256"], observed);
            assert_eq!(body["result"]["pin_matched"], matched);
        }
        let maximum = vec![b'x'; MAX_MANIFEST_PIN_FRAME_BYTES];
        let pin = Sha256Digest::of(&maximum).to_hex();
        let request = [MANIFEST_PIN_PREFIX, pin.as_bytes(), &maximum].concat();
        assert_eq!(run_python_v1(&request).exit_code, EXIT_OK);
        let mut oversized = [MANIFEST_PIN_PREFIX, observed.as_bytes()].concat();
        oversized.resize(oversized.len() + MAX_MANIFEST_PIN_FRAME_BYTES + 1, b'x');
        let mut json = br#"{"operation":"normalize_pins","pins":[]}"#.to_vec();
        json.resize(REQUEST_LIMIT, b' ');
        assert_eq!(run_python_v1(&json).exit_code, EXIT_OK);
        json.push(b' ');
        for request in [
            [MANIFEST_PIN_PREFIX, b"short"].concat(),
            [
                MANIFEST_PIN_PREFIX,
                "g".repeat(MANIFEST_PIN_BYTES).as_bytes(),
            ]
            .concat(),
            oversized,
            json,
        ] {
            assert_eq!(run_python_v1(&request), invalid_request());
        }
    }

    #[test]
    fn package_stream_returns_a_bounded_digest_footer() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let data = b"synthetic package".repeat(5000);
        fs::write(file.path(), &data).unwrap();
        let pin = Sha256Digest::of(&data).to_hex();
        for (limit, expected, exit, candidate_bytes, code) in [
            (data.len(), pin.as_str(), EXIT_OK, data.len(), None),
            (
                data.len() - 1,
                pin.as_str(),
                EXIT_REFUSED,
                0,
                Some("FILE_TOO_LARGE"),
            ),
            (
                data.len(),
                "0000000000000000000000000000000000000000000000000000000000000000",
                EXIT_REFUSED,
                data.len(),
                Some("DIGEST_MISMATCH"),
            ),
        ] {
            let request = serde_json::to_vec(&serde_json::json!({
                "operation": "stage_pinned_package",
                "path_hex": hex::encode(file.path().as_os_str().as_bytes()),
                "expected_sha256": expected,
                "max_bytes": limit,
            }))
            .unwrap();
            let mut candidate = Vec::new();
            let response = run_request(&request, Some(&mut candidate));
            assert_eq!(response.exit_code, exit);
            assert_eq!(candidate, data[..candidate_bytes]);
            let (json, length) = response.stdout.split_at(response.stdout.len() - 4);
            assert_eq!(
                u32::from_be_bytes(length.try_into().unwrap()) as usize,
                json.len()
            );
            let body: serde_json::Value = serde_json::from_slice(json).unwrap();
            if let Some(code) = code {
                assert_eq!(body["error"]["code"], code);
            } else {
                assert_eq!(body["result"]["sha256"], pin);
                assert_eq!(body["result"]["bytes"], data.len());
            }
        }
    }

    #[test]
    fn strict_archive_paths_refuse_symlinked_ancestors_before_reading() {
        let temp = tempfile::tempdir().unwrap();
        let genuine = temp.path().join("genuine");
        let alias = temp.path().join("alias");
        let data = b"synthetic data";
        fs::create_dir(&genuine).unwrap();
        fs::write(genuine.join("input.tar"), data).unwrap();
        std::os::unix::fs::symlink(&genuine, &alias).unwrap();
        let path_hex = hex::encode(alias.join("input.tar").as_os_str().as_bytes());
        let pin = Sha256Digest::of(data).to_hex();

        let request = serde_json::to_vec(&serde_json::json!({
            "operation": "hash_files",
            "files": [{
                "path_hex": path_hex, "max_bytes": data.len(),
                "follow_symlinks": false, "reject_symlink_ancestry": true
            }]
        }))
        .unwrap();
        let hash = run_request(&request, None);
        let body: serde_json::Value = serde_json::from_slice(&hash.stdout).unwrap();
        assert_eq!(body["result"][0]["error"]["code"], "FILE_OPEN_FAILED");

        for strict in [true, false] {
            let request = serde_json::to_vec(&serde_json::json!({
                "operation": "stage_pinned_package", "path_hex": path_hex,
                "expected_sha256": pin, "max_bytes": data.len(),
                "reject_symlink_ancestry": strict
            }))
            .unwrap();
            let mut candidate = Vec::new();
            let response = run_request(&request, Some(&mut candidate));
            if strict {
                assert_eq!(response.exit_code, EXIT_REFUSED);
                assert!(candidate.is_empty());
            } else {
                assert_eq!(response.exit_code, EXIT_OK);
                assert_eq!(candidate, data);
            }
        }
    }
}
