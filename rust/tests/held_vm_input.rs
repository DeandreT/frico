// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::io::Write;
use std::process::{Command, Stdio};

use artifact_integrity::digest::Sha256Digest;
use serde_json::{Value, json};

fn frame(role: u8, size: u64, pin: Sha256Digest, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"FRICOVM1".to_vec();
    bytes.push(role);
    bytes.extend(size.to_be_bytes());
    bytes.extend(pin.as_bytes());
    bytes.extend(data);
    bytes
}

#[test]
fn fixed_vm_frame_requires_exact_length_and_eof() {
    let data = b"\0synthetic input\n\xff";
    let size = data.len() as u64;
    let pin = Sha256Digest::of(data);
    for (bytes, code, body) in [
        (
            frame(1, size, pin, data),
            0,
            json!({"result": {"bytes": size, "sha256": pin}}),
        ),
        (
            frame(1, size, Sha256Digest::from_bytes([0; 32]), data),
            2,
            json!({"error": {"code": "DIGEST_MISMATCH"}}),
        ),
        (
            frame(1, size, pin, &data[..data.len() - 1]),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
        (
            frame(1, size - 1, pin, data),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
        (
            frame(1, 2 * 1024 * 1024 * 1024 + 1, pin, &[]),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
        (
            frame(2, 512 * 1024 + 1, pin, &[]),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
        (
            frame(3, size, pin, data),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
        (
            b"FRICOVM1\0".to_vec(),
            2,
            json!({"error": {"code": "INVALID_REQUEST"}}),
        ),
    ] {
        let mut process = Command::new(env!("CARGO_BIN_EXE_frico-rs"))
            .args(["artifact", "held-vm-input-v1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        process.stdin.take().unwrap().write_all(&bytes).unwrap();
        let result = process.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(code));
        assert!(result.stderr.is_empty());
        let mut response: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            response.as_object_mut().unwrap().remove("protocol"),
            Some(json!("frico.artifact.bridge.v1"))
        );
        assert_eq!(response, body);
    }
}
