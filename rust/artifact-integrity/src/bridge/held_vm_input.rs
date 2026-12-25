// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! A fixed header followed by exactly one VM input and EOF. Paths never cross this boundary.

use std::io::{self, Read, Write};

use sha2::{Digest as _, Sha256};

use super::{BridgeOutput, FailureBody, invalid_request, refusal, success};
use crate::digest::Sha256Digest;

fn verify(input: &mut impl Read) -> BridgeOutput {
    let mut magic = [0; 8];
    let mut role = [0];
    let mut length = [0; 8];
    let mut expected = [0; 32];
    if input.read_exact(&mut magic).is_err()
        || &magic != b"FRICOVM1"
        || input.read_exact(&mut role).is_err()
        || input.read_exact(&mut length).is_err()
        || input.read_exact(&mut expected).is_err()
    {
        return invalid_request();
    }
    let bytes = u64::from_be_bytes(length);
    let allowed = match role[0] {
        1 => 1..=2 * 1024 * 1024 * 1024,
        2 => 64..=512 * 1024,
        _ => return invalid_request(),
    };
    if !allowed.contains(&bytes) {
        return invalid_request();
    }

    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut remaining = bytes;
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        if input.read_exact(&mut buffer[..count]).is_err() {
            return invalid_request();
        }
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if !matches!(input.read(&mut buffer[..1]), Ok(0)) {
        return invalid_request();
    }
    let sha256 = Sha256Digest::from_bytes(hash.finalize().into());
    if !sha256.ct_eq(&Sha256Digest::from_bytes(expected)) {
        return refusal(FailureBody::Request {
            code: "DIGEST_MISMATCH",
        });
    }
    success(serde_json::json!({ "bytes": bytes, "sha256": sha256 }))
}

/// Verify an already-open VM source stream and return only its bounded verdict.
#[must_use]
pub fn serve_held_vm_input_stdio() -> u8 {
    let output = verify(&mut io::stdin().lock());
    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(&output.stdout)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 70;
    }
    output.exit_code
}
