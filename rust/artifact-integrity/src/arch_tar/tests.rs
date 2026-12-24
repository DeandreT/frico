// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::io::Read;

use super::*;

fn header(name: &[u8], kind: u8, size: u64) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    block[..name.len()].copy_from_slice(name);
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[148..156].fill(b' ');
    block[156] = kind;
    block[257..265].copy_from_slice(b"ustar\0\x30\x30");
    let sum: u32 = block.iter().map(|&byte| u32::from(byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

fn refusal(input: impl Read, expected: &str) {
    let mut output = Vec::new();
    assert_eq!(serve(input, &mut output), 2);
    let output = String::from_utf8(output).unwrap();
    let status: serde_json::Value = serde_json::from_str(output.lines().last().unwrap()).unwrap();
    assert_eq!(status["code"], expected);
    assert!(!output.contains("\"type\":\"complete\""));
}

#[test]
fn skipped_headers_are_bounded() {
    let root = header(b"./", b'5', 0);
    // Repeat a header without allocating an archive and without producing
    // member records. The work cap still applies.
    struct RepeatedHeader {
        block: [u8; BLOCK],
        position: usize,
    }
    impl Read for RepeatedHeader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let available = &self.block[self.position..];
            let len = buffer.len().min(available.len());
            buffer[..len].copy_from_slice(&available[..len]);
            self.position = (self.position + len) % BLOCK;
            Ok(len)
        }
    }
    refusal(
        RepeatedHeader {
            block: root,
            position: 0,
        },
        "header_limit",
    );
}

#[test]
fn oversized_metadata_and_sparse_fail_before_reading_payload() {
    for (name, kind, bytes, expected) in [
        (&b"./.PKGINFO"[..], b'0', META_LIMIT + 1, "metadata_limit"),
        (
            &b"./PaxHeader"[..],
            b'x',
            EXTENSION_LIMIT + 1,
            "metadata_limit",
        ),
        (&b"usr/bin/sample"[..], b'S', 0, "unsupported_member_type"),
    ] {
        refusal(&header(name, kind, bytes)[..], expected);
    }
}

#[test]
fn local_extension_requires_a_real_member_and_two_end_blocks() {
    let mut archive = header(b"./PaxHeader", b'x', 13).to_vec();
    archive.extend_from_slice(b"13 mtime=1.5\n");
    archive.resize(4 * BLOCK, 0);
    refusal(&archive[..], "orphan_extension");
    refusal(&[0; BLOCK][..], "truncated_tar");
}
