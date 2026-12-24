// SPDX-License-Identifier: MIT
//! Small stored ZIPs fabricated solely for parser and integrity unit tests.

use std::fs::File;
use std::io::Write;
use std::process::{Command, Stdio};

fn u16_at(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn u32_at(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut index = Vec::new();
    for &(name, data) in entries {
        let start = out.len() as u32;
        let crc = crc32fast::hash(data);
        let mut local = [0; 30];
        local[..4].copy_from_slice(b"PK\x03\x04");
        u16_at(&mut local, 4, 20);
        u32_at(&mut local, 14, crc);
        u32_at(&mut local, 18, data.len() as u32);
        u32_at(&mut local, 22, data.len() as u32);
        u16_at(&mut local, 26, name.len() as u16);
        out.extend(local);
        out.extend(name.as_bytes());
        out.extend(data);
        let mut central = [0; 46];
        central[..4].copy_from_slice(b"PK\x01\x02");
        u16_at(&mut central, 4, 20);
        u16_at(&mut central, 6, 20);
        u32_at(&mut central, 16, crc);
        u32_at(&mut central, 20, data.len() as u32);
        u32_at(&mut central, 24, data.len() as u32);
        u16_at(&mut central, 28, name.len() as u16);
        u32_at(&mut central, 42, start);
        index.extend(central);
        index.extend(name.as_bytes());
    }
    let mut end = [0; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    u16_at(&mut end, 8, entries.len() as u16);
    u16_at(&mut end, 10, entries.len() as u16);
    u32_at(&mut end, 12, index.len() as u32);
    u32_at(&mut end, 16, out.len() as u32);
    out.extend(index);
    out.extend(end);
    out
}

pub(crate) fn file(raw: &[u8]) -> File {
    let mut file = tempfile::tempfile().expect("synthetic ZIP tempfile");
    file.write_all(raw).expect("write synthetic ZIP");
    file
}

pub(crate) fn compressed(raw: &[u8]) -> Vec<u8> {
    let mut child = Command::new("/usr/bin/brotli")
        .args(["-q", "1", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("system Brotli encoder");
    child
        .stdin
        .take()
        .expect("synthetic pipe")
        .write_all(raw)
        .expect("synthetic encoder input");
    let result = child.wait_with_output().expect("synthetic Brotli stream");
    assert!(result.status.success());
    result.stdout
}
