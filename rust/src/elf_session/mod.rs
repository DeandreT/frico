// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Fixed-role ELF inspection over stdio. This process never opens artifact paths.

mod steamframe;
mod xr;

use std::io::{self, Read, Write};

use clap::ValueEnum;
use serde_json::Value;

const MAX_READ: usize = 4 * 1024 * 1024;
const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_READS: usize = 16_384;
const MAX_OPTIONS: usize = 4096;
const MAX_REPORT: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum Role {
    SteamFrame,
    Xr,
}

pub(super) fn serve(role: Role, mut input: impl Read, mut output: impl Write) -> u8 {
    if exchange(role, &mut input, &mut output).is_ok() {
        0
    } else {
        2
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn exchange(role: Role, input: &mut dyn Read, output: &mut dyn Write) -> io::Result<()> {
    output.write_all(b"ELF1")?;
    output.flush()?;
    loop {
        let mut marker = [0];
        if input.read(&mut marker)? == 0 {
            return Ok(());
        }
        if marker != *b"I" {
            return Err(invalid());
        }
        let mut header = [0; 10];
        input.read_exact(&mut header)?;
        let len = u64::from_le_bytes(header[..8].try_into().unwrap());
        let options_size = usize::from(u16::from_le_bytes([header[8], header[9]]));
        if options_size > MAX_OPTIONS {
            return Err(invalid());
        }
        let mut options = vec![0; options_size];
        input.read_exact(&mut options)?;
        let mut source = Source {
            len,
            remaining: MAX_BYTES,
            reads: MAX_READS,
            input,
            output,
        };
        let report = match role {
            Role::SteamFrame if options.is_empty() => steamframe::inspect(&mut source)?,
            Role::Xr => xr::inspect(
                &mut source,
                serde_json::from_slice(&options).map_err(|_| invalid())?,
            )?,
            Role::SteamFrame => return Err(invalid()),
        };
        write_report(output, &report)?;
    }
}

fn write_report(output: &mut dyn Write, report: &Value) -> io::Result<()> {
    let report = serde_json::to_vec(report).map_err(|_| invalid())?;
    if report.len() > MAX_REPORT {
        return Err(invalid());
    }
    output.write_all(b"J")?;
    output.write_all(&(report.len() as u32).to_le_bytes())?;
    output.write_all(&report)?;
    output.flush()
}

struct Source<'a> {
    len: u64,
    remaining: usize,
    reads: usize,
    input: &'a mut dyn Read,
    output: &'a mut dyn Write,
}

impl Source<'_> {
    fn read(&mut self, offset: u64, size: usize) -> io::Result<Vec<u8>> {
        if size > self.remaining
            || size.div_ceil(MAX_READ) > self.reads
            || offset
                .checked_add(size as u64)
                .is_none_or(|end| end > self.len)
        {
            return Err(invalid());
        }
        self.remaining -= size;
        let mut bytes = vec![0; size];
        let mut position = offset;
        for chunk in bytes.chunks_mut(MAX_READ) {
            self.reads -= 1;
            self.output.write_all(b"R")?;
            self.output.write_all(&position.to_le_bytes())?;
            self.output.write_all(&(chunk.len() as u32).to_le_bytes())?;
            self.output.flush()?;
            self.input.read_exact(chunk)?;
            position += chunk.len() as u64;
        }
        Ok(bytes)
    }
}

/// Bound accumulated strings before allocating/serializing them. JSON escaping
/// can use up to six bytes per input byte; final encoded size is checked too.
struct TextBudget(usize);

impl Default for TextBudget {
    fn default() -> Self {
        Self(MAX_REPORT)
    }
}

impl TextBudget {
    fn read_string<'a>(&self, bytes: &'a [u8], offset: u64) -> io::Result<Option<&'a [u8]>> {
        let value = artifact_integrity::elf::string_bytes(bytes, offset, self.0 + 1);
        if value.is_some_and(|value| value.len() > self.0) {
            return Err(invalid());
        }
        Ok(value)
    }

    fn decode(&mut self, bytes: &[u8]) -> io::Result<String> {
        self.0 = self.0.checked_sub(bytes.len() + 8).ok_or_else(invalid)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_partial_frames_and_never_accepts_role_switches() {
        let steam_frame = [b'I', 64, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for invalid_request in [&steam_frame[..5], b"X", &steam_frame[..]] {
            let mut output = Vec::new();
            assert_eq!(serve(Role::SteamFrame, invalid_request, &mut output), 2);
            assert_eq!(&output[..4], b"ELF1");
            assert_ne!(output.get(4), Some(&b'J'));
        }
        let mut with_options = steam_frame;
        with_options[9] = 1;
        let request = [with_options.as_slice(), b"x"].concat();
        let mut output = Vec::new();
        assert_eq!(serve(Role::SteamFrame, request.as_slice(), &mut output), 2);
        assert_eq!(output, b"ELF1");
    }

    #[test]
    fn read_rejects_overflow_and_budget_before_asking_for_bytes() {
        let mut output = Vec::new();
        let mut source = Source {
            len: u64::MAX,
            remaining: 1,
            reads: 1,
            input: &mut b"x".as_slice(),
            output: &mut output,
        };
        assert!(source.read(u64::MAX, 1).is_err());
        assert!(source.read(0, 2).is_err());
        assert_eq!(source.read(0, 1).unwrap(), b"x");
        assert!(source.read(0, 1).is_err());
        assert_eq!(output.len(), 13);
    }
}
