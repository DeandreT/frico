// SPDX-License-Identifier: MIT
use crate::plan::{BLOCK, Hash, hash, state_spec};
use crate::require;
use std::io::{self, Read};

pub const MAX: u64 = 10 << 30;
const HEADER: usize = 65;
const PINS: usize = 7 * 32;
const CONTEXT: usize = PINS + 8 + 6 + 1;

pub struct Expected {
    pub size: u64,
    pub sha256: Hash,
    pub measurement: Hash,
}

pub struct Frame<'a> {
    chunks: &'a [Hash],
    pub expected: Expected,
}

/// Fields observable on the target. The remaining pins and delivery mode
/// are authenticated by the caller, never inferred from installed bytes.
#[allow(dead_code)] // Stream-only fixtures discard the storage view.
pub(crate) struct Installed<'a> {
    pub references: [Hash; 4],
    pub capacity: u64,
    pub links: [u8; 6],
    pub spec: state_spec::StateSpec<'a>,
}

impl<'a> Frame<'a> {
    // The receiver supplies its trusted context and expected file locally.
    // No part of the plan is read from the session stream.
    pub fn parse(
        raw: &'a [u8],
        expected: Expected,
        geometry: Hash,
        binding: &[u8],
    ) -> io::Result<Self> {
        Self::parse_with_context(raw, expected, geometry, binding).map(|(frame, _)| frame)
    }

    pub(crate) fn parse_with_context(
        raw: &'a [u8],
        expected: Expected,
        geometry: Hash,
        binding: &[u8],
    ) -> io::Result<(Self, Installed<'a>)> {
        require(
            raw.len() >= HEADER && &raw[..9] == b"FRICOF01F" && raw[17..49] == geometry,
            "Frame operation",
        )?;
        let size = u64::from_le_bytes(raw[9..17].try_into().unwrap());
        require(
            (4096..=MAX).contains(&size)
                && size.is_multiple_of(4096)
                && size == expected.size
                && expected.sha256 != [0; 32]
                && expected.measurement != [0; 32]
                && expected.sha256 != expected.measurement,
            "Frame expectations",
        )?;
        let end = HEADER + size.div_ceil(BLOCK as u64) as usize * 32;
        require(
            (CONTEXT + 1..=CONTEXT + 256).contains(&binding.len())
                && binding[..PINS].chunks_exact(32).all(|pin| pin != [0; 32])
                && raw.len() == end + 64 + binding.len()
                && raw[end..end + 32] == expected.sha256
                && raw[end + 32..end + 64] == expected.measurement
                && &raw[end + 64..] == binding,
            "Frame binding",
        )?;
        // Borrow from the plan only after comparing the complete local binding.
        let spec = state_spec::parse(&raw[end + 64 + CONTEXT..])?;
        require(
            expected.sha256 != binding[32..64]
                && expected.measurement.map(|b| format!("{b:02x}")).concat() != spec.measurement,
            "Frame matches installed root",
        )?;
        let capacity = u64::from_le_bytes(binding[PINS..PINS + 8].try_into().unwrap());
        let luns = &binding[PINS + 8..CONTEXT - 1];
        require(
            spec.prefix.is_some_and(|n| n <= capacity)
                && capacity.is_multiple_of(512)
                && luns.iter().enumerate().all(|(i, v)| !luns[..i].contains(v))
                && binding[CONTEXT - 1] <= 1
                && spec.identity
                    == raw[49..65]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
            "guarded Frame context",
        )?;
        Ok((
            Self {
                chunks: raw[HEADER..end].as_chunks::<32>().0,
                expected,
            },
            Installed {
                references: binding[3 * 32..PINS]
                    .as_chunks::<32>()
                    .0
                    .try_into()
                    .unwrap(),
                capacity,
                links: luns.try_into().unwrap(),
                spec,
            },
        ))
    }

    pub fn reader<'b>(&'b self, wire: &'b mut dyn Read) -> Verified<'b> {
        Verified {
            wire,
            frame: self,
            offset: 0,
            buffer: vec![0; BLOCK],
            failed: false,
        }
    }
}

pub struct Verified<'a> {
    wire: &'a mut dyn Read,
    frame: &'a Frame<'a>,
    offset: u64,
    buffer: Vec<u8>,
    failed: bool,
}

impl Read for Verified<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        require(!self.failed, "failed Frame stream")?;
        let left = self.frame.expected.size - self.offset;
        if left == 0 || out.is_empty() {
            return Ok(0);
        }
        let at = (self.offset % BLOCK as u64) as usize;
        if at == 0 {
            let digest = self.frame.chunks[(self.offset / BLOCK as u64) as usize];
            let chunk = &mut self.buffer[..left.min(BLOCK as u64) as usize];
            if digest == [0; 32] {
                chunk.fill(0);
            } else {
                // A partial read or mismatch poisons the reader. Never expose
                // the prefix of this chunk or retry it at a later wire offset.
                self.failed = true;
                self.wire.read_exact(chunk)?;
                require(hash(chunk) == digest, "Frame chunk digest")?;
                self.failed = false;
            }
        }
        let n = out
            .len()
            .min(BLOCK - at)
            .min(left.min(BLOCK as u64) as usize);
        out[..n].copy_from_slice(&self.buffer[at..at + n]);
        self.offset += n as u64;
        Ok(n)
    }
}
