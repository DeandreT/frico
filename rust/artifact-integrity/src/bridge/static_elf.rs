// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Fixed-role binary stdin verification for static little-endian AArch64 ELF64 executables.
//!
//! Frame layout:
//! - `magic`: 8 bytes (`b"FRICOEL1"`)
//! - `role`: 1 byte (closed static role / byte-cap selector)
//! - `length`: 8 bytes (big-endian unsigned byte count)
//! - `payload`: exact `length` bytes followed by EOF (skipped when `length` exceeds the role cap)
//!
//! Paths never cross this boundary.

use std::io::{self, Read, Write};

use super::{BridgeOutput, FailureBody, invalid_request, refusal, success};
use crate::digest::Sha256Digest;
use crate::elf::{EM_AARCH64, Header, PT_DYNAMIC, PT_INTERP, PT_LOAD, Segment};

const MAGIC: &[u8; 8] = b"FRICOEL1";
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PF_X: u32 = 1;
const MAX_PROGRAM_HEADERS: u16 = 32;

const CAP_512_KIB: usize = 512 * 1024;
const CAP_2_MIB: usize = 2 * 1024 * 1024;
const CAP_4_MIB: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StaticElfRole {
    Exec512k,
    Exec2m,
    Exec4m,
    GamescopeGuestRun,
}

impl StaticElfRole {
    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Exec512k),
            2 => Some(Self::Exec2m),
            3 => Some(Self::Exec4m),
            4 => Some(Self::GamescopeGuestRun),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Exec512k => "exec_512k",
            Self::Exec2m => "exec_2m",
            Self::Exec4m => "exec_4m",
            Self::GamescopeGuestRun => "gamescope_guest_run",
        }
    }

    const fn max_bytes(self) -> usize {
        match self {
            Self::Exec512k | Self::GamescopeGuestRun => CAP_512_KIB,
            Self::Exec2m => CAP_2_MIB,
            Self::Exec4m => CAP_4_MIB,
        }
    }

    const fn allow_et_dyn(self) -> bool {
        matches!(self, Self::GamescopeGuestRun)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VerifiedStaticElf {
    elf_type: u16,
    entry: u64,
}

fn validate_static_aarch64_elf(
    bytes: &[u8],
    role: StaticElfRole,
) -> Result<VerifiedStaticElf, &'static str> {
    if bytes.len() < Header::SIZE || bytes.len() > role.max_bytes() {
        return Err("INVALID_SIZE");
    }
    let Some(header) = Header::decode(bytes) else {
        return Err("INVALID_HEADER");
    };
    let kind_allowed = header.kind == ET_EXEC || (role.allow_et_dyn() && header.kind == ET_DYN);
    if header.ident_version != 1
        || header.version != 1
        || usize::from(header.size) != Header::SIZE
        || header.machine != EM_AARCH64
        || !kind_allowed
        || header.entry == 0
        || !header.entry.is_multiple_of(4)
        || usize::from(header.programs.stride) != Segment::SIZE
        || header.programs.count == 0
        || header.programs.count > MAX_PROGRAM_HEADERS
        || header.programs.offset < Header::SIZE as u64
    {
        return Err("INVALID_HEADER");
    }
    let Some(entry_end) = header.entry.checked_add(4) else {
        return Err("INVALID_HEADER");
    };
    let Some(table) = header.programs.range(bytes.len()) else {
        return Err("INVALID_HEADER");
    };

    let mut executable_entry = false;
    for chunk in bytes[table].as_chunks::<{ Segment::SIZE }>().0 {
        let Some(seg) = Segment::decode(chunk) else {
            return Err("INVALID_HEADER");
        };
        if seg.kind == PT_DYNAMIC || seg.kind == PT_INTERP {
            return Err("DYNAMIC_LOADER_SEGMENT");
        }
        if seg.kind == PT_LOAD {
            if seg.file_range(bytes.len()).is_none() || seg.file_size > seg.memory_size {
                return Err("INVALID_LOAD_SEGMENT");
            }
            if seg.address.checked_add(seg.memory_size).is_none() {
                return Err("INVALID_LOAD_SEGMENT");
            }
            if seg.flags & PF_X != 0
                && let Some(file_end) = seg.address.checked_add(seg.file_size)
                && header.entry >= seg.address
                && entry_end <= file_end
            {
                executable_entry = true;
            }
        }
    }
    if !executable_entry {
        return Err("ENTRY_NOT_EXECUTABLE");
    }
    Ok(VerifiedStaticElf {
        elf_type: header.kind,
        entry: header.entry,
    })
}

fn verify(input: &mut impl Read) -> BridgeOutput {
    let mut magic = [0u8; 8];
    let mut role_byte = [0u8; 1];
    let mut length = [0u8; 8];
    if input.read_exact(&mut magic).is_err()
        || &magic != MAGIC
        || input.read_exact(&mut role_byte).is_err()
        || input.read_exact(&mut length).is_err()
    {
        return invalid_request();
    }
    let Some(role) = StaticElfRole::from_tag(role_byte[0]) else {
        return invalid_request();
    };
    let declared = u64::from_be_bytes(length);
    if declared > role.max_bytes() as u64 {
        return refusal(FailureBody::Request {
            code: "INVALID_SIZE",
        });
    }
    let Ok(size) = usize::try_from(declared) else {
        return refusal(FailureBody::Request {
            code: "INVALID_SIZE",
        });
    };
    let mut payload = vec![0u8; size];
    if input.read_exact(&mut payload).is_err() {
        return invalid_request();
    }
    let mut trailing = [0u8; 1];
    if !matches!(input.read(&mut trailing), Ok(0)) {
        return invalid_request();
    }

    match validate_static_aarch64_elf(&payload, role) {
        Ok(verified) => {
            let sha256 = Sha256Digest::of(&payload);
            success(serde_json::json!({
                "role": role.as_str(),
                "bytes": payload.len(),
                "elf_type": verified.elf_type,
                "entry": verified.entry,
                "sha256": sha256,
            }))
        }
        Err(code) => refusal(FailureBody::Request { code }),
    }
}

/// Verify one bounded static AArch64 ELF from stdin and emit a JSON bridge verdict.
#[must_use]
pub fn serve_static_elf_stdio() -> u8 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{EXIT_OK, EXIT_REFUSED};
    use std::io::Cursor;

    fn synthetic_elf(kind: u16, entry: u64, size: usize) -> Vec<u8> {
        let size = size.max(Header::SIZE + Segment::SIZE);
        let mut elf = vec![0u8; size];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&kind.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&(Header::SIZE as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&(Header::SIZE as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&(Segment::SIZE as u16).to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD covering the whole file at vaddr 0x400000 with PF_R | PF_X.
        elf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[88..96].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(size as u64).to_le_bytes());
        elf[104..112].copy_from_slice(&(size as u64).to_le_bytes());
        elf[112..120].copy_from_slice(&4096u64.to_le_bytes());
        elf
    }

    fn frame(role: u8, declared_len: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + payload.len());
        out.extend_from_slice(MAGIC);
        out.push(role);
        out.extend_from_slice(&declared_len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn run_frame(data: &[u8]) -> (u8, serde_json::Value) {
        let out = verify(&mut Cursor::new(data));
        let json = serde_json::from_slice(&out.stdout).expect("valid bridge JSON");
        (out.exit_code, json)
    }

    #[test]
    fn accepts_valid_et_exec_for_all_roles_and_static_et_dyn_only_for_gamescope_guest_run() {
        let exec = synthetic_elf(ET_EXEC, 0x400078, 128);
        let exec_sha = Sha256Digest::of(&exec).to_hex();
        for (tag, name) in [
            (1u8, "exec_512k"),
            (2, "exec_2m"),
            (3, "exec_4m"),
            (4, "gamescope_guest_run"),
        ] {
            let req = frame(tag, exec.len() as u64, &exec);
            let (code, body) = run_frame(&req);
            assert_eq!(code, EXIT_OK);
            assert_eq!(body["result"]["role"], name);
            assert_eq!(body["result"]["bytes"], exec.len());
            assert_eq!(body["result"]["elf_type"], ET_EXEC);
            assert_eq!(body["result"]["entry"], 0x400078u64);
            assert_eq!(body["result"]["sha256"], exec_sha);
        }

        let static_pie = synthetic_elf(ET_DYN, 0x400078, 128);
        let pie_sha = Sha256Digest::of(&static_pie).to_hex();
        let (code, body) = run_frame(&frame(4, static_pie.len() as u64, &static_pie));
        assert_eq!(code, EXIT_OK);
        assert_eq!(body["result"]["role"], "gamescope_guest_run");
        assert_eq!(body["result"]["elf_type"], ET_DYN);
        assert_eq!(body["result"]["sha256"], pie_sha);

        for tag in [1u8, 2, 3] {
            let (code, body) = run_frame(&frame(tag, static_pie.len() as u64, &static_pie));
            assert_eq!(code, EXIT_REFUSED);
            assert_eq!(body["error"]["code"], "INVALID_HEADER");
        }
    }

    #[test]
    fn enforces_closed_role_caps_exact_boundaries_and_framing() {
        for (tag, cap) in [
            (1u8, CAP_512_KIB),
            (2, CAP_2_MIB),
            (3, CAP_4_MIB),
            (4, CAP_512_KIB),
        ] {
            let at_cap = synthetic_elf(ET_EXEC, 0x400000, cap);
            let (code, _) = run_frame(&frame(tag, cap as u64, &at_cap));
            assert_eq!(code, EXIT_OK, "role {tag} exact cap {cap}");

            // Header-only oversized declaration is refused without reading body.
            let (code, body) = run_frame(&frame(tag, (cap + 1) as u64, &[]));
            assert_eq!(code, EXIT_REFUSED);
            assert_eq!(body["error"]["code"], "INVALID_SIZE");
        }

        // Short / non-ELF under 64 bytes -> INVALID_SIZE; 64+ byte non-ELF -> INVALID_HEADER.
        let (code, body) = run_frame(&frame(2, 10, b"#!/bin/sh\n"));
        assert_eq!(code, EXIT_REFUSED);
        assert_eq!(body["error"]["code"], "INVALID_SIZE");
        let long_script = b"#!/bin/sh\n".repeat(8);
        let (code, body) = run_frame(&frame(2, long_script.len() as u64, &long_script));
        assert_eq!(code, EXIT_REFUSED);
        assert_eq!(body["error"]["code"], "INVALID_HEADER");

        // Bad magic, unknown role, truncated payload, trailing payload -> INVALID_REQUEST.
        let valid = synthetic_elf(ET_EXEC, 0x400000, 128);
        let mut bad_magic = frame(2, valid.len() as u64, &valid);
        bad_magic[7] = b'2';
        let mut trailing = frame(2, valid.len() as u64, &valid);
        trailing.push(0);
        for req in [
            bad_magic,
            frame(0, valid.len() as u64, &valid),
            frame(5, valid.len() as u64, &valid),
            frame(2, valid.len() as u64, &valid[..127]),
            trailing,
            b"FRICOEL1".to_vec(),
        ] {
            let (code, body) = run_frame(&req);
            assert_eq!(code, EXIT_REFUSED);
            assert_eq!(body["error"]["code"], "INVALID_REQUEST");
        }
    }

    #[test]
    fn enforces_strict_header_segments_and_full_4_byte_aligned_entry() {
        // Exact last 4-byte instruction inside executable PT_LOAD is accepted.
        let last_insn = synthetic_elf(ET_EXEC, 0x400000 + 124, 128);
        assert_eq!(
            validate_static_aarch64_elf(&last_insn, StaticElfRole::Exec2m),
            Ok(VerifiedStaticElf {
                elf_type: ET_EXEC,
                entry: 0x40007c
            })
        );

        // Partial 4-byte instruction window (aligned, but only 2 bytes left in filesz) is rejected.
        let mut partial_insn = synthetic_elf(ET_EXEC, 0x400000 + 120, 128);
        partial_insn[96..104].copy_from_slice(&122u64.to_le_bytes());
        assert_eq!(
            validate_static_aarch64_elf(&partial_insn, StaticElfRole::Exec2m),
            Err("ENTRY_NOT_EXECUTABLE")
        );

        let valid = synthetic_elf(ET_EXEC, 0x400078, 128);

        // Header checks: endian, class, ident_version, version, ehsize, machine, phentsize, phnum, phoff, entry=0, unaligned entry.
        type Mutator = fn(&mut Vec<u8>);
        let header_mutations: &[(&str, Mutator)] = &[
            ("elf32", |b| b[4] = 1),
            ("big_endian", |b| b[5] = 2),
            ("ident_version_0", |b| b[6] = 0),
            ("ident_version_2", |b| b[6] = 2),
            ("x86_64", |b| {
                b[18..20].copy_from_slice(&62u16.to_le_bytes())
            }),
            ("e_version_0", |b| {
                b[20..24].copy_from_slice(&0u32.to_le_bytes());
            }),
            ("entry_zero", |b| {
                b[24..32].copy_from_slice(&0u64.to_le_bytes());
            }),
            ("entry_unaligned_1", |b| {
                b[24..32].copy_from_slice(&0x400079u64.to_le_bytes());
            }),
            ("entry_unaligned_2", |b| {
                b[24..32].copy_from_slice(&0x40007au64.to_le_bytes());
            }),
            ("entry_overflow", |b| {
                b[24..32].copy_from_slice(&(u64::MAX - 3).to_le_bytes());
            }),
            ("phoff_lt_64", |b| {
                b[32..40].copy_from_slice(&60u64.to_le_bytes());
            }),
            ("phoff_overflow", |b| {
                b[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
            }),
            ("ehsize_60", |b| {
                b[52..54].copy_from_slice(&60u16.to_le_bytes());
            }),
            ("phentsize_64", |b| {
                b[54..56].copy_from_slice(&64u16.to_le_bytes());
            }),
            ("phnum_0", |b| {
                b[56..58].copy_from_slice(&0u16.to_le_bytes());
            }),
            ("phnum_33", |b| {
                b.resize(64 + 33 * 56, 0);
                b[56..58].copy_from_slice(&33u16.to_le_bytes());
            }),
            ("truncated_phdr", |b| b.truncate(119)),
        ];
        for &(label, mutate) in header_mutations {
            let mut mutated = valid.clone();
            mutate(&mut mutated);
            assert_eq!(
                validate_static_aarch64_elf(&mutated, StaticElfRole::GamescopeGuestRun),
                Err("INVALID_HEADER"),
                "case {label}"
            );
        }

        // Dynamic loader segments forbidden even for static ET_DYN Gamescope guest-run.
        for kind in [PT_DYNAMIC, PT_INTERP] {
            let mut dyn_elf = synthetic_elf(ET_DYN, 0x400078, 128);
            dyn_elf.extend_from_slice(&[0u8; 56]);
            dyn_elf[56..58].copy_from_slice(&2u16.to_le_bytes());
            dyn_elf[120..124].copy_from_slice(&kind.to_le_bytes());
            assert_eq!(
                validate_static_aarch64_elf(&dyn_elf, StaticElfRole::GamescopeGuestRun),
                Err("DYNAMIC_LOADER_SEGMENT")
            );
        }

        // Load segment bounds: truncated file_range, filesz > memsz, vaddr+memsz overflow.
        let mut truncated_load = valid.clone();
        truncated_load.pop();
        assert_eq!(
            validate_static_aarch64_elf(&truncated_load, StaticElfRole::Exec512k),
            Err("INVALID_LOAD_SEGMENT")
        );
        let mut filesz_gt_memsz = valid.clone();
        filesz_gt_memsz[104..112].copy_from_slice(&120u64.to_le_bytes());
        assert_eq!(
            validate_static_aarch64_elf(&filesz_gt_memsz, StaticElfRole::GamescopeGuestRun),
            Err("INVALID_LOAD_SEGMENT")
        );
        let mut vaddr_wrap = valid.clone();
        vaddr_wrap[80..88].copy_from_slice(&(u64::MAX - 63).to_le_bytes());
        assert_eq!(
            validate_static_aarch64_elf(&vaddr_wrap, StaticElfRole::Exec2m),
            Err("INVALID_LOAD_SEGMENT")
        );

        // Non-executable PT_LOAD or BSS-only entry beyond filesz -> ENTRY_NOT_EXECUTABLE.
        let mut non_exec = valid.clone();
        non_exec[68..72].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            validate_static_aarch64_elf(&non_exec, StaticElfRole::Exec2m),
            Err("ENTRY_NOT_EXECUTABLE")
        );
        let mut bss_entry = valid.clone();
        bss_entry[24..32].copy_from_slice(&0x400080u64.to_le_bytes());
        bss_entry[104..112].copy_from_slice(&256u64.to_le_bytes());
        assert_eq!(
            validate_static_aarch64_elf(&bss_entry, StaticElfRole::Exec2m),
            Err("ENTRY_NOT_EXECUTABLE")
        );
    }
}
