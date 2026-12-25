// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Hidden `frico-rs curated-boot-v1` CLI bridge for offline curated boot validation.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;

use artifact_integrity::curated_boot::{
    AdmissionError, MAX_CONSOLE_BYTES, MAX_STATIC_ARTIFACT_BYTES, boot_context_sha256,
    boot_services_digest_sha256, format_compose_boot_pins, is_static_aarch64_exec,
    verify_boot_evidence, verify_boot_services_evidence, verify_disk_owners,
    verify_guest_source_bundle, verify_readback, verify_staged,
};
use artifact_integrity::digest::Sha256Digest;
use clap::ValueEnum;
use rustix::fs::{Mode, OFlags, ResolveFlags, fstat, open, openat2};
use rustix::process::{getegid, geteuid};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Operation {
    Staged,
    Readback,
    DiskOwners,
    GuestSource,
    StaticElf,
    BootPins,
    BootContext,
    BootEvidence,
    BootServicesDigest,
    BootServicesEvidence,
}

fn open_cwd(require_0700: bool) -> Result<(rustix::fd::OwnedFd, (u32, u32)), AdmissionError> {
    let dir = open(
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| AdmissionError::Invalid)?;
    let metadata = fstat(&dir).map_err(|_| AdmissionError::Invalid)?;
    let owner = (geteuid().as_raw(), getegid().as_raw());
    if (metadata.st_uid, metadata.st_gid) != owner {
        return Err(AdmissionError::Invalid);
    }
    if require_0700 && (metadata.st_mode & 0o7777) != 0o700 {
        return Err(AdmissionError::Invalid);
    }
    if !require_0700 && (metadata.st_mode & 0o022) != 0 {
        return Err(AdmissionError::Invalid);
    }
    Ok((dir, owner))
}

fn write_exclusive_file(
    workspace: rustix::fd::BorrowedFd<'_>,
    name: &str,
    bytes: &[u8],
) -> Result<(), AdmissionError> {
    let fd = openat2(
        workspace,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o400),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| AdmissionError::Invalid)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes).map_err(|_| AdmissionError::Invalid)?;
    file.sync_all().map_err(|_| AdmissionError::Invalid)?;
    Ok(())
}

fn read_bounded_line(limit: usize) -> Result<String, AdmissionError> {
    let mut buf = Vec::new();
    let n = io::stdin()
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| AdmissionError::Invalid)?;
    if n == 0 || n > limit || buf.last() != Some(&b'\n') {
        return Err(AdmissionError::Invalid);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| AdmissionError::Invalid)?;
    let trimmed = text.strip_suffix('\n').ok_or(AdmissionError::Invalid)?;
    if trimmed.contains(['\n', '\r']) {
        return Err(AdmissionError::Invalid);
    }
    Ok(trimmed.to_owned())
}

fn run_static_elf() -> ExitCode {
    let mut payload = Vec::new();
    let max_total = MAX_STATIC_ARTIFACT_BYTES + 128;
    let Ok(n) = io::stdin()
        .take((max_total + 1) as u64)
        .read_to_end(&mut payload)
    else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    if n == 0 || n > max_total {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    let Some(nl) = payload.iter().position(|&b| b == b'\n') else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let Ok(header) = std::str::from_utf8(&payload[..nl]) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let Ok(expected) = Sha256Digest::parse_strict(header) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let elf = &payload[nl + 1..];
    if elf.is_empty() || elf.len() > MAX_STATIC_ARTIFACT_BYTES {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    if !Sha256Digest::of(elf).ct_eq(&expected) {
        println!("{}", AdmissionError::Mismatched);
        return ExitCode::from(2);
    }
    if !is_static_aarch64_exec(elf) {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    println!("curated_static_elf_verified_v1");
    ExitCode::SUCCESS
}

fn run_boot_pins() -> ExitCode {
    let Ok(line) = read_bounded_line(256) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    let Ok(volume_bytes) = parts[0].parse::<u64>() else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let (Ok(volume_sha), Ok(witness_sha)) = (
        Sha256Digest::parse_strict(parts[1]),
        Sha256Digest::parse_strict(parts[2]),
    ) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    match format_compose_boot_pins(volume_bytes, &volume_sha, &witness_sha) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            println!("{reason}");
            ExitCode::from(2)
        }
    }
}

fn run_boot_context() -> ExitCode {
    let Ok(line) = read_bounded_line(256) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    let (Ok(volume_sha), Ok(witness_sha)) = (
        Sha256Digest::parse_strict(parts[1]),
        Sha256Digest::parse_strict(parts[2]),
    ) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    match boot_context_sha256(parts[0], &volume_sha, &witness_sha) {
        Ok(digest) => {
            println!("{}", digest.to_hex());
            ExitCode::SUCCESS
        }
        Err(reason) => {
            println!("{reason}");
            ExitCode::from(2)
        }
    }
}

fn run_boot_services_digest() -> ExitCode {
    let Ok(line) = read_bounded_line(128) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let Ok(context_sha) = Sha256Digest::parse_strict(&line) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    println!("{}", boot_services_digest_sha256(&context_sha).to_hex());
    ExitCode::SUCCESS
}

fn run_boot_evidence(require_services: bool) -> ExitCode {
    let mut payload = Vec::new();
    let max_total = MAX_CONSOLE_BYTES + 128;
    let Ok(n) = io::stdin()
        .take((max_total + 1) as u64)
        .read_to_end(&mut payload)
    else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    if n == 0 || n > max_total {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    let Some(nl) = payload.iter().position(|&b| b == b'\n') else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let Ok(header) = std::str::from_utf8(&payload[..nl]) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let parts: Vec<&str> = header.split(' ').collect();
    if parts.len() != 2 {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    }
    let Ok(expected) = Sha256Digest::parse_strict(parts[1]) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let console = &payload[nl + 1..];
    let outcome = if require_services {
        verify_boot_services_evidence(parts[0], &expected, console)
    } else {
        verify_boot_evidence(parts[0], &expected, console)
    };
    match outcome {
        Ok(()) => {
            if require_services {
                println!("curated_boot_services_evidence_pass_v1");
            } else {
                println!("curated_boot_evidence_pass_v1");
            }
            ExitCode::SUCCESS
        }
        Err(reason) => {
            println!("{reason}");
            ExitCode::from(2)
        }
    }
}

fn check(operation: Operation) -> Result<(), AdmissionError> {
    match operation {
        Operation::DiskOwners => verify_disk_owners(io::stdin().lock()),
        Operation::Staged => {
            let (workspace, owner) = open_cwd(true)?;
            let root_index = verify_staged(workspace.as_fd(), owner)?;
            write_exclusive_file(workspace.as_fd(), "foss-root-index", &root_index)
        }
        Operation::Readback => {
            let (workspace, owner) = open_cwd(true)?;
            verify_readback(workspace.as_fd(), owner)
        }
        Operation::GuestSource => {
            let (repo, owner) = open_cwd(false)?;
            verify_guest_source_bundle(repo.as_fd(), owner)
        }
        Operation::StaticElf
        | Operation::BootPins
        | Operation::BootContext
        | Operation::BootEvidence
        | Operation::BootServicesDigest
        | Operation::BootServicesEvidence => Err(AdmissionError::Invalid),
    }
}

pub(crate) fn run(operation: Operation) -> ExitCode {
    match operation {
        Operation::StaticElf => run_static_elf(),
        Operation::BootPins => run_boot_pins(),
        Operation::BootContext => run_boot_context(),
        Operation::BootEvidence => run_boot_evidence(false),
        Operation::BootServicesDigest => run_boot_services_digest(),
        Operation::BootServicesEvidence => run_boot_evidence(true),
        _ => match check(operation) {
            Ok(()) => {
                println!("curated_fixture_verified_v1");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                println!("{reason}");
                ExitCode::from(2)
            }
        },
    }
}
