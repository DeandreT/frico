// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Hidden `frico-rs curated-boot-v1` CLI bridge for offline curated boot validation.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;

use artifact_integrity::curated_boot::{
    AdmissionError, MAX_CONSOLE_BYTES, MAX_STATIC_ARTIFACT_BYTES, boot_context_sha256,
    boot_services_digest_sha256, boot_user_services_digest_sha256, format_compose_boot_pins,
    is_static_aarch64_exec, verify_boot_evidence, verify_boot_services_evidence,
    verify_boot_user_services_evidence, verify_disk_owners, verify_guest_source_bundle,
    verify_readback, verify_staged,
};
use artifact_integrity::digest::Sha256Digest;
use artifact_integrity::user_service_inputs::{collect_verified_payload, policy, wifi_policy};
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
    UserServicePayload,
    UserServiceComposition,
    WifiAuthorizationComposition,
    BootUserServicesDigest,
    BootUserServicesEvidence,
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

/// The native composer needs the boundaries and links omitted by the VM frame.
/// Prefix that unchanged frame with one deterministic, payload-free JSON line.
fn run_user_service_composition() -> ExitCode {
    let files = policy::REGULAR_FILES.map(|f| (f.path, f.mode, f.size_bytes, f.sha256));
    let links = policy::SYMLINKS.map(|s| (s.path, s.mode, s.linkname));
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &(files.as_slice(), links.as_slice())).is_err()
        || out.write_all(b"\n").is_err()
    {
        return ExitCode::FAILURE;
    }
    drop(out);
    run_user_service_payload()
}

/// Authenticate the five fixed user-service archives in the current directory
/// and write one header line plus the exact verified payload to stdout.
fn run_user_service_payload() -> ExitCode {
    let Ok((dir, _owner)) = open_cwd(false) else {
        println!("fixture_user_service_inputs");
        return ExitCode::from(2);
    };
    let payload = match collect_verified_payload(dir.as_fd()) {
        Ok(payload) => payload,
        Err(_) => {
            println!("fixture_user_service_inputs");
            return ExitCode::from(2);
        }
    };
    let header = format!(
        "curated_user_service_payload_v1 {} {} {}\n",
        payload.as_bytes().len(),
        payload.payload_sha256().to_hex(),
        payload.spec_identity_sha256().to_hex(),
    );
    let mut out = io::stdout().lock();
    if out
        .write_all(header.as_bytes())
        .and_then(|()| out.write_all(payload.as_bytes()))
        .and_then(|()| out.flush())
        .is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run_wifi_authorization_composition() -> ExitCode {
    let Ok((dir, _)) = open_cwd(false) else {
        return ExitCode::from(2);
    };
    let Ok((layout, payload)) = wifi_policy::collect(dir.as_fd()) else {
        return ExitCode::from(2);
    };
    let mut out = io::stdout().lock();
    if out
        .write_all(&layout)
        .and_then(|()| {
            writeln!(
                out,
                "\ncurated_wifi_authorization_v1 {} {} {}",
                payload.as_bytes().len(),
                payload.payload_sha256().to_hex(),
                payload.spec_identity_sha256().to_hex()
            )
        })
        .and_then(|()| out.write_all(payload.as_bytes()))
        .and_then(|()| out.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_boot_user_services_digest() -> ExitCode {
    let Ok(line) = read_bounded_line(128) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    let Ok(context_sha) = Sha256Digest::parse_strict(&line) else {
        println!("{}", AdmissionError::Invalid);
        return ExitCode::from(2);
    };
    println!(
        "{}",
        boot_user_services_digest_sha256(&context_sha).to_hex()
    );
    ExitCode::SUCCESS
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Minimal,
    Services,
    UserServices,
}

fn run_boot_evidence(mode: Evidence) -> ExitCode {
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
    let (outcome, token) = match mode {
        Evidence::Minimal => (
            verify_boot_evidence(parts[0], &expected, console),
            "curated_boot_evidence_pass_v1",
        ),
        Evidence::Services => (
            verify_boot_services_evidence(parts[0], &expected, console),
            "curated_boot_services_evidence_pass_v1",
        ),
        Evidence::UserServices => (
            verify_boot_user_services_evidence(parts[0], &expected, console),
            "curated_boot_user_services_evidence_pass_v1",
        ),
    };
    match outcome {
        Ok(()) => {
            println!("{token}");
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
        | Operation::BootServicesEvidence
        | Operation::UserServicePayload
        | Operation::UserServiceComposition
        | Operation::WifiAuthorizationComposition
        | Operation::BootUserServicesDigest
        | Operation::BootUserServicesEvidence => Err(AdmissionError::Invalid),
    }
}

pub(crate) fn run(operation: Operation) -> ExitCode {
    match operation {
        Operation::StaticElf => run_static_elf(),
        Operation::BootPins => run_boot_pins(),
        Operation::BootContext => run_boot_context(),
        Operation::BootEvidence => run_boot_evidence(Evidence::Minimal),
        Operation::BootServicesDigest => run_boot_services_digest(),
        Operation::BootServicesEvidence => run_boot_evidence(Evidence::Services),
        Operation::UserServicePayload => run_user_service_payload(),
        Operation::UserServiceComposition => run_user_service_composition(),
        Operation::WifiAuthorizationComposition => run_wifi_authorization_composition(),
        Operation::BootUserServicesDigest => run_boot_user_services_digest(),
        Operation::BootUserServicesEvidence => run_boot_evidence(Evidence::UserServices),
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
