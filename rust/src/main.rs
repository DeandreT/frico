// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Thin CLI binary (`frico-rs`) dispatching to offline Frico verification and inspection modules.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::{env, io};

use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use device_tools::common::{FricoError, TextRender};
use device_tools::{backup, device, firmware, hardware, kernel};
use device_tools::{steam_loader, steam_packaged_session};

mod curated_boot;
mod elf_session;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "frico-rs",
    version,
    about = "Offline MIT-licensed Rust verification and read-only inspection CLI for Frico."
)]
struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(hide = true)]
    ArchTarIndexV1,
    #[command(hide = true)]
    ArchTarSelectV1,
    #[command(hide = true)]
    InspectImageV1,
    #[command(hide = true)]
    ElfSessionV1 { role: elf_session::Role },
    #[command(hide = true)]
    SteamosDtbV1,
    #[command(hide = true)]
    CuratedBootV1 { operation: curated_boot::Operation },
    #[command(hide = true)]
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Offline PICO 4 compatibility detection and readiness assessment.
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
    /// Offline verification of private owner backups, snapshots, and restored copies.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Static preflight of loader prerequisites in an explicit synthetic Steam session tree.
    SteamLoaderPreflight(steam_loader::Args),
    /// Check pinned MIT deckard-steamvr-session files, required helpers, and conflicts in an isolated OS root.
    SteamPackagedSession(steam_packaged_session::Args),
    /// Stage an offline PICO 4 compatibility config without changing the inputs.
    #[cfg(target_os = "linux")]
    SteamProtonMapping(device_tools::proton_mapping::Args),
    /// Offline cryptographic SHA-256 verification of local firmware and artifact files.
    Firmware {
        #[command(subcommand)]
        command: FirmwareCommand,
    },
    /// Read-only hardware descriptor, USB interface, and V4L2 capability inspection.
    Hardware {
        #[command(subcommand)]
        command: HardwareCommand,
    },
    /// Offline static Linux kernel .config and module metadata checks.
    Kernel {
        #[command(subcommand)]
        command: KernelCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ArtifactCommand {
    PythonV1,
    #[command(hide = true)]
    TreeDigestPythonV1,
    HeldVmInputV1,
    #[command(hide = true)]
    StaticElfV1,
}

#[derive(Debug, Subcommand)]
enum DeviceCommand {
    /// Evaluate compatibility gates offline from a sanitized probe JSON file.
    Assess(device::AssessCliArgs),
    /// Display the offline PICO 4 vs. Steam Frame OS compatibility matrix.
    Matrix,
    #[command(hide = true)]
    PythonV1,
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Verify a private offline backup or snapshot directory (and optional restored directory).
    Verify(backup::VerifyArgs),
    #[command(hide = true)]
    AuthorPythonV1,
}

#[derive(Debug, Subcommand)]
enum FirmwareCommand {
    /// Verify a local regular file against an expected SHA-256 hex digest.
    Verify(firmware::VerifyArgs),
    /// Verify local regular files inside a directory against a checksum manifest.
    VerifyManifest(firmware::VerifyManifestArgs),
}

#[derive(Debug, Subcommand)]
enum HardwareCommand {
    /// Inspect read-only board/hardware descriptors from an explicit confined root tree.
    Inspect(hardware::InspectArgs),
    /// Inspect read-only V4L2 video device capabilities on an explicit device node.
    Video(hardware::VideoArgs),
    /// Correlate Phoenix camera, audio and radio registration in an offline root.
    Registration(hardware::registration::Args),
    /// Passively observe USB transitions on one explicit Linux connector.
    #[cfg(target_os = "linux")]
    ObserveUsb(hardware::usb::Args),
}

#[derive(Debug, Subcommand)]
enum KernelCommand {
    /// Check static Linux .config and optional .ko module metadata (no signature trust or loading).
    Check(kernel::CheckArgs),
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    status: &'static str,
    stop_code: &'a str,
    stop_reason: &'a str,
}

fn requested_json_format_from_argv() -> bool {
    let args: Vec<_> = env::args_os().skip(1).collect();
    for (idx, arg) in args.iter().enumerate() {
        if arg == "--format=json" {
            return true;
        }
        if arg == "--format"
            && let Some(next) = args.get(idx + 1)
            && next == "json"
        {
            return true;
        }
    }
    false
}

fn emit_error(err: &FricoError, format: OutputFormat) -> ExitCode {
    match format {
        OutputFormat::Json => {
            let envelope = ErrorEnvelope {
                status: "SAFETY_STOP",
                stop_code: err.code(),
                stop_reason: err.reason(),
            };
            match serde_json::to_string_pretty(&envelope) {
                Ok(json) => println!("{json}"),
                Err(_) => {
                    println!(
                        "{{\"status\":\"SAFETY_STOP\",\"stop_code\":\"SERIALIZATION_ERROR\",\"stop_reason\":\"Failed to format JSON error response.\"}}"
                    );
                }
            }
        }
        OutputFormat::Text => {
            eprintln!("{err}");
        }
    }
    ExitCode::from(2)
}

fn emit_result<R: Serialize + TextRender>(
    result: Result<R, FricoError>,
    format: OutputFormat,
) -> ExitCode {
    match result {
        Ok(report) => match format {
            OutputFormat::Json => match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::from(report.exit_code())
                }
                Err(_) => emit_error(
                    &FricoError::new("SERIALIZATION_ERROR", "Failed to serialize report as JSON."),
                    format,
                ),
            },
            OutputFormat::Text => {
                println!("{}", report.render_text());
                ExitCode::from(report.exit_code())
            }
        },
        Err(err) => emit_error(&err, format),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            let format = if requested_json_format_from_argv() {
                OutputFormat::Json
            } else {
                OutputFormat::Text
            };
            let sanitized = FricoError::new(
                "INVALID_CLI_OPTIONS",
                "Invalid command-line arguments. Run `frico-rs --help` for usage.",
            );
            return emit_error(&sanitized, format);
        }
    };

    let format = cli.format;
    match cli.command {
        Command::ArchTarIndexV1 => ExitCode::from(artifact_integrity::arch_tar::serve(
            io::stdin().lock(),
            io::stdout().lock(),
        )),
        Command::ArchTarSelectV1 => ExitCode::from(artifact_integrity::arch_tar::serve_selective(
            io::stdin().lock(),
            io::stdout().lock(),
        )),
        Command::InspectImageV1 => ExitCode::from(device_tools::image_inspect::serve_stdio()),
        Command::ElfSessionV1 { role } => ExitCode::from(elf_session::serve(
            role,
            io::stdin().lock(),
            io::stdout().lock(),
        )),
        Command::SteamosDtbV1 => ExitCode::from(device_tools::steamos_dtb::serve_stdio()),
        Command::CuratedBootV1 { operation } => curated_boot::run(operation),
        Command::Artifact {
            command: ArtifactCommand::PythonV1,
        } => ExitCode::from(artifact_integrity::bridge::serve_stdio()),
        Command::Artifact {
            command: ArtifactCommand::TreeDigestPythonV1,
        } => ExitCode::from(artifact_integrity::bridge::serve_tree_digest_stdio()),
        Command::Artifact {
            command: ArtifactCommand::HeldVmInputV1,
        } => ExitCode::from(artifact_integrity::bridge::serve_held_vm_input_stdio()),
        Command::Artifact {
            command: ArtifactCommand::StaticElfV1,
        } => ExitCode::from(artifact_integrity::bridge::serve_static_elf_stdio()),
        Command::Device { command } => match command {
            DeviceCommand::Assess(args) => emit_result(
                device::assess_with_recovery_manifest(
                    &args.assessment,
                    args.recovery_manifest.as_deref(),
                ),
                format,
            ),
            DeviceCommand::Matrix => emit_result(device::matrix::report(), format),
            DeviceCommand::PythonV1 => emit_result(
                device::python_bridge::run(io::stdin().lock()),
                OutputFormat::Json,
            ),
        },
        Command::Backup { command } => match command {
            BackupCommand::Verify(args) => emit_result(backup::verify(&args), format),
            BackupCommand::AuthorPythonV1 => {
                rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
                ExitCode::from(backup::author::run(io::stdin().lock(), io::stdout().lock()))
            }
        },
        Command::SteamLoaderPreflight(args) => emit_result(steam_loader::inspect(&args), format),
        #[cfg(target_os = "linux")]
        Command::SteamProtonMapping(args) => {
            emit_result(device_tools::proton_mapping::stage(&args), format)
        }
        Command::SteamPackagedSession(args) => {
            emit_result(steam_packaged_session::inspect(&args), format)
        }
        Command::Firmware { command } => match command {
            FirmwareCommand::Verify(args) => emit_result(firmware::verify(&args), format),
            FirmwareCommand::VerifyManifest(args) => {
                emit_result(firmware::verify_manifest(&args), format)
            }
        },
        Command::Hardware { command } => match command {
            HardwareCommand::Inspect(args) => emit_result(hardware::inspect(&args), format),
            HardwareCommand::Video(args) => emit_result(hardware::video(&args), format),
            HardwareCommand::Registration(args) => {
                emit_result(hardware::registration::inspect(&args), format)
            }
            #[cfg(target_os = "linux")]
            HardwareCommand::ObserveUsb(args) => emit_result(
                hardware::usb::observe(&args, || eprintln!("USB observer: ready.")),
                format,
            ),
        },
        Command::Kernel { command } => match command {
            KernelCommand::Check(args) => emit_result(kernel::check(&args), format),
        },
    }
}
