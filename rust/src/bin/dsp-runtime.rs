// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
#![forbid(unsafe_code)]

#[path = "dsp/inspect.rs"]
mod inspect;
#[path = "dsp/root.rs"]
mod root;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::inspect::{CheckReport, PrepareReport};
use crate::root::Root;

#[derive(Parser)]
#[command(
    name = "pico4-dsp-runtime",
    about = "Manual PICO 4 SLPI/ADSP checker and sensors-root preparer.",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Hand off the factory gyro tables to a single non-root session account.
    PrepareControllerTables {
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        session_uid: u32,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Read-only DSP/SLPI/audio check.
    Check {
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long, value_enum, default_value_t = Subsystem::All)]
        subsystem: Subsystem,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Prepare a fresh private SLPI sensors root.
    PrepareSensorsRoot {
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
}

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum Subsystem {
    All,
    Slpi,
    Adsp,
}

impl Subsystem {
    fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Slpi => "slpi",
            Self::Adsp => "adsp",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Serialize)]
struct ErrorReport<'a> {
    error: &'a str,
    hardware_verified: bool,
    ok: bool,
}

fn emit(value: &impl Serialize, text: impl FnOnce(), format: Format) {
    match format {
        Format::Text => text(),
        Format::Json => {
            // Match the original sorted schema, independently of Rust field declaration order.
            let result =
                serde_json::to_value(value).and_then(|json| serde_json::to_string_pretty(&json));
            match result {
                Ok(json) => println!("{json}"),
                Err(_) => eprintln!("error: could not serialize report"),
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|err| {
        if err.use_stderr()
            && std::env::args_os()
                .nth(1)
                .is_some_and(|arg| arg == "prepare-controller-tables")
        {
            eprintln!(
                "Invalid controller handoff arguments; see prepare-controller-tables --help."
            );
            std::process::exit(2);
        }
        err.exit()
    });
    let (result, format) = match cli.command {
        Command::PrepareControllerTables {
            root,
            session_uid,
            format,
        } => {
            let result = Root::open(&root).and_then(|root| {
                inspect::require_phoenix(&root)?;
                let count = root.prepare_controller_tables(session_uid)?;
                emit(
                    &serde_json::json!({
                        "schema_version": 1, "ok": true, "tables": count,
                        "hardware_verified": false, "live_tracking_verified": false,
                        "live_imu_or_audio_verified": false,
                    }),
                    || println!("Prepared {count} controller tables. Live tracking unverified."),
                    format,
                );
                Ok(true)
            });
            (result, format)
        }
        Command::Check {
            root,
            subsystem,
            format,
        } => {
            let result = Root::open(&root).map(|root| {
                let report = CheckReport::inspect(&root, subsystem);
                emit(&report, || report.print_text(), format);
                report.static_requirements_met
            });
            (result, format)
        }
        Command::PrepareSensorsRoot {
            root,
            output,
            format,
        } => {
            let result = Root::open(&root).and_then(|root| {
                let report = PrepareReport::prepare(&root, &output)?;
                emit(&report, || report.print_text(), format);
                Ok(true)
            });
            (result, format)
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            let report = ErrorReport {
                error: &error,
                hardware_verified: false,
                ok: false,
            };
            emit(&report, || eprintln!("error: {error}"), format);
            ExitCode::from(2)
        }
    }
}
