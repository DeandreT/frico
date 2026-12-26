// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgGroup, Parser, Subcommand, error::ErrorKind};
use firmware_image::{ComponentSet, Mode, Verification, run};

#[derive(Parser)]
#[command(about = "Offline PICO 4 firmware inventory, private staging and comparison")]
struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Inventory(Input),
    Stage(Input),
    Compare {
        #[command(flatten)]
        input: Input,
        #[arg(long)]
        firmware_stage: PathBuf,
    },
    #[command(hide = true, name = "python-v1")]
    PythonV1,
}

#[derive(clap::Args)]
#[command(group(ArgGroup::new("verification").required(true).args(["expected_sha256", "expected_component_set"])))]
struct Input {
    #[arg(long)]
    ota: PathBuf,
    #[arg(long)]
    expected_target: String,
    #[arg(long)]
    expected_version: String,
    #[arg(long)]
    expected_sha256: Option<String>,
    #[arg(long)]
    expected_component_set: Option<ComponentSet>,
    #[arg(long)]
    bluetooth: bool,
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(error) if error.kind() == ErrorKind::DisplayHelp => {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(_) => {
            eprintln!("Firmware staging refused: invalid arguments; use --help");
            return ExitCode::from(2);
        }
    };
    let (args, mode) = match &options.command {
        Command::Inventory(args) | Command::Stage(args) => {
            if matches!(options.command, Command::Stage(_)) != args.output.is_some() {
                eprintln!("Firmware staging refused: --output is required only for stage");
                return ExitCode::FAILURE;
            }
            (
                args,
                args.output.as_deref().map_or(Mode::Inventory, Mode::Stage),
            )
        }
        Command::Compare {
            input,
            firmware_stage,
        } => {
            if input.output.is_some() {
                eprintln!("Firmware comparison refused");
                return ExitCode::FAILURE;
            }
            (input, Mode::Compare(firmware_stage))
        }
        Command::PythonV1 => {
            return ExitCode::from(firmware_image::bridge::serve(
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            ));
        }
    };
    let refuse = |error: firmware_image::Error| {
        if matches!(options.command, Command::Compare { .. }) {
            eprintln!("Firmware comparison refused");
        } else {
            eprintln!("Firmware staging refused: {error}");
        }
        ExitCode::FAILURE
    };
    let verification = if let Some(variant) = args.expected_component_set {
        Verification::Components(variant)
    } else if let Some(digest) = &args.expected_sha256 {
        match Verification::whole_archive(digest) {
            Ok(verification) => verification,
            Err(error) => return refuse(error),
        }
    } else {
        eprintln!("Firmware staging refused: verification is required");
        return ExitCode::from(2);
    };
    let report = match run(
        &args.ota,
        &args.expected_target,
        &args.expected_version,
        verification,
        args.bluetooth,
        mode,
    ) {
        Ok(report) => report,
        Err(error) => return refuse(error),
    };
    if std::io::stdout().lock().write_all(&report).is_err() {
        eprintln!("Could not write the inventory report");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
