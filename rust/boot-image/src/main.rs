// SPDX-License-Identifier: MIT
//! Host-only command line for the offline Rust packaging engine.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use boot_image::{Action, DEFAULT_ARGS, KernelFormat, Options, run};
use clap::{Args, Parser, Subcommand, error::ErrorKind};

#[derive(Parser)]
#[command(about = "Pack or verify a Frico offline Android v2 diagnostics image")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Common {
    #[arg(long)]
    kernel_bundle: PathBuf,
    #[arg(long, help = "Trusted receipt from the independently run kernel audit")]
    kernel_audit: PathBuf,
    #[arg(long)]
    init: PathBuf,
    #[arg(long)]
    init_sha256: String,
    #[arg(long, value_enum, default_value = "raw")]
    kernel_format: KernelFormat,
    #[arg(long)]
    layout: Option<PathBuf>,
    /// Use A8110 Android v2 header metadata; runtime placement depends on the loader.
    #[arg(long, conflicts_with = "layout")]
    phoenix_stock_header: bool,
    #[arg(long, default_value = DEFAULT_ARGS, allow_hyphen_values = true)]
    cmdline: String,
}

#[derive(Subcommand)]
enum Command {
    Pack {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        boot_image: PathBuf,
        #[arg(long, conflicts_with_all = ["handoff_evidence", "handoff_dtb"])]
        extract_to: Option<PathBuf>,
        #[arg(long)]
        handoff_evidence: Option<PathBuf>,
        #[arg(long, requires = "handoff_evidence", conflicts_with = "extract_to")]
        handoff_dtb: Option<PathBuf>,
    },
    #[command(name = "python-v1", hide = true)]
    PythonV1,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return if error.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(_) => {
            eprintln!("boot-image: invalid arguments; see --help");
            return ExitCode::FAILURE;
        }
    };
    let (common, action) = match cli.command {
        Command::Pack { common, output } => (common, Action::Pack { output }),
        Command::Verify {
            common,
            boot_image,
            extract_to,
            handoff_evidence,
            handoff_dtb,
        } => (
            common,
            Action::Verify {
                boot_image,
                extract_to,
                handoff_evidence,
                handoff_dtb,
            },
        ),
        Command::PythonV1 => {
            return ExitCode::from(boot_image::python_v1(
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
    };
    match run(Options {
        kernel_bundle: common.kernel_bundle,
        kernel_audit: common.kernel_audit,
        init: common.init,
        init_sha256: common.init_sha256,
        kernel_format: common.kernel_format,
        layout: common.layout,
        phoenix_stock_header: common.phoenix_stock_header,
        cmdline: common.cmdline,
        action,
    }) {
        Ok(report) => {
            let mut output = io::stdout().lock();
            if serde_json::to_writer_pretty(&mut output, &report).is_err()
                || writeln!(output).is_err()
            {
                eprintln!("boot-image: could not write verification report");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("boot-image: {error}");
            ExitCode::FAILURE
        }
    }
}
