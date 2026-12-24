// SPDX-License-Identifier: MIT

use std::path::PathBuf;

use artifact_integrity::loader_preflight::{ClientEntry, Report, inspect_synthetic_arm64_v1};
use clap::{Args as ClapArgs, ValueEnum};

use crate::common::{FricoError, TextRender};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Policy {
    #[value(name = "synthetic-arm64-v1")]
    SyntheticArm64V1,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SteamEntry {
    Direct,
    #[value(name = "usr-bin-steam")]
    UsrBinSteam,
}

#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Explicit, isolated system tree. Never use the live system root.
    #[arg(long)]
    root: PathBuf,
    /// Required opt-in to the bounded synthetic policy.
    #[arg(long, value_enum)]
    policy: Policy,
    /// Choose the synthetic direct main or the fixed launcher alias.
    #[arg(long, value_enum, default_value_t = SteamEntry::Direct)]
    client_entry: SteamEntry,
}

pub fn inspect(args: &Args) -> Result<Report, FricoError> {
    let entry = match args.client_entry {
        SteamEntry::Direct => ClientEntry::Direct,
        SteamEntry::UsrBinSteam => ClientEntry::UsrBinSteam,
    };
    match args.policy {
        Policy::SyntheticArm64V1 => inspect_synthetic_arm64_v1(&args.root, entry),
    }
    .map_err(|reason| {
        FricoError::new(
            reason.as_str(),
            "The explicit synthetic input root was refused.",
        )
    })
}

impl TextRender for Report {
    fn render_text(&self) -> String {
        let mut lines = vec![
            format!("Synthetic loader policy: {}", self.policy),
            format!("Bootstrap archive header: {}", self.archive.as_str()),
        ];
        for item in &self.programs {
            lines.push(format!(
                "{}: launcher={}, main={}, interpreter={}, closure={} ({} objects, {} dependency edges)",
                item.role, item.launcher.as_str(), item.main.as_str(), item.interpreter.as_str(),
                item.closure.as_str(), item.objects_checked, item.dependency_edges_checked,
            ));
        }
        lines.push("Static prerequisites only. Runtime not verified; no input executed.".into());
        lines.join("\n")
    }

    fn exit_code(&self) -> u8 {
        if self.passed { 0 } else { 2 }
    }
}
