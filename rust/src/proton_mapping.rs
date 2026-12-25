// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Opt-in offline PICO 4 compatibility mapping for explicitly staged copies.

mod vdf;

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Component, PathBuf};

use rustix::fs::{self, AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags};
use rustix::process::geteuid;
use serde::Serialize;

use crate::common::{FricoError, TextRender};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_LOGS: usize = 4;
const MAX_APPS: usize = 50_000;
const MAX_DEPTH: usize = 64;
const STAGE: FricoError = FricoError::new(
    "INVALID_STAGE",
    "Use a private, owned staging directory and distinct plain file names.",
);
const INPUT: FricoError = FricoError::new(
    "INVALID_STAGED_INPUT",
    "Expected bounded, owned, single-link regular UTF-8 files in the stage.",
);
const LOG: FricoError = FricoError::new(
    "INVALID_COMPAT_LOG",
    "Malformed or excessive compatibility recommendations.",
);
const OUTPUT: FricoError = FricoError::new(
    "STAGE_OUTPUT_FAILED",
    "Cannot publish a fresh private output in this stage.",
);

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Absolute, private offline directory named frico-proton-stage (no symlinks).
    #[arg(long)]
    pub stage: PathBuf,
    /// Staged config file name only.
    #[arg(long)]
    pub config: String,
    /// Staged compatibility log name; repeat oldest first.
    #[arg(long = "log", required = true)]
    pub logs: Vec<String>,
    /// Fresh output file name in the same stage.
    #[arg(long)]
    pub output: String,
}

#[derive(Serialize)]
pub struct Report {
    staged_only: bool,
    log_count: usize,
    recommended_apps: usize,
    experimental_arm64: usize,
    already_mapped: usize,
    added: usize,
    max_logs: usize,
    max_bytes_per_file: usize,
    max_recommended_apps: usize,
    max_vdf_depth: usize,
}

impl TextRender for Report {
    fn render_text(&self) -> String {
        format!(
            "Staged only; logs: {}; recommended apps: {}; Experimental ARM64: {}; already mapped among those: {}; added: {}. Limits: {} logs, {} bytes/file, {} recommended apps, VDF depth {}.",
            self.log_count,
            self.recommended_apps,
            self.experimental_arm64,
            self.already_mapped,
            self.added,
            self.max_logs,
            self.max_bytes_per_file,
            self.max_recommended_apps,
            self.max_vdf_depth
        )
    }
}

fn directory(args: &Args) -> Result<File, FricoError> {
    let mut names = HashSet::new();
    for name in [&args.config, &args.output].into_iter().chain(&args.logs) {
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err(STAGE);
        }
    }
    let path = &args.stage;
    if !(1..=MAX_LOGS).contains(&args.logs.len())
        || !path.is_absolute()
        || path.file_name().is_none_or(|s| s != "frico-proton-stage")
        || path.components().any(|part| match part {
            Component::RootDir => false,
            Component::Normal(name) => matches!(
                name.to_ascii_lowercase().to_str(),
                Some(
                    "home"
                        | "root"
                        | "steam"
                        | ".steam"
                        | ".local"
                        | "proc"
                        | "sys"
                        | "dev"
                        | "run"
                )
            ),
            _ => true,
        })
    {
        return Err(STAGE);
    }
    let dir = fs::openat2(
        CWD,
        path,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| STAGE)?;
    let meta = fs::fstat(&dir).map_err(|_| STAGE)?;
    if meta.st_uid != geteuid().as_raw() || meta.st_mode & 0o077 != 0 {
        return Err(STAGE);
    }
    Ok(dir.into())
}

fn read(dir: &File, name: &str) -> Result<String, FricoError> {
    let fd = fs::openat2(
        dir,
        name,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| INPUT)?;
    let meta = fs::fstat(&fd).map_err(|_| INPUT)?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
        || meta.st_uid != geteuid().as_raw()
        || meta.st_nlink != 1
        || meta.st_size as u64 > MAX_BYTES as u64
    {
        return Err(INPUT);
    }
    // Only reopen the checked inode; never open a device or wait on a FIFO.
    let file = File::open(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|_| INPUT)?;
    let mut text = String::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| INPUT)?;
    if text.len() != meta.st_size as usize || text.contains('\0') {
        return Err(INPUT);
    }
    Ok(text)
}

fn publish(dir: &File, name: &str, bytes: &[u8]) -> Result<(), FricoError> {
    // Unnamed until complete. A failed link (including EEXIST) drops the inode.
    let fd = fs::openat(
        dir,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| OUTPUT)?;
    let mut file = File::from(fd);
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| OUTPUT)?;
    let source = format!("/proc/self/fd/{}", file.as_raw_fd());
    fs::linkat(CWD, source, dir, name, AtFlags::SYMLINK_FOLLOW).map_err(|_| OUTPUT)
}

fn number(text: &str) -> Option<u32> {
    let n = text.parse::<u32>().ok()?;
    (n.to_string() == text).then_some(n)
}

fn recommendations(text: &str, latest: &mut BTreeMap<u32, bool>) -> Result<(), FricoError> {
    const MARKER: &str = "Recording non-user mapping";
    for line in text.lines() {
        let Some((prefix, rest)) = line.split_once(MARKER) else {
            if line.contains("Recording non-user") {
                return Err(LOG);
            }
            continue;
        };
        let prefix = prefix.trim();
        if !(prefix.is_empty() || (prefix.starts_with('[') && prefix.ends_with(']'))) {
            return Err(LOG);
        }
        let mut words = rest.split_ascii_whitespace();
        let [
            Some("for"),
            Some(app),
            Some("at"),
            Some("priority"),
            Some(priority),
            Some("to"),
            Some("tool"),
            Some(tool),
            None,
        ] = std::array::from_fn(|_| words.next())
        else {
            return Err(LOG);
        };
        let id = number(app).ok_or(LOG)?;
        if !rest.starts_with(' ')
            || number(priority).is_none()
            || !tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(LOG);
        }
        if id != 0 && id != u32::MAX {
            latest.insert(id, tool == "proton-experimental-arm64");
            if latest.len() > MAX_APPS {
                return Err(LOG);
            }
        }
    }
    Ok(())
}

pub fn stage(args: &Args) -> Result<Report, FricoError> {
    let dir = directory(args)?;
    let config = read(&dir, &args.config)?;
    let mut latest = BTreeMap::new();
    for log in &args.logs {
        recommendations(&read(&dir, log)?, &mut latest)?;
    }
    let recommended_apps = latest.len();
    latest.retain(|_, experimental| *experimental);
    let experimental_arm64 = latest.len();
    let (output, added) = vdf::insert(&config, latest)?;
    publish(&dir, &args.output, output.as_bytes())?;
    Ok(Report {
        staged_only: true,
        log_count: args.logs.len(),
        recommended_apps,
        experimental_arm64,
        already_mapped: experimental_arm64 - added,
        added,
        max_logs: MAX_LOGS,
        max_bytes_per_file: MAX_BYTES,
        max_recommended_apps: MAX_APPS,
        max_vdf_depth: MAX_DEPTH,
    })
}
