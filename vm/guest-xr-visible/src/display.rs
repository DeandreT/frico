// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Neutral stock X11 window lifecycle for the no-OpenXR baseline capture.

use std::{
    env, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use crate::{
    isolation::{GUEST_GID, GUEST_UID, verify_unprivileged_self},
    process::{Process, check_interrupted, enable_subreaper, handle_signals, reap_adopted},
    wire::{atomic_write, is_valid_display, sleep_checked},
};

const BASE: &str = "/run/gfx";
const XLOGO: &str = "/usr/bin/xlogo";

pub struct DisplayConfig {
    pub base: PathBuf,
    pub display: String,
    pub poll: Duration,
    pub term_grace: Duration,
}

pub fn run() -> io::Result<()> {
    handle_signals()?;
    enable_subreaper()?;
    if !verify_unprivileged_self(GUEST_UID, GUEST_GID) {
        return Err(io::Error::other("unexpected display worker identity"));
    }
    let display = env::var("DISPLAY").map_err(|_| io::Error::other("missing DISPLAY"))?;
    let cfg = DisplayConfig {
        base: PathBuf::from(BASE),
        display,
        poll: Duration::from_millis(200),
        term_grace: Duration::from_secs(5),
    };
    let mut cmd = Command::new(XLOGO);
    cmd.env_clear()
        .envs([
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/run/gfx/home"),
            ("XDG_RUNTIME_DIR", "/run/gfx/runtime"),
            ("LC_ALL", "C"),
            ("DISPLAY", cfg.display.as_str()),
        ])
        .args(["-geometry", "640x240", "-fg", "#202020", "-bg", "#202020"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    run_with(&cfg, &mut cmd)
}

pub fn run_with(cfg: &DisplayConfig, neutral_cmd: &mut Command) -> io::Result<()> {
    if !is_valid_display(&cfg.display) {
        return Err(io::Error::other("unexpected DISPLAY format"));
    }
    atomic_write(
        &cfg.base.join("display"),
        format!("{}\n", cfg.display).as_bytes(),
    )?;

    // A neutral stock window gives the no-OpenXR-client baseline a valid frame.
    let mut neutral = Process::spawn(neutral_cmd)?;
    atomic_write(
        &cfg.base.join("neutral-pid"),
        format!("{}\n", neutral.pid()).as_bytes(),
    )?;

    let baseline_taken = cfg.base.join("baseline-taken");
    while !is_regular(&baseline_taken) {
        check_interrupted()?;
        if neutral.exited()? {
            let _ = neutral.finish();
            return Err(io::Error::other("neutral window exited before baseline"));
        }
        sleep_checked(cfg.poll)?;
    }

    let _ = neutral.terminate(cfg.term_grace)?;
    atomic_write(&cfg.base.join("baseline-ready"), b"yes\n")?;

    let stop = cfg.base.join("stop");
    while !is_regular(&stop) {
        if check_interrupted().is_err() {
            break;
        }
        let _ = sleep_checked(cfg.poll);
    }
    let _ = reap_adopted(Duration::from_secs(2));
    Ok(())
}

fn is_regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}
