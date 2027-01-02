// SPDX-License-Identifier: MIT
//! Steam's native manager log is undated history, independent of the journal.
use crate::{evidence::open_log, update::LIMIT};
use std::{
    fs::{File, Metadata},
    io,
    os::unix::fs::{FileExt, MetadataExt},
};

#[cfg(test)]
mod tests;

const NAME: &str = "systemmanager.txt";
const PERIODIC: &str = "PeriodicUpdateCheck: starting periodic update check";
const CHECK: &str = "CSystemManagerCheckForUpdateJob: starting";
const APPLY: &str = "CSystemManagerApplyUpdateJob: starting";
const CLIENT: &str = "YieldingCheckForUpdateSteamClient: starting check";
const CLIENT_REQ: &str = "YldCheckForClientUpdate: requesting update check";
const CLIENT_NONE: &str = "YieldingCheckForUpdateSteamClient: update check success: available:0";
const CLIENT_AVAILABLE: &str =
    "YieldingCheckForUpdateSteamClient: update check success: available:1";
const OS: &str = "YieldingCheckForUpdateOS: starting check";
const OS_ERROR: &str = "Error: YieldingCheckForUpdateOS: update check error";
const OS_OFFER_PREFIX: &str = "YieldingCheckForUpdateOS: update available to version ";
const OS_CMD_PREFIX: &str = "YieldingCheckForUpdateOS: Command ";
const SKIP_CLIENT: &str = "BYieldingRunAPIJob: skipping update type 1: no update is available";
const SKIP_PREFIX: &str = "BYieldingRunAPIJob: skipping update type ";
const OS_APPLY_START: &str = "YieldingApplyUpdateOS: applying OS update";

#[derive(Clone, Copy, Default, PartialEq)]
enum Check {
    #[default]
    Unknown,
    Started,
    Error,
    Available,
    None,
}

impl Check {
    fn label(self) -> &'static str {
        match self {
            Self::Unknown | Self::Started => "unknown",
            Self::Error => "error",
            Self::Available => "available",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Apply {
    #[default]
    Unknown,
    Partial,
    OsStarted,
}

#[derive(Clone, Copy, PartialEq)]
enum ApplyStage {
    Started,
    OsCheckStarted,
    OsCheckAvailable,
    ClientCheckStarted { requested: bool },
    ClientCheckNone,
    ClientSkipped,
    OsApplyStarted,
}

#[derive(Default)]
struct Job {
    periodic: bool,
    client: Check,
    os: Check,
}

fn line(scope: &str, os: Check, client: Check, coverage: &str, apply: Apply) -> String {
    let (apply_os_check, apply_client_check, os_apply, apply_coverage) = match apply {
        Apply::Unknown => ("unknown", "unknown", "unknown", "unknown"),
        Apply::Partial => ("unknown", "unknown", "unknown", "partial"),
        Apply::OsStarted => ("available", "none", "started", "partial"),
    };
    format!(
        "Steam manager history (boot unknown): scope={scope} os-check={} client-check={} coverage={coverage}\n\
         Steam apply history (boot unknown): os-check={apply_os_check} client-check={apply_client_check} os-apply={os_apply} client-apply=unknown coverage={apply_coverage}",
        os.label(),
        client.label()
    )
}

fn unknown(coverage: &str) -> String {
    let apply = match coverage {
        "partial" => Apply::Partial,
        _ => Apply::Unknown,
    };
    line("unknown", Check::Unknown, Check::Unknown, coverage, apply)
}

#[cfg(test)]
pub(super) fn longest() -> String {
    line(
        "periodic",
        Check::Available,
        Check::Available,
        "observed",
        Apply::Partial,
    )
}

fn os_offer(text: &str) -> bool {
    let Some(version) = text.strip_prefix(OS_OFFER_PREFIX) else {
        return false;
    };
    !version.is_empty()
        && version.len() <= 128
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_helper_tail(text: &str) -> bool {
    text.starts_with("steamos-update: ")
        || text == "steamos-update:"
        || text.starts_with("steamos-update returned: ")
        || text.starts_with("steamos-update-rauc: ")
}

fn apply_in_recheck(stage: Option<ApplyStage>) -> bool {
    matches!(
        stage,
        Some(
            ApplyStage::OsCheckStarted
                | ApplyStage::OsCheckAvailable
                | ApplyStage::ClientCheckStarted { .. }
                | ApplyStage::ClientCheckNone
                | ApplyStage::ClientSkipped
        )
    )
}

fn body(row: &[u8]) -> Option<&str> {
    let row = row.strip_suffix(b"\n")?;
    let row = row.strip_suffix(b"\r").unwrap_or(row);
    if row.len() > 4096 || row.contains(&0) || row.contains(&b'\r') {
        return None;
    }
    let (stamp, text) = row.split_at_checked(22)?;
    stamp
        .iter()
        .zip(b"[0000-00-00 00:00:00] ")
        .all(|(c, k)| {
            if *k == b'0' {
                c.is_ascii_digit()
            } else {
                c == k
            }
        })
        .then_some(())?;
    std::str::from_utf8(text).ok()
}

fn finished(text: &str) -> bool {
    let Some((available, pending)) = text
        .strip_prefix("CSystemManagerCheckForUpdateJob: nAvailable=")
        .and_then(|s| s.split_once(" nRestartPendingCount="))
    else {
        return false;
    };
    [available, pending]
        .iter()
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

// No attempt IDs: never splice separate checks or turn the combined result
// into component evidence. Even a periodic OS failure can end "up to date".
// Apply history recognizes only the evidenced ordered recheck-to-OS-apply
// start sequence and leaves final outcome unknown.
fn summarize(data: &[u8]) -> String {
    let partial = || unknown("partial");
    let mut periodic = false;
    let mut active: Option<Job> = None;
    let mut complete = None;
    let mut active_apply: Option<ApplyStage> = None;
    let mut apply = Apply::Unknown;
    for row in data.split_inclusive(|&b| b == b'\n') {
        if matches!(row, b"\n" | b"\r\n")
            && active.is_none()
            && !periodic
            && !matches!(active_apply, Some(s) if s != ApplyStage::OsApplyStarted)
        {
            continue;
        }
        let Some(text) = body(row) else {
            return partial();
        };
        if periodic && text != CHECK {
            return partial();
        }
        match text {
            PERIODIC if active.is_none() && !apply_in_recheck(active_apply) => {
                if active_apply == Some(ApplyStage::Started) {
                    apply = Apply::Partial;
                }
                active_apply = None;
                periodic = true;
            }
            CHECK if active.is_none() && !apply_in_recheck(active_apply) => {
                if active_apply == Some(ApplyStage::Started) {
                    apply = Apply::Partial;
                }
                active_apply = None;
                active = Some(Job {
                    periodic,
                    ..Job::default()
                });
                periodic = false;
            }
            APPLY
                if active.is_none()
                    && !periodic
                    && matches!(active_apply, None | Some(ApplyStage::OsApplyStarted)) =>
            {
                // Start a fresh attempt and clear any earlier started result.
                active_apply = Some(ApplyStage::Started);
                apply = Apply::Partial;
            }
            PERIODIC | CHECK | APPLY => return partial(),
            _ if finished(text) => {
                let Some(job) = active.take() else {
                    return partial();
                };
                // File order only. Replace the entire check, including unknown
                // components, so no result survives from an earlier attempt.
                complete = Some(job);
            }
            _ if text.starts_with("Client version: ") => {
                if active.is_some() {
                    return partial();
                }
                if matches!(active_apply, Some(s) if s != ApplyStage::OsApplyStarted) {
                    apply = Apply::Partial;
                }
                active_apply = None;
            }
            "udev: shutting down" | "udev: shut down complete" => {
                if active.is_some() {
                    return partial();
                }
                if matches!(active_apply, Some(s) if s != ApplyStage::OsApplyStarted) {
                    apply = Apply::Partial;
                }
                active_apply = None;
            }
            _ if text.starts_with("YieldingCheckForUpdateSteamClient:")
                || text.starts_with("YieldingCheckForUpdateOS:")
                || text.starts_with("Error: YieldingCheckForUpdate") =>
            {
                if let Some(job) = active.as_mut() {
                    match text {
                        CLIENT if job.client == Check::Unknown && job.os == Check::Unknown => {
                            job.client = Check::Started;
                        }
                        CLIENT_NONE if job.client == Check::Started => {
                            job.client = Check::None;
                        }
                        CLIENT_AVAILABLE if job.client == Check::Started => {
                            job.client = Check::Available;
                        }
                        OS if job.os == Check::Unknown && job.client != Check::Started => {
                            job.os = Check::Started;
                        }
                        OS_ERROR if job.os == Check::Started => {
                            job.os = Check::Error;
                        }
                        _ if os_offer(text) && job.os == Check::Started => {
                            job.os = Check::Available;
                        }
                        _ if text.starts_with(OS_CMD_PREFIX) && job.os == Check::Started => {
                            // Suppress command text and status; only explicit native lines count.
                        }
                        _ => return partial(),
                    }
                } else if let Some(stage) = active_apply {
                    match (stage, text) {
                        (ApplyStage::Started, OS) => {
                            active_apply = Some(ApplyStage::OsCheckStarted);
                        }
                        (ApplyStage::OsCheckStarted, _) if text.starts_with(OS_CMD_PREFIX) => {
                            // Suppress command text and status; only explicit OS offer counts.
                        }
                        (ApplyStage::OsCheckStarted, _) if os_offer(text) => {
                            active_apply = Some(ApplyStage::OsCheckAvailable);
                        }
                        (ApplyStage::OsCheckAvailable, CLIENT) => {
                            active_apply =
                                Some(ApplyStage::ClientCheckStarted { requested: false });
                        }
                        (ApplyStage::ClientCheckStarted { .. }, CLIENT_NONE) => {
                            active_apply = Some(ApplyStage::ClientCheckNone);
                        }
                        _ => return partial(),
                    }
                } else {
                    return partial();
                }
            }
            _ if text.starts_with("YldCheckForClientUpdate:") => {
                if let Some(job) = active.as_ref() {
                    if text != CLIENT_REQ || job.client != Check::Started {
                        return partial();
                    }
                } else if let Some(ApplyStage::ClientCheckStarted { requested: false }) =
                    active_apply
                    && text == CLIENT_REQ
                {
                    active_apply = Some(ApplyStage::ClientCheckStarted { requested: true });
                } else {
                    return partial();
                }
            }
            _ if text.starts_with(SKIP_PREFIX) => {
                if active.is_some() || periodic {
                    return partial();
                }
                if active_apply == Some(ApplyStage::ClientCheckNone) && text == SKIP_CLIENT {
                    active_apply = Some(ApplyStage::ClientSkipped);
                } else {
                    active_apply = None;
                    apply = Apply::Partial;
                }
            }
            _ if text.starts_with("YieldingApplyUpdate")
                || text.starts_with("Error: YieldingApplyUpdate")
                || text.starts_with("CSystemManagerApplyUpdateJob:") =>
            {
                if active.is_some() || periodic {
                    return partial();
                }
                if active_apply == Some(ApplyStage::ClientSkipped) && text == OS_APPLY_START {
                    active_apply = Some(ApplyStage::OsApplyStarted);
                    apply = Apply::OsStarted;
                } else {
                    active_apply = None;
                    apply = Apply::Partial;
                }
            }
            _ if is_helper_tail(text) => {
                if active.is_some() || periodic {
                    return partial();
                }
                // Forwarded helper and RAUC text is opaque and never establishes
                // installation, success, failure, code (2) or RAUC cause.
                match active_apply {
                    Some(ApplyStage::OsApplyStarted) => (),
                    Some(_) => {
                        active_apply = None;
                        apply = Apply::Partial;
                    }
                    None if apply == Apply::OsStarted => {
                        apply = Apply::Partial;
                    }
                    None => (),
                }
            }
            _ if text.starts_with("CSystemManagerCheckForUpdateJob: starting")
                || text.starts_with("CSystemManagerCheckForUpdateJob: nAvailable=")
                || text.starts_with("PeriodicUpdateCheck: starting") =>
            {
                return partial();
            }
            _ => (),
        }
    }
    if periodic || active.is_some() {
        return partial();
    }
    let Some(job) = complete else {
        return line("unknown", Check::Unknown, Check::Unknown, "unknown", apply);
    };
    let coverage = if job.os.label() == "unknown" || job.client.label() == "unknown" {
        "partial"
    } else {
        "observed"
    };
    line(
        if job.periodic { "periodic" } else { "check" },
        job.os,
        job.client,
        coverage,
        apply,
    )
}

fn identity(m: &Metadata) -> (u64, u64, u64, i64, i64) {
    (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
}

fn read(home: &impl Fn() -> io::Result<File>, uid: u32) -> io::Result<String> {
    let dir = home()?;
    let (file, before) = open_log(&dir, NAME, uid)?;
    if before.len() > LIMIT {
        return Ok(unknown("partial"));
    }
    let mut bytes = vec![0; before.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    // Keep the original descriptors open until the second lookup. Never
    // join rotated files or trust a snapshot that changed during the read.
    let again = home()?;
    let (_, after) = open_log(&again, NAME, uid)?;
    if identity(&before) != identity(&after)
        || identity(&dir.metadata()?) != identity(&again.metadata()?)
    {
        return Ok(unknown("partial"));
    }
    Ok(summarize(&bytes))
}

pub(super) fn history(home: &impl Fn() -> io::Result<File>, uid: u32) -> String {
    read(home, uid).unwrap_or_else(|_| unknown("unknown"))
}
