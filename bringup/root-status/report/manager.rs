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
const OS: &str = "YieldingCheckForUpdateOS: starting check";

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

#[derive(Default)]
struct Job {
    periodic: bool,
    client: Check,
    os: Check,
}

fn line(scope: &str, os: Check, client: Check, coverage: &str, apply: &str) -> String {
    format!(
        "Steam manager history (boot unknown): scope={scope} os-check={} client-check={} coverage={coverage}\n\
         Steam apply history (boot unknown): os-check=unknown client-check=unknown os-apply=unknown client-apply=unknown coverage={apply}",
        os.label(),
        client.label()
    )
}

fn unknown(coverage: &str) -> String {
    line(
        "unknown",
        Check::Unknown,
        Check::Unknown,
        coverage,
        coverage,
    )
}

#[cfg(test)]
pub(super) fn longest() -> String {
    line(
        "periodic",
        Check::Unknown,
        Check::Available,
        "observed",
        "partial",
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
fn summarize(data: &[u8]) -> String {
    let partial = || unknown("partial");
    let mut periodic = false;
    let mut active: Option<Job> = None;
    let mut complete = None;
    let mut apply = "unknown";
    for row in data.split_inclusive(|&b| b == b'\n') {
        if matches!(row, b"\n" | b"\r\n") && active.is_none() && !periodic {
            continue;
        }
        let Some(text) = body(row) else {
            return partial();
        };
        if periodic && text != CHECK {
            return partial();
        }
        match text {
            PERIODIC if active.is_none() => periodic = true,
            CHECK if active.is_none() => {
                active = Some(Job {
                    periodic,
                    ..Job::default()
                });
                periodic = false;
            }
            APPLY if active.is_none() => apply = "partial",
            PERIODIC | CHECK | APPLY => return partial(),
            _ if finished(text) => {
                let Some(job) = active.take() else {
                    return partial();
                };
                // File order only. Replace the entire check, including unknown
                // components, so no result survives from an earlier attempt.
                complete = Some(job);
            }
            _ if active.is_some() && text.starts_with("Client version: ") => return partial(),
            _ if text.starts_with("YieldingCheckForUpdateSteamClient:")
                || text.starts_with("YieldingCheckForUpdateOS:")
                || text.starts_with("Error: YieldingCheckForUpdate") =>
            {
                let Some(job) = active.as_mut() else {
                    return partial();
                };
                match text {
                    CLIENT if job.client == Check::Unknown && job.os == Check::Unknown => {
                        job.client = Check::Started
                    }
                    "YieldingCheckForUpdateSteamClient: update check success: available:0"
                        if job.client == Check::Started =>
                    {
                        job.client = Check::None
                    }
                    "YieldingCheckForUpdateSteamClient: update check success: available:1"
                        if job.client == Check::Started =>
                    {
                        job.client = Check::Available
                    }
                    OS if job.os == Check::Unknown && job.client != Check::Started => {
                        job.os = Check::Started
                    }
                    "Error: YieldingCheckForUpdateOS: update check error"
                        if job.os == Check::Started =>
                    {
                        job.os = Check::Error
                    }
                    _ if text.starts_with("YieldingCheckForUpdateOS: Command ")
                        && job.os == Check::Started =>
                    {
                        // Suppress command text and status; only the native error counts.
                    }
                    _ => return partial(),
                }
            }
            _ if text.starts_with("YieldingApplyUpdate")
                || text.starts_with("Error: YieldingApplyUpdate")
                || text.starts_with("CSystemManagerApplyUpdateJob:") =>
            {
                if active.is_some() {
                    return partial();
                }
                apply = "partial";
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
