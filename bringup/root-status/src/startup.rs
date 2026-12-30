// SPDX-License-Identifier: MIT
//! Fixed Phoenix startup evidence. No writable files or session operations.
use crate::steamvr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) mod logs;
#[cfg(all(feature = "startup2", not(feature = "display-test")))]
pub(crate) mod named;
mod system;
#[cfg(test)]
mod tests;
pub(crate) mod tracking;

pub(super) fn run(args: &[&str], limit: u64) -> Option<Vec<u8>> {
    run_checked(args, limit).ok()
}

pub(super) fn run_checked(args: &[&str], limit: u64) -> Result<Vec<u8>, &'static str> {
    let mut child = Command::new(args[0])
        .args(&args[1..])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "spawn")?;
    let mut data = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or("io")?
        .take(limit + 1)
        .read_to_end(&mut data);
    let status = child.wait().map_err(|_| "io")?;
    read.map_err(|_| "io")?;
    if data.len() as u64 > limit {
        return Err("size");
    }
    match status.code() {
        Some(0) => Ok(data),
        Some(124) => Err("exit124"),
        _ => Err("query"),
    }
}

fn node(prefix: &str) -> Option<PathBuf> {
    let mut found = None;
    for entry in fs::read_dir("/sys/class/drm").ok()?.take(128) {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if !name
            .to_str()?
            .strip_prefix(prefix)
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit()) && !v.is_empty())
            || !fs::read_link(entry.path().join("device/driver"))
                .is_ok_and(|p| p.ends_with("msm_dpu"))
        {
            continue;
        }
        let path = Path::new("/dev/dri").join(name);
        let meta = path.symlink_metadata().ok()?;
        if found.is_some()
            || !meta.file_type().is_char_device()
            || libc::major(meta.rdev()) != 226
            || fs::read_to_string(entry.path().join("dev")).ok()?.trim()
                != format!("226:{}", libc::minor(meta.rdev()))
        {
            return None;
        }
        found = Some(path);
    }
    found
}

fn part(user: bool) -> Option<String> {
    let mut args = vec!["/usr/bin/timeout", "-k", "0.2", "1.5"];
    if user {
        args.extend([
            "/usr/bin/setpriv",
            "--reuid=steamos",
            "--regid=steamos",
            "--init-groups",
        ]);
    }
    args.extend([
        "/usr/lib/frico/root-status",
        if user {
            "--startup-files"
        } else {
            "--startup-system"
        },
    ]);
    let data = run(&args, if user { 360 } else { 610 })?;
    data.iter()
        .all(|b| b.is_ascii_digit() || b" /?-".contains(b))
        .then(|| String::from_utf8(data).unwrap())
}

pub(super) fn snapshot() -> String {
    // Independent time budgets: a slow journal must not erase a rotated log.
    let files = part(true);
    let system = part(false);
    format!(
        "{} {}",
        files.as_deref().unwrap_or("unavailable"),
        system.as_deref().unwrap_or("unavailable")
    )
}

pub(super) fn helper(arg: &str) -> io::Result<()> {
    if arg == "--startup-files" {
        // SAFETY: credential queries have no pointer arguments.
        if unsafe { libc::getuid() != 1000 || libc::geteuid() != 1000 } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        print!("{}", logs::sample());
    } else {
        print!("{}", system::sample());
    }
    Ok(())
}
