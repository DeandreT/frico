// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Explicit handoff to the pinned PICO 4 controller tracker's runtime fallback.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;

use rustix::fs::{self as at, AtFlags, Mode, RenameFlags, StatVfsMountFlags};
use rustix::process::{Uid, geteuid};

use super::{DIR_FLAGS, NewEntries, Node, Root};

const DEST: &str = "pico4-controllers";
const TMPFS_MAGIC: i64 = 0x0102_1994;
const INPUT_ERROR: &str = "Controller calibration unavailable or invalid.";
const OUTPUT_ERROR: &str = "Cannot publish a fresh private controller directory.";

// The station carries 17 bytes. Match only the upstream exporter's 17-character
// stems, restricted to the ASCII alphanumeric names the tracker will consume.
fn candidate(name: &str) -> bool {
    name.strip_suffix(".txt")
        .is_some_and(|stem| stem.len() == 17 && stem.bytes().all(|b| b.is_ascii_alphanumeric()))
}

// pico4_ctrack_calib.cpp reads 100 XYZ triples with these delimiters. Require
// exactly those numbers; don't forward comments, extra fields or non-finite data.
fn valid_table(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut numbers = text
        .split(['[', ']', ',', ' ', '\t', '\r', '\n'])
        .filter(|s| !s.is_empty());
    let mut usable = false;
    for _ in 0..100 {
        let mut norm_sq = 0.0;
        for _ in 0..3 {
            let Some(value) = numbers.next().and_then(|n| n.parse::<f64>().ok()) else {
                return false;
            };
            if !value.is_finite() {
                return false;
            }
            norm_sq += value * value;
        }
        // The orientation controller ignores blank and outlier bins.
        usable |= norm_sq > 0.0 && norm_sq.sqrt() <= 0.15;
    }
    usable && numbers.next().is_none()
}

fn trusted_parent(fd: &OwnedFd) -> Result<(), String> {
    let st = at::fstat(fd).map_err(|_| OUTPUT_ERROR)?;
    if (st.st_uid != 0 && st.st_uid != geteuid().as_raw()) || st.st_mode & 0o022 != 0 {
        return Err(OUTPUT_ERROR.into());
    }
    Ok(())
}

fn readonly(node: &Node) -> bool {
    at::fstatvfs(&node.fd).is_ok_and(|fs| fs.f_flag.contains(StatVfsMountFlags::RDONLY))
}

impl Root {
    fn controller_source(&self) -> Result<Node, &'static str> {
        // SteamOS may alias /mnt to /var/mnt. Never follow a link below it.
        let mnt = self.resolve("mnt")?;
        if !matches!(mnt.relative.to_str(), Some("mnt" | "var/mnt")) {
            return Err(INPUT_ERROR);
        }
        let persist = mnt.child("vendor")?.child("persist")?;
        let pvr = persist.child("pvr")?;
        if !self.synthetic() && (!readonly(&persist) || !readonly(&pvr)) {
            return Err(INPUT_ERROR);
        }
        Ok(pvr)
    }

    pub fn prepare_controller_tables(&self, session_uid: u32) -> Result<usize, String> {
        let caller = geteuid();
        // Never accept an alternate input root for privileged publication.
        if matches!(session_uid, 0 | u32::MAX)
            || (self.synthetic() && (caller.is_root() || session_uid != caller.as_raw()))
            || (!self.synthetic() && !caller.is_root())
        {
            return Err("Requires the operator and a designated non-root session UID.".into());
        }
        let owner = Uid::from_raw(session_uid);
        let pvr = self.controller_source().map_err(|_| INPUT_ERROR)?;
        let names = pvr.names(512).map_err(|_| INPUT_ERROR)?;
        let pair: Vec<_> = names
            .iter()
            .filter_map(|s| s.to_str())
            .filter(|s| candidate(s))
            .collect();
        if pair.len() != 2 {
            return Err("Expected an unambiguous pair of controller tables.".into());
        }
        let mut tables = Vec::new();
        for name in pair {
            let node = pvr.child(name).map_err(|_| INPUT_ERROR)?;
            let st = at::fstat(&node.fd).map_err(|_| INPUT_ERROR)?;
            if st.st_nlink != 1 || (!self.synthetic() && !readonly(&node)) {
                return Err(INPUT_ERROR.into());
            }
            let bytes = node.read(32 * 1024, false).map_err(|_| INPUT_ERROR)?;
            if !valid_table(&bytes) {
                return Err(INPUT_ERROR.into());
            }
            tables.push((name, bytes));
        }

        trusted_parent(&self.fd)?;
        let run =
            at::openat(&self.fd, "run", DIR_FLAGS, Mode::empty()).map_err(|_| OUTPUT_ERROR)?;
        trusted_parent(&run)?;
        if !self.synthetic() && at::fstatfs(&run).map_err(|_| OUTPUT_ERROR)?.f_type != TMPFS_MAGIC {
            return Err("Controller handoff requires a volatile runtime directory.".into());
        }
        // The outer operator-only directory hides the handoff even after chown.
        // NewEntries rolls back only fresh entries on any error, including EEXIST.
        let mut outer = NewEntries::default();
        let staging = outer.mkdir(&run, OsStr::new(".frico-controller-staging"))?;
        let mut entries = NewEntries::default();
        let output = entries.mkdir(&staging, OsStr::new(DEST))?;
        for (name, bytes) in &tables {
            let mut file = File::from(entries.create(&output, OsStr::new(name))?);
            file.write_all(bytes).map_err(|_| OUTPUT_ERROR)?;
            at::fchmod(&file, Mode::RUSR).map_err(|_| OUTPUT_ERROR)?;
            if caller != owner {
                at::fchown(&file, Some(owner), None).map_err(|_| OUTPUT_ERROR)?;
            }
        }
        if caller != owner {
            at::chownat(&staging, DEST, Some(owner), None, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| OUTPUT_ERROR)?;
        }
        at::renameat_with(&staging, DEST, &run, DEST, RenameFlags::NOREPLACE)
            .map_err(|_| OUTPUT_ERROR)?;
        entries.0.clear();
        Ok(tables.len())
    }
}
