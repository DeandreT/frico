// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline host CLI for checking the pinned MIT `deckard-steamvr-session` `1.6.1-8`
//! packaged session files, required directly referenced support helpers, and independent
//! system-wide conflict/override markers inside an isolated OS root directory.

use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use artifact_integrity::system_observation::{
    HostPackagedSessionObservation, PACKAGED_POLICY, inspect_packaged_session_host,
};
use clap::Args as ClapArgs;
use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, fstatfs, openat2};
use rustix::io::Errno;
use serde::Serialize;

use crate::common::{FricoError, TextRender};

pub const REPORT_SCHEMA: &str = "frico.rs.steam_packaged_session.v1";
pub const PACKAGE_PIN: &str = "deckard-steamvr-session 1.6.1-8 (aarch64)";

const MAX_ROOT_PATH_BYTES: usize = 4096;
const MAX_SEGMENT_BYTES: usize = 255;

const FORBIDDEN_ROOT_PREFIXES: [&str; 6] = ["/home", "/root", "/var/home", "/proc", "/sys", "/dev"];

// Linux virtual pseudo-filesystems that can never represent an offline OS root.
const VIRTUAL_FS_MAGICS: [u64; 7] = [
    0x0000_9fa0, // PROC_SUPER_MAGIC
    0x6265_6572, // SYSFS_MAGIC
    0x6462_6720, // DEBUGFS_MAGIC
    0x7472_6163, // TRACEFS_MAGIC
    0x7363_6673, // SECURITYFS_MAGIC
    0x0027_e0eb, // CGROUP_SUPER_MAGIC
    0x6367_7270, // CGROUP2_SUPER_MAGIC
];

#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Absolute, isolated OS root directory without symlinks. Never pass the live root.
    #[arg(long)]
    pub root: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    ExactMatchClear,
    MatchedWithConflicts,
    MissingOrMismatch,
    UnsafeOrInconclusive,
}

impl Outcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactMatchClear => "exact_match_clear",
            Self::MatchedWithConflicts => "matched_with_conflicts",
            Self::MissingOrMismatch => "missing_or_mismatch",
            Self::UnsafeOrInconclusive => "unsafe_or_inconclusive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackagedMembers {
    pub sddm_dropin: &'static str,
    pub wayland_desktop: &'static str,
    pub session_launcher: &'static str,
    pub session_target: &'static str,
    pub session_service: &'static str,
    pub gamescope_session: &'static str,
    pub gamescope_onready: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequiredHelpers {
    pub mesavars_env: &'static str,
    pub gamescope_cleanup: &'static str,
    pub gamescope_env_list: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConflictChecks {
    pub sddm_vendor_configs: &'static str,
    pub sddm_etc_configs: &'static str,
    pub desktop_duplicates: &'static str,
    pub systemd_unit_overrides: &'static str,
    pub systemd_broad_dropins: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub policy: &'static str,
    pub package_pin: &'static str,
    pub status: Outcome,
    pub passed: bool,
    pub packaged_files: &'static str,
    pub required_helpers: &'static str,
    pub conflicts_clear: bool,
    pub members: PackagedMembers,
    pub helpers: RequiredHelpers,
    pub conflicts: ConflictChecks,
    pub inputs_executed: bool,
    pub effective_startup_verified: bool,
    pub client_or_runtime_verified: bool,
    pub physical_hardware_verified: bool,
}

impl TextRender for Report {
    fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Packaged session policy: {} ({})",
            self.policy, self.package_pin
        );
        let _ = writeln!(
            out,
            "Outcome: {} (passed={}, packaged_files={}, required_helpers={}, conflicts_clear={})",
            self.status.as_str(),
            self.passed,
            self.packaged_files,
            self.required_helpers,
            self.conflicts_clear,
        );
        out.push_str("Members (7):\n");
        let _ = writeln!(out, "  sddm_dropin: {}", self.members.sddm_dropin);
        let _ = writeln!(out, "  wayland_desktop: {}", self.members.wayland_desktop);
        let _ = writeln!(out, "  session_launcher: {}", self.members.session_launcher);
        let _ = writeln!(out, "  session_target: {}", self.members.session_target);
        let _ = writeln!(out, "  session_service: {}", self.members.session_service);
        let _ = writeln!(
            out,
            "  gamescope_session: {}",
            self.members.gamescope_session
        );
        let _ = writeln!(
            out,
            "  gamescope_onready: {}",
            self.members.gamescope_onready
        );
        out.push_str("Required helpers (3):\n");
        let _ = writeln!(out, "  mesavars_env: {}", self.helpers.mesavars_env);
        let _ = writeln!(
            out,
            "  gamescope_cleanup: {}",
            self.helpers.gamescope_cleanup
        );
        let _ = writeln!(
            out,
            "  gamescope_env_list: {}",
            self.helpers.gamescope_env_list
        );
        out.push_str("Independent conflict checks (5):\n");
        let _ = writeln!(
            out,
            "  sddm_vendor_configs: {}",
            self.conflicts.sddm_vendor_configs
        );
        let _ = writeln!(
            out,
            "  sddm_etc_configs: {}",
            self.conflicts.sddm_etc_configs
        );
        let _ = writeln!(
            out,
            "  desktop_duplicates: {}",
            self.conflicts.desktop_duplicates
        );
        let _ = writeln!(
            out,
            "  systemd_unit_overrides: {}",
            self.conflicts.systemd_unit_overrides
        );
        let _ = writeln!(
            out,
            "  systemd_broad_dropins: {}",
            self.conflicts.systemd_broad_dropins
        );
        out.push_str(
            "Static packaged configuration check only; inputs never executed, and effective startup, client, runtime, and hardware remain unverified.",
        );
        out
    }

    fn exit_code(&self) -> u8 {
        if self.passed { 0 } else { 2 }
    }
}

fn is_forbidden_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || matches!(
            ch,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn normalize_isolated_root(path: &Path) -> Result<&str, FricoError> {
    let text = path.to_str().ok_or_else(|| {
        FricoError::new("unsafe_root", "The isolated root path must be valid UTF-8.")
    })?;
    if text.is_empty() || text.len() > MAX_ROOT_PATH_BYTES {
        return Err(FricoError::new(
            "unsafe_root",
            "The isolated root path is empty or exceeds the maximum length.",
        ));
    }
    if text.chars().any(is_forbidden_char) {
        return Err(FricoError::new(
            "unsafe_root",
            "The isolated root path contains disallowed control or directional characters.",
        ));
    }
    if !text.starts_with('/') {
        return Err(FricoError::new(
            "unsafe_root",
            "The isolated root path must be absolute.",
        ));
    }
    if text.contains("//") {
        return Err(FricoError::new(
            "unsafe_root",
            "The isolated root path must not contain repeated slashes.",
        ));
    }
    let clean = text.strip_suffix('/').unwrap_or(text);
    if clean.is_empty() {
        return Err(FricoError::new(
            "unsafe_root",
            "Refusing the live system root.",
        ));
    }
    for segment in clean[1..].split('/') {
        if segment.is_empty() || matches!(segment, "." | "..") || segment.len() > MAX_SEGMENT_BYTES
        {
            return Err(FricoError::new(
                "unsafe_root",
                "The isolated root path contains a traversal or invalid path component.",
            ));
        }
    }
    if FORBIDDEN_ROOT_PREFIXES.iter().any(|prefix| {
        clean == *prefix
            || clean
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return Err(FricoError::new(
            "unsafe_root",
            "Refusing private home or kernel virtual paths as an isolated root.",
        ));
    }
    Ok(clean)
}

fn open_isolated_root(clean: &str) -> Result<(OwnedFd, (u64, u64)), FricoError> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let slash_fd = rustix::io::retry_on_intr(|| {
        openat2(
            CWD,
            "/",
            dir_flags,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
    })
    .map_err(|err| {
        if err == Errno::NOSYS {
            FricoError::new(
                "openat2_unsupported",
                "Kernel openat2 confinement is unavailable on this host.",
            )
        } else {
            FricoError::new(
                "unsafe_root",
                "Unable to open filesystem root for confined root verification.",
            )
        }
    })?;
    let slash_st = fstat(&slash_fd).map_err(|_| {
        FricoError::new("unsafe_root", "Unable to inspect filesystem root identity.")
    })?;
    let live_root_id = (slash_st.st_dev, slash_st.st_ino);

    let step_flags = dir_flags | OFlags::NOFOLLOW;
    let step_resolve =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let mut cur_fd = slash_fd;
    for segment in clean[1..].split('/') {
        let next_fd = rustix::io::retry_on_intr(|| {
            openat2(&cur_fd, segment, step_flags, Mode::empty(), step_resolve)
        })
        .map_err(|err| match err {
            Errno::NOSYS => FricoError::new(
                "openat2_unsupported",
                "Kernel openat2 confinement is unavailable on this host.",
            ),
            Errno::NOENT => FricoError::new(
                "missing_root",
                "The isolated root directory does not exist.",
            ),
            Errno::LOOP => FricoError::new(
                "unsafe_root",
                "Refusing a symlink component in the isolated root path.",
            ),
            Errno::NOTDIR => FricoError::new(
                "unsafe_root",
                "The isolated root path must reference directories only.",
            ),
            Errno::ACCESS | Errno::PERM => FricoError::new(
                "unreadable_root",
                "Permission denied while opening the isolated root directory.",
            ),
            _ => FricoError::new(
                "unsafe_root",
                "Refusing an unsafe or unreadable isolated root path.",
            ),
        })?;
        let st = fstat(&next_fd).map_err(|_| {
            FricoError::new(
                "unsafe_root",
                "Unable to inspect isolated root directory metadata.",
            )
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(FricoError::new(
                "unsafe_root",
                "The isolated root path must reference directories only.",
            ));
        }
        cur_fd = next_fd;
    }

    let root_st = fstat(&cur_fd).map_err(|_| {
        FricoError::new(
            "unsafe_root",
            "Unable to inspect isolated root directory identity.",
        )
    })?;
    let root_id = (root_st.st_dev, root_st.st_ino);
    if root_id == live_root_id {
        return Err(FricoError::new(
            "unsafe_root",
            "Refusing the live system root or an alias to it.",
        ));
    }

    let fs_info = fstatfs(&cur_fd).map_err(|_| {
        FricoError::new(
            "unsafe_root",
            "Unable to inspect isolated root filesystem type.",
        )
    })?;
    let fs_magic = u64::try_from(fs_info.f_type).unwrap_or(0);
    if VIRTUAL_FS_MAGICS.contains(&fs_magic) {
        return Err(FricoError::new(
            "unsafe_root",
            "Refusing a kernel virtual filesystem as an offline root.",
        ));
    }

    Ok((cur_fd, root_id))
}

fn map_observation_error(status: &'static str) -> FricoError {
    match status {
        "missing" => FricoError::new(
            "missing_root",
            "The isolated root directory does not exist.",
        ),
        "changed" => FricoError::new(
            "root_changed",
            "The isolated root changed during inspection.",
        ),
        "unreadable" => FricoError::new(
            "unreadable_root",
            "Unable to read the isolated root directory.",
        ),
        _ => FricoError::new(
            "unsafe_root",
            "The isolated root directory failed safety confinement.",
        ),
    }
}

fn is_file_conclusive(state: &str) -> bool {
    matches!(
        state,
        "matched" | "missing" | "pin_mismatch" | "mode_mismatch"
    )
}

fn is_conflict_conclusive(state: &str) -> bool {
    matches!(
        state,
        "none" | "present" | "override" | "masked" | "prefix" | "type_wide" | "both"
    )
}

fn classify_outcome(
    packaged_files: &str,
    required_helpers: &str,
    file_statuses: &[&str; 10],
    conflict_statuses: &[&str; 5],
) -> (Outcome, bool) {
    let any_unsafe_or_inconclusive = file_statuses.iter().any(|s| !is_file_conclusive(s))
        || conflict_statuses.iter().any(|s| !is_conflict_conclusive(s));
    let all_ten_matched = packaged_files == "matched" && required_helpers == "matched";
    let conflicts_clear = conflict_statuses.iter().all(|&s| s == "none");

    let status = if any_unsafe_or_inconclusive {
        Outcome::UnsafeOrInconclusive
    } else if !all_ten_matched {
        Outcome::MissingOrMismatch
    } else if !conflicts_clear {
        Outcome::MatchedWithConflicts
    } else {
        Outcome::ExactMatchClear
    };
    (status, conflicts_clear)
}

fn build_report(observed: &HostPackagedSessionObservation) -> Report {
    let [
        packaged_files,
        sddm_dropin,
        wayland_desktop,
        session_launcher,
        session_target,
        session_service,
        gamescope_session,
        gamescope_onready,
        sddm_vendor_configs,
        sddm_etc_configs,
        desktop_duplicates,
        systemd_unit_overrides,
        systemd_broad_dropins,
    ] = observed.packaged().receipt_fields();
    let [
        required_helpers,
        mesavars_env,
        gamescope_cleanup,
        gamescope_env_list,
    ] = observed.helper_fields();

    let file_statuses = [
        sddm_dropin,
        wayland_desktop,
        session_launcher,
        session_target,
        session_service,
        gamescope_session,
        gamescope_onready,
        mesavars_env,
        gamescope_cleanup,
        gamescope_env_list,
    ];
    let conflict_statuses = [
        sddm_vendor_configs,
        sddm_etc_configs,
        desktop_duplicates,
        systemd_unit_overrides,
        systemd_broad_dropins,
    ];

    let (status, conflicts_clear) = classify_outcome(
        packaged_files,
        required_helpers,
        &file_statuses,
        &conflict_statuses,
    );

    Report {
        schema: REPORT_SCHEMA,
        policy: PACKAGED_POLICY,
        package_pin: PACKAGE_PIN,
        status,
        passed: status == Outcome::ExactMatchClear,
        packaged_files,
        required_helpers,
        conflicts_clear,
        members: PackagedMembers {
            sddm_dropin,
            wayland_desktop,
            session_launcher,
            session_target,
            session_service,
            gamescope_session,
            gamescope_onready,
        },
        helpers: RequiredHelpers {
            mesavars_env,
            gamescope_cleanup,
            gamescope_env_list,
        },
        conflicts: ConflictChecks {
            sddm_vendor_configs,
            sddm_etc_configs,
            desktop_duplicates,
            systemd_unit_overrides,
            systemd_broad_dropins,
        },
        inputs_executed: false,
        effective_startup_verified: false,
        client_or_runtime_verified: false,
        physical_hardware_verified: false,
    }
}

fn inspect_opened_root(
    clean: &str,
    before_fd: OwnedFd,
    before_id: (u64, u64),
) -> Result<Report, FricoError> {
    let dup_fd = before_fd.try_clone().map_err(|_| {
        FricoError::new(
            "unreadable_root",
            "Unable to duplicate isolated root descriptor for inspection.",
        )
    })?;
    let observed = inspect_packaged_session_host(dup_fd).map_err(map_observation_error)?;
    let (_after_fd, after_id) = open_isolated_root(clean)?;
    let pinned_st = fstat(&before_fd).map_err(|_| {
        FricoError::new(
            "root_changed",
            "Unable to re-verify isolated root identity after inspection.",
        )
    })?;
    if (pinned_st.st_dev, pinned_st.st_ino) != before_id || after_id != before_id {
        return Err(FricoError::new(
            "root_changed",
            "The isolated root changed during inspection.",
        ));
    }
    Ok(build_report(&observed))
}

/// Inspect an isolated prepared OS root against the pinned MIT
/// `deckard-steamvr-session` `1.6.1-8` members, required support helpers, and
/// independent conflict checks.
pub fn inspect(args: &Args) -> Result<Report, FricoError> {
    let clean = normalize_isolated_root(&args.root)?;
    let (before_fd, before_id) = open_isolated_root(clean)?;
    inspect_opened_root(clean, before_fd, before_id)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn outcome_matrix_distinguishes_exact_match_conflicts_helper_gap_and_unsafe() {
        let all_matched = ["matched"; 10];
        let all_clear = ["none"; 5];
        assert_eq!(
            classify_outcome("matched", "matched", &all_matched, &all_clear),
            (Outcome::ExactMatchClear, true)
        );

        let with_mask = ["none", "none", "none", "masked", "none"];
        assert_eq!(
            classify_outcome("matched", "matched", &all_matched, &with_mask),
            (Outcome::MatchedWithConflicts, false)
        );

        let mut helper_missing = ["matched"; 10];
        helper_missing[7] = "missing";
        assert_eq!(
            classify_outcome("matched", "partial", &helper_missing, &all_clear),
            (Outcome::MissingOrMismatch, true)
        );

        let with_limit = ["none", "present", "none", "none", "limit"];
        assert_eq!(
            classify_outcome("matched", "matched", &all_matched, &with_limit),
            (Outcome::UnsafeOrInconclusive, false)
        );

        let mut unsafe_helper = ["matched"; 10];
        unsafe_helper[9] = "unsafe_path";
        assert_eq!(
            classify_outcome("matched", "partial", &unsafe_helper, &all_clear),
            (Outcome::UnsafeOrInconclusive, true)
        );
    }

    #[test]
    fn normalize_rejects_control_bidi_and_oversized_paths() {
        assert!(normalize_isolated_root(Path::new("/tmp/ok\x07dir")).is_err());
        assert!(normalize_isolated_root(Path::new("/tmp/ok\u{202E}dir")).is_err());
        let long = format!("/{}", "a".repeat(MAX_ROOT_PATH_BYTES + 1));
        assert!(normalize_isolated_root(Path::new(&long)).is_err());
        assert_eq!(
            normalize_isolated_root(Path::new("/tmp/valid-root/")),
            Ok("/tmp/valid-root")
        );
    }

    #[test]
    fn inspect_opened_root_reuses_pinned_fd_and_rejects_replaced_directory() {
        let outer = tempfile::tempdir().unwrap();
        let slot = outer.path().join("slot");
        fs::create_dir(&slot).unwrap();
        let clean = normalize_isolated_root(&slot).unwrap();

        // Stable root succeeds via duplicated OwnedFd without reopening by path.
        let (before_fd, before_id) = open_isolated_root(clean).unwrap();
        let report = inspect_opened_root(clean, before_fd, before_id).unwrap();
        assert_eq!(report.packaged_files, "absent");
        assert_eq!(report.required_helpers, "absent");

        // Replacing the directory at `slot` after pinning before_fd must fail closed.
        let (pinned_fd, pinned_id) = open_isolated_root(clean).unwrap();
        let detached = outer.path().join("detached");
        fs::rename(&slot, &detached).unwrap();
        fs::create_dir(&slot).unwrap();
        let err = inspect_opened_root(clean, pinned_fd, pinned_id).unwrap_err();
        assert_eq!(err.code(), "root_changed");
    }
}
