// SPDX-License-Identifier: MIT
//! Opt-in synthetic effective-unit selection, identity, and loader binding.

mod units;

use std::path::Path;

use crate::digest::Sha256Digest;

use super::{
    Budget, ProgramReport, Status, inspect_closure,
    metadata::{self, Kind},
    root::{Leaves, Root},
};

pub const SESSION_POLICY: &str = "synthetic-steam-session-v1";
pub(super) const UNIT_DIRS: &[&str] = &[
    "usr/lib/systemd/user",
    "usr/local/lib/systemd/user",
    "usr/share/systemd/user",
    "usr/local/share/systemd/user",
    "etc/systemd/user",
    "etc/xdg/systemd/user",
];
const SERVICES: [&str; 3] = [
    "gamescope-session.service",
    "steamvr.service",
    "steam.service",
];
const MAINS: [&str; 5] = [
    "usr/bin/gamescope",
    "opt/steamvr/bin/linuxarm64/vrstartup",
    "usr/lib/steam/steamrtarm64/steam",
    "opt/steamvr/bin/linuxarm64/vrserver",
    "opt/steamvr/bin/linuxarm64/vrcompositor",
];

pub(super) fn unit_path(path: &str, suffix: &str) -> bool {
    UNIT_DIRS.iter().any(|dir| {
        path.strip_prefix(dir)
            .and_then(|rest| rest.strip_prefix('/'))
            == Some(suffix)
    })
}

/// Ordered, independently pinned SHA-256s for the five fixed roles.
pub struct SessionPins([Sha256Digest; 5]);

impl SessionPins {
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > 1024 {
            return None;
        }
        let rows = text.strip_suffix('\n')?.split('\n').collect::<Vec<_>>();
        let rows: [&str; 5] = rows.try_into().ok()?;
        let mut pins = [Sha256Digest::from_bytes([0; 32]); 5];
        for ((path, line), pin) in MAINS.iter().zip(rows).zip(&mut pins) {
            let (digest, declared) = line.split_once(' ')?;
            if declared != *path {
                return None;
            }
            *pin = Sha256Digest::parse_strict(digest).ok()?;
        }
        Some(Self(pins))
    }
}

fn native_failure(error: Status) -> &'static str {
    match error {
        Status::TranslationRequired => "translation_required",
        Status::MissingInterpreter | Status::UnsupportedInterpreter => "interpreter",
        Status::MissingLibrary => "missing_library",
        Status::AmbiguousLibrary => "shadowed_library",
        Status::UnsupportedSearch => "unsupported_search",
        Status::BudgetExceeded => "budget",
        _ => "invalid_elf",
    }
}

/// Resolve the declared services first, then prove all five independently
/// pinned executables, then inspect each closure. Callback-free on purpose:
/// the confined files opened here are the files that supply ELF metadata.
/// Return only fixed diagnostic codes, never paths, loader names or argv.
pub fn inspect_session_binding(path: &Path, pins: &SessionPins) -> Result<(), &'static str> {
    let root = Root::open(path).map_err(|_| "root")?;
    let mut budget = Budget::default();
    let paths = units::select(&root, &mut budget)?;
    let requested = paths
        .iter()
        .map(String::as_str)
        .chain(MAINS[3..].iter().copied());
    let mut checked = Vec::new();
    for ((request, main), expected) in requested.zip(MAINS).zip(pins.0) {
        let node = root
            .resolve(
                request,
                Leaves::Program {
                    requested: request,
                    main,
                },
                &mut budget,
            )
            .map_err(|_| "wrong_main")?;
        // Check shebang before the alias comparison: a native ELF at an
        // unbound launcher still cannot stand in for the declared main.
        if node.len >= 2
            && metadata::read(&node, 0, 2, &mut budget).map_err(native_failure)? == b"#!"
        {
            return Err("wrapper");
        }
        if node.path != main {
            return Err("wrong_main");
        }
        if node.mode & 0o111 == 0 {
            return Err("not_executable");
        }
        let meta = metadata::inspect(&node, Kind::Program, &mut budget).map_err(native_failure)?;
        let size = usize::try_from(node.len).map_err(|_| "budget")?;
        let bytes = metadata::read(&node, 0, size, &mut budget).map_err(native_failure)?;
        if !Sha256Digest::of(&bytes).ct_eq(&expected) {
            return Err("main_digest");
        }
        checked.push((node.path, meta));
    }
    // The declared synthetic RUNPATH/default-directory policy never
    // consumes additional loader selection inputs.
    for path in ["etc/ld.so.preload", "etc/ld.so.cache"] {
        if root
            .unit_present(path, &mut budget)
            .map_err(|_| "unsupported_search")?
        {
            return Err("unsupported_search");
        }
    }
    for (path, meta) in checked {
        let mut scratch = ProgramReport {
            role: "session_main",
            launcher: Status::Present,
            main: Status::NativeArm64,
            interpreter: Status::NotChecked,
            closure: Status::NotChecked,
            objects_checked: 0,
            dependency_edges_checked: 0,
        };
        inspect_closure(&root, path, meta, &mut budget, &mut scratch).map_err(native_failure)?;
    }
    Ok(())
}
