// SPDX-License-Identifier: MIT
//! Bounded observations of a caller-declared system-only session layout.

mod files;
mod packaged;
mod profile;

use std::fs::{File, Metadata};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

use crate::elf::{EM_AARCH64, Header, PT_LOAD, Segment};

use files::Root;
pub use packaged::{
    HostPackagedSessionObservation, PACKAGED_POLICY, PackagedSessionObservation,
    inspect_packaged_session, inspect_packaged_session_host,
};
pub use profile::{POLICY, Profile};

type Status = &'static str;
type Check<T> = Result<T, Status>;

// System roles documented in native/steam-session.md. Absence at these paths
// says nothing about installation layouts outside this observation.
const STEAMVR: [&str; 3] = [
    "/opt/steamvr/bin/linuxarm64/vrstartup",
    "/opt/steamvr/bin/linuxarm64/vrserver",
    "/opt/steamvr/bin/linuxarm64/vrcompositor",
];
const BOOTSTRAP: &str = "/usr/lib/steam/steam.tar.zst";
const MAX_PROGRAMS: u16 = 128;
const MAX_BINARY: u64 = 512 * 1024 * 1024;

/// The redacted fields in wire order. No paths or input-derived strings.
pub struct Observation {
    config: Status,
    desktop: Status,
    launcher: Status,
    steamvr: [Status; 3],
    client: Status,
    bootstrap: Status,
}

impl Observation {
    #[must_use]
    pub fn receipt_fields(&self) -> [&'static str; 8] {
        let [vrstartup, vrserver, vrcompositor] = self.steamvr;
        [
            self.config,
            self.desktop,
            self.launcher,
            vrstartup,
            vrserver,
            vrcompositor,
            self.client,
            self.bootstrap,
        ]
    }
}

fn status(result: Check<Status>) -> Status {
    result.unwrap_or_else(|status| status)
}

/// Inspect fixed roles without following symlinks, executing a launcher or
/// opening any archive members. A candidate's provenance and loader closure
/// are outside the report.
pub fn inspect(path: &Path, profile: &Profile<'_>) -> Check<Observation> {
    let root = Root::open(path)?;
    let config = status(profile.check_config(&root));
    let desktop = if config == "selected" {
        status(profile.check_desktop(&root))
    } else {
        "not_checked"
    };
    let launcher = if desktop == "matches_launcher" {
        status(root.read(profile.launcher, executable))
    } else {
        "not_checked"
    };
    let bootstrap = status(root.read(BOOTSTRAP, |file, meta| {
        let mut header = [0; 5];
        if meta.len() < header.len() as u64 {
            return Err("malformed");
        }
        file.read_exact_at(&mut header, 0)
            .map_err(|_| "unreadable")?;
        if header.starts_with(b"\x28\xb5\x2f\xfd") {
            Ok("header_present")
        } else {
            Err("malformed")
        }
    }));
    let selected_client = profile.client == Some(profile.launcher) && desktop == "matches_launcher";
    let client = match profile.client {
        Some(_) if selected_client => launcher,
        Some(path) => status(root.read(path, executable)),
        None => "unresolved",
    };
    let client = match client {
        "native_aarch64" if selected_client => "direct_aarch64",
        "native_aarch64" => "native_unselected",
        "missing" | "unresolved" if bootstrap == "header_present" => "bootstrap_only",
        other => other,
    };
    Ok(Observation {
        config,
        desktop,
        launcher,
        steamvr: STEAMVR.map(|path| status(root.read(path, executable))),
        client,
        bootstrap,
    })
}

fn executable(file: &File, meta: &Metadata) -> Check<Status> {
    if meta.len() > MAX_BINARY {
        return Err("limit");
    }
    let mut header = [0; Header::SIZE];
    let length = (meta.len() as usize).min(header.len());
    file.read_exact_at(&mut header[..length], 0)
        .map_err(|_| "unreadable")?;
    if header[..length].starts_with(b"#!") {
        return Err("wrapper");
    }
    let header = Header::decode(&header[..length]).ok_or("malformed")?;
    if header.ident_version != 1 || header.version != 1 || header.size as usize != Header::SIZE {
        return Err("malformed");
    }
    match header.machine {
        EM_AARCH64 => {}
        62 => return Err("translation_required"),
        _ => return Err("wrong_abi"),
    }
    if meta.mode() & 0o111 == 0 {
        return Err("not_executable");
    }
    let table = header.programs;
    if table.count > MAX_PROGRAMS {
        return Err("limit");
    }
    if !matches!(header.kind, 2 | 3)
        || table.count == 0
        || table.stride as usize != Segment::SIZE
        || table.offset < Header::SIZE as u64
        || table.range(meta.len() as usize).is_none()
    {
        return Err("malformed");
    }
    let mut bytes = vec![0; table.byte_len() as usize];
    file.read_exact_at(&mut bytes, table.offset)
        .map_err(|_| "unreadable")?;
    let mut entry_backed = false;
    for row in bytes.chunks_exact(Segment::SIZE) {
        let segment = Segment::decode(row).ok_or("malformed")?;
        if segment.file_size != 0 && segment.file_range(meta.len() as usize).is_none() {
            return Err("malformed");
        }
        if segment.kind == PT_LOAD {
            if segment.file_size > segment.memory_size {
                return Err("malformed");
            }
            entry_backed |= segment.flags & 1 != 0
                && header.entry != 0
                && header.entry % 4 == 0
                && header
                    .entry
                    .checked_sub(segment.address)
                    .and_then(|offset| offset.checked_add(4))
                    .is_some_and(|end| end <= segment.file_size);
        }
    }
    if !entry_backed {
        return Err("malformed");
    }
    Ok("native_aarch64")
}
