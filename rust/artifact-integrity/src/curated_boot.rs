// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline host validation and authoritative `foss-compose-boot-v1` wire logic
//! for the curated FOSS Btrfs boot fixture.
//!
//! Self-contained with respect to `staged_tree.rs` so `#83`/`#213`/`#214` staged-tree
//! changes do not overlap. All base, target, tree, root-index, guest-source, and witness
//! identities are compiled from independent verification rather than caller manifests.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::io::{BufRead, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, readlinkat_raw};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::confined::{hash_regular_from_start, lstat_at, os_name};
use crate::digest::Sha256Digest;
use crate::elf::{EM_AARCH64, Header, PT_DYNAMIC, PT_INTERP, PT_LOAD, Segment};
use crate::user_service_inputs::policy::{AGGREGATE_PAYLOAD_SHA256, SPEC_IDENTITY_SHA256};

pub const FOSS_COMPOSE_BOOT_PROTOCOL: &str = "foss-compose-boot-v1";
pub const FOSS_COMPOSE_SERVICES_PROTOCOL: &str = "foss-compose-services-v1";
pub const BOOT_SERVICES_FILE_CONTENT: &[u8] = b"foss-compose-services-v1\n";
pub const FOSS_COMPOSE_USER_SERVICES_PROTOCOL: &str = "foss-compose-user-services-v1";
pub const BOOT_USER_SERVICES_FILE_CONTENT: &[u8] = b"foss-compose-user-services-v1\n";
pub const CURATED_PARTITION_NAME: &str = "curated-foss-system";
pub const CURATED_VOLUME_BYTES: u64 = 1024 * 1024 * 1024;
pub const CURATED_SUBVOLID: u64 = 5;
pub const COMPOSE_BOOT_PINS_BYTES: usize = 205;

pub const BASE_INVENTORY_SHA256: &str =
    "8809208fdd7935e228d32a4881f25acaf020dcf5cf2014e2509f3d00e61f3f98";
pub const TARGET_INVENTORY_SHA256: &str =
    "bf6c8979852a9f64ce568d08087dfe06ab5ecaf8c27e2a99ed21aca380b65b2e";
pub const BASE_ROOT_INDEX_SHA256: &str =
    "8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0";
pub const BASE_ROOT_INDEX_BYTES: usize = 308_791;
pub const TARGET_TREE_SHA256: &str =
    "12dd48d354f98bdedd6e21c71992a7bbaf93528a5db2017a7f0fd14d04f7ffe4";
pub const TARGET_INDEX_SHA256: &str =
    "2e0820ce7f16cbd6e6b1dca4e0d377385675d7e8a7f3ba78a8fa2945f02e1387";
pub const TARGET_CPIO_SHA256: &str =
    "7a3e5c07a8145825dda69645baec1ea405067a5904b8198b3e2dba95c87463fc";

pub const BASE_ENTRIES: usize = 2884;
pub const TARGET_ENTRIES: usize = 191;

pub const SYSTEMD_PATH: &str = "usr/lib/systemd/systemd";
pub const SYSTEMD_SHA256: &str = "e1c5a7e5631b928d8910164f98bde1b26c7fe1b93e99a3952ed26d189c8e3fa1";
pub const SYSTEMD_SIZE: u64 = 128_456;
pub const SYSTEMD_MODE: u16 = 0o755;

pub const EXECUTOR_PATH: &str = "usr/lib/systemd/systemd-executor";
pub const EXECUTOR_SHA256: &str =
    "de19c0a9d52625a19d054a647b8d0aa3266ba0664f99d4beecfd246e61ffba2e";
pub const EXECUTOR_SIZE: u64 = 153_464;
pub const EXECUTOR_MODE: u16 = 0o755;

pub const SHUTDOWN_PATH: &str = "usr/lib/systemd/systemd-shutdown";
pub const SHUTDOWN_SHA256: &str =
    "fc338bce163ce072871aefaa43df78c79de1db7693e4da873c28e51cc7073b42";
pub const SHUTDOWN_SIZE: u64 = 56_568;
pub const SHUTDOWN_MODE: u16 = 0o755;

pub const LOADER_PATH: &str = "usr/lib/ld-linux-aarch64.so.1";
pub const LOADER_SHA256: &str = "a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1";
pub const LOADER_SIZE: u64 = 201_824;
pub const LOADER_MODE: u16 = 0o755;

pub const LIB_LINK_PATH: &str = "lib";
pub const LIB_LINK_TARGET: &str = "usr/lib";

pub const DSP_HELPER_PATH: &str = "usr/libexec/frico/pico4-dsp-runtime";
pub const DSP_HELPER_SHA256: &str =
    "2cb201d2435ff24d6e0c471cb266d27b08c867cdbf5c58ab5fa21a881f926532";
pub const DSP_HELPER_SIZE: u64 = 586_072;
pub const DSP_HELPER_MODE: u16 = 0o755;

pub const TARGET_MANIFEST_PATH: &str = "usr/share/frico/pico4-target-manifest.json";
pub const TARGET_MANIFEST_SHA256: &str =
    "d0e89e02f8de10c6c09e4f05a2b16c28d850d2e10ce1ce94c15e23004aedfe9c";
pub const TARGET_MANIFEST_SIZE: u64 = 8_242;
pub const TARGET_MANIFEST_MODE: u16 = 0o644;

pub const WITNESS_TARGET_PATH: &str = "usr/share/pico4/frame-controller-remapping.json";
pub const WITNESS_TARGET_SHA256: &str =
    "5a154fdb20619c372a353ab650aa7a55048a31860590c823a33f55ea01f7242b";
pub const WITNESS_TARGET_SIZE: u64 = 1_218;
pub const WITNESS_TARGET_MODE: u16 = 0o644;

/// Reviewed `vm/compose-boot-init` package files plus the shared `#[path]` sources
/// compiled into `compose-boot-init`. Updated only on accepted guest package review.
pub const GUEST_SOURCE_BUNDLE_SHA256: &str =
    "6096d5ef0e4dc3820dd8ad2d9cabfb45b148c47974c0cba1d6c248d31b5ee5d0";

const GUEST_CRATE_FILES: &[&str] = &[
    "vm/compose-boot-init/Cargo.lock",
    "vm/compose-boot-init/Cargo.toml",
    "vm/compose-boot-init/README.md",
    "vm/compose-boot-init/src/audio.rs",
    "vm/compose-boot-init/src/audio/receipts.rs",
    "vm/compose-boot-init/src/audio/routing.rs",
    "vm/compose-boot-init/src/audio/session.rs",
    "vm/compose-boot-init/src/audio/worker.rs",
    "vm/compose-boot-init/src/av.rs",
    "vm/compose-boot-init/src/bin/compose-boot-witness.rs",
    "vm/compose-boot-init/src/graphics.rs",
    "vm/compose-boot-init/src/graphics/session.rs",
    "vm/compose-boot-init/src/inventory.rs",
    "vm/compose-boot-init/src/lib.rs",
    "vm/compose-boot-init/src/loader.rs",
    "vm/compose-boot-init/src/main.rs",
    "vm/compose-boot-init/src/mounts.rs",
    "vm/compose-boot-init/src/pins.rs",
    "vm/compose-boot-init/src/services.rs",
    "vm/compose-boot-init/src/services/parse.rs",
    "vm/compose-boot-init/src/session_disk.rs",
    "vm/compose-boot-init/src/user_services.rs",
    "vm/compose-boot-init/src/user_services/parse.rs",
    "vm/compose-boot-init/src/user_services/proof.rs",
    "vm/compose-boot-init/src/xr.rs",
    "vm/compose-boot-init/src/xr/session.rs",
];
const GUEST_SHARED_FILES: &[&str] = &[
    "graphics/manifests/holo_core_arm64_lavapipe.json",
    "rust/artifact-integrity/src/elf.rs",
    "rust/artifact-integrity/src/user_service_inputs_policy.rs",
    "system/audio/src/pattern.rs",
    "vm/compose-init/src/tree.rs",
    "vm/guest-user-gamescope/Cargo.lock",
    "vm/guest-user-gamescope/Cargo.toml",
    "vm/guest-user-gamescope/src/bin/user-gamescope-client/main.rs",
    "vm/guest-user-gamescope/src/bin/user-gamescope-client/x11.rs",
    "vm/guest-user-gamescope/src/bin/user-gamescope-exec.rs",
    "vm/guest-user-gamescope/src/bin/user-gamescope-frames.rs",
    "vm/guest-user-gamescope/src/lib.rs",
    "vm/guest-xr/src/process.rs",
    "vm/manifests/gamescope_software_smoke.json",
];

pub const MAX_STATIC_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CONSOLE_BYTES: usize = 256 * 1024;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINK_BYTES: usize = 4096;
const MAX_SCAN_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 48;
const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LISTING: u64 = 24 * 1024 * 1024;
const MAX_SOURCE_FILE_BYTES: u64 = 256 * 1024;
const ROOT_INDEX_HEADER: &str = "frico-system-base-v1\nprofile=pico4-runtime\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Invalid,
    Substituted,
    Mismatched,
    Collision,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "fixture_invalid",
            Self::Substituted => "fixture_substituted",
            Self::Mismatched => "fixture_mismatched",
            Self::Collision => "fixture_collision",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BootEvidenceError {
    InvalidInput,
    Incomplete,
    ContextMismatch,
    InvalidEvidence,
    UncleanShutdown,
    GuestFailed(String),
}

impl fmt::Display for BootEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("fixture_invalid"),
            Self::Incomplete => f.write_str("boot_incomplete"),
            Self::ContextMismatch => f.write_str("boot_context_mismatch"),
            Self::InvalidEvidence => f.write_str("boot_invalid_evidence"),
            Self::UncleanShutdown => f.write_str("boot_unclean_shutdown"),
            Self::GuestFailed(code) => write!(f, "boot_guest_failed:{code}"),
        }
    }
}

use AdmissionError::{Collision, Invalid, Mismatched, Substituted};
type Check<T> = Result<T, AdmissionError>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File(u64, Sha256Digest),
    Link(String),
}

pub(crate) type Entries = BTreeMap<String, (u16, Kind)>;

fn same_stat(before: &Stat, after: &Stat) -> Check<()> {
    let unchanged = before.st_dev == after.st_dev
        && before.st_ino == after.st_ino
        && before.st_mode == after.st_mode
        && before.st_uid == after.st_uid
        && before.st_gid == after.st_gid
        && before.st_size == after.st_size
        && before.st_mtime == after.st_mtime
        && before.st_mtime_nsec == after.st_mtime_nsec
        && before.st_ctime == after.st_ctime
        && before.st_ctime_nsec == after.st_ctime_nsec;
    unchanged.then_some(()).ok_or(Substituted)
}

fn valid_virtual_target(link: &str, target: &str) -> bool {
    if target.is_empty()
        || target.len() > MAX_LINK_BYTES
        || target.starts_with("//")
        || target.contains(['\0', '\n', '\r'])
    {
        return false;
    }
    let mut stack: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        link.rsplit_once('/')
            .map(|(parent, _)| parent.split('/').collect())
            .unwrap_or_default()
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            _ => stack.push(part),
        }
    }
    true
}

fn open_root(parent: BorrowedFd<'_>, path: &str, flags: OFlags) -> Check<OwnedFd> {
    fs::openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|err| match err {
        Errno::LOOP | Errno::XDEV => Substituted,
        _ => Invalid,
    })
}

fn open_child(parent: BorrowedFd<'_>, path: &str, flags: OFlags) -> Check<OwnedFd> {
    fs::openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| Substituted)
}

struct Inventory {
    uid: u32,
    gid: u32,
    dev: u64,
    remaining: usize,
    bytes: u64,
    entries: Entries,
}

impl Inventory {
    fn check_stat(&mut self, meta: &Stat) -> Check<u16> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Invalid)?;
        if meta.st_uid != self.uid || meta.st_gid != self.gid || meta.st_dev != self.dev {
            return Err(Mismatched);
        }
        if meta.st_mode & 0o6000 != 0 {
            return Err(Mismatched);
        }
        Ok((meta.st_mode & 0o7777) as u16)
    }

    fn walk(&mut self, fd: BorrowedFd<'_>, path: &str, meta: &Stat, depth: usize) -> Check<()> {
        if depth > MAX_DEPTH {
            return Err(Invalid);
        }
        let mode = self.check_stat(meta)?;
        if fs::flistxattr_query(fd).map_err(|_| Invalid)? != 0 {
            return Err(Mismatched);
        }
        self.entries.insert(path.to_owned(), (mode, Kind::Dir));
        for item in Dir::read_from(fd).map_err(|_| Invalid)? {
            let item = item.map_err(|_| Invalid)?;
            let name = item.file_name().to_str().map_err(|_| Invalid)?;
            if matches!(name, "." | "..") {
                continue;
            }
            if name.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(Invalid);
            }
            let child = if path.is_empty() {
                name.to_owned()
            } else {
                format!("{path}/{name}")
            };
            if child.len() > 4096 {
                return Err(Invalid);
            }
            let observed = lstat_at(fd, os_name(name.as_bytes())).map_err(|_| Substituted)?;
            match FileType::from_raw_mode(observed.st_mode) {
                FileType::Directory => {
                    let dir = open_child(fd, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
                    let actual = fstat(&dir).map_err(|_| Substituted)?;
                    same_stat(&observed, &actual)?;
                    self.walk(dir.as_fd(), &child, &actual, depth + 1)?;
                }
                FileType::RegularFile | FileType::Symlink => {
                    self.leaf(fd, name, child, &observed)?;
                }
                _ => return Err(Mismatched),
            }
            let now = lstat_at(fd, os_name(name.as_bytes())).map_err(|_| Substituted)?;
            same_stat(&observed, &now)?;
        }
        same_stat(meta, &fstat(fd).map_err(|_| Substituted)?)
    }

    fn leaf(&mut self, fd: BorrowedFd<'_>, name: &str, path: String, meta: &Stat) -> Check<()> {
        let mode = self.check_stat(meta)?;
        if meta.st_nlink != 1 {
            return Err(Mismatched);
        }
        let kind = if FileType::from_raw_mode(meta.st_mode) == FileType::Symlink {
            let named = format!("/proc/self/fd/{}/{name}", fd.as_raw_fd());
            if fs::llistxattr_query(named.as_str()).map_err(|_| Substituted)? != 0 {
                return Err(Mismatched);
            }
            let mut buffer = [0u8; MAX_LINK_BYTES + 1];
            let len = readlinkat_raw(fd, name, &mut buffer[..]).map_err(|_| Substituted)?;
            if len == 0 || len > MAX_LINK_BYTES {
                return Err(Invalid);
            }
            let target = std::str::from_utf8(&buffer[..len]).map_err(|_| Invalid)?;
            if !valid_virtual_target(&path, target) {
                return Err(Mismatched);
            }
            Kind::Link(target.to_owned())
        } else {
            let pinned = open_child(fd, name, OFlags::PATH)?;
            same_stat(meta, &fstat(&pinned).map_err(|_| Substituted)?)?;
            let reader = fs::open(
                format!("/proc/self/fd/{}", pinned.as_raw_fd()).as_str(),
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| Substituted)?;
            if fs::flistxattr_query(&reader).map_err(|_| Substituted)? != 0 {
                return Err(Mismatched);
            }
            let (sha, len) =
                hash_regular_from_start(reader.as_fd(), self.bytes.min(MAX_FILE_BYTES))
                    .map_err(|_| Substituted)?;
            if u64::try_from(meta.st_size).ok() != Some(len) {
                return Err(Substituted);
            }
            same_stat(meta, &fstat(&reader).map_err(|_| Substituted)?)?;
            self.bytes -= len;
            Kind::File(len, sha)
        };
        self.entries.insert(path, (mode, kind));
        Ok(())
    }
}

fn frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u32).to_be_bytes());
    hash.update(bytes);
}

pub(crate) fn compute_inventory_digest(entries: &Entries, role: &[u8]) -> Sha256Digest {
    let mut hash = Sha256::new();
    hash.update(b"frico-curated-inventory-v1\0");
    hash.update(role);
    hash.update(b"\0");
    for (path, (mode, node)) in entries {
        frame(&mut hash, path.as_bytes());
        hash.update([match node {
            Kind::Dir => 0,
            Kind::File(..) => 1,
            Kind::Link(_) => 2,
        }]);
        hash.update(mode.to_be_bytes());
        // Host owner was validated before hashing; the sole admitted guest mapping
        // for that owner is uid/gid 0, checked independently on the Btrfs image.
        hash.update([0; 8]);
        match node {
            Kind::Dir => {}
            Kind::File(size, digest) => {
                hash.update(size.to_be_bytes());
                hash.update(digest.as_bytes());
            }
            Kind::Link(target) => frame(&mut hash, target.as_bytes()),
        }
    }
    Sha256Digest::from_bytes(hash.finalize().into())
}

/// Independently recompute the path-independent default target `overlay_tree_sha256`
/// directly from verified on-disk leaves (files and symlinks), never from a manifest.
pub(crate) fn compute_target_tree_sha256(target: &Entries) -> Sha256Digest {
    let mut hash = Sha256::new();
    let mut line = String::new();
    for (path, (mode, node)) in target {
        line.clear();
        match node {
            Kind::Dir => continue,
            Kind::File(_, digest) => {
                let _ = writeln!(line, "{path}\tfile\t{mode:04o}\t{}", digest.to_hex());
            }
            Kind::Link(linkname) => {
                let _ = writeln!(line, "{path}\tsymlink\t{mode:04o}\t{linkname}");
            }
        }
        hash.update(line.as_bytes());
    }
    Sha256Digest::from_bytes(hash.finalize().into())
}

pub(crate) fn scan_tree(
    root: BorrowedFd<'_>,
    path: &str,
    owner: (u32, u32),
    scan_limit: usize,
) -> Check<Entries> {
    let dir = open_root(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let stat = fstat(&dir).map_err(|_| Invalid)?;
    let mut walk = Inventory {
        uid: owner.0,
        gid: owner.1,
        dev: stat.st_dev,
        remaining: scan_limit,
        bytes: MAX_BYTES,
        entries: BTreeMap::new(),
    };
    walk.walk(dir.as_fd(), "", &stat, 0)?;
    Ok(walk.entries)
}

pub(crate) fn check_collisions(base: &Entries, target: &Entries) -> Check<()> {
    for (path, (_, kind)) in target {
        if base
            .get(path)
            .is_some_and(|(_, base_kind)| *base_kind != Kind::Dir || *kind != Kind::Dir)
        {
            return Err(Collision);
        }
    }
    Ok(())
}

/// Emit the canonical `/foss-root-index` bytes directly from a verified base walk.
/// Root (`""`) is checked separately and omitted from the sorted line list.
pub(crate) fn render_foss_root_index(base: &Entries) -> Check<Vec<u8>> {
    if base.get("") != Some(&(0o755, Kind::Dir)) {
        return Err(Mismatched);
    }
    let mut out = String::with_capacity(BASE_ROOT_INDEX_BYTES);
    out.push_str(ROOT_INDEX_HEADER);
    for (path, (mode, node)) in base {
        if path.is_empty() {
            continue;
        }
        match node {
            Kind::Dir => {
                let _ = writeln!(out, "{path}\tdir\t{mode:04o}\t0\t\t");
            }
            Kind::File(size, digest) => {
                let _ = writeln!(
                    out,
                    "{path}\tfile\t{mode:04o}\t{size}\t{}\t",
                    digest.to_hex()
                );
            }
            Kind::Link(target) => {
                let _ = writeln!(out, "{path}\tsymlink\t{mode:04o}\t0\t\t{target}");
            }
        }
    }
    Ok(out.into_bytes())
}

fn require_file_witness(
    entries: &Entries,
    path: &str,
    expected_mode: u16,
    expected_size: u64,
    expected_sha256: &str,
) -> Check<()> {
    match entries.get(path) {
        Some((mode, Kind::File(size, digest)))
            if *mode == expected_mode
                && *size == expected_size
                && digest.to_hex() == expected_sha256 =>
        {
            Ok(())
        }
        _ => Err(Mismatched),
    }
}

fn require_base_witnesses(base: &Entries) -> Check<()> {
    if base.get("") != Some(&(0o755, Kind::Dir)) {
        return Err(Mismatched);
    }
    require_file_witness(
        base,
        SYSTEMD_PATH,
        SYSTEMD_MODE,
        SYSTEMD_SIZE,
        SYSTEMD_SHA256,
    )?;
    require_file_witness(
        base,
        EXECUTOR_PATH,
        EXECUTOR_MODE,
        EXECUTOR_SIZE,
        EXECUTOR_SHA256,
    )?;
    require_file_witness(
        base,
        SHUTDOWN_PATH,
        SHUTDOWN_MODE,
        SHUTDOWN_SIZE,
        SHUTDOWN_SHA256,
    )?;
    require_file_witness(base, LOADER_PATH, LOADER_MODE, LOADER_SIZE, LOADER_SHA256)?;
    match base.get(LIB_LINK_PATH) {
        Some((_, Kind::Link(target))) if target == LIB_LINK_TARGET => Ok(()),
        _ => Err(Mismatched),
    }
}

fn require_target_witnesses(target: &Entries) -> Check<()> {
    if target.get("") != Some(&(0o755, Kind::Dir)) {
        return Err(Mismatched);
    }
    require_file_witness(
        target,
        DSP_HELPER_PATH,
        DSP_HELPER_MODE,
        DSP_HELPER_SIZE,
        DSP_HELPER_SHA256,
    )?;
    require_file_witness(
        target,
        TARGET_MANIFEST_PATH,
        TARGET_MANIFEST_MODE,
        TARGET_MANIFEST_SIZE,
        TARGET_MANIFEST_SHA256,
    )?;
    require_file_witness(
        target,
        WITNESS_TARGET_PATH,
        WITNESS_TARGET_MODE,
        WITNESS_TARGET_SIZE,
        WITNESS_TARGET_SHA256,
    )
}

/// Verify staged base and target trees inside the producer's fresh private workspace
/// and emit the verified canonical `/foss-root-index` bytes.
pub fn verify_staged(workspace: BorrowedFd<'_>, owner: (u32, u32)) -> Check<Vec<u8>> {
    let base = scan_tree(workspace, "base-stage/base", owner, MAX_SCAN_ENTRIES)?;
    let target = scan_tree(workspace, "target-stage/overlay", owner, MAX_SCAN_ENTRIES)?;
    check_collisions(&base, &target)?;
    if base.len() != BASE_ENTRIES
        || compute_inventory_digest(&base, b"base").to_hex() != BASE_INVENTORY_SHA256
    {
        return Err(Mismatched);
    }
    require_base_witnesses(&base)?;
    if target.len() != TARGET_ENTRIES
        || compute_inventory_digest(&target, b"target").to_hex() != TARGET_INVENTORY_SHA256
        || compute_target_tree_sha256(&target).to_hex() != TARGET_TREE_SHA256
    {
        return Err(Mismatched);
    }
    require_target_witnesses(&target)?;
    let root_index = render_foss_root_index(&base)?;
    if root_index.len() != BASE_ROOT_INDEX_BYTES
        || Sha256Digest::of(&root_index).to_hex() != BASE_ROOT_INDEX_SHA256
    {
        return Err(Mismatched);
    }
    Ok(root_index)
}

/// Verify the restored root-5 readback tree against the independent base pin,
/// genuine init/loader witnesses, and canonical `/foss-root-index` hash.
pub fn verify_readback(workspace: BorrowedFd<'_>, owner: (u32, u32)) -> Check<()> {
    let base = scan_tree(workspace, "root5-readback", owner, MAX_SCAN_ENTRIES)?;
    if base.len() != BASE_ENTRIES
        || compute_inventory_digest(&base, b"base").to_hex() != BASE_INVENTORY_SHA256
    {
        return Err(Mismatched);
    }
    require_base_witnesses(&base)?;
    let root_index = render_foss_root_index(&base)?;
    if root_index.len() != BASE_ROOT_INDEX_BYTES
        || Sha256Digest::of(&root_index).to_hex() != BASE_ROOT_INDEX_SHA256
    {
        return Err(Mismatched);
    }
    Ok(())
}

/// Verify the exact reviewed crate files (no symlinks, extra files or `build.rs`)
/// and shared `#[path]` sources against `GUEST_SOURCE_BUNDLE_SHA256`.
pub fn verify_guest_source_bundle(repo_root: BorrowedFd<'_>, owner: (u32, u32)) -> Check<()> {
    let crate_entries = scan_tree(repo_root, "vm/compose-boot-init", owner, 64)?;
    let mut crate_files = Vec::new();
    for (rel, (_, kind)) in &crate_entries {
        match kind {
            Kind::Dir => {}
            Kind::File(size, digest) => {
                crate_files.push((format!("vm/compose-boot-init/{rel}"), *size, *digest));
            }
            Kind::Link(_) => return Err(Mismatched),
        }
    }
    if crate_files.len() != GUEST_CRATE_FILES.len() {
        return Err(Mismatched);
    }
    const GRAPHICS_CRATE: &str = "vm/guest-user-gamescope";
    let graphics_entries = scan_tree(repo_root, GRAPHICS_CRATE, owner, 64)?;
    let expected_graphics_files = GUEST_SHARED_FILES
        .iter()
        .filter_map(|path| path.strip_prefix("vm/guest-user-gamescope/"));
    let graphics_files = graphics_entries
        .iter()
        .filter_map(|(path, (_, kind))| (!matches!(kind, Kind::Dir)).then_some(path.as_str()));
    if !graphics_files.eq(expected_graphics_files) {
        return Err(Mismatched);
    }
    let mut hash = Sha256::new();
    hash.update(b"frico-compose-boot-init-source-v1\0");
    for ((rel, size, digest), expected_rel) in crate_files.iter().zip(GUEST_CRATE_FILES.iter()) {
        if rel != expected_rel {
            return Err(Mismatched);
        }
        let line = format!("{rel}\t{size}\t{}\n", digest.to_hex());
        hash.update(line.as_bytes());
    }
    for rel in GUEST_SHARED_FILES {
        let pinned = open_root(repo_root, rel, OFlags::PATH)?;
        let meta = fstat(&pinned).map_err(|_| Substituted)?;
        if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
            || meta.st_nlink != 1
            || meta.st_uid != owner.0
            || meta.st_gid != owner.1
        {
            return Err(Mismatched);
        }
        let reader = fs::open(
            format!("/proc/self/fd/{}", pinned.as_raw_fd()).as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Substituted)?;
        let (digest, len) = hash_regular_from_start(reader.as_fd(), MAX_SOURCE_FILE_BYTES)
            .map_err(|_| Substituted)?;
        if u64::try_from(meta.st_size).ok() != Some(len) {
            return Err(Substituted);
        }
        same_stat(&meta, &fstat(&reader).map_err(|_| Substituted)?)?;
        let line = format!("{rel}\t{len}\t{}\n", digest.to_hex());
        hash.update(line.as_bytes());
    }
    let observed = Sha256Digest::from_bytes(hash.finalize().into());
    if observed.to_hex() != GUEST_SOURCE_BUNDLE_SHA256 {
        return Err(Mismatched);
    }
    Ok(())
}

/// Check the ownership rows of btrfs-progs' decoded root 5 tree dump.
/// Disk structure and data checksum verification remain the external tool's job.
pub fn verify_disk_owners(input: impl BufRead) -> Check<()> {
    verify_owner_listing(input, BASE_ENTRIES)
}

pub fn verify_owner_listing(input: impl BufRead, count: usize) -> Check<()> {
    let mut items = 0usize;
    let mut owners = 0usize;
    let mut budget = MAX_LISTING;
    let mut input = input.take(MAX_LISTING + 1);
    let mut row = Vec::new();
    loop {
        row.clear();
        let bytes = Read::by_ref(&mut input)
            .take(4097)
            .read_until(b'\n', &mut row)
            .map_err(|_| Invalid)?;
        if bytes == 0 {
            break;
        }
        budget = budget.checked_sub(bytes as u64).ok_or(Invalid)?;
        if bytes > 4096 || row.last() != Some(&b'\n') {
            return Err(Invalid);
        }
        let line = std::str::from_utf8(&row).map_err(|_| Invalid)?.trim();
        if line.starts_with("item ") {
            if items != owners {
                return Err(Invalid);
            }
            if let Some(key) = line
                .split_once(" key (")
                .and_then(|(_, rest)| rest.split_once(')'))
                .map(|(k, _)| k)
            {
                let mut parts = key.split_ascii_whitespace();
                let _ino = parts.next();
                if parts.next() == Some("INODE_ITEM")
                    && parts.next() == Some("0")
                    && parts.next().is_none()
                {
                    items += 1;
                }
            }
            continue;
        }
        if line.starts_with("block group ")
            && let Some((_, tail)) = line.split_once(" mode ")
            && let Some((_, identity)) = tail.split_once(" uid ")
        {
            let mut fields = identity.split_ascii_whitespace();
            if items != owners + 1
                || fields.next() != Some("0")
                || fields.next() != Some("gid")
                || fields.next() != Some("0")
                || fields.next() != Some("rdev")
            {
                return Err(Mismatched);
            }
            owners += 1;
        }
    }
    if items != count || owners != count {
        return Err(Mismatched);
    }
    Ok(())
}

/// Require a static little-endian ELF64 AArch64 executable (`ET_EXEC`, no `PT_DYNAMIC`
/// or `PT_INTERP`, bounded program headers, and an executable `PT_LOAD` covering `entry`).
pub fn is_static_aarch64_exec(bytes: &[u8]) -> bool {
    let Some(header) = Header::decode(bytes) else {
        return false;
    };
    if header.ident_version != 1
        || header.kind != 2
        || header.machine != EM_AARCH64
        || header.version != 1
        || usize::from(header.size) != Header::SIZE
        || usize::from(header.programs.stride) != Segment::SIZE
        || header.programs.count == 0
        || header.programs.count > 32
        || header.programs.offset < Header::SIZE as u64
    {
        return false;
    }
    let Some(table) = header.programs.range(bytes.len()) else {
        return false;
    };
    let mut executable_entry = false;
    for chunk in bytes[table].chunks_exact(Segment::SIZE) {
        let Some(seg) = Segment::decode(chunk) else {
            return false;
        };
        if seg.kind == PT_DYNAMIC || seg.kind == PT_INTERP {
            return false;
        }
        if seg.kind == PT_LOAD {
            if seg.file_range(bytes.len()).is_none() || seg.file_size > seg.memory_size {
                return false;
            }
            if seg.flags & 1 != 0
                && let Some(end) = seg.address.checked_add(seg.file_size)
                && header.entry >= seg.address
                && header.entry < end
            {
                executable_entry = true;
            }
        }
    }
    executable_entry
}

pub fn is_valid_boot_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Format the authoritative 205-byte, 4-line `FRICO_COMPOSE_BOOT_PINS` file
/// required by `vm/compose-boot-init/src/pins.rs`.
pub fn format_compose_boot_pins(
    volume_bytes: u64,
    volume_sha256: &Sha256Digest,
    witness_sha256: &Sha256Digest,
) -> Check<String> {
    if volume_bytes != CURATED_VOLUME_BYTES {
        return Err(Mismatched);
    }
    let text = format!(
        "{FOSS_COMPOSE_BOOT_PROTOCOL}\n\
         volume_length={volume_bytes}\n\
         volume_sha256={}\n\
         witness_sha256={}\n",
        volume_sha256.to_hex(),
        witness_sha256.to_hex(),
    );
    if text.len() != COMPOSE_BOOT_PINS_BYTES {
        return Err(Invalid);
    }
    Ok(text)
}

/// Compute the authoritative `foss-compose-boot-v1` context SHA-256 from the
/// exact 9 LF-terminated ASCII lines (line 7 = path-independent `TARGET_TREE_SHA256`).
pub fn boot_context_sha256(
    nonce: &str,
    volume_sha256: &Sha256Digest,
    witness_sha256: &Sha256Digest,
) -> Check<Sha256Digest> {
    if !is_valid_boot_nonce(nonce) {
        return Err(Invalid);
    }
    let preimage = format!(
        "{FOSS_COMPOSE_BOOT_PROTOCOL}\n\
         {nonce}\n\
         {CURATED_VOLUME_BYTES}\n\
         {CURATED_SUBVOLID}\n\
         {}\n\
         {BASE_ROOT_INDEX_SHA256}\n\
         {TARGET_TREE_SHA256}\n\
         {TARGET_INDEX_SHA256}\n\
         {}\n",
        volume_sha256.to_hex(),
        witness_sha256.to_hex(),
    );
    Ok(Sha256Digest::of(preimage.as_bytes()))
}

/// Compute the authoritative `foss-compose-services-v1` marker SHA-256 from
/// the exact 9 LF-terminated ASCII lines bound to the run's `context_sha256`.
pub fn boot_services_digest_sha256(context_sha256: &Sha256Digest) -> Sha256Digest {
    let preimage = format!(
        "{FOSS_COMPOSE_SERVICES_PROTOCOL}\n\
         {}\n\
         sysusers\n\
         ldconfig\n\
         dbus-broker\n\
         logind\n\
         systemd1-architecture\n\
         login1-idle-hint\n\
         target-loader\n",
        context_sha256.to_hex(),
    );
    Sha256Digest::of(preimage.as_bytes())
}

/// Compute the authoritative `foss-compose-user-services-v1` marker SHA-256 from
/// the exact 12 LF-terminated ASCII lines bound to the run's `context_sha256`,
/// its services digest, and the fixed user-service payload and spec identities.
pub fn boot_user_services_digest_sha256(context_sha256: &Sha256Digest) -> Sha256Digest {
    let preimage = format!(
        "{FOSS_COMPOSE_USER_SERVICES_PROTOCOL}\n\
         {}\n\
         {}\n\
         {AGGREGATE_PAYLOAD_SHA256}\n\
         {SPEC_IDENTITY_SHA256}\n\
         user-payload\n\
         user-account\n\
         user-pam-session\n\
         user-manager\n\
         user-cgroup-delegation\n\
         user-bus\n\
         user-service\n",
        context_sha256.to_hex(),
        boot_services_digest_sha256(context_sha256).to_hex(),
    );
    Sha256Digest::of(preimage.as_bytes())
}

/// Ordered marker set required between `handoff` and `pass`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceMode {
    Minimal,
    Services,
    UserServices,
}

fn is_valid_fail_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 48
        && code
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn is_power_down_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "reboot: Power down" {
        return true;
    }
    let Some(rest) = trimmed.strip_prefix('[') else {
        return false;
    };
    let Some((ts, after)) = rest.split_once("] ") else {
        return false;
    };
    let ts = ts.trim();
    let Some((sec, frac)) = ts.split_once('.') else {
        return false;
    };
    !sec.is_empty()
        && !frac.is_empty()
        && sec.bytes().all(|b| b.is_ascii_digit())
        && frac.bytes().all(|b| b.is_ascii_digit())
        && after == "reboot: Power down"
}

/// Strictly verify minimal `foss-compose-boot-v1` QEMU serial console evidence:
/// - Exactly one `FRICO_COMPOSE_BOOT <nonce> handoff <context-sha256>`
/// - Followed strictly later by exactly one `FRICO_COMPOSE_BOOT <nonce> pass <context-sha256>`
/// - No `services` marker (cross-mode confusion refused), no `fail <code>`,
///   and no stray/duplicate/mismatched `FRICO_COMPOSE_BOOT` lines
/// - Clean `reboot: Power down` strictly after `pass`.
pub fn verify_boot_evidence(
    nonce: &str,
    expected_context: &Sha256Digest,
    console: &[u8],
) -> Result<(), BootEvidenceError> {
    verify_evidence_inner(nonce, expected_context, console, EvidenceMode::Minimal)
}

/// Strictly verify `foss-compose-services-v1` QEMU serial console evidence:
/// - Exactly one `FRICO_COMPOSE_BOOT <nonce> handoff <context-sha256>`
/// - Followed strictly later by exactly one `FRICO_COMPOSE_BOOT <nonce> services <services-digest>`
/// - Followed strictly later by exactly one `FRICO_COMPOSE_BOOT <nonce> pass <context-sha256>`
/// - No `fail <code>`, no downgrade without `services`, and no stray/duplicate/mismatched lines
/// - Clean `reboot: Power down` strictly after `pass`.
pub fn verify_boot_services_evidence(
    nonce: &str,
    expected_context: &Sha256Digest,
    console: &[u8],
) -> Result<(), BootEvidenceError> {
    verify_evidence_inner(nonce, expected_context, console, EvidenceMode::Services)
}

/// Strictly verify `foss-compose-user-services-v1` QEMU serial console evidence:
/// exactly one each of `handoff`, `services`, `user-services`, and `pass`, strictly
/// in that order with the expected digests, no `fail`, no stray or duplicate
/// markers, and clean `reboot: Power down` strictly after `pass`.
pub fn verify_boot_user_services_evidence(
    nonce: &str,
    expected_context: &Sha256Digest,
    console: &[u8],
) -> Result<(), BootEvidenceError> {
    verify_evidence_inner(nonce, expected_context, console, EvidenceMode::UserServices)
}

fn verify_evidence_inner(
    nonce: &str,
    expected_context: &Sha256Digest,
    console: &[u8],
    mode: EvidenceMode,
) -> Result<(), BootEvidenceError> {
    if !is_valid_boot_nonce(nonce) || console.len() > MAX_CONSOLE_BYTES {
        return Err(BootEvidenceError::InvalidInput);
    }
    let require_services = mode != EvidenceMode::Minimal;
    let require_user = mode == EvidenceMode::UserServices;
    let expected_services = require_services.then(|| boot_services_digest_sha256(expected_context));
    let expected_user = require_user.then(|| boot_user_services_digest_sha256(expected_context));
    let mut handoff_line: Option<usize> = None;
    let mut services_line: Option<usize> = None;
    let mut user_line: Option<usize> = None;
    let mut pass_line: Option<usize> = None;
    let mut poweroff_after_pass = false;

    for (index, raw_line) in console.split(|&b| b == b'\n').enumerate() {
        let stripped = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(stripped) else {
            if stripped.windows(18).any(|w| w == b"FRICO_COMPOSE_BOOT") {
                return Err(BootEvidenceError::InvalidEvidence);
            }
            continue;
        };
        if let Some(pass_idx) = pass_line
            && index > pass_idx
            && is_power_down_line(line)
        {
            poweroff_after_pass = true;
        }
        let trimmed = line.trim();
        if !trimmed.contains("FRICO_COMPOSE_BOOT") {
            continue;
        }
        if !line.starts_with("FRICO_COMPOSE_BOOT ") {
            return Err(BootEvidenceError::InvalidEvidence);
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 4 || parts[0] != "FRICO_COMPOSE_BOOT" || parts[1] != nonce {
            return Err(BootEvidenceError::InvalidEvidence);
        }
        match parts[2] {
            "fail" => {
                if !is_valid_fail_code(parts[3]) {
                    return Err(BootEvidenceError::InvalidEvidence);
                }
                return Err(BootEvidenceError::GuestFailed(parts[3].to_owned()));
            }
            "handoff" => {
                if handoff_line.is_some()
                    || services_line.is_some()
                    || user_line.is_some()
                    || pass_line.is_some()
                {
                    return Err(BootEvidenceError::InvalidEvidence);
                }
                let Ok(observed) = Sha256Digest::parse_strict(parts[3]) else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if !observed.ct_eq(expected_context) {
                    return Err(BootEvidenceError::ContextMismatch);
                }
                handoff_line = Some(index);
            }
            "services" => {
                let Some(ref expected_svc) = expected_services else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                let Some(h_idx) = handoff_line else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if services_line.is_some()
                    || user_line.is_some()
                    || pass_line.is_some()
                    || index <= h_idx
                {
                    return Err(BootEvidenceError::InvalidEvidence);
                }
                let Ok(observed) = Sha256Digest::parse_strict(parts[3]) else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if !observed.ct_eq(expected_svc) {
                    return Err(BootEvidenceError::ContextMismatch);
                }
                services_line = Some(index);
            }
            "user-services" => {
                let Some(ref expected_usr) = expected_user else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                let Some(s_idx) = services_line else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if user_line.is_some() || pass_line.is_some() || index <= s_idx {
                    return Err(BootEvidenceError::InvalidEvidence);
                }
                let Ok(observed) = Sha256Digest::parse_strict(parts[3]) else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if !observed.ct_eq(expected_usr) {
                    return Err(BootEvidenceError::ContextMismatch);
                }
                user_line = Some(index);
            }
            "pass" => {
                let Some(h_idx) = handoff_line else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                let min_prev = match mode {
                    EvidenceMode::Minimal => h_idx,
                    EvidenceMode::Services => {
                        services_line.ok_or(BootEvidenceError::InvalidEvidence)?
                    }
                    EvidenceMode::UserServices => {
                        user_line.ok_or(BootEvidenceError::InvalidEvidence)?
                    }
                };
                if pass_line.is_some() || index <= min_prev {
                    return Err(BootEvidenceError::InvalidEvidence);
                }
                let Ok(observed) = Sha256Digest::parse_strict(parts[3]) else {
                    return Err(BootEvidenceError::InvalidEvidence);
                };
                if !observed.ct_eq(expected_context) {
                    return Err(BootEvidenceError::ContextMismatch);
                }
                pass_line = Some(index);
            }
            _ => return Err(BootEvidenceError::InvalidEvidence),
        }
    }

    if handoff_line.is_none()
        || (require_services && services_line.is_none())
        || (require_user && user_line.is_none())
        || pass_line.is_none()
    {
        return Err(BootEvidenceError::Incomplete);
    }
    if !poweroff_after_pass {
        return Err(BootEvidenceError::UncleanShutdown);
    }
    Ok(())
}

#[doc(hidden)]
pub fn verify_staged_custom_for_test(
    workspace: BorrowedFd<'_>,
    owner: (u32, u32),
    expected_base_count: usize,
    expected_base_sha256: &str,
    expected_target_count: usize,
    expected_target_sha256: &str,
    expected_target_tree_sha256: &str,
) -> Check<Vec<u8>> {
    let base = scan_tree(workspace, "base-stage/base", owner, MAX_SCAN_ENTRIES)?;
    let target = scan_tree(workspace, "target-stage/overlay", owner, MAX_SCAN_ENTRIES)?;
    check_collisions(&base, &target)?;
    if base.len() != expected_base_count
        || compute_inventory_digest(&base, b"base").to_hex() != expected_base_sha256
    {
        return Err(Mismatched);
    }
    if target.len() != expected_target_count
        || compute_inventory_digest(&target, b"target").to_hex() != expected_target_sha256
        || compute_target_tree_sha256(&target).to_hex() != expected_target_tree_sha256
    {
        return Err(Mismatched);
    }
    render_foss_root_index(&base)
}

#[doc(hidden)]
pub fn inventory_digest_for_test(
    workspace: BorrowedFd<'_>,
    path: &str,
    owner: (u32, u32),
    role: &[u8],
) -> Check<(usize, String, String)> {
    let entries = scan_tree(workspace, path, owner, MAX_SCAN_ENTRIES)?;
    Ok((
        entries.len(),
        compute_inventory_digest(&entries, role).to_hex(),
        compute_target_tree_sha256(&entries).to_hex(),
    ))
}
