// SPDX-License-Identifier: MIT
//! Bind each Gamescope policy to the manifest and directory it actually checks.

use std::ffi::OsStr;
use std::os::fd::AsFd;

use rustix::fs::fstat;
use serde::Deserialize;
use serde_json::Value;

use super::{Refusal, open_explicit_root};
use crate::confined::{lstat_at, open_dir_at, open_regular_at, read_regular_from_start};
use crate::digest::Sha256Digest;
use crate::staged_tree::{TreeError, gamescope, same_stat};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Variant {
    Layer,
    Composed,
}

pub(crate) fn verify_gamescope(
    root_hex: &str,
    manifest_sha256: &str,
    variant: Variant,
    max_file_bytes: u64,
) -> Result<gamescope::Verdict, Refusal> {
    const GAMESCOPE_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
    if max_file_bytes > gamescope::MAX_FILE_BYTES {
        return Err(Refusal::GamescopeLimit);
    }
    let pin = Sha256Digest::parse_strict(manifest_sha256).map_err(|_| Refusal::InvalidTreeInput)?;
    let raw = hex::decode(root_hex).map_err(|_| Refusal::InvalidTreeInput)?;
    let stage = open_explicit_root(&raw).map_err(|_| Refusal::GamescopeRoot)?;
    let stage_stat = fstat(&stage).map_err(|_| Refusal::GamescopeRoot)?;
    if stage_stat.st_mode & 0o7777 != 0o700 {
        return Err(Refusal::GamescopeRoot);
    }
    let (manifest_name, tree_name) = match variant {
        Variant::Layer => (OsStr::new("manifest.json"), OsStr::new("overlay")),
        Variant::Composed => (OsStr::new("composed-manifest.json"), OsStr::new("base")),
    };
    let manifest =
        open_regular_at(stage.as_fd(), manifest_name).map_err(|_| Refusal::GamescopeManifest)?;
    let manifest_stat = fstat(&manifest).map_err(|_| Refusal::GamescopeManifest)?;
    if manifest_stat.st_mode & 0o7777 != 0o600 {
        return Err(Refusal::GamescopeManifest);
    }
    let bytes = read_regular_from_start(manifest.as_fd(), GAMESCOPE_MANIFEST_BYTES)
        .map_err(|_| Refusal::GamescopeManifest)?;
    if !Sha256Digest::of(&bytes).ct_eq(&pin) {
        return Err(Refusal::GamescopeManifest);
    }
    let manifest: Value = serde_json::from_slice(&bytes).map_err(|_| Refusal::GamescopeManifest)?;
    let entries = manifest
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(Refusal::GamescopeManifest)?;
    let tree = open_dir_at(stage.as_fd(), tree_name).map_err(|_| Refusal::GamescopeRoot)?;
    let tree_stat = fstat(&tree).map_err(|_| Refusal::GamescopeRoot)?;
    let report = gamescope::verify(
        tree.as_fd(),
        entries,
        max_file_bytes,
        matches!(variant, Variant::Composed),
    )
    .map_err(|error| match error {
        TreeError::ByteLimit => Refusal::GamescopeLimit,
        _ => Refusal::GamescopeChanged,
    })?;
    let bound = open_explicit_root(&raw).map_err(|_| Refusal::GamescopeChanged)?;
    same_stat(
        &stage_stat,
        &fstat(&bound).map_err(|_| Refusal::GamescopeChanged)?,
    )
    .map_err(|_| Refusal::GamescopeChanged)?;
    same_stat(
        &tree_stat,
        &lstat_at(bound.as_fd(), tree_name).map_err(|_| Refusal::GamescopeChanged)?,
    )
    .map_err(|_| Refusal::GamescopeChanged)?;
    same_stat(
        &manifest_stat,
        &lstat_at(bound.as_fd(), manifest_name).map_err(|_| Refusal::GamescopeManifest)?,
    )
    .map_err(|_| Refusal::GamescopeManifest)?;
    Ok(report)
}
