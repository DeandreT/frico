// SPDX-License-Identifier: MIT
//! Bind clean-base verification to the exact manifest read by its caller.

use std::ffi::OsStr;
use std::os::fd::AsFd;

use rustix::fs::fstat;
use serde_json::Value;

use super::{Refusal, open_explicit_root};
use crate::confined::{lstat_at, open_dir_at, open_regular_at, read_regular_from_start};
use crate::digest::Sha256Digest;
use crate::staged_tree::{TreeError, clean_base, same_stat};

pub(crate) fn verify_clean_base(
    root_hex: &str,
    manifest_sha256: &str,
) -> Result<clean_base::Verdict, Refusal> {
    const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
    let pin = Sha256Digest::parse_strict(manifest_sha256).map_err(|_| Refusal::InvalidTreeInput)?;
    let raw = hex::decode(root_hex).map_err(|_| Refusal::InvalidTreeInput)?;
    let stage = open_explicit_root(&raw).map_err(|_| Refusal::CleanBaseRoot)?;
    let stage_stat = fstat(&stage).map_err(|_| Refusal::CleanBaseRoot)?;
    if stage_stat.st_mode & 0o077 != 0 {
        return Err(Refusal::CleanBaseRoot);
    }
    let manifest_name = OsStr::new("manifest.json");
    let manifest =
        open_regular_at(stage.as_fd(), manifest_name).map_err(|_| Refusal::CleanBaseManifest)?;
    let manifest_stat = fstat(&manifest).map_err(|_| Refusal::CleanBaseManifest)?;
    let bytes = read_regular_from_start(manifest.as_fd(), MAX_MANIFEST_BYTES)
        .map_err(|_| Refusal::CleanBaseManifest)?;
    if !Sha256Digest::of(&bytes).ct_eq(&pin) {
        return Err(Refusal::CleanBaseManifest);
    }
    // Use the last occurrence of a JSON key, just like the existing Python schema parser.
    let Value::Object(mut manifest) =
        serde_json::from_slice(&bytes).map_err(|_| Refusal::CleanBaseManifest)?
    else {
        return Err(Refusal::CleanBaseManifest);
    };
    let entries: Vec<clean_base::Entry> = serde_json::from_value(
        manifest
            .remove("entries")
            .ok_or(Refusal::CleanBaseManifest)?,
    )
    .map_err(|_| Refusal::CleanBaseManifest)?;
    let profile = manifest
        .get("profile")
        .and_then(Value::as_str)
        .unwrap_or("");
    let base_name = OsStr::new("base");
    let base = open_dir_at(stage.as_fd(), base_name).map_err(|_| Refusal::CleanBaseRoot)?;
    let base_stat = fstat(&base).map_err(|_| Refusal::CleanBaseRoot)?;
    let report = clean_base::verify(base, &entries, profile).map_err(|error| match error {
        TreeError::EntryLimit => Refusal::CleanBaseLimit,
        TreeError::InvalidEntry { .. } | TreeError::DuplicateEntry { .. } => {
            Refusal::CleanBaseManifest
        }
        _ => Refusal::CleanBaseChanged,
    })?;
    let bound = open_explicit_root(&raw).map_err(|_| Refusal::CleanBaseChanged)?;
    same_stat(
        &stage_stat,
        &fstat(&bound).map_err(|_| Refusal::CleanBaseChanged)?,
    )
    .map_err(|_| Refusal::CleanBaseChanged)?;
    same_stat(
        &base_stat,
        &lstat_at(bound.as_fd(), base_name).map_err(|_| Refusal::CleanBaseChanged)?,
    )
    .map_err(|_| Refusal::CleanBaseChanged)?;
    same_stat(
        &manifest_stat,
        &lstat_at(bound.as_fd(), manifest_name).map_err(|_| Refusal::CleanBaseManifest)?,
    )
    .map_err(|_| Refusal::CleanBaseManifest)?;
    Ok(report)
}
