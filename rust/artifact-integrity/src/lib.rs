// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline artifact integrity primitives shared by Frico's Rust and Python tooling.
//!
//! - [`digest`]: SHA-256 values with strict manifest and lenient pin parsing.
//! - [`relpath`]: canonical relative-path policies.
//! - [`confined`]: descriptor-relative, no-follow opening, bounded hashing and listing.
//! - [`overlay`]: fail-closed verification of `manifest.json` overlay trees.
//! - [`elf`]: structural decoding for little-endian ELF64 inspection policies.
//! - [`fdt`]: bounded, policy-free structural decoding for v17 Flattened Device Trees.
//! - [`bridge`]: the versioned JSON protocol used by the typed Python boundary.

#![deny(unsafe_code)]

pub mod arch_tar;
pub mod bridge;
pub mod confined;
pub mod curated_boot;
pub mod digest;
pub mod elf;
pub mod fdt;
mod file_bridge;
pub mod gpt;
pub mod loader_preflight;
mod lockfile;
mod mesa_zink;
pub mod overlay;
pub mod relpath;
pub mod staged_tree;
mod staged_tree_bridge;
pub mod system_observation;
mod tree_digest;
pub mod user_service_inputs;
