// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline MIT-licensed Rust library for Frico verification and read-only inspection.

#![deny(unsafe_code)]

pub mod backup;
pub mod common;
pub mod device;
pub mod firmware;
pub mod hardware;
pub mod image_inspect;
pub mod kernel;
mod power;
pub mod steam_loader;
pub mod steam_packaged_session;
pub mod steamos_dtb;
