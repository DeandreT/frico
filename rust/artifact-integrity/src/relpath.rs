// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Canonical relative-path policies.
//!
//! Callers differ on purpose (the target verifier and VM manifest accept characters the overlay
//! policy refuses), so each policy is a separate entry point rather than one tightened rule.

/// Why a path failed the overlay `staged_files[].relative_path` policy, in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayRelPathError {
    /// Empty string.
    Empty,
    /// Contains NUL, CR, LF or a backslash.
    UnsafeChar,
    /// Leading or trailing `/`.
    NonCanonical,
    /// Contains an empty, `.` or `..` segment.
    UnsafeSegment,
    /// The overlay's own `manifest.json`.
    Reserved,
}

/// The name of an overlay's own manifest, which is implicitly allowed at the overlay root.
pub const OVERLAY_MANIFEST_NAME: &str = "manifest.json";

/// A relative path accepted by the overlay policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OverlayRelPath(String);

impl OverlayRelPath {
    pub fn parse(value: &str) -> Result<Self, OverlayRelPathError> {
        if value.is_empty() {
            return Err(OverlayRelPathError::Empty);
        }
        if value.contains(['\0', '\n', '\r', '\\']) {
            return Err(OverlayRelPathError::UnsafeChar);
        }
        if value.starts_with('/') || value.ends_with('/') {
            return Err(OverlayRelPathError::NonCanonical);
        }
        if value
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(OverlayRelPathError::UnsafeSegment);
        }
        if value == OVERLAY_MANIFEST_NAME {
            return Err(OverlayRelPathError::Reserved);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Non-empty segments; at least one.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}
