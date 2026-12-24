// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Conservative standard consumer PICO 4 identity classification from sanitized probe properties.

use std::collections::BTreeMap;

use serde::Serialize;

const COMMON_NON_PICO_VENDORS: &[&str] = &[
    "google",
    "samsung",
    "meta",
    "oculus",
    "valve",
    "xiaomi",
    "oneplus",
    "sony",
    "htc",
    "apple",
    "motorola",
    "lenovo",
    "huawei",
    "emulator",
    "goldfish",
    "ranchu",
    "cuttlefish",
];

const COMPATIBLE_PLATFORM_HINTS: &[&str] = &["kona", "sm8250", "sxr2130", "qrb5165", "qcom"];

const DT_COMPATIBLE_HINTS: &[&str] = &["kona", "sm8250", "sxr2130", "qrb5165", "phoenix", "pico"];

pub(super) const CONFLICTING_SOCS: &[&str] = &[
    "sm8750",
    "sm8650",
    "pineapple",
    "sm8550",
    "kalama",
    "sxr2230",
    "anorak",
    "sm8450",
    "taro",
    "sm8350",
    "lahaina",
    "sm8150",
    "tensor",
    "exynos",
    "ranchu",
    "goldfish",
    "x86",
];

const OTHER_PICO_GENERATION_DIGITS: &[&str] = &["1", "2", "3", "5", "6", "7", "8", "9"];
const OTHER_PICO_GENERATION_TOKENS: &[&str] = &[
    "pico1", "pico2", "pico3", "pico5", "pico6", "pico7", "pico8", "pico9",
];

/// Conservative standard PICO 4 identity classification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    ConfirmedPico4Candidate,
    PicoOtherVariant,
    NonPicoDevice,
    UnverifiedIdentity,
}

impl IdentityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedPico4Candidate => "confirmed_pico4_candidate",
            Self::PicoOtherVariant => "pico_other_variant",
            Self::NonPicoDevice => "non_pico_device",
            Self::UnverifiedIdentity => "unverified_identity",
        }
    }
}

/// Result of independent standard PICO 4 identity reclassification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityVerdict {
    pub status: IdentityStatus,
    pub allowed: bool,
    pub matched_signals: Vec<&'static str>,
    pub reason: &'static str,
}

/// Strictly classify standard consumer PICO 4 identity from observed properties and DT metadata.
///
/// Mirrors `src/frico/probe.py::classify_target_identity`: fails closed on non-PICO vendors,
/// missing or conflicting vendor proof, sibling PICO models/variants, unrecognized models,
/// ABI/architecture mismatches, or conflicting SoC/device-tree fields. Never echoes raw inputs.
#[must_use]
pub fn classify_target_identity(
    props: &BTreeMap<String, String>,
    dt_compatible: &[String],
    dt_model: Option<&str>,
    machine_arch: Option<&str>,
) -> IdentityVerdict {
    let manufacturer = get_norm_prop(props, "ro.product.manufacturer");
    let brand = get_norm_prop(props, "ro.product.brand");
    let model = get_norm_prop(props, "ro.product.model");
    let device = get_norm_prop(props, "ro.product.device");
    let name = get_norm_prop(props, "ro.product.name");
    let platform = get_norm_prop(props, "ro.board.platform");
    let hardware = get_norm_prop(props, "ro.hardware");
    let boot_hardware = get_norm_prop(props, "ro.boot.hardware");
    let abi = get_norm_prop(props, "ro.product.cpu.abi");
    let abilist_raw = get_norm_prop(props, "ro.product.cpu.abilist");

    let dt_comp_list: Vec<String> = dt_compatible
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let dt_comp_text = dt_comp_list.join(" ");
    let dt_model_text = dt_model.unwrap_or("").trim().to_ascii_lowercase();
    let arch = machine_arch.unwrap_or("").trim().to_ascii_lowercase();

    let identity_blob = join_non_empty(&[
        &manufacturer,
        &brand,
        &model,
        &device,
        &name,
        &dt_model_text,
    ]);
    let variant_blob = join_non_empty(&[&model, &device, &name, &dt_model_text, &dt_comp_text]);
    let platform_blob = join_non_empty(&[&platform, &hardware, &boot_hardware, &dt_comp_text]);

    if identity_blob.is_empty() {
        return reject_identity(
            IdentityStatus::UnverifiedIdentity,
            "Core product identity properties are absent; refusing to assume target hardware.",
        );
    }

    // 1. Reject known non-PICO vendors across identity fields.
    if COMMON_NON_PICO_VENDORS
        .iter()
        .any(|vendor| contains_token(&identity_blob, vendor))
    {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Observed identity matches a non-PICO vendor.",
        );
    }

    // 2. Require independent PICO/ByteDance vendor proof from manufacturer or brand.
    if !manufacturer.is_empty() && !is_pico_vendor(&manufacturer) {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Reported ro.product.manufacturer is not PICO or ByteDance.",
        );
    }
    if !brand.is_empty() && !is_pico_vendor(&brand) {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Reported ro.product.brand is not PICO or ByteDance.",
        );
    }
    let has_pico_vendor = !manufacturer.is_empty() || !brand.is_empty();

    // 3. Reject recognized sibling PICO headset variants across product and DT fields.
    if let Some(reason) = detect_sibling_pico_variant(&variant_blob) {
        return reject_identity(IdentityStatus::PicoOtherVariant, reason);
    }

    // 4. Enforce strict allowlists on present model/device/name so codenames cannot override conflicts.
    let mismatch_status = if has_pico_vendor {
        IdentityStatus::PicoOtherVariant
    } else {
        IdentityStatus::NonPicoDevice
    };
    if !model.is_empty() && !is_standard_pico4_model(&model) {
        return reject_identity(
            mismatch_status,
            "Reported ro.product.model does not match standard PICO 4 ('PICO 4' or 'A8110').",
        );
    }
    if !device.is_empty() && !is_standard_pico4_product_token(&device) {
        return reject_identity(
            mismatch_status,
            "Reported ro.product.device does not match a standard PICO 4 identifier.",
        );
    }
    if !name.is_empty() && !is_standard_pico4_product_token(&name) {
        return reject_identity(
            mismatch_status,
            "Reported ro.product.name does not match a standard PICO 4 identifier.",
        );
    }

    // 5. Reject ABI, abilist, and runtime machine architecture mismatches.
    if !abi.is_empty() && !is_arm64_abi(&abi) {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Primary CPU ABI is not ARM64 Little Endian (expected arm64-v8a).",
        );
    }
    if !abilist_raw.is_empty() && !is_valid_arm64_abilist(&abilist_raw, &abi) {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Reported ro.product.cpu.abilist conflicts with ARM64 Little Endian ABI.",
        );
    }
    if !arch.is_empty() && !is_arm64_machine_arch(&arch) {
        return reject_identity(
            IdentityStatus::NonPicoDevice,
            "Observed runtime machine architecture conflicts with ARM64 Little Endian.",
        );
    }

    // 6. Reject conflicting or incompatible SoC, hardware, or device-tree fields.
    if CONFLICTING_SOCS
        .iter()
        .any(|conflict| platform_blob.contains(conflict))
    {
        return reject_identity(
            mismatch_status,
            "Reported SoC or hardware platform conflicts with SM8250/Kona-class hardware.",
        );
    }
    for (field_val, reason) in [
        (
            platform.as_str(),
            "Reported ro.board.platform does not match SM8250/Kona-class hardware.",
        ),
        (
            hardware.as_str(),
            "Reported ro.hardware does not match SM8250/Kona-class hardware.",
        ),
        (
            boot_hardware.as_str(),
            "Reported ro.boot.hardware does not match SM8250/Kona-class hardware.",
        ),
    ] {
        if !field_val.is_empty()
            && !COMPATIBLE_PLATFORM_HINTS
                .iter()
                .any(|hint| field_val.contains(hint))
        {
            return reject_identity(mismatch_status, reason);
        }
    }
    if !dt_comp_list.is_empty() && !dt_matches_pico4_family(&dt_comp_list) {
        return reject_identity(
            mismatch_status,
            "Device-tree compatible strings do not match standard PICO 4 / SM8250-class hardware.",
        );
    }

    // 7. Require independent vendor proof, standard PICO 4 / A8110 / phoenix marker, and ARM64 ABI.
    let mut signals: Vec<&'static str> = Vec::with_capacity(6);
    if has_pico_vendor {
        signals.push("vendor:pico_or_bytedance");
    }

    let has_pico4_label = is_pico4_exact(&model)
        || is_pico4_exact(&device)
        || is_pico4_exact(&name)
        || contains_token(&dt_model_text, "pico4")
        || has_adjacent_tokens(&dt_model_text, "pico", "4");
    let has_a8110_marker =
        is_a8110_token(&model) || is_a8110_token(&device) || is_a8110_token(&name);
    let has_phoenix_codename = is_phoenix_token(&device)
        || is_phoenix_token(&name)
        || contains_token(&dt_comp_text, "phoenix");

    if has_pico4_label {
        signals.push("model:pico4");
    }
    if has_a8110_marker {
        signals.push("model:a8110");
    }
    if has_phoenix_codename {
        signals.push("codename:phoenix");
    }

    let has_arm64_abi = is_arm64_abi(&abi);
    if has_arm64_abi {
        signals.push("abi:arm64");
    }
    if COMPATIBLE_PLATFORM_HINTS
        .iter()
        .any(|hint| platform_blob.contains(hint))
    {
        signals.push("platform:qcom_xr2_sm8250_family");
    }

    if has_pico_vendor
        && (has_pico4_label || has_a8110_marker || has_phoenix_codename)
        && has_arm64_abi
    {
        let reason = if has_a8110_marker {
            "Observed fields match standard PICO 4 (A8110 family) candidate criteria; \
             A8110/Phoenix identifiers alone do not disambiguate Pro or Enterprise editions."
        } else {
            "Observed fields match standard PICO 4 candidate criteria with no detected conflicts."
        };
        return IdentityVerdict {
            status: IdentityStatus::ConfirmedPico4Candidate,
            allowed: true,
            matched_signals: signals,
            reason,
        };
    }

    IdentityVerdict {
        status: IdentityStatus::UnverifiedIdentity,
        allowed: false,
        matched_signals: signals,
        reason: "Observed fields are insufficient to confirm standard PICO 4 \
                 (requires PICO/ByteDance vendor, standard PICO 4/A8110/phoenix marker, and ARM64 ABI).",
    }
}

pub(super) fn get_norm_prop(props: &BTreeMap<String, String>, key: &str) -> String {
    props
        .get(key)
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

pub(super) fn is_arm64_abi(s: &str) -> bool {
    matches!(s, "arm64-v8a" | "aarch64")
}

pub(super) fn is_valid_arm64_abilist(abilist_raw: &str, primary_abi: &str) -> bool {
    let entries: Vec<&str> = abilist_raw
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    let Some(first) = entries.first().copied() else {
        return false;
    };
    entries.iter().all(|e| is_allowed_arm_abilist_entry(e))
        && is_arm64_abi(first)
        && (primary_abi.is_empty() || first == primary_abi)
}

pub(super) fn is_arm64_machine_arch(s: &str) -> bool {
    matches!(s, "aarch64" | "arm64")
}

pub(super) fn dt_matches_pico4_family(dt_comp_list: &[String]) -> bool {
    dt_comp_list
        .iter()
        .any(|entry| DT_COMPATIBLE_HINTS.iter().any(|tok| entry.contains(tok)))
}

fn reject_identity(status: IdentityStatus, reason: &'static str) -> IdentityVerdict {
    IdentityVerdict {
        status,
        allowed: false,
        matched_signals: Vec::new(),
        reason,
    }
}

fn join_non_empty(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
    }
    out
}

fn is_ascii_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + nlen;
        let left_ok = idx == 0 || !is_ascii_alnum(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_ascii_alnum(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn has_adjacent_tokens(haystack: &str, first: &str, second: &str) -> bool {
    if first.is_empty() || second.is_empty() || haystack.len() < first.len() + second.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(first) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_ascii_alnum(bytes[idx - 1]);
        if left_ok {
            let after_first = &haystack[idx + first.len()..];
            let trimmed = after_first.trim_start_matches(char::is_whitespace);
            let has_ws_sep = trimmed.len() < after_first.len();
            let matched_second = has_ws_sep
                && trimmed
                    .strip_prefix(second)
                    .is_some_and(|rest| rest.is_empty() || !is_ascii_alnum(rest.as_bytes()[0]));
            if matched_second {
                return true;
            }
        }
        start = idx + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn is_pico_vendor(s: &str) -> bool {
    contains_token(s, "pico") || contains_token(s, "bytedance")
}

fn is_pico4_exact(s: &str) -> bool {
    s.strip_prefix("pico")
        .is_some_and(|rest| rest.trim_start_matches(char::is_whitespace) == "4")
}

fn is_a8110_token(s: &str) -> bool {
    if s == "a8110" {
        return true;
    }
    s.strip_prefix("pico").is_some_and(|rest| {
        rest.trim_start_matches(|c: char| c.is_whitespace() || c == '_' || c == '-') == "a8110"
    })
}

fn is_phoenix_token(s: &str) -> bool {
    matches!(
        s,
        "phoenix"
            | "phoenix_ovs"
            | "phoenix_cn"
            | "phoenix_eu"
            | "phoenix_us"
            | "phoenix_jp"
            | "phoenix_kr"
            | "phoenix_global"
    )
}

fn is_standard_pico4_model(s: &str) -> bool {
    is_pico4_exact(s) || is_a8110_token(s)
}

fn is_standard_pico4_product_token(s: &str) -> bool {
    is_pico4_exact(s) || is_a8110_token(s) || is_phoenix_token(s)
}

fn detect_sibling_pico_variant(variant_blob: &str) -> Option<&'static str> {
    if contains_token(variant_blob, "ultra")
        || contains_token(variant_blob, "pico4u")
        || contains_token(variant_blob, "pico4ultra")
        || contains_token(variant_blob, "4ultra")
        || contains_token(variant_blob, "a9210")
    {
        return Some("Detected sibling PICO 4 Ultra variant, not standard PICO 4.");
    }
    if contains_token(variant_blob, "enterprise")
        || contains_token(variant_blob, "pico4enterprise")
        || has_adjacent_tokens(variant_blob, "pico", "4enterprise")
        || contains_token(variant_blob, "pico4e")
        || has_adjacent_tokens(variant_blob, "pico", "4e")
        || contains_token(variant_blob, "a8110e")
        || contains_token(variant_blob, "a8110-e")
        || contains_token(variant_blob, "a8110_e")
    {
        return Some("Detected sibling PICO 4 Enterprise variant, not standard PICO 4.");
    }
    if contains_token(variant_blob, "pro")
        || contains_token(variant_blob, "pico4pro")
        || has_adjacent_tokens(variant_blob, "pico", "4pro")
    {
        return Some("Detected sibling PICO 4 Pro variant, not standard PICO 4.");
    }
    if contains_token(variant_blob, "neo")
        || contains_token(variant_blob, "neo2")
        || contains_token(variant_blob, "neo3")
        || contains_token(variant_blob, "picog2")
        || contains_token(variant_blob, "picog3")
        || has_adjacent_tokens(variant_blob, "pico", "g2")
        || has_adjacent_tokens(variant_blob, "pico", "g3")
        || OTHER_PICO_GENERATION_TOKENS
            .iter()
            .any(|tok| contains_token(variant_blob, tok))
        || OTHER_PICO_GENERATION_DIGITS
            .iter()
            .any(|digit| has_adjacent_tokens(variant_blob, "pico", digit))
    {
        return Some("Detected another PICO headset generation, not standard PICO 4.");
    }
    None
}

fn is_allowed_arm_abilist_entry(s: &str) -> bool {
    matches!(s, "arm64-v8a" | "aarch64" | "armeabi-v7a" | "armeabi")
}
