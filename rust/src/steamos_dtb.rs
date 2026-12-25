// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Offline compiled Devicetree validation and SteamOS Manager `DeviceMatch` evaluation.
//!
//! Reads a single bounded bytes-only frame from stdin without inspecting the
//! filesystem or echoing caller paths. Structural v17 FDT decoding is delegated
//! to [`artifact_integrity::fdt`].

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use artifact_integrity::fdt::{self, FdtError, Limits, ParsedFdt};
use serde::{Deserialize, Serialize};

pub const PROTOCOL: &str = "frico.steamos-dtb.v1";
const FRAME_PREFIX: &[u8] = b"frico.steamos-dtb.v1\0";

pub const MAX_DTB_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DTB_TOKENS: usize = 200_000;
const MAX_META_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_NAME_BYTES: usize = 256;
const MAX_RESERVATIONS: usize = 4096;

const MAX_COMPATIBLE_BYTES: usize = 64 * 1024;
const MAX_MODEL_BYTES: usize = 4096;
const MAX_PROFILES: usize = 256;
const MAX_TOTAL_MATCHERS: usize = 2048;
const MAX_PREDICATES_PER_MATCHER: usize = 64;
const MAX_RELPATH_BYTES: usize = 512;
const MAX_MATCH_VALUE_BYTES: usize = 4096;

const MAX_IDENTITY_ENTRIES: usize = 65_536;
const MAX_IDENTITY_PATH_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTITY_STRING_BYTES: usize = 2 * 1024 * 1024;

pub const EXIT_OK: u8 = 0;
pub const EXIT_REFUSED: u8 = 2;

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum MetaRequest {
    MatchProfiles { profiles: Vec<ProfileInput> },
    Identity,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileInput {
    valid_schema: bool,
    dt_matchers: Vec<DtMatcherInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DtMatcherInput {
    compatible: String,
    #[serde(default)]
    present: Vec<String>,
    #[serde(default)]
    matches: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct MatchedProfile {
    profile_index: usize,
    matcher_index: usize,
}

#[derive(Debug, Serialize)]
struct MatchProfilesResult {
    root_compatible: Vec<String>,
    root_model: Option<String>,
    matches: Vec<MatchedProfile>,
}

#[derive(Debug, Serialize)]
struct IdentityResult {
    root_compatible: Vec<String>,
    root_model: Option<String>,
    present_paths: Vec<String>,
    string_properties: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct Success<T> {
    protocol: &'static str,
    result: T,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
}

#[derive(Serialize)]
struct Failure {
    protocol: &'static str,
    error: ErrorBody,
}

#[derive(Debug)]
pub struct BridgeOutput {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
}

struct ValidatedBoardDtb<'a> {
    parsed: ParsedFdt<'a>,
    root_compatible: Vec<String>,
    root_model: Option<String>,
}

fn encode<T: Serialize>(exit_code: u8, body: &T) -> BridgeOutput {
    match serde_json::to_vec(body) {
        Ok(mut stdout) => {
            stdout.push(b'\n');
            BridgeOutput { exit_code, stdout }
        }
        Err(_) => BridgeOutput {
            exit_code: 70,
            stdout: Vec::new(),
        },
    }
}

fn success<T: Serialize>(result: T) -> BridgeOutput {
    encode(
        EXIT_OK,
        &Success {
            protocol: PROTOCOL,
            result,
        },
    )
}

fn refusal(code: &'static str) -> BridgeOutput {
    encode(
        EXIT_REFUSED,
        &Failure {
            protocol: PROTOCOL,
            error: ErrorBody { code },
        },
    )
}

fn map_fdt_error(error: FdtError) -> &'static str {
    match error {
        FdtError::InvalidSize => "DTB_SIZE",
        FdtError::Header => "DTB_HEADER",
        FdtError::UnterminatedReservationMap | FdtError::ReservationLimitExceeded => {
            "DTB_RESERVATIONS"
        }
        FdtError::NestingTooDeep => "DTB_DEPTH",
        FdtError::InvalidNameTerminator
        | FdtError::NonAsciiName
        | FdtError::InvalidNodeName
        | FdtError::InvalidPropertyNameOffset
        | FdtError::InvalidPropertyName => "DTB_INVALID_NAME",
        FdtError::ExpectedSingleRoot => "DTB_ROOT",
        FdtError::DuplicateNode | FdtError::DuplicateProperty => "DTB_DUPLICATE",
        FdtError::PropertyOutsideNode | FdtError::InvalidToken | FdtError::MissingEnd => {
            "DTB_STRUCTURE"
        }
        FdtError::TokenLimitExceeded => "DTB_TOKEN_LIMIT",
    }
}

fn is_valid_relative_dt_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > MAX_RELPATH_BYTES
        || path.contains('\0')
        || path.starts_with('/')
        || path.ends_with('/')
    {
        return false;
    }
    path.split('/')
        .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
}

fn validate_profiles(profiles: &[ProfileInput]) -> Result<(), &'static str> {
    if profiles.len() > MAX_PROFILES {
        return Err("INVALID_REQUEST");
    }
    let mut total_matchers = 0usize;
    for profile in profiles {
        total_matchers = total_matchers
            .checked_add(profile.dt_matchers.len())
            .ok_or("INVALID_REQUEST")?;
        if total_matchers > MAX_TOTAL_MATCHERS {
            return Err("INVALID_REQUEST");
        }
        for matcher in &profile.dt_matchers {
            if matcher.compatible.is_empty()
                || matcher.compatible.len() > MAX_NAME_BYTES
                || matcher.compatible.contains('\0')
                || matcher.present.len() > MAX_PREDICATES_PER_MATCHER
                || matcher.matches.len() > MAX_PREDICATES_PER_MATCHER
            {
                return Err("INVALID_REQUEST");
            }
            if !matcher
                .present
                .iter()
                .all(|path| is_valid_relative_dt_path(path))
            {
                return Err("INVALID_REQUEST");
            }
            for (path, expected) in &matcher.matches {
                if !is_valid_relative_dt_path(path) || expected.len() > MAX_MATCH_VALUE_BYTES {
                    return Err("INVALID_REQUEST");
                }
            }
        }
    }
    Ok(())
}

fn validate_board_dtb<'a>(dtb: &'a [u8]) -> Result<ValidatedBoardDtb<'a>, &'static str> {
    let parsed = fdt::parse(
        dtb,
        Limits {
            max_bytes: MAX_DTB_BYTES,
            max_depth: MAX_DEPTH,
            max_tokens: MAX_DTB_TOKENS,
            max_name_bytes: MAX_NAME_BYTES,
            max_reservations: MAX_RESERVATIONS,
            require_nonempty_strings: false,
        },
    )
    .map_err(map_fdt_error)?;

    if parsed.root().children.keys().any(|name| {
        *name == "__fixups__" || *name == "__local_fixups__" || name.starts_with("fragment@")
    }) || parsed.nodes.iter().any(|node| node.name == "__overlay__")
    {
        return Err("DTB_OVERLAY");
    }

    for node in &parsed.nodes {
        if node.name.bytes().any(|byte| byte.is_ascii_control())
            || node
                .properties
                .keys()
                .any(|key| key.bytes().any(|byte| byte.is_ascii_control()))
        {
            return Err("DTB_INVALID_NAME");
        }
        if node
            .children
            .keys()
            .any(|child| node.properties.contains_key(child))
        {
            return Err("DTB_PATH_CONFLICT");
        }
    }

    // Match upstream steamos-manager `devtree_info_load()` exactly:
    // strict UTF-8, strip at most one trailing NUL, split on NUL.
    // A child node named `/compatible` would raise EISDIR on `/proc/device-tree/compatible`.
    if parsed.root().children.contains_key("compatible") {
        return Err("DTB_INVALID_COMPATIBLE");
    }
    let root_compatible = match parsed.root().properties.get("compatible").copied() {
        None => Vec::new(),
        Some(raw) => {
            if raw.len() > MAX_COMPATIBLE_BYTES {
                return Err("DTB_COMPATIBLE_LIMIT");
            }
            let text = std::str::from_utf8(raw).map_err(|_| "DTB_INVALID_COMPATIBLE")?;
            let stripped = text.strip_suffix('\0').unwrap_or(text);
            stripped.split('\0').map(str::to_owned).collect()
        }
    };

    let root_model = match parsed.root().properties.get("model").copied() {
        None => None,
        Some(raw) => {
            if raw.len() > MAX_MODEL_BYTES {
                return Err("DTB_MODEL_LIMIT");
            }
            let end = raw
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |index| index + 1);
            let trimmed = &raw[..end];
            let model = std::str::from_utf8(trimmed).map_err(|_| "DTB_INVALID_MODEL")?;
            Some(model.to_owned())
        }
    };

    Ok(ValidatedBoardDtb {
        parsed,
        root_compatible,
        root_model,
    })
}

enum DtPathLookup<'a> {
    Missing,
    Node,
    Property(&'a [u8]),
    NotDirectory,
}

fn resolve_dt_path<'a>(fdt: &'a ParsedFdt<'a>, rel: &str) -> DtPathLookup<'a> {
    let mut segments = rel.split('/');
    let Some(first) = segments.next() else {
        return DtPathLookup::Missing;
    };
    let mut node_idx = 0usize;
    let mut current = first;
    for next in segments {
        if let Some(&child_idx) = fdt.nodes[node_idx].children.get(current) {
            node_idx = child_idx;
            current = next;
        } else if fdt.nodes[node_idx].properties.contains_key(current) {
            return DtPathLookup::NotDirectory;
        } else {
            return DtPathLookup::Missing;
        }
    }
    if let Some(&raw) = fdt.nodes[node_idx].properties.get(current) {
        DtPathLookup::Property(raw)
    } else if fdt.nodes[node_idx].children.contains_key(current) {
        DtPathLookup::Node
    } else {
        DtPathLookup::Missing
    }
}

fn evaluate_match_profiles(
    dtb: &[u8],
    profiles: &[ProfileInput],
) -> Result<MatchProfilesResult, &'static str> {
    validate_profiles(profiles)?;
    let validated = validate_board_dtb(dtb)?;
    let mut matches = Vec::new();

    if !validated.root_compatible.is_empty() {
        for (profile_index, profile) in profiles.iter().enumerate() {
            if !profile.valid_schema {
                continue;
            }
            'next: for (matcher_index, matcher) in profile.dt_matchers.iter().enumerate() {
                if !validated
                    .root_compatible
                    .iter()
                    .any(|entry| entry == &matcher.compatible)
                {
                    continue;
                }
                for req in &matcher.present {
                    match resolve_dt_path(&validated.parsed, req) {
                        DtPathLookup::Node | DtPathLookup::Property(_) => {}
                        DtPathLookup::Missing => continue 'next,
                        DtPathLookup::NotDirectory => return Err("DTB_MATCH_READ_ERROR"),
                    }
                }
                // Upstream `DeviceTreeMatch.matches` is a `HashMap`, so once
                // `dt.compatible` and `dt.present` succeed, any reached entry in
                // `dt.matches` can be read first and propagate InvalidData/EISDIR/ENOTDIR
                // out of `device_match()` and `DeviceConfig::load()`. Check every reached
                // entry for fatal read errors before accepting a plain nonmatch.
                let mut all_matched = true;
                for (req, expected) in &matcher.matches {
                    match resolve_dt_path(&validated.parsed, req) {
                        DtPathLookup::Missing => {
                            all_matched = false;
                        }
                        DtPathLookup::Node | DtPathLookup::NotDirectory => {
                            return Err("DTB_MATCH_READ_ERROR");
                        }
                        DtPathLookup::Property(raw) => {
                            let text =
                                std::str::from_utf8(raw).map_err(|_| "DTB_MATCH_READ_ERROR")?;
                            // Match upstream `hardware.rs:347-356`: raw UTF-8 equality with
                            // trailing/embedded NULs and whitespace preserved verbatim.
                            if text != expected {
                                all_matched = false;
                            }
                        }
                    }
                }
                if !all_matched {
                    continue 'next;
                }
                matches.push(MatchedProfile {
                    profile_index,
                    matcher_index,
                });
                break;
            }
        }
    }

    Ok(MatchProfilesResult {
        root_compatible: validated.root_compatible,
        root_model: validated.root_model,
        matches,
    })
}

fn collect_identity(dtb: &[u8]) -> Result<IdentityResult, &'static str> {
    let validated = validate_board_dtb(dtb)?;
    let mut present_paths = Vec::new();
    let mut string_properties = BTreeMap::new();
    let mut path_bytes = 0usize;
    let mut string_bytes = 0usize;

    let mut stack: Vec<(usize, String)> = vec![(0, String::new())];
    while let Some((idx, prefix)) = stack.pop() {
        let node = &validated.parsed.nodes[idx];
        if !prefix.is_empty() {
            if present_paths.len() >= MAX_IDENTITY_ENTRIES {
                return Err("DTB_IDENTITY_LIMIT");
            }
            path_bytes = path_bytes
                .checked_add(prefix.len())
                .filter(|&total| total <= MAX_IDENTITY_PATH_BYTES)
                .ok_or("DTB_IDENTITY_LIMIT")?;
            present_paths.push(prefix.clone());
        }

        for (&prop_name, &raw) in &node.properties {
            let prop_len = if prefix.is_empty() {
                prop_name.len()
            } else {
                prefix
                    .len()
                    .checked_add(1)
                    .and_then(|n| n.checked_add(prop_name.len()))
                    .ok_or("DTB_IDENTITY_LIMIT")?
            };
            if present_paths.len() >= MAX_IDENTITY_ENTRIES {
                return Err("DTB_IDENTITY_LIMIT");
            }
            path_bytes = path_bytes
                .checked_add(prop_len)
                .filter(|&total| total <= MAX_IDENTITY_PATH_BYTES)
                .ok_or("DTB_IDENTITY_LIMIT")?;
            let prop_rel = if prefix.is_empty() {
                prop_name.to_owned()
            } else {
                let mut combined = String::with_capacity(prop_len);
                combined.push_str(&prefix);
                combined.push('/');
                combined.push_str(prop_name);
                combined
            };
            present_paths.push(prop_rel.clone());

            if let Ok(text) = std::str::from_utf8(raw) {
                string_bytes = string_bytes
                    .checked_add(prop_rel.len())
                    .and_then(|n| n.checked_add(text.len()))
                    .filter(|&total| total <= MAX_IDENTITY_STRING_BYTES)
                    .ok_or("DTB_IDENTITY_LIMIT")?;
                string_properties.insert(prop_rel, text.to_owned());
            }
        }

        for (&child_name, &child_idx) in node.children.iter().rev() {
            let child_len = if prefix.is_empty() {
                child_name.len()
            } else {
                prefix
                    .len()
                    .checked_add(1)
                    .and_then(|n| n.checked_add(child_name.len()))
                    .ok_or("DTB_IDENTITY_LIMIT")?
            };
            if child_len > MAX_IDENTITY_PATH_BYTES {
                return Err("DTB_IDENTITY_LIMIT");
            }
            let child_prefix = if prefix.is_empty() {
                child_name.to_owned()
            } else {
                let mut combined = String::with_capacity(child_len);
                combined.push_str(&prefix);
                combined.push('/');
                combined.push_str(child_name);
                combined
            };
            stack.push((child_idx, child_prefix));
        }
    }

    Ok(IdentityResult {
        root_compatible: validated.root_compatible,
        root_model: validated.root_model,
        present_paths,
        string_properties,
    })
}

fn read_u32_be(reader: &mut impl Read) -> Result<u32, &'static str> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf).map_err(|_| "INVALID_REQUEST")?;
    Ok(u32::from_be_bytes(buf))
}

fn handle_stream(mut reader: impl Read) -> BridgeOutput {
    let mut prefix = [0u8; FRAME_PREFIX.len()];
    if reader.read_exact(&mut prefix).is_err() || prefix != FRAME_PREFIX {
        return refusal("INVALID_REQUEST");
    }

    let Ok(meta_len) = read_u32_be(&mut reader).map(|n| n as usize) else {
        return refusal("INVALID_REQUEST");
    };
    if meta_len == 0 || meta_len > MAX_META_BYTES {
        return refusal("INVALID_REQUEST");
    }
    let mut meta_buf = vec![0u8; meta_len];
    if reader.read_exact(&mut meta_buf).is_err() {
        return refusal("INVALID_REQUEST");
    }

    let Ok(dtb_len) = read_u32_be(&mut reader).map(|n| n as usize) else {
        return refusal("INVALID_REQUEST");
    };
    if dtb_len > MAX_DTB_BYTES {
        return refusal("DTB_SIZE");
    }
    let mut dtb_buf = vec![0u8; dtb_len];
    if reader.read_exact(&mut dtb_buf).is_err() {
        return refusal("INVALID_REQUEST");
    }

    let mut trailing = [0u8; 1];
    match reader.read(&mut trailing) {
        Ok(0) => {}
        _ => return refusal("INVALID_REQUEST"),
    }

    let Ok(request) = serde_json::from_slice::<MetaRequest>(&meta_buf) else {
        return refusal("INVALID_REQUEST");
    };

    match request {
        MetaRequest::MatchProfiles { profiles } => {
            match evaluate_match_profiles(&dtb_buf, &profiles) {
                Ok(result) => success(result),
                Err(code) => refusal(code),
            }
        }
        MetaRequest::Identity => match collect_identity(&dtb_buf) {
            Ok(result) => success(result),
            Err(code) => refusal(code),
        },
    }
}

/// Handle one framed Devicetree identity/match request from `input`.
#[must_use]
pub fn run_v1(input: &[u8]) -> BridgeOutput {
    handle_stream(input)
}

/// Serve one framed request from stdin to stdout and return the process exit code.
#[must_use]
pub fn serve_stdio() -> u8 {
    let output = handle_stream(io::stdin().lock());
    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(&output.stdout)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 70;
    }
    output.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use artifact_integrity::fdt::{
        BEGIN_NODE, END, END_NODE, LAST_COMPATIBLE_VERSION, MAGIC, PROP, VERSION,
    };

    fn pad4(out: &mut Vec<u8>) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn push_begin(out: &mut Vec<u8>, name: &[u8]) {
        out.extend_from_slice(&BEGIN_NODE.to_be_bytes());
        out.extend_from_slice(name);
        out.push(0);
        pad4(out);
    }

    fn push_end_node(out: &mut Vec<u8>) {
        out.extend_from_slice(&END_NODE.to_be_bytes());
    }

    fn push_prop(out: &mut Vec<u8>, name_off: u32, val: &[u8]) {
        out.extend_from_slice(&PROP.to_be_bytes());
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
        out.extend_from_slice(&name_off.to_be_bytes());
        out.extend_from_slice(val);
        pad4(out);
    }

    fn push_end(out: &mut Vec<u8>) {
        out.extend_from_slice(&END.to_be_bytes());
    }

    fn build_dtb(struct_data: &[u8], strings_data: &[u8]) -> Vec<u8> {
        let off_rsv = 40u32;
        let rsv = [0u8; 16];
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + struct_data.len() as u32;
        let total = off_strings + strings_data.len() as u32;
        let mut out = Vec::with_capacity(total as usize);
        for word in [
            MAGIC,
            total,
            off_struct,
            off_strings,
            off_rsv,
            VERSION,
            LAST_COMPATIBLE_VERSION,
            0,
            strings_data.len() as u32,
            struct_data.len() as u32,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&rsv);
        out.extend_from_slice(struct_data);
        out.extend_from_slice(strings_data);
        out
    }

    fn frame(meta: &str, dtb: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(FRAME_PREFIX);
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(meta.as_bytes());
        out.extend_from_slice(&(dtb.len() as u32).to_be_bytes());
        out.extend_from_slice(dtb);
        out
    }

    #[test]
    fn preserves_raw_matches_nul_whitespace_and_compatible_rules() {
        let strings = b"compatible\0model\0rev\0raw\0spaced\0embedded\0";
        // Offsets: compatible=0, model=11, rev=17, raw=21, spaced=25, embedded=32
        let mut st = Vec::new();
        push_begin(&mut st, b"");
        // Double trailing NUL: strip_suffix('\0') strips ONE, leaving a trailing empty element.
        push_prop(&mut st, 0, b"pico,phoenix\0qcom,sm8250\0\0");
        push_prop(&mut st, 11, b"PICO 4\0");
        push_begin(&mut st, b"board-info");
        push_prop(&mut st, 17, b"evt\0");
        push_prop(&mut st, 21, b"evt");
        push_prop(&mut st, 25, b" evt \0");
        push_prop(&mut st, 32, b"a\0b\0");
        push_end_node(&mut st);
        push_end_node(&mut st);
        push_end(&mut st);

        let dtb = build_dtb(&st, strings);
        let profiles = vec![
            // Must NOT match: omits trailing NUL on NUL-terminated rev.
            ProfileInput {
                valid_schema: true,
                dt_matchers: vec![DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec!["board-info/rev".into()],
                    matches: BTreeMap::from([("board-info/rev".into(), "evt".into())]),
                }],
            },
            // Must match: exact trailing NUL, raw non-NUL, whitespace, and embedded NUL.
            ProfileInput {
                valid_schema: true,
                dt_matchers: vec![DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec!["board-info".into()],
                    matches: BTreeMap::from([
                        ("board-info/rev".into(), "evt\0".into()),
                        ("board-info/raw".into(), "evt".into()),
                        ("board-info/spaced".into(), " evt \0".into()),
                        ("board-info/embedded".into(), "a\0b\0".into()),
                    ]),
                }],
            },
            // Must NOT match: trimmed whitespace differs from raw bytes.
            ProfileInput {
                valid_schema: true,
                dt_matchers: vec![DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec![],
                    matches: BTreeMap::from([("board-info/spaced".into(), "evt\0".into())]),
                }],
            },
        ];

        let result = evaluate_match_profiles(&dtb, &profiles).expect("valid match");
        assert_eq!(
            result.root_compatible,
            vec!["pico,phoenix", "qcom,sm8250", ""]
        );
        assert_eq!(result.root_model.as_deref(), Some("PICO 4"));
        assert_eq!(
            result.matches,
            vec![MatchedProfile {
                profile_index: 1,
                matcher_index: 0,
            }]
        );
    }

    #[test]
    fn rejects_overlays_invalid_utf8_compatible_and_node_prop_collision() {
        let strings = b"compatible\0board-info\0";
        let mut ov = Vec::new();
        push_begin(&mut ov, b"");
        push_prop(&mut ov, 0, b"pico,phoenix\0");
        push_begin(&mut ov, b"__fixups__");
        push_end_node(&mut ov);
        push_end_node(&mut ov);
        push_end(&mut ov);
        assert_eq!(
            evaluate_match_profiles(&build_dtb(&ov, strings), &[]).unwrap_err(),
            "DTB_OVERLAY"
        );

        let mut bad_utf8 = Vec::new();
        push_begin(&mut bad_utf8, b"");
        push_prop(&mut bad_utf8, 0, b"pico,phoenix\0\xff\0");
        push_end_node(&mut bad_utf8);
        push_end(&mut bad_utf8);
        assert_eq!(
            evaluate_match_profiles(&build_dtb(&bad_utf8, strings), &[]).unwrap_err(),
            "DTB_INVALID_COMPATIBLE"
        );

        let mut collision = Vec::new();
        push_begin(&mut collision, b"");
        push_prop(&mut collision, 0, b"pico,phoenix\0");
        push_prop(&mut collision, 11, b"x\0");
        push_begin(&mut collision, b"board-info");
        push_end_node(&mut collision);
        push_end_node(&mut collision);
        push_end(&mut collision);
        assert_eq!(
            evaluate_match_profiles(&build_dtb(&collision, strings), &[]).unwrap_err(),
            "DTB_PATH_CONFLICT"
        );
    }

    #[test]
    fn framed_transport_refuses_trailing_bytes_and_bad_prefix() {
        let strings = b"compatible\0";
        let mut st = Vec::new();
        push_begin(&mut st, b"");
        push_prop(&mut st, 0, b"pico,phoenix\0");
        push_end_node(&mut st);
        push_end(&mut st);
        let dtb = build_dtb(&st, strings);

        let mut req = frame(r#"{"operation":"match_profiles","profiles":[]}"#, &dtb);
        let ok = run_v1(&req);
        assert_eq!(ok.exit_code, EXIT_OK);

        req.push(0);
        let trailing = run_v1(&req);
        assert_eq!(trailing.exit_code, EXIT_REFUSED);

        let bad = run_v1(b"wrong-prefix");
        assert_eq!(bad.exit_code, EXIT_REFUSED);
    }

    #[test]
    fn refuses_reached_invalid_utf8_directory_and_notdir_without_fallback() {
        let strings = b"compatible\0rev\0bin\0unrelated-bin\0";
        let mut st = Vec::new();
        push_begin(&mut st, b"");
        push_prop(&mut st, 0, b"pico,phoenix\0qcom,sm8250\0");
        push_prop(&mut st, 19, b"\xff\xfe");
        push_begin(&mut st, b"board-info");
        push_prop(&mut st, 11, b"evt\0");
        push_prop(&mut st, 15, b"\xff\xfe");
        push_end_node(&mut st);
        push_end_node(&mut st);
        push_end(&mut st);
        let dtb = build_dtb(&st, strings);

        let fallback = DtMatcherInput {
            compatible: "qcom,sm8250".into(),
            present: vec![],
            matches: BTreeMap::new(),
        };

        // Reached invalid UTF-8, directory, ENOTDIR in matches/present, and mixed
        // missing+bad keys in the same reached dt.matches must refuse without fallback.
        for bad_matcher in [
            DtMatcherInput {
                compatible: "pico,phoenix".into(),
                present: vec![],
                matches: BTreeMap::from([("board-info/bin".into(), "x".into())]),
            },
            DtMatcherInput {
                compatible: "pico,phoenix".into(),
                present: vec![],
                matches: BTreeMap::from([("board-info".into(), "x".into())]),
            },
            DtMatcherInput {
                compatible: "pico,phoenix".into(),
                present: vec![],
                matches: BTreeMap::from([("board-info/rev/sub".into(), "x".into())]),
            },
            DtMatcherInput {
                compatible: "pico,phoenix".into(),
                present: vec!["board-info/rev/sub".into()],
                matches: BTreeMap::new(),
            },
            DtMatcherInput {
                compatible: "pico,phoenix".into(),
                present: vec![],
                matches: BTreeMap::from([
                    ("a_missing".into(), "x".into()),
                    ("board-info/bin".into(), "x".into()),
                ]),
            },
        ] {
            let in_file = vec![ProfileInput {
                valid_schema: true,
                dt_matchers: vec![bad_matcher, fallback.clone()],
            }];
            assert_eq!(
                evaluate_match_profiles(&dtb, &in_file).unwrap_err(),
                "DTB_MATCH_READ_ERROR"
            );
        }

        // Cross-file reached read error also refuses rather than reporting a clean second profile.
        let cross_file = vec![
            ProfileInput {
                valid_schema: true,
                dt_matchers: vec![DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec![],
                    matches: BTreeMap::from([("board-info/bin".into(), "x".into())]),
                }],
            },
            ProfileInput {
                valid_schema: true,
                dt_matchers: vec![fallback.clone()],
            },
        ];
        assert_eq!(
            evaluate_match_profiles(&dtb, &cross_file).unwrap_err(),
            "DTB_MATCH_READ_ERROR"
        );

        // Controls: missing property, valid UTF-8 mismatch, skipped compatible,
        // short-circuited dt.present, stat-only dt.present on binary property,
        // unrelated binary property, and subsequent entry after in-file match all succeed.
        for control_matchers in [
            vec![
                DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec![],
                    matches: BTreeMap::from([("board-info/missing".into(), "x".into())]),
                },
                fallback.clone(),
            ],
            vec![
                DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec![],
                    matches: BTreeMap::from([("board-info/rev".into(), "dvt\0".into())]),
                },
                fallback.clone(),
            ],
            vec![
                DtMatcherInput {
                    compatible: "qcom,other".into(),
                    present: vec!["board-info/rev/sub".into()],
                    matches: BTreeMap::from([("board-info/bin".into(), "x".into())]),
                },
                fallback.clone(),
            ],
            vec![
                DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec!["missing".into(), "board-info/rev/sub".into()],
                    matches: BTreeMap::from([("board-info/bin".into(), "x".into())]),
                },
                fallback.clone(),
            ],
            vec![
                DtMatcherInput {
                    compatible: "pico,phoenix".into(),
                    present: vec!["board-info/bin".into()],
                    matches: BTreeMap::from([("board-info/rev".into(), "evt\0".into())]),
                },
                DtMatcherInput {
                    compatible: "qcom,sm8250".into(),
                    present: vec![],
                    matches: BTreeMap::from([("board-info/bin".into(), "x".into())]),
                },
            ],
        ] {
            let result = evaluate_match_profiles(
                &dtb,
                &[ProfileInput {
                    valid_schema: true,
                    dt_matchers: control_matchers,
                }],
            )
            .expect("control must succeed");
            assert_eq!(result.matches.len(), 1);
        }

        // Root child node named `/compatible` (EISDIR) is rejected.
        let mut dir_compat = Vec::new();
        push_begin(&mut dir_compat, b"");
        push_begin(&mut dir_compat, b"compatible");
        push_end_node(&mut dir_compat);
        push_end_node(&mut dir_compat);
        push_end(&mut dir_compat);
        assert_eq!(
            evaluate_match_profiles(&build_dtb(&dir_compat, strings), &[]).unwrap_err(),
            "DTB_INVALID_COMPATIBLE"
        );
    }
}
