// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use artifact_integrity::confined::hash_regular_bounded;
use rustix::fs::fstat;
use serde::{Deserialize, Serialize};

use crate::common::FricoError;

use super::offline::Tree;
use super::{Check, blocking, list};

const HELPERS: [(&str, &str); 4] = [
    (
        "usr/bin/pico4-fan",
        "81899ac36a3ca784da208b1426e6e6f7fe777ebc6ece8c99eda84e97acf892cd",
    ),
    (
        "usr/libexec/pico4/battery-guard",
        "9956f154529309f757d0501dcb5387c735b046dff87539b7bb15a216c51c3a9f",
    ),
    (
        "usr/libexec/pico4/powerkey",
        "b418cb19ac9ec4367e5a8e0661dda65688fb4e91c62d23e47c362069a04b2437",
    ),
    (
        "usr/libexec/pico4/status-led",
        "09cb202f462560346e18f63e8a09bb1c53d19189547ac8b60639913695851908",
    ),
];
const OMITTED: [&str; 7] = [
    "usr/lib/systemd/system/pico4-fan.service",
    "usr/lib/systemd/system/pico4-battery-guard.service",
    "usr/lib/systemd/system/pico4-powerkey.service",
    "usr/lib/systemd/system/pico4-status-led.service",
    "usr/lib/systemd/system-preset/50-pico4-power.preset",
    "usr/lib/systemd/system-sleep/pico4-fan",
    "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OverlayRequest {
    overlay: Option<PathBuf>,
    package: Option<PackageInput>,
    expected_depends: Vec<String>,
    verify_hashes: bool,
    package_pin_error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageInput {
    report: PackageEvidence,
    size_bytes: u64,
    helper_hashes: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackageEvidence {
    path: String,
    sha256: String,
    pkginfo_depends: Vec<String>,
    member_count: usize,
}

#[derive(Serialize)]
struct Observed {
    overlay_dir: Option<PathBuf>,
    package: Option<PackageEvidence>,
}

#[derive(Serialize)]
pub(crate) struct OverlayReport {
    schema_version: u8,
    audit_kind: &'static str,
    passed: bool,
    services_activated: bool,
    session_launch_ready: bool,
    real_hardware_safety_verified: bool,
    observed: Observed,
    checks: Vec<Check>,
    blocking_reasons: Vec<String>,
    warnings: Vec<String>,
}

pub(crate) fn assess(request: OverlayRequest) -> Result<OverlayReport, FricoError> {
    let mut checks = Vec::new();
    let mut warnings = Vec::new();
    if !request.verify_hashes {
        warnings.push(
            "Pin verification skipped: this read-only inspection does not authenticate inputs."
                .into(),
        );
    }
    let mut observed = Observed {
        overlay_dir: None,
        package: None,
    };
    if let Some(detail) = request.package_pin_error {
        checks.push(Check::block("package_sha256", detail, None));
    } else {
        if request.package.is_none() && request.overlay.is_none() {
            return Err(FricoError::new(
                "MISSING_POWER_OVERLAY",
                "Supply at least one of overlay_dir or pkg_path",
            ));
        }
        if let Some(package) = request.package {
            checks.extend(package_checks(
                &package,
                request.verify_hashes,
                &request.expected_depends,
                &mut warnings,
            ));
            observed.package = Some(package.report);
        }
        if let Some(path) = request.overlay {
            let root = Tree::open(&path)?;
            checks.push(helper_check(&root, request.verify_hashes)?);
            checks.push(activation_check(&root));
            observed.overlay_dir = Some(path);
        }
        warnings.push("Offline helpers are staged only with zero services activated; operator provisioning of live pico4-fan, pico4-fan.sleep, and battery-guard is required before launching an immersive session.".into());
    }
    let blocking_reasons = blocking(&checks);
    Ok(OverlayReport {
        schema_version: 1,
        audit_kind: "staged-power-overlay",
        passed: blocking_reasons.is_empty(),
        services_activated: false,
        session_launch_ready: false,
        real_hardware_safety_verified: false,
        observed,
        checks,
        blocking_reasons,
        warnings,
    })
}

fn package_checks(
    package: &PackageInput,
    pins: bool,
    expected_depends: &[String],
    warnings: &mut Vec<String>,
) -> [Check; 2] {
    let report = &package.report;
    let name = Path::new(&report.path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let prefix = report.sha256.get(..16).unwrap_or(&report.sha256);
    let action = if pins { "Verified" } else { "Inspected" };
    let digest = Check::pass(
        "package_sha256",
        format!(
            "{action} {name} ({} bytes, sha256={prefix}...).",
            package.size_bytes
        ),
    );
    let missing: Vec<_> = HELPERS
        .iter()
        .map(|(path, _)| *path)
        .filter(|path| !package.helper_hashes.contains_key(*path))
        .collect();
    let mismatches: Vec<_> = HELPERS
        .iter()
        .filter(|(path, expected)| {
            pins && package
                .helper_hashes
                .get(*path)
                .is_some_and(|actual| actual != expected)
        })
        .map(|(path, _)| *path)
        .collect();
    let contents = if missing.is_empty() && mismatches.is_empty() {
        Check::pass(
            "package_helper_contents",
            format!(
                "Found all {} curated pico4-power helpers in archive.",
                HELPERS.len()
            ),
        )
    } else {
        Check::block(
            "package_helper_contents",
            format!(
                "Missing helpers={}, digest mismatches={}.",
                list(missing),
                list(mismatches)
            ),
            None,
        )
    };
    if report.pkginfo_depends.iter().collect::<BTreeSet<_>>() != expected_depends.iter().collect() {
        warnings.push(format!("Package .PKGINFO depends ({}) differ from target/src/frico_target/catalog.py runtime_depends ({}).",
            list(&report.pkginfo_depends), list(expected_depends)));
    }
    [digest, contents]
}

fn helper_check(root: &Tree, pins: bool) -> Result<Check, FricoError> {
    let mut errors = Vec::new();
    for (path, expected) in HELPERS {
        let Some(fd) = root.regular(path, true) else {
            errors.push(format!("/{path}: missing or not a plain regular file"));
            continue;
        };
        let mode = fstat(&fd).map_err(|_| artifact_error())?.st_mode & 0o7777;
        if mode & 0o6000 != 0 {
            errors.push(format!("/{path}: forbidden suid/sgid mode {mode:04o}"));
        }
        if mode & 0o002 != 0 {
            errors.push(format!("/{path}: forbidden world-writable mode {mode:04o}"));
        }
        if mode & 0o111 == 0 {
            errors.push(format!("/{path}: not executable (mode {mode:04o})"));
        }
        if pins {
            let file = Tree::read_file(&fd).map_err(|_| artifact_error())?;
            let (digest, _) = hash_regular_bounded(file.as_fd(), 4 * 1024 * 1024)
                .map_err(|_| artifact_error())?;
            let digest = digest.to_string();
            if digest != expected {
                errors.push(format!(
                    "/{path}: sha256 {}... != pinned {}...",
                    &digest[..16],
                    &expected[..16]
                ));
            }
        }
    }
    let id = "overlay_staged_helpers";
    Ok(if errors.is_empty() {
        Check::pass(
            id,
            format!(
                "All {} pico4-power helpers staged with executable permissions and no suid/sgid or world-write.",
                HELPERS.len()
            ),
        )
    } else {
        Check::block(
            id,
            errors.join("; "),
            Some("Stage verified pico4-power helpers with frico_target using the default profile."),
        )
    })
}

fn artifact_error() -> FricoError {
    FricoError::new(
        "INVALID_POWER_OVERLAY_HELPER",
        "Unable to read bounded offline overlay helper evidence.",
    )
}

fn activation_check(root: &Tree) -> Check {
    let unexpected: Vec<_> = OMITTED
        .into_iter()
        .filter(|path| root.lexists(path))
        .collect();
    let id = "overlay_no_activated_services";
    if unexpected.is_empty() {
        Check::pass(
            id,
            "Confirmed zero privileged power systemd units, presets, sleep hooks, or logind overrides in offline overlay.",
        )
    } else {
        Check::block(
            id,
            format!(
                "Offline overlay unexpectedly contains privileged/conflicting power files: {}.",
                unexpected.join(", ")
            ),
            Some(
                "Keep offline overlays free of auto-enabled systemd units, presets, sleep hooks, and logind overrides.",
            ),
        )
    }
}
