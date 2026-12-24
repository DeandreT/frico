// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Adreno firmware presence and the kernel's SQE-selected GMU layout.

use rustix::fs::{Access, FileType};

use super::root::{Links, Root, Status};

pub(super) const ZAP: &str = "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt";
const ZAP_FLAT: &str = "/usr/lib/firmware/a650_zap.mdt";
const SQE_QCOM: &str = "/usr/lib/firmware/qcom/a650_sqe.fw";
const SQE_FLAT: &str = "/usr/lib/firmware/a650_sqe.fw";
const GMU_QCOM: &str = "/usr/lib/firmware/qcom/a650_gmu.bin";
const GMU_FLAT: &str = "/usr/lib/firmware/a650_gmu.bin";

#[derive(PartialEq, Eq)]
enum Probe {
    Present,
    Missing,
    Invalid(&'static str, String),
}

impl Probe {
    fn describe(&self, path: &str) -> String {
        match self {
            Self::Present => format!("present {path}"),
            Self::Missing => format!("missing owner-supplied {path}"),
            Self::Invalid(status, detail) => format!("invalid {path}: {status} ({detail})"),
        }
    }
}

fn probe(root: &Root, path: &str) -> Probe {
    match root.lookup(path, Links::Resolve) {
        Ok(entry) if entry.kind() != FileType::RegularFile => Probe::Invalid(
            "not_regular_file",
            format!("expected regular file at {}", entry.canonical),
        ),
        Ok(entry) if !entry.accessible(Access::READ_OK) => {
            Probe::Invalid("unreadable", format!("{} is not readable", entry.canonical))
        }
        Ok(_) => Probe::Present,
        Err(err) if err.0 == Status::Missing => Probe::Missing,
        Err(err) => Probe::Invalid(err.0.label(), err.1),
    }
}

pub(super) fn adreno(root: &Root, errors: &mut Vec<String>) -> Option<String> {
    match probe(root, ZAP) {
        Probe::Present => {}
        Probe::Missing if probe(root, ZAP_FLAT) == Probe::Present =>
            errors.push(format!("missing owner-supplied {ZAP} (found stale flat {ZAP_FLAT}, but PICO 4 DT firmware-name bypasses flat fallback)")),
        Probe::Missing => errors.push(format!("missing owner-supplied {ZAP} (DT zap-shader firmware-name)")),
        invalid => errors.push(invalid.describe(ZAP)),
    }
    let layout = match probe(root, SQE_QCOM) {
        Probe::Present => Some(("qcom", "qcom", SQE_QCOM, GMU_QCOM, GMU_FLAT)),
        Probe::Missing => {
            match probe(root, SQE_FLAT) {
                Probe::Present => Some(("legacy_flat", "legacy", SQE_FLAT, GMU_FLAT, GMU_QCOM)),
                Probe::Missing => {
                    errors.push(format!("missing owner-supplied {SQE_QCOM} (or co-located legacy fallback {SQE_FLAT})"));
                    None
                }
                invalid => {
                    errors.push(invalid.describe(SQE_FLAT));
                    None
                }
            }
        }
        invalid => {
            errors.push(invalid.describe(SQE_QCOM));
            None
        }
    };
    let qcom = probe(root, GMU_QCOM);
    if let Some((mode, tag, sqe, gmu, other)) = layout {
        if mode == "legacy_flat"
            && matches!(qcom, Probe::Invalid("escaping_symlink" | "symlink_loop", _))
        {
            errors.push(qcom.describe(GMU_QCOM));
            return None;
        }
        let required = if mode == "qcom" {
            qcom
        } else {
            probe(root, gmu)
        };
        match required {
            Probe::Present => Some(format!("{mode} [{sqe}, {gmu}]")),
            Probe::Missing => {
                if probe(root, other) == Probe::Present {
                    errors.push(format!(
                        "missing {gmu} ({sqe} latched kernel fwloc={tag}; {other} will not be used)"
                    ));
                } else {
                    errors.push(format!(
                        "missing owner-supplied {gmu} (required alongside {sqe})"
                    ));
                }
                None
            }
            invalid => {
                errors.push(invalid.describe(gmu));
                None
            }
        }
    } else {
        match qcom {
            Probe::Present => {}
            Probe::Missing => match probe(root, GMU_FLAT) {
                Probe::Present => {}
                Probe::Missing => errors.push(format!(
                    "missing owner-supplied {GMU_QCOM} (or co-located legacy fallback {GMU_FLAT})"
                )),
                invalid => errors.push(invalid.describe(GMU_FLAT)),
            },
            invalid => errors.push(invalid.describe(GMU_QCOM)),
        }
        None
    }
}

#[cfg(test)]
pub(super) fn fixture_adreno(root: &Root) -> serde_json::Value {
    let mut errors = Vec::new();
    let layout = adreno(root, &mut errors);
    let probes: std::collections::BTreeMap<_, _> =
        [ZAP, ZAP_FLAT, SQE_QCOM, SQE_FLAT, GMU_QCOM, GMU_FLAT]
            .into_iter()
            .map(|path| {
                let outcome = match probe(root, path) {
                    Probe::Present => (
                        "present",
                        root.lookup(path, Links::Resolve)
                            .ok()
                            .map(|entry| entry.canonical),
                        None,
                    ),
                    Probe::Missing => ("missing", None, None),
                    Probe::Invalid(status, detail) => (status, None, Some(detail)),
                };
                (&path[1..], outcome)
            })
            .collect();
    serde_json::json!({ "errors": errors, "layout": layout, "probes": probes })
}
