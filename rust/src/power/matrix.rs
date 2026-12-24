// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::quoted;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MatrixRequest {
    runtime_depends: Vec<String>,
    included_in_xr_core: bool,
    required_by_standalone: bool,
}

#[derive(Serialize)]
pub(crate) struct MatrixFindings {
    schema_version: u8,
    audit_kind: &'static str,
    real_hardware_safety_verified: bool,
    known_gaps: Vec<String>,
}

pub(crate) fn evaluate(input: MatrixRequest) -> MatrixFindings {
    let mut known_gaps = Vec::new();
    if !input.required_by_standalone {
        known_gaps.push("target/src/frico_target/standalone_session.py omits pico4-power from STANDALONE_REQUIRED_PACKAGES.".into());
    }
    if input
        .runtime_depends
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != BTreeSet::from(["python", "systemd"])
    {
        let mut dependencies = input
            .runtime_depends
            .iter()
            .map(|value| quoted(value))
            .collect::<Vec<_>>()
            .join(", ");
        if input.runtime_depends.len() == 1 {
            dependencies.push(',');
        }
        known_gaps.push(format!("target/src/frico_target/catalog.py lists runtime_depends=({dependencies}) for pico4-power, whereas actual pico4-power-2026.12.4-1 .PKGINFO depends on ('python', 'systemd')."));
    }
    if !input.included_in_xr_core {
        known_gaps.push("target/src/frico_target/catalog.py omits pico4-power from the bare 'xr-core' profile (resolve_package_selection auto-adds pico4-power when include_standalone_session=True, and standalone_session.py enforces staged pico4-fan/battery-guard executables plus live pico4-fan.service/state.json and pico4-battery-guard.service/sysfs telemetry checks; those preflight checks observe files and daemon telemetry only and do not prove physical cooling or battery safety on hardware).".into());
    }
    MatrixFindings {
        schema_version: 1,
        audit_kind: "power-matrix-findings",
        real_hardware_safety_verified: false,
        known_gaps,
    }
}
