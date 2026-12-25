// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Static Mesa Zink backing policy over caller-observed providers and ELF dependencies.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Facts {
    all_roles_present: bool,
    // One row per EGL/GLX/GBM provider, in report order. Each element is
    // whether an observed Gallium library and its direct dependencies passed.
    providers: Vec<Vec<bool>>,
    legacy: Option<Legacy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    status: String,
    is_libdril: bool,
    needed: Vec<String>,
    dependency_failure: Option<String>,
    gallium: Vec<bool>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    MissingProviders,
    DirectLinkedGallium,
    DirectLinkedGalliumBlocked,
    InconsistentPartialGallium,
    Missing,
    LegacyDriInvalid,
    DrilStubWithoutGallium,
    LegacyDriBlocked,
    LegacyDriZink,
}

#[derive(Serialize)]
pub(crate) struct Decision {
    mode: Mode,
    ready: bool,
    legacy_status: Option<String>,
    with_gallium: Vec<usize>,
    without_gallium: Vec<usize>,
    blocked: Vec<usize>,
}

impl Facts {
    pub(crate) fn decide(self) -> Option<Decision> {
        let mut with_gallium = Vec::new();
        let mut without_gallium = Vec::new();
        let mut blocked = Vec::new();
        for (index, dependencies) in self.providers.iter().enumerate() {
            if dependencies.is_empty() {
                without_gallium.push(index);
            } else {
                with_gallium.push(index);
                if dependencies.contains(&false) {
                    blocked.push(index);
                }
            }
        }
        let (mode, legacy_status) = match self.legacy {
            Some(legacy) if with_gallium.is_empty() && !without_gallium.is_empty() => {
                let (mode, status) = legacy.decide(self.all_roles_present);
                (mode, Some(status))
            }
            Some(_) => return None,
            None if !with_gallium.is_empty() && !without_gallium.is_empty() => {
                (Mode::InconsistentPartialGallium, None)
            }
            None if !without_gallium.is_empty() => return None,
            None if self.all_roles_present && !with_gallium.is_empty() => (
                if blocked.is_empty() {
                    Mode::DirectLinkedGallium
                } else {
                    Mode::DirectLinkedGalliumBlocked
                },
                None,
            ),
            None => (Mode::MissingProviders, None),
        };
        Some(Decision {
            mode,
            ready: matches!(mode, Mode::DirectLinkedGallium | Mode::LegacyDriZink),
            legacy_status,
            with_gallium,
            without_gallium,
            blocked,
        })
    }
}

impl Legacy {
    fn decide(self, all_roles_present: bool) -> (Mode, String) {
        if self.status != "ok_aarch64" {
            let mode = if self.status == "missing" {
                Mode::Missing
            } else {
                Mode::LegacyDriInvalid
            };
            return (mode, self.status);
        }
        let stub_dependencies = [
            "libgbm.so.1",
            "libc.so.6",
            "libm.so.6",
            "libstdc++.so.6",
            "libgcc_s.so.1",
            "ld-linux-aarch64.so.1",
        ];
        if self.gallium.is_empty()
            && (self.is_libdril
                || self
                    .needed
                    .iter()
                    .all(|name| stub_dependencies.contains(&name.as_str())))
        {
            return (
                Mode::DrilStubWithoutGallium,
                "dril_stub_without_gallium".into(),
            );
        }
        if let Some(status) = self.dependency_failure {
            return (Mode::LegacyDriBlocked, status);
        }
        if self.gallium.contains(&false) {
            return (Mode::LegacyDriBlocked, "gallium_dep_blocked".into());
        }
        let mode = if all_roles_present {
            Mode::LegacyDriZink
        } else {
            Mode::MissingProviders
        };
        (mode, self.status)
    }
}

#[cfg(test)]
mod tests {
    use crate::bridge::{EXIT_OK, EXIT_REFUSED, run_python_v1};
    use serde_json::{Value, json};

    fn request(providers: Value, all_roles_present: bool, legacy: Value) -> Value {
        json!({
            "operation": "inspect_mesa_zink",
            "providers": providers,
            "all_roles_present": all_roles_present,
            "legacy": legacy,
        })
    }

    #[test]
    fn direct_backing_uses_every_observed_provider() {
        for (providers, mode, blocked) in [
            (
                json!([[true], [true], [true]]),
                "direct_linked_gallium",
                json!([]),
            ),
            (
                json!([[true, false], [true], [true]]),
                "direct_linked_gallium_blocked",
                json!([0]),
            ),
            (
                json!([[true], [], [true]]),
                "inconsistent_partial_gallium",
                json!([]),
            ),
        ] {
            let result =
                run_python_v1(request(providers, true, Value::Null).to_string().as_bytes());
            assert_eq!(result.exit_code, EXIT_OK);
            let body: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(body["result"]["mode"], mode);
            assert_eq!(body["result"]["blocked"], blocked);
            assert_eq!(body["result"]["ready"], mode == "direct_linked_gallium");
        }
    }

    #[test]
    fn legacy_backing_rejects_stubs_before_dependency_diagnostics() {
        for (needed, failure, mode, status) in [
            (
                "libgbm.so.1",
                Some("dep_missing"),
                "dril_stub_without_gallium",
                "dril_stub_without_gallium",
            ),
            (
                "libvulkan.so.1",
                Some("dep_wrong_elf_arch"),
                "legacy_dri_blocked",
                "dep_wrong_elf_arch",
            ),
            ("libvulkan.so.1", None, "legacy_dri_zink", "ok_aarch64"),
        ] {
            let input = request(
                json!([[], [], []]),
                true,
                json!({
                    "status": "ok_aarch64",
                    "is_libdril": false,
                    "needed": [needed],
                    "dependency_failure": failure,
                    "gallium": [],
                }),
            );
            let result = run_python_v1(input.to_string().as_bytes());
            assert_eq!(result.exit_code, EXIT_OK);
            let body: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(body["result"]["mode"], mode);
            assert_eq!(body["result"]["legacy_status"], status);
        }
    }

    #[test]
    fn requests_cannot_add_paths_or_skip_legacy_observations() {
        let mut input = request(json!([[], [], []]), true, Value::Null);
        assert_eq!(
            run_python_v1(input.to_string().as_bytes()).exit_code,
            EXIT_REFUSED
        );
        input["providers"] = json!([[true], [true], [true]]);
        input["root"] = json!("/unrequested");
        assert_eq!(
            run_python_v1(input.to_string().as_bytes()).exit_code,
            EXIT_REFUSED
        );
    }
}
