// SPDX-License-Identifier: MIT
//! Common read-only status queries. Extra device observations stay outside the C ABI.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Extensions {
    pub push: bool,
    pub buffer: bool,
    pub depth_clip: bool,
    pub maintenance5: bool,
    pub maintenance6: bool,
    pub heap: bool,
    pub graphics_compute: bool,
    pub push_bytes: u32,
}

type Inspect = fn(&mut Probe, &Instance, vk::PhysicalDevice, &FricoVkDeviceInfo, Extensions);

pub(super) struct Probe {
    pub inspect: Inspect,
    pub loader: Option<u32>,
    pub adapter: Value,
    pub required: BTreeMap<&'static str, Option<bool>>,
    pub limits: BTreeMap<&'static str, u32>,
}

pub(super) fn version(v: u32) -> String {
    format!(
        "{}.{}.{}",
        vk::api_version_major(v),
        vk::api_version_minor(v),
        vk::api_version_patch(v)
    )
}

impl Probe {
    pub(super) fn new(inspect: Inspect) -> Self {
        Self {
            inspect,
            loader: None,
            adapter: Value::Null,
            required: BTreeMap::new(),
            limits: BTreeMap::new(),
        }
    }

    pub(super) fn run(&mut self, mode: FricoRunMode) -> Option<String> {
        let cfg = FricoGfxConfig {
            mode,
            ..Default::default()
        };
        let mut report = FricoGfxReport::default();
        match run_inner(&cfg, &mut report, Some(self)) {
            Err(error) => Some(error),
            Ok(()) if self.adapter.is_null() => {
                Some("no adapter matched the selected graphics mode".into())
            }
            Ok(()) => None,
        }
    }

    pub(super) fn instance_api(&mut self, entry: &Entry) -> Result<u32, String> {
        let loader = unsafe { entry.try_enumerate_instance_version() }
            .map_err(|e| format!("vkEnumerateInstanceVersion: {e}"))?
            .unwrap_or(vk::API_VERSION_1_0);
        self.loader = Some(loader);
        self.required
            .insert("loaderVulkan1.3", Some(loader >= vk::API_VERSION_1_3));
        if loader < vk::API_VERSION_1_2 {
            return Err("loader below graphics checker's Vulkan 1.2 query path".into());
        }
        Ok(loader.min(vk::API_VERSION_1_3))
    }

    pub(super) fn summary(
        &self,
        mode: FricoRunMode,
        scope: &str,
        revision: &str,
        error: Option<String>,
    ) -> Value {
        let missing: Vec<_> = self
            .required
            .iter()
            .filter_map(|(k, v)| (*v == Some(false)).then_some(k))
            .collect();
        let unknown: Vec<_> = self
            .required
            .iter()
            .filter_map(|(k, v)| v.is_none().then_some(k))
            .collect();
        let status = if !missing.is_empty() {
            "missing"
        } else if self.adapter.is_null() || !unknown.is_empty() {
            "unavailable"
        } else {
            "observed"
        };
        json!({
            "scope": scope, "revision": revision,
            "mode": policy::mode_name(mode).to_string_lossy(),
            "loader_api_version": self.loader.map(version), "selected_device": self.adapter,
            "error": error,
            "required": {"status": status, "checks": self.required, "missing": missing, "unavailable": unknown},
        })
    }
}
