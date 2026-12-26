// SPDX-License-Identifier: MIT
//! Read-only subset of the packaged vkd3d-proton device and bindless checks.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const REVISION: &str = "212991fc2c266bc0d59f4c4ce8f80f7126508d71";
const MIN_VIEWS: u32 = 1_000_000;

#[derive(Default)]
pub(super) struct Extensions {
    pub push: bool,
    pub buffer: bool,
}

#[derive(Default)]
pub(super) struct Probe {
    loader: Option<u32>,
    adapter: Value,
    required: BTreeMap<&'static str, Option<bool>>,
    limits: BTreeMap<&'static str, u32>,
}

fn version(v: u32) -> String {
    format!(
        "{}.{}.{}",
        vk::api_version_major(v),
        vk::api_version_minor(v),
        vk::api_version_patch(v)
    )
}

impl Probe {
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

    pub(super) fn inspect(
        &mut self,
        instance: &Instance,
        gpu: vk::PhysicalDevice,
        dev: &FricoVkDeviceInfo,
        extra: Extensions,
    ) {
        let mut draw = vk::PhysicalDeviceShaderDrawParametersFeatures::default();
        let mut core = vk::PhysicalDeviceVulkan12Features::default();
        let mut robust = vk::PhysicalDeviceRobustness2FeaturesEXT::default();
        let mut buffer = vk::PhysicalDeviceDescriptorBufferFeaturesEXT::default();
        let mut features = vk::PhysicalDeviceFeatures2::default();
        let v11 = dev.api_version >= vk::API_VERSION_1_1;
        let v12 = dev.api_version >= vk::API_VERSION_1_2;
        let enumerated = dev.ext.device_extensions_queried;
        let robustness = enumerated && dev.ext.ext_robustness2;
        let descriptor_buffer = enumerated && extra.buffer;
        if v11 {
            features = features.push_next(&mut draw);
        }
        if v12 {
            features = features.push_next(&mut core);
        }
        if robustness {
            features = features.push_next(&mut robust);
        }
        if descriptor_buffer {
            features = features.push_next(&mut buffer);
        }
        // The selected handle belongs to this live instance. No device creation.
        unsafe { instance.get_physical_device_features2(gpu, &mut features) };
        self.adapter = json!({
            "index": dev.device_index, "device_name": text(&dev.device_name),
            "driver_name": text(&dev.driver_name), "api_version": version(dev.api_version),
            "path_class": policy::path_name(dev.path_class).to_string_lossy(),
            "extension_query_result": dev.ext.device_extensions_enum_result,
            "descriptorBuffer": enumerated.then_some(descriptor_buffer && buffer.descriptor_buffer == vk::TRUE),
        });
        self.required.extend([
            (
                "deviceVulkan1.3",
                Some(dev.api_version >= vk::API_VERSION_1_3),
            ),
            (
                "shaderDrawParameters",
                v11.then_some(draw.shader_draw_parameters == vk::TRUE),
            ),
        ]);
        self.extensions(enumerated, extra.push, robustness.then_some(&robust));
        let mut limits = vk::PhysicalDeviceVulkan12Properties::default();
        if v12 {
            let mut props = vk::PhysicalDeviceProperties2::default().push_next(&mut limits);
            unsafe { instance.get_physical_device_properties2(gpu, &mut props) };
        }
        self.core(v12.then_some((&core, &limits)));
    }

    fn extensions(
        &mut self,
        enumerated: bool,
        push: bool,
        robust: Option<&vk::PhysicalDeviceRobustness2FeaturesEXT<'_>>,
    ) {
        // device.c checks the extension strings even when newer APIs expose
        // related functionality (notably core push descriptors in Vulkan 1.4).
        self.required.extend([
            ("VK_KHR_push_descriptor", enumerated.then_some(push)),
            ("VK_EXT_robustness2", enumerated.then_some(robust.is_some())),
            (
                "robustBufferAccess2",
                robust.map(|r| r.robust_buffer_access2 == vk::TRUE),
            ),
            (
                "robustImageAccess2",
                robust.map(|r| r.robust_image_access2 == vk::TRUE),
            ),
            (
                "nullDescriptor",
                robust.map(|r| r.null_descriptor == vk::TRUE),
            ),
        ]);
    }

    fn core(
        &mut self,
        data: Option<(
            &vk::PhysicalDeviceVulkan12Features<'_>,
            &vk::PhysicalDeviceVulkan12Properties<'_>,
        )>,
    ) {
        // Promoted features: no EXT_descriptor_indexing or KHR mirror-clamp
        // extension string is necessary on the core path.
        let f = data.map(|(f, _)| f);
        self.required.extend([
            (
                "samplerMirrorClampToEdge",
                f.map(|f| f.sampler_mirror_clamp_to_edge == vk::TRUE),
            ),
            (
                "descriptorIndexing",
                f.map(|f| f.descriptor_indexing == vk::TRUE),
            ),
            (
                "shaderStorageTexelBufferArrayNonUniformIndexing",
                f.map(|f| f.shader_storage_texel_buffer_array_non_uniform_indexing == vk::TRUE),
            ),
            (
                "shaderStorageImageArrayNonUniformIndexing",
                f.map(|f| f.shader_storage_image_array_non_uniform_indexing == vk::TRUE),
            ),
            (
                "descriptorBindingVariableDescriptorCount",
                f.map(|f| f.descriptor_binding_variable_descriptor_count == vk::TRUE),
            ),
        ]);
        if let Some((_, p)) = data {
            // state.c:vkd3d_bindless_state_init checks these per-stage
            // limits only on the descriptor-set path. UBOs can use SSBOs.
            self.limits.extend([
                (
                    "maxPerStageDescriptorUpdateAfterBindSampledImages",
                    p.max_per_stage_descriptor_update_after_bind_sampled_images,
                ),
                (
                    "maxPerStageDescriptorUpdateAfterBindStorageImages",
                    p.max_per_stage_descriptor_update_after_bind_storage_images,
                ),
                (
                    "maxPerStageDescriptorUpdateAfterBindStorageBuffers",
                    p.max_per_stage_descriptor_update_after_bind_storage_buffers,
                ),
            ]);
        }
    }

    fn report(&self, mode: FricoRunMode, error: Option<String>) -> Value {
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
        let below: Vec<_> = self
            .limits
            .iter()
            .filter_map(|(k, v)| (*v < MIN_VIEWS).then_some(k))
            .collect();
        let status = if !missing.is_empty() {
            "missing"
        } else if self.adapter.is_null() || !unknown.is_empty() {
            "unavailable"
        } else {
            "observed"
        };
        json!({
            "scope": "vkd3d_proton_vulkan_prerequisites", "revision": REVISION,
            "mode": policy::mode_name(mode).to_string_lossy(),
            "loader_api_version": self.loader.map(version), "selected_device": self.adapter,
            "error": error,
            "required": {"status": status, "checks": self.required, "missing": missing, "unavailable": unknown},
            "descriptor_set_path": {
                "status": if self.limits.is_empty() { "unavailable" } else if below.is_empty() { "observed" } else { "below_minimum" },
                "minimum": MIN_VIEWS, "limits": self.limits, "below_minimum": below,
            }
        })
    }
}

pub fn vkd3d_status(mode: FricoRunMode) -> Value {
    let cfg = FricoGfxConfig {
        mode,
        ..Default::default()
    };
    let mut report = FricoGfxReport::default();
    let mut probe = Probe::default();
    let mut error = run_inner(&cfg, &mut report, Some(&mut probe)).err();
    if error.is_none() && probe.adapter.is_null() {
        error = Some("no adapter matched the selected graphics mode".into());
    }
    probe.report(mode, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_stage_threshold_excludes_uniform_buffers() {
        let mut probe = Probe::default();
        let mut limits = vk::PhysicalDeviceVulkan12Properties {
            max_per_stage_descriptor_update_after_bind_sampled_images: MIN_VIEWS,
            max_per_stage_descriptor_update_after_bind_storage_images: MIN_VIEWS,
            max_per_stage_descriptor_update_after_bind_storage_buffers: MIN_VIEWS,
            ..Default::default()
        };
        probe.core(Some((&Default::default(), &limits)));
        assert_eq!(
            probe.report(0, None)["descriptor_set_path"]["status"],
            "observed"
        );
        limits.max_per_stage_descriptor_update_after_bind_storage_images -= 1;
        probe.core(Some((&Default::default(), &limits)));
        let report = probe.report(0, None);
        assert_eq!(
            report["descriptor_set_path"]["below_minimum"],
            json!(["maxPerStageDescriptorUpdateAfterBindStorageImages"])
        );
        assert_eq!(report["required"]["checks"]["descriptorIndexing"], false);
    }

    #[test]
    fn unavailable_is_not_missing() {
        let mut probe = Probe::default();
        probe.core(None);
        probe.extensions(false, false, None);
        let report = probe.report(0, None);
        assert_eq!(report["required"]["status"], "unavailable");
        assert_eq!(report["required"]["missing"], json!([]));
        assert_eq!(
            report["required"]["checks"]["descriptorIndexing"],
            Value::Null
        );
        assert_eq!(report["descriptor_set_path"]["status"], "unavailable");
        assert_eq!(probe.required["VK_KHR_push_descriptor"], None);
    }

    #[test]
    fn extension_names_do_not_imply_features() {
        let mut probe = Probe::default();
        let robust = vk::PhysicalDeviceRobustness2FeaturesEXT::default()
            .robust_buffer_access2(true)
            .robust_image_access2(true);
        probe.extensions(true, true, Some(&robust));
        assert_eq!(
            probe.report(0, None)["required"]["missing"],
            json!(["nullDescriptor"])
        );
        probe.extensions(true, false, None);
        assert_eq!(probe.required["robustBufferAccess2"], None);
        assert_eq!(
            probe.report(0, None)["required"]["missing"],
            json!(["VK_EXT_robustness2", "VK_KHR_push_descriptor"])
        );
    }
}
