// SPDX-License-Identifier: MIT
//! DXVK's default physical-adapter checks for UMU-Proton 11.0-2e.
use super::*;
use serde_json::{Value, json};

const REVISION: &str = "a6764047e587178283fcde4073ae6e1410af594f";
const MIN_PUSH: u32 = 256;

pub fn dxvk_status(mode: FricoRunMode) -> Value {
    let mut probe = Probe::new(inspect);
    let error = probe.run(mode);
    let mut report = probe.summary(mode, "dxvk_vulkan_prerequisites", REVISION, error);
    // dxvk_options.cpp defaults to Tristate::False. applyTristate overrides
    // even the driver's automatic allowlist. A heap extension name alone
    // never waives the limit. We don't inspect per-game configurations.
    report["push_constants"] = json!({
        "descriptorHeapDefault": false, "minimumWithoutHeap": MIN_PUSH,
        "maxPushConstantsSize": probe.limits.get("maxPushConstantsSize"),
    });
    report
}

pub(super) fn graphics_compute(queues: &[vk::QueueFamilyProperties]) -> bool {
    let both = vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE;
    queues
        .iter()
        .any(|q| q.queue_count != 0 && q.queue_flags.contains(both))
}

#[derive(Default)]
struct Features {
    core: vk::PhysicalDeviceFeatures,
    v11: vk::PhysicalDeviceVulkan11Features<'static>,
    v12: vk::PhysicalDeviceVulkan12Features<'static>,
    v13: vk::PhysicalDeviceVulkan13Features<'static>,
    clip: vk::PhysicalDeviceDepthClipEnableFeaturesEXT<'static>,
    robust: vk::PhysicalDeviceRobustness2FeaturesEXT<'static>,
    m5: vk::PhysicalDeviceMaintenance5FeaturesKHR<'static>,
    m6: vk::PhysicalDeviceMaintenance6FeaturesKHR<'static>,
}

fn inspect(
    probe: &mut Probe,
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    dev: &FricoVkDeviceInfo,
    extra: Extensions,
) {
    let mut f = Features::default();
    // DXVK stops before building its feature chain below Vulkan 1.3.
    let query = dev.api_version >= vk::API_VERSION_1_3
        && probe.loader.is_some_and(|v| v >= vk::API_VERSION_1_3);
    if query {
        let mut chain = vk::PhysicalDeviceFeatures2::default()
            .push_next(&mut f.v11)
            .push_next(&mut f.v12)
            .push_next(&mut f.v13);
        if dev.ext.device_extensions_queried {
            if extra.depth_clip {
                chain = chain.push_next(&mut f.clip);
            }
            if dev.ext.ext_robustness2 {
                chain = chain.push_next(&mut f.robust);
            }
            if extra.maintenance5 {
                chain = chain.push_next(&mut f.m5);
            }
            if extra.maintenance6 {
                chain = chain.push_next(&mut f.m6);
            }
        }
        // The selected handle and all linked structures live through the call.
        unsafe { instance.get_physical_device_features2(gpu, &mut chain) };
        f.core = chain.features;
    }
    record(probe, dev, extra, query.then_some(&f));
}

fn record(probe: &mut Probe, dev: &FricoVkDeviceInfo, extra: Extensions, f: Option<&Features>) {
    let known = dev.ext.device_extensions_queried;
    probe.adapter = json!({
        "index": dev.device_index, "device_name": text(&dev.device_name),
        "driver_name": text(&dev.driver_name), "api_version": status::version(dev.api_version),
        "path_class": policy::path_name(dev.path_class).to_string_lossy(),
        "extension_query_result": dev.ext.device_extensions_enum_result,
        "VK_EXT_descriptor_heap": known.then_some(extra.heap),
        "storageBuffer8BitAccess": (dev.api_version >= vk::API_VERSION_1_2)
            .then_some(dev.has_storage_buffer_8bit_access),
    });
    probe
        .limits
        .insert("maxPushConstantsSize", extra.push_bytes);
    probe.required.extend([
        (
            "deviceVulkan1.3",
            Some(dev.api_version >= vk::API_VERSION_1_3),
        ),
        ("graphicsComputeQueue", Some(extra.graphics_compute)),
        (
            "pushConstantsWithoutHeap",
            Some(extra.push_bytes >= MIN_PUSH),
        ),
        ("VK_KHR_swapchain", known.then_some(dev.ext.khr_swapchain)),
        (
            "VK_EXT_depth_clip_enable",
            known.then_some(extra.depth_clip),
        ),
        (
            "VK_EXT_robustness2",
            known.then_some(dev.ext.ext_robustness2),
        ),
        ("VK_KHR_maintenance5", known.then_some(extra.maintenance5)),
        ("VK_KHR_maintenance6", known.then_some(extra.maintenance6)),
    ]);

    // Mirror getFeatureList's required entries only. Core promotions through
    // 1.3 need no extension strings. chainFeature still gates KHR maintenance
    // 5/6 on their names even when the device advertises Vulkan 1.4.
    macro_rules! checks {
        ($data:expr, $($name:literal => $field:ident),+ $(,)?) => {
            probe.required.extend([$(($name, $data.map(|v| v.$field == vk::TRUE))),+]);
        };
    }
    checks!(f.map(|v| &v.core),
        "depthBiasClamp" => depth_bias_clamp,
        "depthClamp" => depth_clamp,
        "dualSrcBlend" => dual_src_blend,
        "fillModeNonSolid" => fill_mode_non_solid,
        "fullDrawIndexUint32" => full_draw_index_uint32,
        "geometryShader" => geometry_shader,
        "imageCubeArray" => image_cube_array,
        "independentBlend" => independent_blend,
        "multiDrawIndirect" => multi_draw_indirect,
        "multiViewport" => multi_viewport,
        "occlusionQueryPrecise" => occlusion_query_precise,
        "robustBufferAccess" => robust_buffer_access,
        "sampleRateShading" => sample_rate_shading,
        "shaderClipDistance" => shader_clip_distance,
        "shaderCullDistance" => shader_cull_distance,
        "shaderImageGatherExtended" => shader_image_gather_extended,
        "shaderInt64" => shader_int64,
        "shaderSampledImageArrayDynamicIndexing" => shader_sampled_image_array_dynamic_indexing,
        "textureCompressionBC" => texture_compression_bc,
    );
    checks!(f.map(|v| &v.v11), "shaderDrawParameters" => shader_draw_parameters);
    checks!(f.map(|v| &v.v12),
        "bufferDeviceAddress" => buffer_device_address,
        "descriptorIndexing" => descriptor_indexing,
        "descriptorBindingSampledImageUpdateAfterBind" => descriptor_binding_sampled_image_update_after_bind,
        "descriptorBindingUpdateUnusedWhilePending" => descriptor_binding_update_unused_while_pending,
        "descriptorBindingPartiallyBound" => descriptor_binding_partially_bound,
        "hostQueryReset" => host_query_reset,
        "runtimeDescriptorArray" => runtime_descriptor_array,
        "samplerMirrorClampToEdge" => sampler_mirror_clamp_to_edge,
        "scalarBlockLayout" => scalar_block_layout,
        "timelineSemaphore" => timeline_semaphore,
        "uniformBufferStandardLayout" => uniform_buffer_standard_layout,
        "vulkanMemoryModel" => vulkan_memory_model,
    );
    checks!(f.map(|v| &v.v13),
        "computeFullSubgroups" => compute_full_subgroups,
        "dynamicRendering" => dynamic_rendering,
        "maintenance4" => maintenance4,
        "shaderDemoteToHelperInvocation" => shader_demote_to_helper_invocation,
        "shaderZeroInitializeWorkgroupMemory" => shader_zero_initialize_workgroup_memory,
        "subgroupSizeControl" => subgroup_size_control,
        "synchronization2" => synchronization2,
    );
    let ext = f.filter(|_| known);
    checks!(ext.filter(|_| extra.depth_clip).map(|v| &v.clip), "depthClipEnable" => depth_clip_enable);
    checks!(ext.filter(|_| dev.ext.ext_robustness2).map(|v| &v.robust),
        "robustBufferAccess2" => robust_buffer_access2,
        "nullDescriptor" => null_descriptor,
    );
    checks!(ext.filter(|_| extra.maintenance5).map(|v| &v.m5), "maintenance5" => maintenance5);
    checks!(ext.filter(|_| extra.maintenance6).map(|v| &v.m6), "maintenance6" => maintenance6);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_must_combine_both_flags_and_have_capacity() {
        let graphics = vk::QueueFlags::GRAPHICS;
        let compute = vk::QueueFlags::COMPUTE;
        let family = |flags, count| {
            vk::QueueFamilyProperties::default()
                .queue_flags(flags)
                .queue_count(count)
        };
        let mut queues = [
            family(graphics, 1),
            family(compute, 1),
            family(graphics | compute, 0),
        ];
        assert!(!graphics_compute(&queues));
        queues[2].queue_count = 1;
        assert!(graphics_compute(&queues));
    }

    #[test]
    fn keep_first_matching_adapter_and_its_own_limits() {
        let hardware = FRICO_PATH_HARDWARE_TURNIP_A650;
        let software = FRICO_PATH_SOFTWARE_LAVAPIPE;
        for (mode, expected) in [
            (FRICO_RUN_MODE_HARDWARE, 1),
            (FRICO_RUN_MODE_GPU_ONLY, 1),
            (FRICO_RUN_MODE_LAVAPIPE_TEST, 0),
        ] {
            let mut selected = None;
            for (i, path_class) in [software, hardware, hardware, software]
                .into_iter()
                .enumerate()
            {
                let dev = FricoVkDeviceInfo {
                    device_index: i as u32,
                    path_class,
                    ..Default::default()
                };
                let extra = Extensions {
                    push_bytes: 254 + i as u32,
                    ..Default::default()
                };
                select_first(&mut selected, mode, &dev, extra);
            }
            let (index, extra) = selected.unwrap();
            assert_eq!(index, expected);
            assert_eq!(extra.push_bytes, 254 + expected as u32);
        }
    }

    #[test]
    fn advertised_heap_does_not_change_default_push_limit() {
        for (bytes, heap, meets) in [
            (255, false, false),
            (255, true, false),
            (256, true, true),
            (256, false, true),
        ] {
            let mut dev = FricoVkDeviceInfo {
                api_version: vk::API_VERSION_1_3,
                ..Default::default()
            };
            dev.ext.device_extensions_queried = true;
            let mut p = Probe::new(inspect);
            record(
                &mut p,
                &dev,
                Extensions {
                    push_bytes: bytes,
                    heap,
                    ..Default::default()
                },
                None,
            );
            assert_eq!(p.required["pushConstantsWithoutHeap"], Some(meets));
            assert_eq!(p.adapter["VK_EXT_descriptor_heap"], heap);
            assert_eq!(p.adapter["storageBuffer8BitAccess"], false);
            assert!(!p.required.contains_key("storageBuffer8BitAccess"));
            assert_eq!(p.required["maintenance4"], None);
        }
    }

    #[test]
    fn distinguish_missing_names_unavailable_queries_and_disabled_features() {
        let mut dev = FricoVkDeviceInfo {
            api_version: vk::make_api_version(0, 1, 4, 0),
            ..Default::default()
        };
        let mut p = Probe::new(inspect);
        let mut f = Features::default();
        f.v13.maintenance4 = vk::TRUE;
        f.m6.maintenance6 = vk::TRUE;
        f.robust.null_descriptor = vk::TRUE;
        record(&mut p, &dev, Extensions::default(), Some(&f));
        assert_eq!(p.required["VK_KHR_swapchain"], None);
        assert_eq!(p.required["VK_KHR_maintenance6"], None);
        assert_eq!(p.required["maintenance4"], Some(true));
        assert_eq!(p.required["maintenance6"], None);
        dev.ext.device_extensions_queried = true;
        dev.ext.ext_robustness2 = true;
        record(
            &mut p,
            &dev,
            Extensions {
                maintenance5: true,
                ..Default::default()
            },
            Some(&f),
        );
        assert_eq!(p.required["VK_KHR_maintenance6"], Some(false));
        assert_eq!(p.required["maintenance6"], None);
        assert_eq!(p.required["maintenance5"], Some(false));
        assert_eq!(p.required["robustBufferAccess2"], Some(false));
        assert_eq!(p.required["nullDescriptor"], Some(true));
        assert_eq!(p.required["dynamicRendering"], Some(false));
        assert_eq!(p.required["VK_KHR_swapchain"], Some(false));
        assert!(!p.required.contains_key("robustImageAccess2"));
    }
}
