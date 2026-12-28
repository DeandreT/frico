// SPDX-License-Identifier: MIT
//! Fixed projection of the packaged DXVK hardware query. No helper text crosses ACM.
use super::{bounded, flag, helper};
use serde_json::Value;
use std::time::Duration;

const REVISION: &str = "a6764047e587178283fcde4073ae6e1410af594f";
// V1 wire order, independent of JSON serialization order.
const CHECKS: [&str; 53] = [
    "loaderVulkan1.3",
    "deviceVulkan1.3",
    "graphicsComputeQueue",
    "pushConstantsWithoutHeap",
    "depthBiasClamp",
    "depthClamp",
    "dualSrcBlend",
    "fillModeNonSolid",
    "fullDrawIndexUint32",
    "geometryShader",
    "imageCubeArray",
    "independentBlend",
    "multiDrawIndirect",
    "multiViewport",
    "occlusionQueryPrecise",
    "robustBufferAccess",
    "sampleRateShading",
    "shaderClipDistance",
    "shaderCullDistance",
    "shaderImageGatherExtended",
    "shaderInt64",
    "shaderSampledImageArrayDynamicIndexing",
    "textureCompressionBC",
    "shaderDrawParameters",
    "bufferDeviceAddress",
    "descriptorIndexing",
    "descriptorBindingSampledImageUpdateAfterBind",
    "descriptorBindingUpdateUnusedWhilePending",
    "descriptorBindingPartiallyBound",
    "hostQueryReset",
    "runtimeDescriptorArray",
    "samplerMirrorClampToEdge",
    "scalarBlockLayout",
    "timelineSemaphore",
    "uniformBufferStandardLayout",
    "vulkanMemoryModel",
    "computeFullSubgroups",
    "dynamicRendering",
    "maintenance4",
    "shaderDemoteToHelperInvocation",
    "shaderZeroInitializeWorkgroupMemory",
    "subgroupSizeControl",
    "synchronization2",
    "VK_KHR_swapchain",
    "VK_EXT_depth_clip_enable",
    "VK_EXT_robustness2",
    "VK_KHR_maintenance5",
    "VK_KHR_maintenance6",
    "depthClipEnable",
    "robustBufferAccess2",
    "nullDescriptor",
    "maintenance5",
    "maintenance6",
];

fn compact(data: &[u8]) -> Option<String> {
    let report: Value = serde_json::from_slice(data).ok()?;
    let push = &report["push_constants"];
    if report["scope"] != "dxvk_vulkan_prerequisites"
        || report["revision"] != REVISION
        || report["mode"] != "hardware"
        || push["descriptorHeapDefault"] != false
        || push["minimumWithoutHeap"] != 256
    {
        return None;
    }
    let checks = report["required"]["checks"].as_object()?;
    let adapter = report.get("selected_device")?;
    let limit = push.get("maxPushConstantsSize")?;
    if adapter.is_null() {
        if !report["error"].is_string() || !limit.is_null() || checks.keys().any(|k| k != CHECKS[0])
        {
            return None;
        }
        let loader = match checks.get(CHECKS[0]) {
            Some(v) => {
                if v.as_bool()? {
                    '1'
                } else {
                    '0'
                }
            }
            None => '?',
        };
        return Some(format!(
            "unavailable {REVISION} {loader}{} ? ? ?",
            "?".repeat(52)
        ));
    }
    if adapter["path_class"] != "hardware_turnip_a650"
        || !report.get("error")?.is_null()
        || checks.keys().any(|key| !CHECKS.contains(&key.as_str()))
    {
        return None;
    }
    let bits: String = CHECKS
        .iter()
        .map(|k| flag(checks.get(*k)?))
        .collect::<Option<_>>()?;
    let bytes = u32::try_from(limit.as_u64()?).ok()?;
    let heap = flag(adapter.get("VK_EXT_descriptor_heap")?)?;
    let storage = flag(adapter.get("storageBuffer8BitAccess")?)?;
    let queried = bits.starts_with("11");
    let extensions = adapter["extension_query_result"].as_i64()? == 0;
    // In #954, core bits are queried together. Each extension feature
    // additionally requires its own advertised name, including on Vulkan 1.4.
    if bits[..4].contains('?')
        || checks[CHECKS[3]] != (bytes >= 256)
        || (bits.as_bytes()[1] == b'1' && storage == '?')
        || bits[4..43].bytes().any(|v| (v != b'?') != queried)
        || bits[43..48].bytes().any(|v| (v != b'?') != extensions)
        || (heap != '?') != extensions
        || bits[48..]
            .bytes()
            .zip([44, 45, 45, 46, 47])
            .any(|(v, i)| (v != b'?') != (queried && bits.as_bytes()[i] == b'1'))
    {
        return None;
    }
    Some(format!("a650 {REVISION} {bits} {bytes} {heap} {storage}"))
}

pub(crate) fn snapshot() -> String {
    // Missing/unavailable lists can repeat every check name.
    bounded(helper().arg("--dxvk-status"), Duration::from_secs(8), 8192)
        .and_then(|data| compact(&data))
        .unwrap_or_else(unknown)
}

fn unknown() -> String {
    format!("unknown ? {} ? ? ?", "?".repeat(CHECKS.len()))
}

#[cfg(test)]
pub(crate) mod tests;
