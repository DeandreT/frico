// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;

fn wire(report: &Value) -> Option<String> {
    compact(&serde_json::to_vec(report).unwrap())
}

fn reference() -> Value {
    let checks: serde_json::Map<_, _> = CHECKS
        .iter()
        .map(|&key| (key.into(), json!(true)))
        .collect();
    json!({
        "mode": "hardware", "revision": REVISION, "scope": "dxvk_vulkan_prerequisites",
        "error": null, "required": {"checks": checks},
        "selected_device": {"path_class": "hardware_turnip_a650", "device_name": "/private",
            "driver_name": "private", "extension_query_result": 0,
            "VK_EXT_descriptor_heap": true, "storageBuffer8BitAccess": false},
        "push_constants": {"descriptorHeapDefault": false, "minimumWithoutHeap": 256,
            "maxPushConstantsSize": 256}
    })
}

// Fail each named check in lexical order (different from wire order).
// The Python PTY peer independently identifies the one missing name.
pub(crate) fn fixture(index: usize) -> String {
    if index == CHECKS.len() {
        return unknown();
    }
    let mut r = reference();
    let mut names = CHECKS;
    names.sort_unstable();
    let name = names[index];
    let checks = &mut r["required"]["checks"];
    checks[name] = json!(false);
    let dependent = match name {
        "loaderVulkan1.3" | "deviceVulkan1.3" => {
            for &key in &CHECKS[4..43] {
                checks[key] = Value::Null;
            }
            &CHECKS[48..]
        }
        "VK_EXT_depth_clip_enable" => &CHECKS[48..49],
        "VK_EXT_robustness2" => &CHECKS[49..51],
        "VK_KHR_maintenance5" => &CHECKS[51..52],
        "VK_KHR_maintenance6" => &CHECKS[52..],
        _ => &[],
    };
    for &key in dependent {
        checks[key] = Value::Null;
    }
    if name == "pushConstantsWithoutHeap" {
        r["push_constants"]["maxPushConstantsSize"] = json!(255);
    }
    wire(&r).unwrap()
}

#[test]
fn fixed_fields_and_conditional_bits() {
    let mut r = reference();
    let mut bits = "1".repeat(53);
    assert_eq!(wire(&r).unwrap(), format!("a650 {REVISION} {bits} 256 1 0"));
    r["push_constants"]["maxPushConstantsSize"] = json!(255);
    assert!(wire(&r).is_none());
    r["required"]["checks"]["pushConstantsWithoutHeap"] = json!(false);
    bits.replace_range(3..4, "0");
    r["required"]["checks"]["VK_EXT_robustness2"] = json!(false);
    assert!(wire(&r).is_none());
    r["required"]["checks"]["robustBufferAccess2"] = Value::Null;
    r["required"]["checks"]["nullDescriptor"] = Value::Null;
    bits.replace_range(45..46, "0");
    bits.replace_range(49..51, "??");
    assert_eq!(wire(&r).unwrap(), format!("a650 {REVISION} {bits} 255 1 0"));
    r["selected_device"]["extension_query_result"] = json!(-1);
    r["selected_device"]["VK_EXT_descriptor_heap"] = Value::Null;
    for &name in &CHECKS[43..] {
        r["required"]["checks"][name] = Value::Null;
    }
    bits.replace_range(43.., "??????????");
    assert_eq!(wire(&r).unwrap(), format!("a650 {REVISION} {bits} 255 ? 0"));
}

#[test]
fn reject_wrong_identity_or_shape() {
    for (path, bad) in [
        ("/scope", json!("other")),
        ("/mode", json!("gpu-only")),
        ("/revision", json!("other")),
        ("/selected_device/path_class", json!("software_lavapipe")),
        ("/selected_device/storageBuffer8BitAccess", json!(1)),
        ("/selected_device/VK_EXT_descriptor_heap", Value::Null),
        ("/push_constants/descriptorHeapDefault", json!(true)),
        ("/push_constants/maxPushConstantsSize", json!(4294967296u64)),
        ("/required/checks/depthClamp", Value::Null),
        ("/error", json!("private")),
    ] {
        let mut r = reference();
        *r.pointer_mut(path).unwrap() = bad;
        assert!(wire(&r).is_none(), "{path}");
    }
    let mut r = reference();
    let checks = r["required"]["checks"].as_object_mut().unwrap();
    checks.remove("maintenance6");
    checks.insert("unrelated".into(), json!(true));
    assert!(wire(&r).is_none());
    assert!(compact(b"invalid").is_none());
}

#[test]
fn unavailable_preserves_only_loader_evidence() {
    let mut r = reference();
    r["selected_device"] = Value::Null;
    r["error"] = json!("/private");
    r["push_constants"]["maxPushConstantsSize"] = Value::Null;
    assert!(wire(&r).is_none());
    for (checks, loader) in [
        (json!({}), '?'),
        (json!({"loaderVulkan1.3": false}), '0'),
        (json!({"loaderVulkan1.3": true}), '1'),
    ] {
        r["required"]["checks"] = checks;
        assert_eq!(
            wire(&r).unwrap(),
            format!("unavailable {REVISION} {loader}{} ? ? ?", "?".repeat(52))
        );
    }
}

// Optional laboratory inputs from the same helper, isolated to Lavapipe.
#[test]
fn laboratory_reports() {
    let Some(dir) = std::env::var_os("FRICO_DXVK_REPORTS") else {
        return;
    };
    let read = |name: &str| std::fs::read(std::path::Path::new(&dir).join(name)).unwrap();
    let hardware = read("hardware.json");
    assert_eq!(
        compact(&hardware).unwrap(),
        format!("unavailable {REVISION} 1{} ? ? ?", "?".repeat(52))
    );
    let software = read("lavapipe-test.json");
    assert!(compact(&software).is_none());
    let mut r: Value = serde_json::from_slice(&software).unwrap();
    assert_eq!(r["selected_device"]["path_class"], "software_lavapipe");
    r["mode"] = json!("hardware");
    assert!(wire(&r).is_none());
    // Synthetic identity only. Check names and values come from the real helper.
    r["selected_device"]["path_class"] = json!("hardware_turnip_a650");
    let output = wire(&r).unwrap();
    let bits = output.split_ascii_whitespace().nth(2).unwrap();
    for (name, bit) in CHECKS.iter().zip(bits.chars()) {
        assert_eq!(flag(&r["required"]["checks"][name]), Some(bit));
    }
}
