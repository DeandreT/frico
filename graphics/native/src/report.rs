// SPDX-License-Identifier: MIT

use crate::{abi::*, policy::*, text};
use serde_json::{Value, json};
use std::{
    ffi::CStr,
    io::{self, Write},
};

fn name(s: &CStr) -> &str {
    s.to_str().unwrap_or_default()
}

fn extensions(g: &FricoGamescopeExtReport, include_index: bool) -> Value {
    let required: serde_json::Map<String, Value> = gamescope_required(g)
        .into_iter()
        .map(|(key, present)| (name(key).to_owned(), json!(g.queried.then_some(present))))
        .collect();
    let missing: Vec<_> = gamescope_required(g)
        .into_iter()
        .filter_map(|(key, present)| (g.queried && !present).then_some(name(key)))
        .collect();
    let mut node = json!({
        "scope": "required_extensions_only",
        "upstream_ref": "ValveSoftware/gamescope@ea3579ed src/rendervulkan.cpp:575-607",
        "status": name(extensions_status(g.status)), "reason": text(&g.reason),
        "queried": g.queried, "all_required_present": g.all_required_present,
        "device_extensions_enum_result": g.enum_result,
        "device_extension_count": g.device_extension_count,
        "required": required, "missing": missing,
    });
    if include_index {
        node["device_index"] = json!(g.device_index);
    }
    node
}

fn device(d: &FricoVkDeviceInfo) -> Value {
    let e = &d.ext;
    let u = &d.ubwc_bgra8;
    let version = d.api_version;
    json!({
        "index": d.device_index, "path_class": name(path_name(d.path_class)), "device_name": text(&d.device_name),
        "device_type": name(device_name(d.device_type)), "driver_id": d.driver_id,
        "driver_id_name": name(driver_name(d.driver_id)), "driver_name": text(&d.driver_name),
        "driver_info": text(&d.driver_info), "vendor_id": format!("0x{:04x}", d.vendor_id),
        "device_id": format!("0x{:08x}", d.device_id),
        "api_version": format!("{}.{}.{}", (version >> 22) & 0x7f, (version >> 12) & 0x3ff, version & 0xfff),
        "max_image_dimension_2d": d.max_image_dimension_2d, "has_graphics_queue": d.has_graphics_queue,
        "graphics_queue_family": d.graphics_queue_family, "graphics_queue_count": d.graphics_queue_count,
        "graphics_queue_has_compute": d.graphics_queue_has_compute, "timeline_semaphore": d.has_timeline_semaphore,
        "storage_buffer_8bit_access": d.has_storage_buffer_8bit_access,
        "direct_display_extensions_ready": d.direct_display_extensions_ready,
        "extensions": {
            "VK_KHR_surface": e.khr_surface, "VK_KHR_display": e.khr_display,
            "VK_EXT_direct_mode_display": e.ext_direct_mode_display,
            "VK_EXT_acquire_drm_display": e.ext_acquire_drm_display, "VK_KHR_swapchain": e.khr_swapchain,
            "VK_EXT_display_control": e.ext_display_control, "VK_EXT_image_drm_format_modifier": e.ext_image_drm_format_modifier,
            "VK_EXT_physical_device_drm": e.ext_physical_device_drm, "VK_KHR_external_semaphore_fd": e.khr_external_semaphore_fd,
            "VK_KHR_external_memory_fd": e.khr_external_memory_fd, "VK_EXT_external_memory_dma_buf": e.ext_external_memory_dma_buf,
            "VK_EXT_robustness2": e.ext_robustness2, "VK_KHR_present_wait": e.khr_present_wait,
        },
        "gamescope_required_extensions": extensions(&d.gamescope_ext, false),
        "ubwc_bgra8": {
            "queried": u.queried, "modifier_count": u.modifier_count,
            "qcom_compressed_present": u.qcom_compressed_present,
            "qcom_compressed_color_attachment": u.qcom_compressed_color_attachment,
            "qcom_compressed_storage_supported": u.qcom_compressed_storage_supported,
        },
    })
}

fn render(r: &FricoRenderResult) -> Value {
    let mut node = json!({
        "attempted": r.attempted, "passed": r.passed, "native_pico4_geometry": r.native_pico4_geometry,
        "injected_fault": name(fault_name(r.injected_fault)),
        "surface_width": r.width, "surface_height": r.height, "eye_width": r.eye_width, "eye_height": r.eye_height,
        "total_pixels": r.total_pixels, "verified_pixels": r.verified_pixels, "bad_pixels": r.bad_pixels,
        "left_eye_verified": r.left_verified, "left_eye_bad": r.left_bad,
        "right_eye_verified": r.right_verified, "right_eye_bad": r.right_bad,
        "seam_verified": r.seam_verified, "seam_bad": r.seam_bad, "error": text(&r.error),
    });
    if r.attempted {
        let pixel = |p: FricoSamplePixel| json!({"x": p.x, "y": p.y, "rgba": p.rgba});
        node["sample_pixels"] = json!({
            "left_outer": pixel(r.sample_left_outer), "left_seam": pixel(r.sample_left_seam),
            "right_seam": pixel(r.sample_right_seam), "right_outer": pixel(r.sample_right_outer),
        });
    }
    if r.has_first_mismatch {
        node["first_mismatch"] = json!({
            "x": r.first_mismatch_x, "y": r.first_mismatch_y, "expected": r.first_expected, "actual": r.first_actual,
        });
    }
    node
}

fn display(d: &FricoDisplaySelection, input: &FricoDisplayModeList) -> Value {
    let m = &d.selected_mode;
    let selected = (d.selected_index >= 0).then(|| json!({
        "name": text(&m.name), "hdisplay": m.hdisplay, "vdisplay": m.vdisplay, "clock_khz": m.clock_khz,
        "htotal": m.htotal, "vtotal": m.vtotal, "refresh_mhz": m.refresh_mhz, "preferred": m.preferred,
    }));
    json!({
        "evaluated": d.evaluated, "ready": d.ready, "is_live_source": d.is_live_source, "mode_advertised": d.mode_advertised,
        "source": text(&input.source), "driver": text(&input.driver_name), "connector": text(&input.connector_name),
        "connection_status": text(&input.connection_status), "driver_is_msm": d.driver_is_msm,
        "connector_is_dsi": d.connector_is_dsi, "unprobed_1024x768_hazard": d.unprobed_1024x768_hazard,
        "physical_size_mm": [input.mm_width, input.mm_height], "physical_size_matches": d.physical_size_matches,
        "target_hz": d.target_hz, "has_mode_90hz": d.has_mode_90hz, "has_mode_72hz": d.has_mode_72hz,
        "refresh_verified": d.refresh_verified, "timing_exact_match": d.timing_exact_match,
        "selected_mode": selected, "diagnostic": text(&d.diagnostic),
    })
}

pub fn write_json(mut out: impl Write, r: &FricoGfxReport) -> io::Result<()> {
    let icd = &r.icd_probe;
    let devices: Vec<_> = r
        .devices
        .iter()
        .take(r.enumerated_device_count as usize)
        .map(device)
        .collect();
    let value = json!({
        "schema_version": FRICO_GFX_SCHEMA_VERSION,
        "mode": name(mode_name(r.mode)), "verdict": name(verdict_name(r.verdict)),
        "gpu_offscreen_ready": r.gpu_offscreen_ready, "live_display_mode_advertised": r.live_display_mode_advertised,
        "hardware_ready": r.hardware_ready, "scanout_verified": r.scanout_verified, "software_test_passed": r.software_test_passed,
        "vulkan_loaded": r.vulkan_loaded, "vk_create_instance_result": r.vk_create_instance_result,
        "vk_enum_devices_result": r.vk_enum_devices_result, "enumerated_device_count": r.enumerated_device_count,
        "selected_device_index": r.selected_device_index,
        "gamescope_required_extensions": extensions(&r.gamescope_ext, true),
        "icd_probe": {
            "attempted": icd.attempted, "manifest_ok": icd.manifest_ok, "dlopen_ok": icd.dlopen_ok,
            "negotiate_ok": icd.negotiate_ok, "has_get_instance_proc_addr": icd.has_get_instance_proc_addr,
            "has_create_instance": icd.has_create_instance, "negotiated_version": icd.negotiated_version,
            "manifest_path": text(&icd.manifest_path), "library_path": text(&icd.library_path),
            "api_version": text(&icd.api_version), "error": text(&icd.error),
        },
        "pico4_contract": {
            "surface_width": FRICO_PICO4_SURFACE_WIDTH, "surface_height": FRICO_PICO4_SURFACE_HEIGHT,
            "eye_width": FRICO_PICO4_EYE_WIDTH, "eye_height": FRICO_PICO4_EYE_HEIGHT,
            "left_eye_origin": [0, 0], "right_eye_origin": [FRICO_PICO4_EYE_WIDTH, 0],
            "bonded_physical_mm": [FRICO_PICO4_BONDED_WIDTH_MM, FRICO_PICO4_BONDED_HEIGHT_MM],
            "published_refresh_hz": [90, 72], "expected_drm_driver": "msm", "expected_vk_driver": "VK_DRIVER_ID_MESA_TURNIP",
        },
        "devices": devices, "render": render(&r.render), "display": display(&r.display, &r.display_input),
        "summary": text(&r.summary), "error": text(&r.error),
    });
    // The C report ABI also exposes this line to consumers of open_memstream.
    // Keep the pre-existing compact "missing" array while escaping it with Serde.
    let output = serde_json::to_string_pretty(&value)?;
    let mut lines = output.lines();
    while let Some(line) = lines.next() {
        if line.trim_start() == "\"missing\": [" {
            write!(out, "{line}")?;
            for (index, item) in lines.by_ref().map(str::trim).enumerate() {
                if item.starts_with(']') {
                    writeln!(out, "{item}")?;
                    break;
                }
                if index != 0 {
                    write!(out, " ")?;
                }
                write!(out, "{item}")?;
            }
        } else {
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}

pub fn write_text(mut out: impl Write, r: &FricoGfxReport) -> io::Result<()> {
    writeln!(
        out,
        "verdict={} gpu_offscreen_ready={} live_mode_advertised={} hardware_ready={} scanout_verified={} software_test_passed={}",
        name(verdict_name(r.verdict)),
        r.gpu_offscreen_ready,
        r.live_display_mode_advertised,
        r.hardware_ready,
        r.scanout_verified,
        r.software_test_passed
    )?;
    writeln!(out, "summary: {}", text(&r.summary))?;
    let icd = &r.icd_probe;
    if icd.attempted {
        writeln!(
            out,
            "icd_probe: manifest_ok={} dlopen_ok={} negotiate_ok={}(v{}) gipa={} create_instance={} lib={} err={}",
            icd.manifest_ok,
            icd.dlopen_ok,
            icd.negotiate_ok,
            icd.negotiated_version,
            icd.has_get_instance_proc_addr,
            icd.has_create_instance,
            text(&icd.library_path),
            text(&icd.error)
        )?;
    }
    if let Some(d) = r
        .devices
        .get(r.selected_device_index as usize)
        .filter(|_| (r.selected_device_index as u32) < r.enumerated_device_count)
    {
        writeln!(
            out,
            "device[{}]: {} ({} / {}, path={}, direct_ext={}, gamescope_ext={})",
            r.selected_device_index,
            text(&d.device_name),
            text(&d.driver_name),
            name(device_name(d.device_type)),
            name(path_name(d.path_class)),
            d.direct_display_extensions_ready,
            name(extensions_status(d.gamescope_ext.status))
        )?;
    }
    let gamescope = &r.gamescope_ext;
    let reason = text(&gamescope.reason);
    let reason = if reason.is_empty() { "none" } else { &reason };
    let missing = if !gamescope.queried {
        "unqueried".to_owned()
    } else if gamescope.missing_count == 0 {
        "none".to_owned()
    } else {
        gamescope_required(gamescope)
            .into_iter()
            .filter_map(|(key, present)| (!present).then_some(name(key)))
            .collect::<Vec<_>>()
            .join(",")
    };
    writeln!(
        out,
        "gamescope_ext: status={} queried={} all_required_present={} reason={reason} missing={missing} (scope=required_extensions_only)",
        name(extensions_status(gamescope.status)),
        gamescope.queried,
        gamescope.all_required_present
    )?;
    let render = &r.render;
    if render.attempted {
        writeln!(
            out,
            "stereo_render: {}x{} (eye={}x{}) passed={} verified={}/{} left_bad={} right_bad={} seam_bad={}",
            render.width,
            render.height,
            render.eye_width,
            render.eye_height,
            render.passed,
            render.verified_pixels,
            render.total_pixels,
            render.left_bad,
            render.right_bad,
            render.seam_bad
        )?;
    }
    let d = &r.display;
    let input = &r.display_input;
    if d.evaluated {
        writeln!(
            out,
            "display: ready={} source={} driver={} connector={} status={} 90hz={} 72hz={} diag={}",
            d.ready,
            text(&input.source),
            text(&input.driver_name),
            text(&input.connector_name),
            text(&input.connection_status),
            d.has_mode_90hz,
            d.has_mode_72hz,
            text(&d.diagnostic)
        )?;
    }
    Ok(())
}
