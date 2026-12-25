// SPDX-License-Identifier: MIT

use crate::{abi::*, prefix, put, text};
use std::ffi::CStr;

macro_rules! names {
    ($fn:ident($ty:ty) { $($id:ident => $label:literal,)* _ => $other:literal }) => {
        pub fn $fn(value: $ty) -> &'static CStr {
            match value {
                $($id => $label,)*
                _ => $other,
            }
        }
    };
}

names!(mode_name(FricoRunMode) {
    FRICO_RUN_MODE_GPU_ONLY => c"gpu-only",
    FRICO_RUN_MODE_LAVAPIPE_TEST => c"lavapipe-test",
    _ => c"hardware"
});
names!(path_name(FricoPathClass) {
    FRICO_PATH_HARDWARE_TURNIP_A650 => c"hardware_turnip_a650",
    FRICO_PATH_TURNIP_NON_A650 => c"turnip_non_a650",
    FRICO_PATH_SOFTWARE_LAVAPIPE => c"software_lavapipe",
    FRICO_PATH_SOFTWARE_OTHER => c"software_other",
    FRICO_PATH_INCOMPATIBLE_GPU => c"incompatible_gpu",
    _ => c"none"
});
names!(verdict_name(FricoVerdict) {
    FRICO_VERDICT_HARDWARE_READY => c"hardware_ready",
    FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY => c"gpu_offscreen_ready_only",
    FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED => c"gpu_offscreen_ready_display_unverified",
    FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY => c"software_lavapipe_only",
    FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED => c"fallback_software_rejected",
    FRICO_VERDICT_TURNIP_NON_A650_REJECTED => c"turnip_non_a650_rejected",
    FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED => c"incompatible_gpu_rejected",
    FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT => c"lavapipe_required_but_absent",
    FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY => c"direct_display_not_ready",
    FRICO_VERDICT_DISPLAY_MODE_NOT_READY => c"display_mode_not_ready",
    FRICO_VERDICT_RENDER_FAILED => c"render_failed",
    FRICO_VERDICT_VULKAN_INIT_FAILED => c"vulkan_init_failed",
    FRICO_VERDICT_ICD_LOADED_NO_GPU => c"icd_loaded_no_gpu",
    FRICO_VERDICT_DISPLAY_FIXTURE_OK => c"display_fixture_ok",
    FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY => c"live_display_mode_advertised_only",
    _ => c"unknown"
});
names!(device_name(u32) {
    FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU => c"integrated_gpu",
    FRICO_VK_DEVICE_TYPE_DISCRETE_GPU => c"discrete_gpu",
    FRICO_VK_DEVICE_TYPE_VIRTUAL_GPU => c"virtual_gpu",
    FRICO_VK_DEVICE_TYPE_CPU => c"cpu",
    _ => c"other"
});
names!(driver_name(u32) {
    FRICO_VK_DRIVER_ID_AMD_PROPRIETARY => c"amd_proprietary",
    FRICO_VK_DRIVER_ID_AMD_OPEN_SOURCE => c"amd_open_source",
    FRICO_VK_DRIVER_ID_MESA_RADV => c"mesa_radv",
    FRICO_VK_DRIVER_ID_QUALCOMM_PROPRIETARY => c"qualcomm_proprietary",
    FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER => c"google_swiftshader",
    FRICO_VK_DRIVER_ID_MESA_LLVMPIPE => c"mesa_llvmpipe",
    FRICO_VK_DRIVER_ID_MESA_TURNIP => c"mesa_turnip",
    _ => c"other"
});
names!(extensions_status(FricoGamescopeExtStatus) {
    FRICO_GAMESCOPE_EXT_READY => c"ready",
    FRICO_GAMESCOPE_EXT_MISSING => c"missing_required_extensions",
    FRICO_GAMESCOPE_EXT_ENUM_FAILED => c"enumeration_failed",
    _ => c"unqueried"
});
names!(fault_name(FricoFaultInject) {
    FRICO_FAULT_SWAP_EYES => c"swap",
    FRICO_FAULT_BLEED_SEAM => c"bleed",
    FRICO_FAULT_ZERO_RIGHT => c"zero",
    _ => c"none"
});

pub fn classify(dev: &FricoVkDeviceInfo) -> FricoPathClass {
    let device = text(&dev.device_name).to_ascii_lowercase();
    let driver = text(&dev.driver_name).to_ascii_lowercase();
    let cpu = dev.device_type == FRICO_VK_DEVICE_TYPE_CPU;
    if dev.driver_id == FRICO_VK_DRIVER_ID_MESA_LLVMPIPE
        || (cpu && (device.contains("llvmpipe") || driver.contains("llvmpipe")))
    {
        FRICO_PATH_SOFTWARE_LAVAPIPE
    } else if cpu
        || dev.driver_id == FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER
        || device.contains("swiftshader")
        || device.contains("softpipe")
        || driver.contains("llvmpipe")
    {
        FRICO_PATH_SOFTWARE_OTHER
    } else if dev.driver_id == FRICO_VK_DRIVER_ID_MESA_TURNIP
        && dev.device_type == FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU
        && dev.vendor_id == FRICO_QCOM_VENDOR_ID
    {
        if dev.device_id & FRICO_ADRENO_650_CHIP_MASK == FRICO_ADRENO_650_CHIP_PREFIX {
            FRICO_PATH_HARDWARE_TURNIP_A650
        } else {
            FRICO_PATH_TURNIP_NON_A650
        }
    } else {
        FRICO_PATH_INCOMPATIBLE_GPU
    }
}

pub fn direct_display(ext: &FricoVkExtensionFlags) -> bool {
    ext.khr_surface
        && ext.khr_display
        && ext.ext_acquire_drm_display
        && ext.khr_swapchain
        && ext.ext_display_control
        && ext.ext_image_drm_format_modifier
        && ext.ext_physical_device_drm
        && ext.khr_external_semaphore_fd
        && ext.khr_external_memory_fd
}

pub fn gamescope(ext: Option<&FricoVkExtensionFlags>, index: i32) -> FricoGamescopeExtReport {
    let mut report = FricoGamescopeExtReport {
        device_index: index,
        ..Default::default()
    };
    let Some(ext) = ext else {
        put(&mut report.reason, "device_extensions_unqueried");
        return report;
    };
    report.enum_result = ext.device_extensions_enum_result;
    if !ext.device_extensions_queried {
        let reason = if ext.device_extensions_attempted || ext.device_extensions_enum_result != 0 {
            report.status = FRICO_GAMESCOPE_EXT_ENUM_FAILED;
            "device_extension_enumeration_failed"
        } else {
            "device_extensions_unqueried"
        };
        put(&mut report.reason, reason);
        return report;
    }
    report.queried = true;
    report.device_extension_count = ext.device_extension_count;
    report.khr_external_memory_fd = ext.khr_external_memory_fd;
    report.ext_external_memory_dma_buf = ext.ext_external_memory_dma_buf;
    report.khr_external_semaphore_fd = ext.khr_external_semaphore_fd;
    report.ext_robustness2 = ext.ext_robustness2;
    for (name, present) in gamescope_required(&report) {
        if !present {
            report.missing_names[report.missing_count as usize] = name.as_ptr();
            report.missing_count += 1;
        }
    }
    report.all_required_present = report.missing_count == 0;
    report.status = if report.all_required_present {
        FRICO_GAMESCOPE_EXT_READY
    } else {
        FRICO_GAMESCOPE_EXT_MISSING
    };
    put(&mut report.reason, "device_extensions_enumerated");
    report
}

pub fn gamescope_required(g: &FricoGamescopeExtReport) -> [(&'static CStr, bool); 4] {
    [
        (c"VK_KHR_external_memory_fd", g.khr_external_memory_fd),
        (
            c"VK_EXT_external_memory_dma_buf",
            g.ext_external_memory_dma_buf,
        ),
        (c"VK_KHR_external_semaphore_fd", g.khr_external_semaphore_fd),
        (c"VK_EXT_robustness2", g.ext_robustness2),
    ]
}

pub fn refresh(clock: u32, htotal: u32, vtotal: u32) -> u32 {
    let denom = u64::from(htotal) * u64::from(vtotal);
    if denom == 0 {
        return 0;
    }
    ((u64::from(clock) * 1_000_000 + denom / 2) / denom) as u32
}

pub fn mode_matches(mode: &FricoDisplayMode, hz: u32) -> (bool, bool) {
    let (want_refresh, want_vertical) = match hz {
        90 => (
            FRICO_PICO4_REFRESH_90_MHZ,
            [
                FRICO_PICO4_VSYNC_START_90,
                FRICO_PICO4_VSYNC_END_90,
                FRICO_PICO4_VTOTAL_90,
            ],
        ),
        72 => (
            FRICO_PICO4_REFRESH_72_MHZ,
            [
                FRICO_PICO4_VSYNC_START_72,
                FRICO_PICO4_VSYNC_END_72,
                FRICO_PICO4_VTOTAL_72,
            ],
        ),
        _ => return (false, false),
    };
    if !native_mode(mode) {
        return (false, false);
    }
    let refresh = known_refresh(mode);
    let exact = mode.has_full_timings
        && mode.clock_khz == FRICO_PICO4_CLOCK_KHZ
        && [mode.hsync_start, mode.hsync_end, mode.htotal]
            == [
                FRICO_PICO4_HSYNC_START,
                FRICO_PICO4_HSYNC_END,
                FRICO_PICO4_HTOTAL,
            ]
        && [mode.vsync_start, mode.vsync_end, mode.vtotal] == want_vertical;
    (
        refresh != 0
            && u64::from(refresh.abs_diff(want_refresh)) * 1_000_000
                <= u64::from(want_refresh) * u64::from(FRICO_PICO4_REFRESH_TOL_PPM),
        exact,
    )
}

fn native_mode(m: &FricoDisplayMode) -> bool {
    m.hdisplay == FRICO_PICO4_SURFACE_WIDTH && m.vdisplay == FRICO_PICO4_SURFACE_HEIGHT
}

fn known_refresh(m: &FricoDisplayMode) -> u32 {
    if m.refresh_mhz == 0 && m.has_full_timings {
        refresh(m.clock_khz, m.htotal, m.vtotal)
    } else {
        m.refresh_mhz
    }
}

pub fn is_drm_msm_driver(source: &str, driver: &str) -> bool {
    driver == "msm" || (source == "drm_sysfs" && driver == "msm_dpu")
}

pub fn select_display(list: Option<&FricoDisplayModeList>, target: u32) -> FricoDisplaySelection {
    let hz = if target == 72 { 72 } else { 90 };
    let mut sel = FricoDisplaySelection {
        target_hz: hz,
        selected_index: -1,
        ..Default::default()
    };
    let Some(list) = list.filter(|l| l.populated) else {
        put(&mut sel.diagnostic, "no_display_input_provided");
        return sel;
    };
    let source = text(&list.source);
    let driver = text(&list.driver_name);
    let connector = text(&list.connector_name);
    let status = text(&list.connection_status);
    let vk = source == "vk_khr_display";
    let sysfs = source == "drm_sysfs";
    sel.evaluated = true;
    sel.is_live_source = vk || source == "drm_uapi_readonly";
    sel.driver_is_msm = is_drm_msm_driver(&source, &driver);
    sel.connector_is_dsi = list.connector_type == FRICO_DRM_CONNECTOR_TYPE_DSI
        || connector.to_ascii_lowercase().contains("dsi");
    sel.connector_connected = status == "connected";
    sel.physical_size_matches = [list.mm_width, list.mm_height]
        == [FRICO_PICO4_BONDED_WIDTH_MM, FRICO_PICO4_BONDED_HEIGHT_MM];

    let mut mode_90: Option<(usize, bool)> = None;
    let mut mode_72 = None;
    let mut resolution_only = None;
    let mut fallback = false;
    for (i, m) in list.modes.iter().take(list.mode_count as usize).enumerate() {
        fallback |= (m.hdisplay, m.vdisplay) == (1024, 768);
        let (matches, exact) = mode_matches(m, 90);
        if matches && (mode_90.is_none_or(|(_, prev_exact)| m.preferred && !prev_exact) || exact) {
            mode_90 = Some((i, exact));
        }
        let (matches, exact) = mode_matches(m, 72);
        if matches && (mode_72.is_none() || exact) {
            mode_72 = Some((i, exact));
        }
        if native_mode(m) && m.refresh_mhz == 0 && !m.has_full_timings {
            resolution_only.get_or_insert(i);
        }
    }
    sel.has_mode_90hz = mode_90.is_some();
    sel.has_mode_72hz = mode_72.is_some();
    sel.unprobed_1024x768_hazard = status == "unknown"
        || (fallback && !sel.has_mode_90hz && !sel.has_mode_72hz && resolution_only.is_none());
    let chosen = if hz == 72 { mode_72 } else { mode_90 };
    let diagnostic = if !vk && !sel.driver_is_msm {
        let expected = if sysfs { "msm or msm_dpu" } else { "msm" };
        if driver.is_empty() {
            format!("missing_drm_driver (expected {expected})")
        } else {
            format!("incompatible_drm_driver:{driver} (expected {expected})")
        }
    } else if !vk && !sel.connector_is_dsi {
        let connector = if connector.is_empty() {
            "none"
        } else {
            &connector
        };
        format!("missing_dsi_connector:{connector}")
    } else if sel.unprobed_1024x768_hazard {
        "unprobed_dsi_connector_1024x768_fallback (run pico4-panel-probe / echo detect > status)"
            .into()
    } else if !vk && !sel.connector_connected {
        let status = if status.is_empty() { "empty" } else { &status };
        format!("dsi_connector_not_connected:{status}")
    } else if let Some((i, exact)) = chosen {
        sel.selected_index = i as i32;
        sel.selected_mode = list.modes[i];
        sel.selected_mode.refresh_mhz = known_refresh(&sel.selected_mode);
        sel.timing_exact_match = exact;
        sel.refresh_verified = true;
        sel.ready = true;
        sel.mode_advertised = sel.is_live_source;
        let reason = if !sel.has_mode_72hz {
            "advisory: 72Hz SteamVR default per-app mode absent"
        } else if !sel.has_mode_90hz {
            "advisory: 90Hz preferred mode absent"
        } else {
            "both 90Hz and 72Hz bonded 4320x2160 modes present"
        };
        format!("selected_pico4_{hz}hz_mode_ok ({reason})")
    } else if let Some(i) = resolution_only {
        sel.selected_index = i as i32;
        sel.selected_mode = list.modes[i];
        sel.ready = true;
        format!(
            "bonded_4320x2160_present_sysfs_resolution_only (requested {hz}Hz unverified; use --drm-card or --probe-vk-display)"
        )
    } else {
        format!("missing_pico4_bonded_4320x2160_{hz}hz_mode")
    };
    put(&mut sel.diagnostic, &diagnostic);
    sel
}

fn is_software(path: FricoPathClass) -> bool {
    matches!(
        path,
        FRICO_PATH_SOFTWARE_LAVAPIPE | FRICO_PATH_SOFTWARE_OTHER
    )
}

pub fn path_allowed(mode: FricoRunMode, path: FricoPathClass) -> bool {
    path == if mode == FRICO_RUN_MODE_LAVAPIPE_TEST {
        FRICO_PATH_SOFTWARE_LAVAPIPE
    } else {
        FRICO_PATH_HARDWARE_TURNIP_A650
    }
}

fn label(name: &CStr) -> &str {
    name.to_str().unwrap_or_default()
}

pub fn evaluate(cfg: &FricoGfxConfig, report: &mut FricoGfxReport) {
    report.mode = cfg.mode;
    report.gpu_offscreen_ready = false;
    report.hardware_ready = false;
    report.scanout_verified = false;
    report.software_test_passed = false;
    let devices = &mut report.devices
        [..(report.enumerated_device_count as usize).min(FRICO_MAX_DEVICES as usize)];
    for dev in &mut *devices {
        dev.gamescope_ext = gamescope(Some(&dev.ext), dev.device_index as i32);
    }
    let selected = devices.get(report.selected_device_index as usize);
    report.gamescope_ext = FricoGamescopeExtReport {
        device_index: -1,
        ..Default::default()
    };
    let unqueried = if cfg.skip_render {
        "render_skipped"
    } else if !report.vulkan_loaded {
        "vulkan_init_failed"
    } else if devices.is_empty() {
        "no_physical_devices"
    } else if let Some(dev) = selected.filter(|dev| path_allowed(cfg.mode, dev.path_class)) {
        report.gamescope_ext = dev.gamescope_ext;
        report.gamescope_ext.device_index = report.selected_device_index;
        if report.gamescope_ext.queried {
            put(&mut report.gamescope_ext.reason, "selected_device");
        }
        ""
    } else {
        "no_selected_device_for_mode"
    };
    if !unqueried.is_empty() {
        put(&mut report.gamescope_ext.reason, unqueried);
    }
    if report.display_input.populated && !report.display.evaluated {
        report.display = select_display(Some(&report.display_input), cfg.target_hz);
    }
    let d = &report.display;
    report.live_display_mode_advertised =
        d.evaluated && d.ready && d.is_live_source && d.refresh_verified && d.mode_advertised;
    let (verdict, summary) = if cfg.skip_render {
        display_only(cfg.target_hz, d, report.live_display_mode_advertised)
    } else if !report.vulkan_loaded {
        let error = text(&report.error);
        let error = if error.is_empty() {
            "unavailable"
        } else {
            prefix(&error, 200)
        };
        (
            FRICO_VERDICT_VULKAN_INIT_FAILED,
            format!("Vulkan loader/instance initialization failed: {error}"),
        )
    } else if cfg.mode == FRICO_RUN_MODE_LAVAPIPE_TEST {
        let outcome = evaluate_software(selected, d, &report.render);
        report.software_test_passed = outcome.0 == FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY;
        outcome
    } else if let Some(dev) = selected {
        evaluate_hardware(
            cfg,
            dev,
            d,
            &report.render,
            report.live_display_mode_advertised,
            &mut report.gpu_offscreen_ready,
            &mut report.hardware_ready,
        )
    } else {
        evaluate_unselected(devices, &report.icd_probe)
    };
    report.verdict = verdict;
    put(&mut report.summary, &summary);
}

fn display_only(hz: u32, display: &FricoDisplaySelection, live: bool) -> (FricoVerdict, String) {
    let diag = text(&display.diagnostic);
    if !display.evaluated {
        (
            FRICO_VERDICT_DISPLAY_MODE_NOT_READY,
            "Render skipped and no display input provided; hardware_ready=false.".into(),
        )
    } else if !display.ready {
        (
            FRICO_VERDICT_DISPLAY_MODE_NOT_READY,
            format!("Display mode check failed: {}", prefix(&diag, 200)),
        )
    } else if live {
        (
            FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY,
            format!(
                "Live {hz}Hz 4320x2160 mode advertised ({}); GPU render skipped and scanout_verified=false, so hardware_ready=false.",
                prefix(&diag, 180)
            ),
        )
    } else {
        (
            FRICO_VERDICT_DISPLAY_FIXTURE_OK,
            format!(
                "Offline/sysfs display check passed ({}); not a live refresh-verified probe and render skipped, so hardware_ready=false.",
                prefix(&diag, 180)
            ),
        )
    }
}

fn evaluate_software(
    dev: Option<&FricoVkDeviceInfo>,
    display: &FricoDisplaySelection,
    r: &FricoRenderResult,
) -> (FricoVerdict, String) {
    let Some(dev) = dev else {
        return (FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT, "lavapipe-test mode requires Mesa lavapipe (VK_DRIVER_ID_MESA_LLVMPIPE + CPU); refused non-lavapipe devices.".into());
    };
    if dev.path_class != FRICO_PATH_SOFTWARE_LAVAPIPE {
        (
            FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT,
            format!(
                "Selected device is {}, not Mesa lavapipe.",
                label(path_name(dev.path_class))
            ),
        )
    } else if !r.attempted || !r.passed {
        (
            FRICO_VERDICT_RENDER_FAILED,
            format!(
                "Software lavapipe offscreen stereo render failed (bad_pixels={}).",
                r.bad_pixels
            ),
        )
    } else if display.evaluated && !display.ready {
        (
            FRICO_VERDICT_DISPLAY_MODE_NOT_READY,
            format!(
                "Lavapipe render passed but offline display validation failed: {}",
                prefix(&text(&display.diagnostic), 200)
            ),
        )
    } else {
        (
            FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY,
            format!(
                "Software-only Mesa lavapipe stereo render verified {}/{} pixels ({}x{}); hardware_ready=false (not Turnip/Adreno 650 or scanout).",
                r.verified_pixels, r.total_pixels, r.width, r.height
            ),
        )
    }
}

fn evaluate_unselected(
    devices: &[FricoVkDeviceInfo],
    icd: &FricoIcdProbe,
) -> (FricoVerdict, String) {
    if devices.is_empty() {
        if icd.attempted && (!icd.dlopen_ok || !icd.negotiate_ok) {
            let error = text(&icd.error);
            let error = if error.is_empty() {
                "ICD negotiation failed"
            } else {
                prefix(&error, 200)
            };
            return (
                FRICO_VERDICT_VULKAN_INIT_FAILED,
                format!("Explicit ICD probe failed despite VkInstance creation: {error}"),
            );
        }
        let summary = if icd.attempted && icd.negotiate_ok {
            let path = text(&icd.library_path);
            let path = if path.is_empty() { "unknown" } else { &path };
            format!(
                "Khronos Vulkan loader created instance and ICD '{path}' negotiated (v{}), but 0 physical GPUs enumerated (no GPU hardware present); hardware_ready=false.",
                icd.negotiated_version
            )
        } else {
            "Khronos Vulkan loader created instance cleanly, but 0 physical GPUs were enumerated; hardware_ready=false.".into()
        };
        (FRICO_VERDICT_ICD_LOADED_NO_GPU, summary)
    } else if devices
        .iter()
        .any(|dev| dev.path_class == FRICO_PATH_TURNIP_NON_A650)
    {
        (FRICO_VERDICT_TURNIP_NON_A650_REJECTED, "Rejected Mesa Turnip on non-Adreno-650 GPU; PICO 4 hardware gate requires Adreno 650 (0x060500xx).".into())
    } else if devices.iter().any(|dev| is_software(dev.path_class)) {
        (FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED, "Rejected software/fallback Vulkan renderer; hardware gate requires Mesa Turnip on Adreno 650.".into())
    } else {
        (
            FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED,
            format!(
                "No compatible Mesa Turnip Adreno 650 GPU found among {} Vulkan device(s).",
                devices.len()
            ),
        )
    }
}

fn evaluate_hardware(
    cfg: &FricoGfxConfig,
    dev: &FricoVkDeviceInfo,
    display: &FricoDisplaySelection,
    r: &FricoRenderResult,
    live: bool,
    gpu_ready: &mut bool,
    ready: &mut bool,
) -> (FricoVerdict, String) {
    if dev.path_class != FRICO_PATH_HARDWARE_TURNIP_A650 {
        let verdict = if is_software(dev.path_class) {
            FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED
        } else {
            FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED
        };
        return (
            verdict,
            format!(
                "Rejected incompatible path '{}' in {} mode.",
                label(path_name(dev.path_class)),
                label(mode_name(cfg.mode))
            ),
        );
    }
    if !dev.direct_display_extensions_ready {
        return (FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY, "Turnip Adreno 650 present, but required direct-display Vulkan extensions are incomplete.".into());
    }
    if cfg.inject_fault != FRICO_FAULT_NONE || !r.attempted || !r.passed || !r.native_pico4_geometry
    {
        return (
            FRICO_VERDICT_RENDER_FAILED,
            format!(
                "Turnip Adreno 650 offscreen stereo render failed or used non-native geometry ({}x{}, bad={}).",
                r.width, r.height, r.bad_pixels
            ),
        );
    }
    *gpu_ready = true;
    let gpu_only = cfg.mode == FRICO_RUN_MODE_GPU_ONLY;
    if display.evaluated && !display.ready {
        let message = if gpu_only {
            "Turnip Adreno 650 offscreen GPU ready, but supplied display check failed"
        } else {
            "Turnip Adreno 650 offscreen GPU passed, but display check failed"
        };
        (
            FRICO_VERDICT_DISPLAY_MODE_NOT_READY,
            format!("{message}: {}", prefix(&text(&display.diagnostic), 200)),
        )
    } else if gpu_only {
        (FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY, "Mesa Turnip Adreno 650 offscreen 4320x2160 stereo GPU check passed; gpu-only mode leaves hardware_ready=false and scanout_verified=false.".into())
    } else if !live {
        (
            FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED,
            format!(
                "Turnip Adreno 650 offscreen GPU ready, but live {}Hz 4320x2160 mode was not verified (pass --drm-card or --probe-vk-display; offline fixtures/sysfs cannot satisfy hardware_ready).",
                cfg.target_hz
            ),
        )
    } else {
        *ready = true;
        (
            FRICO_VERDICT_HARDWARE_READY,
            format!(
                "Mesa Turnip Adreno 650 offscreen 4320x2160 stereo render passed and live {}Hz bonded mode advertised (scanout_verified=false; panel scanout/presentation not tested).",
                cfg.target_hz
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bonded_mode_list(source: &str, driver: &str, with_timings: bool) -> FricoDisplayModeList {
        let mut list = FricoDisplayModeList {
            populated: true,
            connector_type: FRICO_DRM_CONNECTOR_TYPE_DSI,
            mm_width: FRICO_PICO4_BONDED_WIDTH_MM,
            mm_height: FRICO_PICO4_BONDED_HEIGHT_MM,
            mode_count: 1,
            ..Default::default()
        };
        put(&mut list.source, source);
        put(&mut list.driver_name, driver);
        put(&mut list.connector_name, "card0-DSI-1");
        put(&mut list.connection_status, "connected");
        list.modes[0] = FricoDisplayMode {
            hdisplay: FRICO_PICO4_SURFACE_WIDTH,
            vdisplay: FRICO_PICO4_SURFACE_HEIGHT,
            clock_khz: if with_timings {
                FRICO_PICO4_CLOCK_KHZ
            } else {
                0
            },
            hsync_start: if with_timings {
                FRICO_PICO4_HSYNC_START
            } else {
                0
            },
            hsync_end: if with_timings {
                FRICO_PICO4_HSYNC_END
            } else {
                0
            },
            htotal: if with_timings { FRICO_PICO4_HTOTAL } else { 0 },
            vsync_start: if with_timings {
                FRICO_PICO4_VSYNC_START_90
            } else {
                0
            },
            vsync_end: if with_timings {
                FRICO_PICO4_VSYNC_END_90
            } else {
                0
            },
            vtotal: if with_timings {
                FRICO_PICO4_VTOTAL_90
            } else {
                0
            },
            refresh_mhz: if with_timings {
                FRICO_PICO4_REFRESH_90_MHZ
            } else {
                0
            },
            preferred: true,
            has_full_timings: with_timings,
            ..Default::default()
        };
        put(&mut list.modes[0].name, "4320x2160");
        list
    }

    fn passed_a650_report(display_input: FricoDisplayModeList) -> FricoGfxReport {
        let mut dev = FricoVkDeviceInfo {
            vendor_id: FRICO_QCOM_VENDOR_ID,
            device_id: FRICO_ADRENO_650_SM8250_REV2,
            device_type: FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU,
            driver_id: FRICO_VK_DRIVER_ID_MESA_TURNIP,
            path_class: FRICO_PATH_HARDWARE_TURNIP_A650,
            direct_display_extensions_ready: true,
            ..Default::default()
        };
        dev.ext.khr_surface = true;
        dev.ext.khr_display = true;
        dev.ext.ext_acquire_drm_display = true;
        dev.ext.khr_swapchain = true;
        dev.ext.ext_display_control = true;
        dev.ext.ext_image_drm_format_modifier = true;
        dev.ext.ext_physical_device_drm = true;
        dev.ext.khr_external_semaphore_fd = true;
        dev.ext.khr_external_memory_fd = true;
        let mut report = FricoGfxReport {
            vulkan_loaded: true,
            enumerated_device_count: 1,
            selected_device_index: 0,
            display_input,
            ..Default::default()
        };
        report.devices[0] = dev;
        report.render.attempted = true;
        report.render.passed = true;
        report.render.native_pico4_geometry = true;
        report.render.width = FRICO_PICO4_SURFACE_WIDTH;
        report.render.height = FRICO_PICO4_SURFACE_HEIGHT;
        report
    }

    #[test]
    fn sysfs_accepts_msm_and_msm_dpu_without_promoting_observational_readiness() {
        for driver in ["msm", "msm_dpu"] {
            let input = bonded_mode_list("drm_sysfs", driver, false);
            let sel = select_display(Some(&input), 90);
            assert!(sel.evaluated && sel.ready && sel.driver_is_msm);
            assert!(!sel.is_live_source && !sel.refresh_verified && !sel.mode_advertised);
            assert_eq!(text(&input.driver_name), driver);

            let cfg = FricoGfxConfig {
                mode: FRICO_RUN_MODE_HARDWARE,
                target_hz: 90,
                ..Default::default()
            };
            let mut report = passed_a650_report(input);
            evaluate(&cfg, &mut report);
            assert!(report.gpu_offscreen_ready);
            assert!(!report.live_display_mode_advertised);
            assert!(!report.hardware_ready);
            assert!(!report.scanout_verified);
            assert_eq!(
                report.verdict,
                FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED
            );
            assert_eq!(text(&report.display_input.driver_name), driver);
        }

        // Even with a synthetic timed mode on drm_sysfs, observational results never promote.
        let timed_sysfs = bonded_mode_list("drm_sysfs", "msm_dpu", true);
        let cfg = FricoGfxConfig {
            mode: FRICO_RUN_MODE_HARDWARE,
            target_hz: 90,
            ..Default::default()
        };
        let mut report = passed_a650_report(timed_sysfs);
        evaluate(&cfg, &mut report);
        assert!(!report.display.is_live_source);
        assert!(!report.display.mode_advertised);
        assert!(!report.live_display_mode_advertised);
        assert!(!report.hardware_ready);
        assert!(!report.scanout_verified);
        assert_eq!(
            report.verdict,
            FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED
        );
    }

    #[test]
    fn non_sysfs_sources_keep_strict_msm_version_rule() {
        for source in ["drm_uapi_readonly", "modes_file"] {
            let ok = select_display(Some(&bonded_mode_list(source, "msm", true)), 90);
            assert!(ok.ready && ok.driver_is_msm);
            assert_eq!(ok.is_live_source, source == "drm_uapi_readonly");

            let rejected = select_display(Some(&bonded_mode_list(source, "msm_dpu", true)), 90);
            assert!(!rejected.ready && !rejected.driver_is_msm);
            assert!(!rejected.mode_advertised);
            assert_eq!(
                text(&rejected.diagnostic),
                "incompatible_drm_driver:msm_dpu (expected msm)"
            );
        }
    }

    #[test]
    fn sysfs_rejects_unrelated_and_missing_drivers() {
        for bad in [
            "",
            "msm-mdss",
            "msm_dsi",
            "adreno",
            "simpledrm",
            "amdgpu",
            "msm_dpu2",
        ] {
            let input = bonded_mode_list("drm_sysfs", bad, false);
            let sel = select_display(Some(&input), 90);
            assert!(!sel.ready && !sel.driver_is_msm, "driver '{bad}' must fail");
            assert!(!sel.is_live_source && !sel.mode_advertised);
            let diag = text(&sel.diagnostic);
            if bad.is_empty() {
                assert_eq!(diag, "missing_drm_driver (expected msm or msm_dpu)");
            } else {
                assert_eq!(
                    diag,
                    format!("incompatible_drm_driver:{bad} (expected msm or msm_dpu)")
                );
            }
        }
    }
}
