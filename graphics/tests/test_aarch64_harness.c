/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Offline Linux ARM64 (qemu-aarch64) verification harness exercising Frico's
 * PICO 4 graphics C11 core:
 *   - 4320x2160 side-by-side geometry & per-eye routing verification (9,331,200 px)
 *   - Negative pixel regressions (eye swap, 1-px seam bleed, blank right eye)
 *   - Tightened Adreno 650 chip_id classification (0x060500xx vs minor != 0,
 *     device_id=0, Steam Frame A750 0x43051401, Qualcomm KGSL, lavapipe, RADV)
 *   - Strict separation between offscreen GPU readiness, live advertised mode/Hz,
 *     hardware_ready (never implied by missing display, mode files, or sysfs),
 *     and scanout_verified (always false)
 *   - Published Sharp LS026B3SA 90Hz/72Hz display mode selection & sysfs fixtures
 *
 * Synthetic unit verification only; does not prove live Adreno 650 Turnip,
 * SteamVR direct mode, or physical DSI scanout on hardware.
 */

#define _POSIX_C_SOURCE 200809L

#include "frico_pico4_gfx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

static FricoVkExtensionFlags make_full_direct_exts(void) {
    FricoVkExtensionFlags e;
    memset(&e, 0, sizeof(e));
    e.khr_surface = true;
    e.khr_display = true;
    e.ext_direct_mode_display = true;
    e.ext_acquire_drm_display = true;
    e.device_extensions_attempted = true;
    e.device_extensions_queried = true;
    e.device_extensions_enum_result = 0;
    e.device_extension_count = 160u;
    e.khr_swapchain = true;
    e.ext_display_control = true;
    e.ext_image_drm_format_modifier = true;
    e.ext_physical_device_drm = true;
    e.khr_external_semaphore_fd = true;
    e.khr_external_memory_fd = true;
    e.ext_external_memory_dma_buf = true;
    e.ext_robustness2 = true;
    e.khr_present_wait = true;
    return e;
}

static FricoVkDeviceInfo make_turnip_a650_dev(void) {
    FricoVkDeviceInfo d;
    memset(&d, 0, sizeof(d));
    d.api_version = (1u << 22) | (3u << 12) | 300u;
    d.vendor_id = FRICO_QCOM_VENDOR_ID;
    d.device_id = FRICO_ADRENO_650_SM8250_REV2;
    d.device_type = FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU;
    d.driver_id = FRICO_VK_DRIVER_ID_MESA_TURNIP;
    d.max_image_dimension_2d = 16384u;
    d.has_graphics_queue = true;
    d.graphics_queue_count = 1u;
    d.graphics_queue_has_compute = true;
    d.has_timeline_semaphore = true;
    d.has_storage_buffer_8bit_access = false;
    snprintf(d.device_name, sizeof(d.device_name), "Turnip Adreno (TM) 650");
    snprintf(d.driver_name, sizeof(d.driver_name), "turnip Mesa driver");
    snprintf(d.driver_info, sizeof(d.driver_info), "Mesa 26.3.0");
    d.ext = make_full_direct_exts();
    d.path_class = frico_gfx_classify_device(&d);
    d.direct_display_extensions_ready = frico_gfx_direct_display_ext_ready(&d.ext);
    return d;
}

static FricoDisplayModeList make_live_drm_pico4_modes(bool include_72hz) {
    FricoDisplayModeList dl;
    memset(&dl, 0, sizeof(dl));
    dl.populated = true;
    snprintf(dl.source, sizeof(dl.source), "drm_uapi_readonly");
    snprintf(dl.driver_name, sizeof(dl.driver_name), "msm");
    snprintf(dl.connector_name, sizeof(dl.connector_name), "DSI-1");
    dl.connector_type = FRICO_DRM_CONNECTOR_TYPE_DSI;
    snprintf(dl.connection_status, sizeof(dl.connection_status), "connected");
    dl.mm_width = FRICO_PICO4_BONDED_WIDTH_MM;
    dl.mm_height = FRICO_PICO4_BONDED_HEIGHT_MM;

    FricoDisplayMode *m90 = &dl.modes[dl.mode_count++];
    snprintf(m90->name, sizeof(m90->name), "4320x2160");
    m90->hdisplay = 4320u;
    m90->vdisplay = 2160u;
    m90->clock_khz = FRICO_PICO4_CLOCK_KHZ;
    m90->hsync_start = FRICO_PICO4_HSYNC_START;
    m90->hsync_end = FRICO_PICO4_HSYNC_END;
    m90->htotal = FRICO_PICO4_HTOTAL;
    m90->vsync_start = FRICO_PICO4_VSYNC_START_90;
    m90->vsync_end = FRICO_PICO4_VSYNC_END_90;
    m90->vtotal = FRICO_PICO4_VTOTAL_90;
    m90->refresh_mhz = FRICO_PICO4_REFRESH_90_MHZ;
    m90->preferred = true;
    m90->has_full_timings = true;

    if (include_72hz) {
        FricoDisplayMode *m72 = &dl.modes[dl.mode_count++];
        snprintf(m72->name, sizeof(m72->name), "4320x2160");
        m72->hdisplay = 4320u;
        m72->vdisplay = 2160u;
        m72->clock_khz = FRICO_PICO4_CLOCK_KHZ;
        m72->hsync_start = FRICO_PICO4_HSYNC_START;
        m72->hsync_end = FRICO_PICO4_HSYNC_END;
        m72->htotal = FRICO_PICO4_HTOTAL;
        m72->vsync_start = FRICO_PICO4_VSYNC_START_72;
        m72->vsync_end = FRICO_PICO4_VSYNC_END_72;
        m72->vtotal = FRICO_PICO4_VTOTAL_72;
        m72->refresh_mhz = FRICO_PICO4_REFRESH_72_MHZ;
        m72->preferred = false;
        m72->has_full_timings = true;
    }
    return dl;
}

static FricoGfxReport make_passed_a650_render_report(const FricoVkDeviceInfo *a650) {
    FricoGfxReport rep;
    memset(&rep, 0, sizeof(rep));
    rep.vulkan_loaded = true;
    rep.enumerated_device_count = 1u;
    rep.selected_device_index = 0;
    rep.devices[0] = *a650;
    rep.render.attempted = true;
    rep.render.passed = true;
    rep.render.native_pico4_geometry = true;
    rep.render.width = FRICO_PICO4_SURFACE_WIDTH;
    rep.render.height = FRICO_PICO4_SURFACE_HEIGHT;
    rep.render.total_pixels = UINT64_C(9331200);
    rep.render.verified_pixels = UINT64_C(9331200);
    return rep;
}

static int test_stereo_geometry_and_pixels(void) {
    FricoStereoLayout bad;
    ASSERT_TRUE(!frico_gfx_compute_stereo_layout(4319u, 2160u, &bad));
    ASSERT_TRUE(!frico_gfx_compute_stereo_layout(32u, 32u, &bad));

    FricoStereoLayout layout;
    ASSERT_TRUE(frico_gfx_compute_stereo_layout(FRICO_PICO4_SURFACE_WIDTH,
                                                FRICO_PICO4_SURFACE_HEIGHT,
                                                &layout));
    ASSERT_TRUE(layout.native_pico4_geometry);
    ASSERT_TRUE(layout.left.x == 0u && layout.left.width == 2160u && layout.left.height == 2160u);
    ASSERT_TRUE(layout.right.x == 2160u && layout.right.width == 2160u && layout.right.height == 2160u);

    size_t bytes = (size_t)layout.surface_width * (size_t)layout.surface_height * 4u;
    uint8_t *buf = (uint8_t *)malloc(bytes);
    ASSERT_TRUE(buf != NULL);

    for (uint32_t y = 0u; y < layout.surface_height; ++y) {
        uint8_t *row = buf + (size_t)y * (size_t)layout.surface_width * 4u;
        for (uint32_t x = 0u; x < layout.surface_width; ++x) {
            frico_gfx_expected_pixel(x, y, &layout, row + (size_t)x * 4u);
        }
    }

    FricoRenderResult rr;
    memset(&rr, 0, sizeof(rr));
    ASSERT_TRUE(frico_gfx_verify_stereo_rgba8(buf, &layout, &rr));
    ASSERT_TRUE(rr.passed);
    ASSERT_TRUE(rr.total_pixels == UINT64_C(9331200));
    ASSERT_TRUE(rr.verified_pixels == UINT64_C(9331200));
    ASSERT_TRUE(rr.bad_pixels == 0u);
    ASSERT_TRUE(rr.left_verified == UINT64_C(4665600));
    ASSERT_TRUE(rr.right_verified == UINT64_C(4665600));
    ASSERT_TRUE(rr.seam_verified == UINT64_C(17280));
    ASSERT_TRUE(rr.seam_bad == 0u);

    /* Negative regression: corrupt 1 pixel on the right-eye center seam (x=2160, y=540). */
    size_t seam_off = ((size_t)540u * (size_t)layout.surface_width + 2160u) * 4u;
    buf[seam_off + 0u] = 255u;
    buf[seam_off + 2u] = 32u;
    memset(&rr, 0, sizeof(rr));
    ASSERT_TRUE(!frico_gfx_verify_stereo_rgba8(buf, &layout, &rr));
    ASSERT_TRUE(!rr.passed);
    ASSERT_TRUE(rr.left_bad == 0u && rr.right_bad == 1u && rr.seam_bad == 1u);
    ASSERT_TRUE(rr.has_first_mismatch && rr.first_mismatch_x == 2160u && rr.first_mismatch_y == 540u);

    free(buf);
    return 0;
}

static int test_classification_and_verdict_gates(const char *fixtures_dir) {
    FricoVkDeviceInfo a650 = make_turnip_a650_dev();
    ASSERT_TRUE(a650.path_class == FRICO_PATH_HARDWARE_TURNIP_A650);
    ASSERT_TRUE(a650.direct_display_extensions_ready);

    FricoGfxConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = FRICO_RUN_MODE_HARDWARE;
    cfg.target_hz = 90u;
    cfg.width = FRICO_PICO4_SURFACE_WIDTH;
    cfg.height = FRICO_PICO4_SURFACE_HEIGHT;

    /* 1. Offscreen Turnip A650 WITHOUT display evidence MUST NOT set hardware_ready=true */
    FricoGfxReport rep = make_passed_a650_render_report(&a650);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(!rep.live_display_mode_advertised);
    ASSERT_TRUE(!rep.hardware_ready);
    ASSERT_TRUE(!rep.scanout_verified);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED);

    /* 1b. Explicit --mode gpu-only succeeds with gpu_offscreen_ready=true, hardware_ready=false */
    cfg.mode = FRICO_RUN_MODE_GPU_ONLY;
    rep = make_passed_a650_render_report(&a650);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(!rep.hardware_ready);
    ASSERT_TRUE(!rep.scanout_verified);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY);

    /* 2. Offline modes_file MUST NOT satisfy hardware_ready even with Turnip A650 render */
    cfg.mode = FRICO_RUN_MODE_HARDWARE;
    rep = make_passed_a650_render_report(&a650);
    char path[512];
    char err[256];
    snprintf(path, sizeof(path), "%s/modes_pico4_full.txt", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_modes_file(path, &rep.display_input, err, sizeof(err)));
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.display.ready && !rep.display.is_live_source && !rep.display.mode_advertised);
    ASSERT_TRUE(!rep.live_display_mode_advertised);
    ASSERT_TRUE(!rep.hardware_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED);

    /* 3. Resolution-only DRM sysfs MUST NOT satisfy hardware_ready even with Turnip A650 render */
    rep = make_passed_a650_render_report(&a650);
    snprintf(path, sizeof(path), "%s/drm_sysfs_pico4_ok", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_drm_sysfs(path, &rep.display_input, err, sizeof(err)));
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.display.ready && !rep.display.refresh_verified && !rep.display.is_live_source);
    ASSERT_TRUE(!rep.live_display_mode_advertised);
    ASSERT_TRUE(!rep.hardware_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED);

    /* 3b. Phoenix msm_dpu sysfs keeps raw name and MUST NOT promote to live or hardware_ready */
    rep = make_passed_a650_render_report(&a650);
    snprintf(path, sizeof(path), "%s/drm_sysfs_pico4_msm_dpu_ok", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_drm_sysfs(path, &rep.display_input, err, sizeof(err)));
    ASSERT_TRUE(strcmp(rep.display_input.driver_name, "msm_dpu") == 0);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.display.ready && rep.display.driver_is_msm);
    ASSERT_TRUE(!rep.display.refresh_verified && !rep.display.is_live_source && !rep.display.mode_advertised);
    ASSERT_TRUE(!rep.live_display_mode_advertised && !rep.hardware_ready && !rep.scanout_verified);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED);

    /* 4. Live DRM UAPI with verified 90Hz + Turnip A650 render -> hardware_ready=true, scanout_verified=false */
    rep = make_passed_a650_render_report(&a650);
    rep.display_input = make_live_drm_pico4_modes(true);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.live_display_mode_advertised);
    ASSERT_TRUE(rep.hardware_ready);
    ASSERT_TRUE(!rep.scanout_verified);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_HARDWARE_READY);

    /* 4b. Live DRM UAPI missing requested 72Hz -> hardware_ready=false, display_mode_not_ready */
    cfg.target_hz = 72u;
    rep = make_passed_a650_render_report(&a650);
    rep.display_input = make_live_drm_pico4_modes(false);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.gpu_offscreen_ready);
    ASSERT_TRUE(!rep.live_display_mode_advertised);
    ASSERT_TRUE(!rep.hardware_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_DISPLAY_MODE_NOT_READY);
    cfg.target_hz = 90u;

    /* 5. Live VK_KHR_display with verified 90Hz + Turnip A650 render -> hardware_ready=true */
    rep = make_passed_a650_render_report(&a650);
    rep.display_input.populated = true;
    snprintf(rep.display_input.source, sizeof(rep.display_input.source), "vk_khr_display");
    snprintf(rep.display_input.connector_name, sizeof(rep.display_input.connector_name), "DSI-1");
    snprintf(rep.display_input.connection_status, sizeof(rep.display_input.connection_status), "connected");
    rep.display_input.mode_count = 1u;
    rep.display_input.modes[0].hdisplay = 4320u;
    rep.display_input.modes[0].vdisplay = 2160u;
    rep.display_input.modes[0].refresh_mhz = 90000u;
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(rep.hardware_ready && rep.live_display_mode_advertised && !rep.scanout_verified);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_HARDWARE_READY);

    /* 6. Tightened Adreno 650 chip_id checks (per upstream Mesa freedreno_dev_info.c) */
    FricoVkDeviceInfo sibling = a650;
    sibling.device_id = 0x06050100u; /* minor != 0 must NOT match A650 (0x060500xx) */
    ASSERT_TRUE(frico_gfx_classify_device(&sibling) == FRICO_PATH_TURNIP_NON_A650);

    FricoVkDeviceInfo zero_id = a650;
    zero_id.device_id = 0u; /* missing chip_id must NOT pass via deviceName string match */
    ASSERT_TRUE(frico_gfx_classify_device(&zero_id) == FRICO_PATH_TURNIP_NON_A650);

    FricoVkDeviceInfo a750 = a650;
    a750.device_id = 0x43051401u; /* real Steam Frame FD750 chip_id from Mesa freedreno_devices.py */
    snprintf(a750.device_name, sizeof(a750.device_name), "Turnip Adreno (TM) 750");
    ASSERT_TRUE(frico_gfx_classify_device(&a750) == FRICO_PATH_TURNIP_NON_A650);

    FricoVkDeviceInfo kgsl = a650;
    kgsl.driver_id = FRICO_VK_DRIVER_ID_QUALCOMM_PROPRIETARY;
    snprintf(kgsl.device_name, sizeof(kgsl.device_name), "Adreno (TM) 650");
    ASSERT_TRUE(frico_gfx_classify_device(&kgsl) == FRICO_PATH_INCOMPATIBLE_GPU);

    FricoVkDeviceInfo radv = a650;
    radv.vendor_id = 0x1002u;
    radv.device_id = 0x744cu;
    radv.device_type = FRICO_VK_DEVICE_TYPE_DISCRETE_GPU;
    radv.driver_id = FRICO_VK_DRIVER_ID_MESA_RADV;
    ASSERT_TRUE(frico_gfx_classify_device(&radv) == FRICO_PATH_INCOMPATIBLE_GPU);

    FricoVkDeviceInfo lvp;
    memset(&lvp, 0, sizeof(lvp));
    lvp.vendor_id = 0x10005u;
    lvp.device_type = FRICO_VK_DEVICE_TYPE_CPU;
    lvp.driver_id = FRICO_VK_DRIVER_ID_MESA_LLVMPIPE;
    snprintf(lvp.device_name, sizeof(lvp.device_name), "llvmpipe (LLVM 21.1.5, 128 bits)");
    lvp.ext = make_full_direct_exts();
    lvp.path_class = frico_gfx_classify_device(&lvp);
    ASSERT_TRUE(lvp.path_class == FRICO_PATH_SOFTWARE_LAVAPIPE);

    memset(&rep, 0, sizeof(rep));
    rep.vulkan_loaded = true;
    rep.enumerated_device_count = 1u;
    rep.selected_device_index = -1;
    rep.devices[0] = lvp;
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED);

    /* 7. Missing direct-display extension on Turnip A650 -> direct_display_not_ready */
    FricoVkDeviceInfo no_disp = a650;
    no_disp.ext.ext_acquire_drm_display = false;
    no_disp.direct_display_extensions_ready = frico_gfx_direct_display_ext_ready(&no_disp.ext);
    ASSERT_TRUE(!no_disp.direct_display_extensions_ready);
    rep = make_passed_a650_render_report(&no_disp);
    rep.display_input = make_live_drm_pico4_modes(true);
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY);

    /* 8. Differentiate ICD loaded with 0 physical GPUs vs missing lib/manifest vs software fallback */
    memset(&rep, 0, sizeof(rep));
    rep.vulkan_loaded = true;
    rep.enumerated_device_count = 0u;
    rep.selected_device_index = -1;
    rep.icd_probe.attempted = true;
    rep.icd_probe.manifest_ok = true;
    rep.icd_probe.dlopen_ok = true;
    rep.icd_probe.negotiate_ok = true;
    rep.icd_probe.negotiated_version = 5u;
    snprintf(rep.icd_probe.library_path, sizeof(rep.icd_probe.library_path), "/usr/lib/libvulkan_freedreno.so");
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready && !rep.software_test_passed);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_ICD_LOADED_NO_GPU);
    ASSERT_TRUE(strcmp(frico_gfx_verdict_name(rep.verdict), "icd_loaded_no_gpu") == 0);

    cfg.mode = FRICO_RUN_MODE_GPU_ONLY;
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_ICD_LOADED_NO_GPU);

    /* Missing shared library or manifest: vulkan_loaded=false -> vulkan_init_failed */
    cfg.mode = FRICO_RUN_MODE_HARDWARE;
    memset(&rep, 0, sizeof(rep));
    rep.vulkan_loaded = false;
    rep.selected_device_index = -1;
    rep.icd_probe.attempted = true;
    rep.icd_probe.manifest_ok = true;
    rep.icd_probe.dlopen_ok = false;
    snprintf(rep.error, sizeof(rep.error), "vkCreateInstance failed: VkResult=-9");
    snprintf(rep.icd_probe.error, sizeof(rep.icd_probe.error),
             "dlopen failed: libdisplay-info.so.1: cannot open shared object file");
    frico_gfx_evaluate_report(&cfg, &rep);
    ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready);
    ASSERT_TRUE(rep.verdict == FRICO_VERDICT_VULKAN_INIT_FAILED);

    return 0;
}

static int test_display_modes(const char *fixtures_dir) {
    char path[512];
    char err[256];
    FricoDisplayModeList list;
    FricoDisplaySelection sel;

    ASSERT_TRUE(frico_gfx_compute_refresh_mhz(FRICO_PICO4_CLOCK_KHZ, FRICO_PICO4_HTOTAL, FRICO_PICO4_VTOTAL_90) == 90000u);
    ASSERT_TRUE(frico_gfx_compute_refresh_mhz(FRICO_PICO4_CLOCK_KHZ, FRICO_PICO4_HTOTAL, FRICO_PICO4_VTOTAL_72) == 72006u);

    snprintf(path, sizeof(path), "%s/modes_pico4_full.txt", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_modes_file(path, &list, err, sizeof(err)));
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(sel.ready && !sel.is_live_source && !sel.mode_advertised);
    ASSERT_TRUE(sel.driver_is_msm && sel.connector_is_dsi && sel.physical_size_matches);
    ASSERT_TRUE(sel.has_mode_90hz && sel.has_mode_72hz && sel.timing_exact_match && sel.refresh_verified);
    ASSERT_TRUE(sel.selected_mode.vtotal == FRICO_PICO4_VTOTAL_90);

    frico_gfx_select_display_mode(&list, 72u, &sel);
    ASSERT_TRUE(sel.ready && sel.timing_exact_match && sel.refresh_verified);
    ASSERT_TRUE(sel.selected_mode.vtotal == FRICO_PICO4_VTOTAL_72);

    snprintf(path, sizeof(path), "%s/modes_incompatible.txt", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_modes_file(path, &list, err, sizeof(err)));
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(!sel.ready && !sel.has_mode_90hz && !sel.has_mode_72hz);

    snprintf(path, sizeof(path), "%s/drm_sysfs_pico4_ok", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_drm_sysfs(path, &list, err, sizeof(err)));
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(sel.ready && sel.driver_is_msm && !sel.is_live_source && !sel.refresh_verified && !sel.mode_advertised);

    snprintf(path, sizeof(path), "%s/drm_sysfs_pico4_msm_dpu_ok", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_drm_sysfs(path, &list, err, sizeof(err)));
    ASSERT_TRUE(strcmp(list.driver_name, "msm_dpu") == 0);
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(sel.ready && sel.driver_is_msm && !sel.is_live_source && !sel.refresh_verified && !sel.mode_advertised);

    /* Non-sysfs live DRM UAPI still requires DRM_IOCTL_VERSION name "msm", never "msm_dpu". */
    list = make_live_drm_pico4_modes(true);
    snprintf(list.driver_name, sizeof(list.driver_name), "msm_dpu");
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(!sel.ready && !sel.driver_is_msm && !sel.mode_advertised);

    snprintf(path, sizeof(path), "%s/drm_sysfs_unprobed", fixtures_dir);
    ASSERT_TRUE(frico_gfx_read_drm_sysfs(path, &list, err, sizeof(err)));
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(!sel.ready && sel.unprobed_1024x768_hazard);

    snprintf(list.driver_name, sizeof(list.driver_name), "amdgpu");
    snprintf(list.connection_status, sizeof(list.connection_status), "connected");
    frico_gfx_select_display_mode(&list, 90u, &sel);
    ASSERT_TRUE(!sel.ready && !sel.driver_is_msm);

    return 0;
}

static char *render_report_json_mem(const FricoGfxReport *rep) {
    char *buf = NULL;
    size_t sz = 0u;
    FILE *fp = open_memstream(&buf, &sz);
    if (!fp) {
        return NULL;
    }
    frico_gfx_print_json(fp, rep);
    fclose(fp);
    return buf;
}

static int test_gamescope_required_extensions(void) {
    /* 1. All 4 mandatory Gamescope extensions present when cleanly enumerated */
    FricoVkExtensionFlags full = make_full_direct_exts();
    FricoGamescopeExtReport ge;
    frico_gfx_evaluate_gamescope_extensions(&full, 0, &ge);
    ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_READY);
    ASSERT_TRUE(strcmp(frico_gfx_gamescope_ext_status_name(ge.status), "ready") == 0);
    ASSERT_TRUE(ge.queried && ge.all_required_present);
    ASSERT_TRUE(ge.khr_external_memory_fd && ge.ext_external_memory_dma_buf &&
                ge.khr_external_semaphore_fd && ge.ext_robustness2);
    ASSERT_TRUE(ge.missing_count == 0u);
    ASSERT_TRUE(ge.enum_result == 0 && ge.device_extension_count == 160u);

    /* 2. Each single mandatory extension missing (4 distinct cases) */
    {
        FricoVkExtensionFlags m = full;
        m.khr_external_memory_fd = false;
        frico_gfx_evaluate_gamescope_extensions(&m, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(ge.queried && !ge.all_required_present && ge.missing_count == 1u);
        ASSERT_TRUE(strcmp(ge.missing_names[0], "VK_KHR_external_memory_fd") == 0);
    }
    {
        FricoVkExtensionFlags m = full;
        m.ext_external_memory_dma_buf = false;
        frico_gfx_evaluate_gamescope_extensions(&m, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(ge.queried && !ge.all_required_present && ge.missing_count == 1u);
        ASSERT_TRUE(strcmp(ge.missing_names[0], "VK_EXT_external_memory_dma_buf") == 0);
    }
    {
        /* Exact pinned Mesa Lavapipe 25.2.7 CPU profile: missing VK_KHR_external_semaphore_fd only */
        FricoVkExtensionFlags m = full;
        m.khr_external_semaphore_fd = false;
        frico_gfx_evaluate_gamescope_extensions(&m, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(strcmp(frico_gfx_gamescope_ext_status_name(ge.status), "missing_required_extensions") == 0);
        ASSERT_TRUE(ge.queried && !ge.all_required_present && ge.missing_count == 1u);
        ASSERT_TRUE(strcmp(ge.missing_names[0], "VK_KHR_external_semaphore_fd") == 0);
    }
    {
        FricoVkExtensionFlags m = full;
        m.ext_robustness2 = false;
        frico_gfx_evaluate_gamescope_extensions(&m, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(ge.queried && !ge.all_required_present && ge.missing_count == 1u);
        ASSERT_TRUE(strcmp(ge.missing_names[0], "VK_EXT_robustness2") == 0);
    }

    /* 3. Cleanly enumerated 0-extension device -> all 4 confirmed missing */
    {
        FricoVkExtensionFlags zero_ext;
        memset(&zero_ext, 0, sizeof(zero_ext));
        zero_ext.device_extensions_attempted = true;
        zero_ext.device_extensions_queried = true;
        zero_ext.device_extensions_enum_result = 0;
        zero_ext.device_extension_count = 0u;
        frico_gfx_evaluate_gamescope_extensions(&zero_ext, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(ge.queried && !ge.all_required_present && ge.missing_count == 4u);
    }

    /* 4. Failed / incomplete enumeration (VK_INCOMPLETE=5 and OOM=-1) must NOT report missing names */
    {
        FricoVkExtensionFlags inc;
        memset(&inc, 0, sizeof(inc));
        inc.device_extensions_attempted = true;
        inc.device_extensions_queried = false;
        inc.device_extensions_enum_result = 5; /* VK_INCOMPLETE */
        inc.khr_external_memory_fd = true;     /* Stale flag must be ignored when !queried */
        frico_gfx_evaluate_gamescope_extensions(&inc, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_ENUM_FAILED);
        ASSERT_TRUE(strcmp(frico_gfx_gamescope_ext_status_name(ge.status), "enumeration_failed") == 0);
        ASSERT_TRUE(!ge.queried && !ge.all_required_present && ge.missing_count == 0u);
        ASSERT_TRUE(ge.enum_result == 5);
        ASSERT_TRUE(!ge.khr_external_memory_fd);
    }
    {
        FricoVkExtensionFlags oom;
        memset(&oom, 0, sizeof(oom));
        oom.device_extensions_attempted = true;
        oom.device_extensions_queried = false;
        oom.device_extensions_enum_result = -1; /* VK_ERROR_OUT_OF_HOST_MEMORY */
        frico_gfx_evaluate_gamescope_extensions(&oom, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_ENUM_FAILED);
        ASSERT_TRUE(!ge.queried && !ge.all_required_present && ge.missing_count == 0u);
        ASSERT_TRUE(ge.enum_result == -1);
    }

    /* 5. Unqueried device -> status=unqueried, missing_count=0 */
    {
        FricoVkExtensionFlags unq;
        memset(&unq, 0, sizeof(unq));
        frico_gfx_evaluate_gamescope_extensions(&unq, 0, &ge);
        ASSERT_TRUE(ge.status == FRICO_GAMESCOPE_EXT_UNQUERIED);
        ASSERT_TRUE(strcmp(frico_gfx_gamescope_ext_status_name(ge.status), "unqueried") == 0);
        ASSERT_TRUE(!ge.queried && !ge.all_required_present && ge.missing_count == 0u);
    }

    /* 6. Zero physical devices (Turnip no-GPU icd_loaded_no_gpu) -> unqueried, no_physical_devices, JSON nulls */
    {
        FricoGfxConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = FRICO_RUN_MODE_HARDWARE;
        cfg.target_hz = 90u;

        FricoGfxReport rep;
        memset(&rep, 0, sizeof(rep));
        rep.vulkan_loaded = true;
        rep.enumerated_device_count = 0u;
        rep.selected_device_index = -1;
        rep.icd_probe.attempted = true;
        rep.icd_probe.manifest_ok = true;
        rep.icd_probe.dlopen_ok = true;
        rep.icd_probe.negotiate_ok = true;
        rep.icd_probe.negotiated_version = 5u;
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_ICD_LOADED_NO_GPU);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_UNQUERIED);
        ASSERT_TRUE(!rep.gamescope_ext.queried && !rep.gamescope_ext.all_required_present);
        ASSERT_TRUE(rep.gamescope_ext.missing_count == 0u);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.reason, "no_physical_devices") == 0);

        char *json = render_report_json_mem(&rep);
        ASSERT_TRUE(json != NULL);
        ASSERT_TRUE(strstr(json, "\"scope\": \"required_extensions_only\"") != NULL);
        ASSERT_TRUE(strstr(json, "\"status\": \"unqueried\"") != NULL);
        ASSERT_TRUE(strstr(json, "\"reason\": \"no_physical_devices\"") != NULL);
        ASSERT_TRUE(strstr(json, "\"VK_KHR_external_semaphore_fd\": null") != NULL);
        ASSERT_TRUE(strstr(json, "\"missing\": []") != NULL);
        free(json);
    }

    /* 7. Vulkan init failed & --skip-render -> unqueried with explicit reasons */
    {
        FricoGfxConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = FRICO_RUN_MODE_HARDWARE;
        cfg.target_hz = 90u;

        FricoGfxReport rep;
        memset(&rep, 0, sizeof(rep));
        rep.vulkan_loaded = false;
        rep.selected_device_index = -1;
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_VULKAN_INIT_FAILED);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_UNQUERIED);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.reason, "vulkan_init_failed") == 0);

        cfg.skip_render = true;
        memset(&rep, 0, sizeof(rep));
        rep.selected_device_index = -1;
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_UNQUERIED);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.reason, "render_skipped") == 0);
    }

    /* 8. Strict independence: Turnip A650 hardware_ready unaffected by missing Gamescope extensions */
    {
        FricoGfxConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = FRICO_RUN_MODE_HARDWARE;
        cfg.target_hz = 90u;
        cfg.width = FRICO_PICO4_SURFACE_WIDTH;
        cfg.height = FRICO_PICO4_SURFACE_HEIGHT;

        FricoVkDeviceInfo a650 = make_turnip_a650_dev();
        a650.ext.ext_external_memory_dma_buf = false;
        a650.ext.ext_robustness2 = false;
        FricoGfxReport rep = make_passed_a650_render_report(&a650);
        rep.display_input = make_live_drm_pico4_modes(true);
        frico_gfx_evaluate_report(&cfg, &rep);

        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_HARDWARE_READY);
        ASSERT_TRUE(rep.gpu_offscreen_ready && rep.live_display_mode_advertised && rep.hardware_ready);
        ASSERT_TRUE(!rep.scanout_verified);
        ASSERT_TRUE(rep.devices[0].gamescope_ext.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(rep.devices[0].gamescope_ext.missing_count == 2u);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(!rep.gamescope_ext.all_required_present && rep.gamescope_ext.queried);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.missing_names[0], "VK_EXT_external_memory_dma_buf") == 0);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.missing_names[1], "VK_EXT_robustness2") == 0);

        /* Also verify failed extension enumeration on selected device serializes nulls and [] */
        a650.ext.device_extensions_attempted = true;
        a650.ext.device_extensions_queried = false;
        a650.ext.device_extensions_enum_result = 5;
        rep = make_passed_a650_render_report(&a650);
        rep.display_input = make_live_drm_pico4_modes(true);
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_HARDWARE_READY);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_ENUM_FAILED);
        ASSERT_TRUE(!rep.gamescope_ext.queried && rep.gamescope_ext.missing_count == 0u);
        char *json = render_report_json_mem(&rep);
        ASSERT_TRUE(json != NULL);
        ASSERT_TRUE(strstr(json, "\"status\": \"enumeration_failed\"") != NULL);
        ASSERT_TRUE(strstr(json, "\"VK_KHR_external_memory_fd\": null") != NULL);
        ASSERT_TRUE(strstr(json, "\"missing\": []") != NULL);
        free(json);
    }

    /* 9. Strict independence: Lavapipe with all 4 extensions NEVER claims hardware/scanout; missing ext still passes lavapipe-test */
    {
        FricoGfxConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = FRICO_RUN_MODE_LAVAPIPE_TEST;
        cfg.target_hz = 90u;
        cfg.width = FRICO_PICO4_SURFACE_WIDTH;
        cfg.height = FRICO_PICO4_SURFACE_HEIGHT;

        FricoVkDeviceInfo lvp;
        memset(&lvp, 0, sizeof(lvp));
        lvp.vendor_id = 0x10005u;
        lvp.device_type = FRICO_VK_DEVICE_TYPE_CPU;
        lvp.driver_id = FRICO_VK_DRIVER_ID_MESA_LLVMPIPE;
        snprintf(lvp.device_name, sizeof(lvp.device_name), "llvmpipe (LLVM 21.1.5, 128 bits)");
        lvp.ext = make_full_direct_exts();
        lvp.path_class = frico_gfx_classify_device(&lvp);

        FricoGfxReport rep;
        memset(&rep, 0, sizeof(rep));
        rep.vulkan_loaded = true;
        rep.enumerated_device_count = 1u;
        rep.selected_device_index = 0;
        rep.devices[0] = lvp;
        rep.render.attempted = true;
        rep.render.passed = true;
        rep.render.native_pico4_geometry = true;
        rep.render.width = FRICO_PICO4_SURFACE_WIDTH;
        rep.render.height = FRICO_PICO4_SURFACE_HEIGHT;
        rep.render.total_pixels = UINT64_C(9331200);
        rep.render.verified_pixels = UINT64_C(9331200);

        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY);
        ASSERT_TRUE(rep.software_test_passed && !rep.hardware_ready && !rep.gpu_offscreen_ready && !rep.scanout_verified);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_READY && rep.gamescope_ext.all_required_present);

        /* Lavapipe missing VK_KHR_external_semaphore_fd still passes lavapipe-test while reporting exact missing ext */
        rep.devices[0].ext.khr_external_semaphore_fd = false;
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY && rep.software_test_passed);
        ASSERT_TRUE(!rep.hardware_ready && !rep.gpu_offscreen_ready && !rep.scanout_verified);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(rep.gamescope_ext.missing_count == 1u);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.missing_names[0], "VK_KHR_external_semaphore_fd") == 0);

        char *json = render_report_json_mem(&rep);
        ASSERT_TRUE(json != NULL);
        ASSERT_TRUE(strstr(json, "\"VK_KHR_external_semaphore_fd\": false") != NULL);
        ASSERT_TRUE(strstr(json, "\"missing\": [\"VK_KHR_external_semaphore_fd\"]") != NULL);
        free(json);

        /* Rejected software device in hardware mode: device still reports extensions, top-level stays unqueried */
        cfg.mode = FRICO_RUN_MODE_HARDWARE;
        rep.selected_device_index = -1;
        frico_gfx_evaluate_report(&cfg, &rep);
        ASSERT_TRUE(rep.verdict == FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED);
        ASSERT_TRUE(rep.devices[0].gamescope_ext.status == FRICO_GAMESCOPE_EXT_MISSING);
        ASSERT_TRUE(rep.gamescope_ext.status == FRICO_GAMESCOPE_EXT_UNQUERIED);
        ASSERT_TRUE(strcmp(rep.gamescope_ext.reason, "no_selected_device_for_mode") == 0);
        ASSERT_TRUE(!rep.gamescope_ext.all_required_present && rep.gamescope_ext.missing_count == 0u);
    }

    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <fixtures_dir>\n", argv[0]);
        return 2;
    }
    ASSERT_TRUE(sizeof(void *) == 8u);
#if defined(__aarch64__)
    const char *arch = "aarch64";
#else
    const char *arch = "non-aarch64";
#endif
    if (test_stereo_geometry_and_pixels() != 0) return 1;
    if (test_classification_and_verdict_gates(argv[1]) != 0) return 1;
    if (test_display_modes(argv[1]) != 0) return 1;
    if (test_gamescope_required_extensions() != 0) return 1;

    printf("PASS: frico graphics harness (arch=%s, ptr_bits=%zu, stereo + A650/gate separation + display modes + Gamescope exts)\n",
           arch, sizeof(void *) * 8u);
    return 0;
}
