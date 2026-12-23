/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Pure C11 PICO 4 graphics policy: side-by-side stereo layout, per-eye
 * pixel readback verifier, Mesa Turnip/Adreno 650 vs software/fallback path
 * classifier, and published Sharp LS026B3SA 90/72 Hz display mode selector.
 */

#include "frico_pico4_gfx.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool str_contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || *needle == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

bool frico_gfx_compute_stereo_layout(uint32_t width, uint32_t height, FricoStereoLayout *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (width < 64u || height < 64u || (width % 2u) != 0u || width > 16384u || height > 16384u) {
        return false;
    }
    uint32_t eye_w = width / 2u;
    out->surface_width = width;
    out->surface_height = height;
    out->left.x = 0u;
    out->left.y = 0u;
    out->left.width = eye_w;
    out->left.height = height;
    out->right.x = eye_w;
    out->right.y = 0u;
    out->right.width = eye_w;
    out->right.height = height;
    out->native_pico4_geometry =
        (width == FRICO_PICO4_SURFACE_WIDTH && height == FRICO_PICO4_SURFACE_HEIGHT);
    return true;
}

void frico_gfx_expected_pixel(uint32_t x, uint32_t y, const FricoStereoLayout *layout, uint8_t out_rgba[4]) {
    uint32_t eye_w = layout->left.width;
    uint32_t eye_h = layout->left.height;
    bool is_right = (x >= eye_w);
    uint32_t lx = is_right ? (x - eye_w) : x;
    uint32_t ly = y;
    bool qx = (lx >= (eye_w / 2u));
    bool qy = (ly >= (eye_h / 2u));
    bool border = (lx < 4u) || (lx + 4u >= eye_w) || (ly < 4u) || (ly + 4u >= eye_h);

    if (!is_right) {
        out_rgba[0] = qx ? 64u : 255u;
        out_rgba[1] = qy ? 192u : 64u;
        out_rgba[2] = border ? 96u : 32u;
        out_rgba[3] = 255u;
    } else {
        out_rgba[0] = border ? 96u : 32u;
        out_rgba[1] = qy ? 64u : 192u;
        out_rgba[2] = qx ? 64u : 255u;
        out_rgba[3] = 255u;
    }
}

static bool pixel_matches_tol1(const uint8_t actual[4], const uint8_t expected[4]) {
    for (int c = 0; c < 4; ++c) {
        int diff = (int)actual[c] - (int)expected[c];
        if (diff < -1 || diff > 1) {
            return false;
        }
    }
    return true;
}

static void capture_sample(const uint8_t *rgba, uint32_t width, uint32_t x, uint32_t y, FricoSamplePixel *dst) {
    const uint8_t *p = rgba + 4u * ((size_t)y * (size_t)width + (size_t)x);
    dst->x = x;
    dst->y = y;
    memcpy(dst->rgba, p, 4u);
}

bool frico_gfx_verify_stereo_rgba8(const uint8_t *rgba, const FricoStereoLayout *layout, FricoRenderResult *out) {
    if (!rgba || !layout || !out || layout->surface_width < 64u || layout->surface_height < 64u) {
        return false;
    }

    uint32_t w = layout->surface_width;
    uint32_t h = layout->surface_height;
    uint32_t eye_w = layout->left.width;
    uint32_t half_eye_w = eye_w / 2u;
    uint32_t half_h = h / 2u;

    out->attempted = true;
    out->native_pico4_geometry = layout->native_pico4_geometry;
    out->width = w;
    out->height = h;
    out->eye_width = eye_w;
    out->eye_height = h;
    out->total_pixels = (uint64_t)w * (uint64_t)h;
    out->verified_pixels = 0u;
    out->bad_pixels = 0u;
    out->left_verified = 0u;
    out->left_bad = 0u;
    out->right_verified = 0u;
    out->right_bad = 0u;
    out->seam_verified = 0u;
    out->seam_bad = 0u;
    out->has_first_mismatch = false;

    for (uint32_t y = 0; y < h; ++y) {
        bool qy = (y >= half_h);
        bool y_border = (y < 4u) || (y + 4u >= h);
        const uint8_t *row = rgba + (size_t)y * (size_t)w * 4u;

        /* Left eye: x in [0, eye_w) */
        uint8_t left_g = qy ? 192u : 64u;
        for (uint32_t x = 0; x < eye_w; ++x) {
            bool qx = (x >= half_eye_w);
            bool border = y_border || (x < 4u) || (x + 4u >= eye_w);
            uint8_t exp[4] = {
                qx ? 64u : 255u,
                left_g,
                border ? 96u : 32u,
                255u
            };
            const uint8_t *p = row + (size_t)x * 4u;
            bool is_seam = (x + 4u >= eye_w);
            if (pixel_matches_tol1(p, exp)) {
                out->left_verified++;
                if (is_seam) {
                    out->seam_verified++;
                }
            } else {
                out->left_bad++;
                if (is_seam) {
                    out->seam_bad++;
                }
                if (!out->has_first_mismatch) {
                    out->has_first_mismatch = true;
                    out->first_mismatch_x = x;
                    out->first_mismatch_y = y;
                    memcpy(out->first_expected, exp, 4u);
                    memcpy(out->first_actual, p, 4u);
                }
            }
        }

        /* Right eye: x in [eye_w, w) */
        uint8_t right_g = qy ? 64u : 192u;
        for (uint32_t lx = 0; lx < eye_w; ++lx) {
            uint32_t x = eye_w + lx;
            bool qx = (lx >= half_eye_w);
            bool border = y_border || (lx < 4u) || (lx + 4u >= eye_w);
            uint8_t exp[4] = {
                border ? 96u : 32u,
                right_g,
                qx ? 64u : 255u,
                255u
            };
            const uint8_t *p = row + (size_t)x * 4u;
            bool is_seam = (lx < 4u);
            if (pixel_matches_tol1(p, exp)) {
                out->right_verified++;
                if (is_seam) {
                    out->seam_verified++;
                }
            } else {
                out->right_bad++;
                if (is_seam) {
                    out->seam_bad++;
                }
                if (!out->has_first_mismatch) {
                    out->has_first_mismatch = true;
                    out->first_mismatch_x = x;
                    out->first_mismatch_y = y;
                    memcpy(out->first_expected, exp, 4u);
                    memcpy(out->first_actual, p, 4u);
                }
            }
        }
    }

    out->verified_pixels = out->left_verified + out->right_verified;
    out->bad_pixels = out->left_bad + out->right_bad;
    out->passed = (out->bad_pixels == 0u && out->verified_pixels == out->total_pixels);

    capture_sample(rgba, w, 16u, 16u, &out->sample_left_outer);
    capture_sample(rgba, w, eye_w - 1u, half_h / 2u, &out->sample_left_seam);
    capture_sample(rgba, w, eye_w, half_h / 2u, &out->sample_right_seam);
    capture_sample(rgba, w, w - 17u, h - 17u, &out->sample_right_outer);
    return out->passed;
}

const char *frico_gfx_mode_name(FricoRunMode mode) {
    switch (mode) {
    case FRICO_RUN_MODE_GPU_ONLY:      return "gpu-only";
    case FRICO_RUN_MODE_LAVAPIPE_TEST: return "lavapipe-test";
    case FRICO_RUN_MODE_HARDWARE:
    default:                           return "hardware";
    }
}

const char *frico_gfx_path_class_name(FricoPathClass cls) {
    switch (cls) {
    case FRICO_PATH_HARDWARE_TURNIP_A650: return "hardware_turnip_a650";
    case FRICO_PATH_TURNIP_NON_A650:      return "turnip_non_a650";
    case FRICO_PATH_SOFTWARE_LAVAPIPE:    return "software_lavapipe";
    case FRICO_PATH_SOFTWARE_OTHER:       return "software_other";
    case FRICO_PATH_INCOMPATIBLE_GPU:     return "incompatible_gpu";
    case FRICO_PATH_NONE:
    default:                              return "none";
    }
}

const char *frico_gfx_verdict_name(FricoVerdict v) {
    switch (v) {
    case FRICO_VERDICT_HARDWARE_READY:                       return "hardware_ready";
    case FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY:             return "gpu_offscreen_ready_only";
    case FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED: return "gpu_offscreen_ready_display_unverified";
    case FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY:               return "software_lavapipe_only";
    case FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED:           return "fallback_software_rejected";
    case FRICO_VERDICT_TURNIP_NON_A650_REJECTED:             return "turnip_non_a650_rejected";
    case FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED:            return "incompatible_gpu_rejected";
    case FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT:         return "lavapipe_required_but_absent";
    case FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY:             return "direct_display_not_ready";
    case FRICO_VERDICT_DISPLAY_MODE_NOT_READY:               return "display_mode_not_ready";
    case FRICO_VERDICT_RENDER_FAILED:                        return "render_failed";
    case FRICO_VERDICT_VULKAN_INIT_FAILED:                   return "vulkan_init_failed";
    case FRICO_VERDICT_ICD_LOADED_NO_GPU:                    return "icd_loaded_no_gpu";
    case FRICO_VERDICT_DISPLAY_FIXTURE_OK:                   return "display_fixture_ok";
    case FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY:    return "live_display_mode_advertised_only";
    default:                                                 return "unknown";
    }
}

const char *frico_gfx_device_type_name(uint32_t device_type) {
    switch (device_type) {
    case FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU: return "integrated_gpu";
    case FRICO_VK_DEVICE_TYPE_DISCRETE_GPU:   return "discrete_gpu";
    case FRICO_VK_DEVICE_TYPE_VIRTUAL_GPU:    return "virtual_gpu";
    case FRICO_VK_DEVICE_TYPE_CPU:            return "cpu";
    case FRICO_VK_DEVICE_TYPE_OTHER:
    default:                                  return "other";
    }
}

const char *frico_gfx_driver_id_name(uint32_t driver_id) {
    switch (driver_id) {
    case FRICO_VK_DRIVER_ID_AMD_PROPRIETARY:      return "amd_proprietary";
    case FRICO_VK_DRIVER_ID_AMD_OPEN_SOURCE:      return "amd_open_source";
    case FRICO_VK_DRIVER_ID_MESA_RADV:            return "mesa_radv";
    case FRICO_VK_DRIVER_ID_QUALCOMM_PROPRIETARY: return "qualcomm_proprietary";
    case FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER:   return "google_swiftshader";
    case FRICO_VK_DRIVER_ID_MESA_LLVMPIPE:        return "mesa_llvmpipe";
    case FRICO_VK_DRIVER_ID_MESA_TURNIP:          return "mesa_turnip";
    default:                                      return "other";
    }
}

const char *frico_gfx_gamescope_ext_status_name(FricoGamescopeExtStatus status) {
    switch (status) {
    case FRICO_GAMESCOPE_EXT_READY:       return "ready";
    case FRICO_GAMESCOPE_EXT_MISSING:     return "missing_required_extensions";
    case FRICO_GAMESCOPE_EXT_ENUM_FAILED: return "enumeration_failed";
    case FRICO_GAMESCOPE_EXT_UNQUERIED:
    default:                              return "unqueried";
    }
}

FricoPathClass frico_gfx_classify_device(const FricoVkDeviceInfo *dev) {
    if (!dev) {
        return FRICO_PATH_NONE;
    }

    /* Software / CPU renderers are NEVER classified as hardware paths. */
    if (dev->driver_id == FRICO_VK_DRIVER_ID_MESA_LLVMPIPE ||
        (dev->device_type == FRICO_VK_DEVICE_TYPE_CPU &&
         (str_contains_icase(dev->device_name, "llvmpipe") ||
          str_contains_icase(dev->driver_name, "llvmpipe")))) {
        return FRICO_PATH_SOFTWARE_LAVAPIPE;
    }
    if (dev->device_type == FRICO_VK_DEVICE_TYPE_CPU ||
        dev->driver_id == FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER ||
        str_contains_icase(dev->device_name, "swiftshader") ||
        str_contains_icase(dev->device_name, "softpipe") ||
        str_contains_icase(dev->driver_name, "llvmpipe")) {
        return FRICO_PATH_SOFTWARE_OTHER;
    }

    /*
     * Hardware Mesa Turnip on Qualcomm integrated GPU.
     * Upstream Mesa freedreno_dev_info.c + tu_device.cc:
     *   vendorID = 0x5143, deviceID = dev_id.chip_id,
     *   Adreno 650 matches (chip_id & 0xffffff00) == 0x06050000 (e.g. 0x06050002).
     * Reject chip_id == 0 (no string-matching fallback) and non-zero minor IDs.
     */
    if (dev->driver_id == FRICO_VK_DRIVER_ID_MESA_TURNIP &&
        dev->device_type == FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU &&
        dev->vendor_id == FRICO_QCOM_VENDOR_ID) {
        if (dev->device_id != 0u &&
            (dev->device_id & FRICO_ADRENO_650_CHIP_MASK) == FRICO_ADRENO_650_CHIP_PREFIX) {
            return FRICO_PATH_HARDWARE_TURNIP_A650;
        }
        return FRICO_PATH_TURNIP_NON_A650;
    }

    return FRICO_PATH_INCOMPATIBLE_GPU;
}

bool frico_gfx_direct_display_ext_ready(const FricoVkExtensionFlags *ext) {
    if (!ext) {
        return false;
    }
    return ext->khr_surface &&
           ext->khr_display &&
           ext->ext_acquire_drm_display &&
           ext->khr_swapchain &&
           ext->ext_display_control &&
           ext->ext_image_drm_format_modifier &&
           ext->ext_physical_device_drm &&
           ext->khr_external_semaphore_fd &&
           ext->khr_external_memory_fd;
}

void frico_gfx_evaluate_gamescope_extensions(const FricoVkExtensionFlags *ext,
                                             int32_t device_index,
                                             FricoGamescopeExtReport *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->device_index = device_index;
    out->status = FRICO_GAMESCOPE_EXT_UNQUERIED;

    if (!ext) {
        snprintf(out->reason, sizeof(out->reason), "device_extensions_unqueried");
        return;
    }

    out->enum_result = ext->device_extensions_enum_result;
    if (!ext->device_extensions_queried) {
        if (ext->device_extensions_attempted || ext->device_extensions_enum_result != 0) {
            out->status = FRICO_GAMESCOPE_EXT_ENUM_FAILED;
            snprintf(out->reason, sizeof(out->reason), "device_extension_enumeration_failed");
        } else {
            out->status = FRICO_GAMESCOPE_EXT_UNQUERIED;
            snprintf(out->reason, sizeof(out->reason), "device_extensions_unqueried");
        }
        return;
    }

    out->queried = true;
    out->device_extension_count = ext->device_extension_count;
    out->khr_external_memory_fd = ext->khr_external_memory_fd;
    out->ext_external_memory_dma_buf = ext->ext_external_memory_dma_buf;
    out->khr_external_semaphore_fd = ext->khr_external_semaphore_fd;
    out->ext_robustness2 = ext->ext_robustness2;

    if (!out->khr_external_memory_fd) {
        out->missing_names[out->missing_count++] = "VK_KHR_external_memory_fd";
    }
    if (!out->ext_external_memory_dma_buf) {
        out->missing_names[out->missing_count++] = "VK_EXT_external_memory_dma_buf";
    }
    if (!out->khr_external_semaphore_fd) {
        out->missing_names[out->missing_count++] = "VK_KHR_external_semaphore_fd";
    }
    if (!out->ext_robustness2) {
        out->missing_names[out->missing_count++] = "VK_EXT_robustness2";
    }

    if (out->missing_count == 0u) {
        out->all_required_present = true;
        out->status = FRICO_GAMESCOPE_EXT_READY;
        snprintf(out->reason, sizeof(out->reason), "device_extensions_enumerated");
    } else {
        out->all_required_present = false;
        out->status = FRICO_GAMESCOPE_EXT_MISSING;
        snprintf(out->reason, sizeof(out->reason), "device_extensions_enumerated");
    }
}

uint32_t frico_gfx_compute_refresh_mhz(uint32_t clock_khz, uint32_t htotal, uint32_t vtotal) {
    if (clock_khz == 0u || htotal == 0u || vtotal == 0u) {
        return 0u;
    }
    uint64_t denom = (uint64_t)htotal * (uint64_t)vtotal;
    uint64_t num = (uint64_t)clock_khz * UINT64_C(1000000);
    return (uint32_t)((num + (denom / 2u)) / denom);
}

static bool refresh_within_tolerance(uint32_t actual_mhz, uint32_t expected_mhz) {
    if (actual_mhz == 0u || expected_mhz == 0u) {
        return false;
    }
    uint64_t diff = (actual_mhz >= expected_mhz)
                        ? (uint64_t)(actual_mhz - expected_mhz)
                        : (uint64_t)(expected_mhz - actual_mhz);
    /* Tolerance: +/- 1% (10,000 ppm), matching overpressure validate_valve_session. */
    return diff * UINT64_C(1000000) <= (uint64_t)expected_mhz * (uint64_t)FRICO_PICO4_REFRESH_TOL_PPM;
}

bool frico_gfx_mode_matches_pico4_timing(const FricoDisplayMode *m, uint32_t target_hz, bool *exact_timing_out) {
    if (exact_timing_out) {
        *exact_timing_out = false;
    }
    if (!m || m->hdisplay != FRICO_PICO4_SURFACE_WIDTH || m->vdisplay != FRICO_PICO4_SURFACE_HEIGHT) {
        return false;
    }
    if (target_hz != 90u && target_hz != 72u) {
        return false;
    }

    uint32_t exp_mhz = (target_hz == 90u) ? FRICO_PICO4_REFRESH_90_MHZ : FRICO_PICO4_REFRESH_72_MHZ;
    uint32_t eff_mhz = m->refresh_mhz;
    if (eff_mhz == 0u && m->has_full_timings) {
        eff_mhz = frico_gfx_compute_refresh_mhz(m->clock_khz, m->htotal, m->vtotal);
    }

    if (m->has_full_timings) {
        uint32_t exp_vstart = (target_hz == 90u) ? FRICO_PICO4_VSYNC_START_90 : FRICO_PICO4_VSYNC_START_72;
        uint32_t exp_vend = (target_hz == 90u) ? FRICO_PICO4_VSYNC_END_90 : FRICO_PICO4_VSYNC_END_72;
        uint32_t exp_vtotal = (target_hz == 90u) ? FRICO_PICO4_VTOTAL_90 : FRICO_PICO4_VTOTAL_72;
        bool exact =
            (m->clock_khz == FRICO_PICO4_CLOCK_KHZ) &&
            (m->hsync_start == FRICO_PICO4_HSYNC_START) &&
            (m->hsync_end == FRICO_PICO4_HSYNC_END) &&
            (m->htotal == FRICO_PICO4_HTOTAL) &&
            (m->vsync_start == exp_vstart) &&
            (m->vsync_end == exp_vend) &&
            (m->vtotal == exp_vtotal);
        if (exact_timing_out) {
            *exact_timing_out = exact;
        }
        return refresh_within_tolerance(eff_mhz, exp_mhz);
    }

    if (eff_mhz > 0u) {
        return refresh_within_tolerance(eff_mhz, exp_mhz);
    }

    /* Resolution-only mode entry (e.g. kernel sysfs modes listing "4320x2160"): does not prove Hz. */
    return false;
}

static bool display_source_is_live(const char *source) {
    if (!source) {
        return false;
    }
    return (strcmp(source, "drm_uapi_readonly") == 0) ||
           (strcmp(source, "vk_khr_display") == 0);
}

void frico_gfx_select_display_mode(const FricoDisplayModeList *list, uint32_t target_hz, FricoDisplaySelection *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->target_hz = (target_hz == 72u) ? 72u : 90u;
    out->selected_index = -1;

    if (!list || !list->populated) {
        snprintf(out->diagnostic, sizeof(out->diagnostic), "no_display_input_provided");
        return;
    }
    out->evaluated = true;
    out->is_live_source = display_source_is_live(list->source);

    bool is_vk_source = (strcmp(list->source, "vk_khr_display") == 0);
    out->driver_is_msm = (strcmp(list->driver_name, "msm") == 0);
    out->connector_is_dsi = (list->connector_type == FRICO_DRM_CONNECTOR_TYPE_DSI) ||
                            str_contains_icase(list->connector_name, "DSI");
    out->connector_connected = (strcmp(list->connection_status, "connected") == 0);
    out->physical_size_matches =
        (list->mm_width == FRICO_PICO4_BONDED_WIDTH_MM &&
         list->mm_height == FRICO_PICO4_BONDED_HEIGHT_MM);

    bool saw_1024x768 = false;
    bool saw_4320x2160_res_only = false;
    int32_t res_only_idx = -1;
    int32_t idx_90 = -1;
    int32_t idx_72 = -1;
    bool exact_90 = false;
    bool exact_72 = false;

    for (uint32_t i = 0; i < list->mode_count && i < FRICO_MAX_DISPLAY_MODES; ++i) {
        const FricoDisplayMode *m = &list->modes[i];
        if (m->hdisplay == 1024u && m->vdisplay == 768u) {
            saw_1024x768 = true;
        }
        bool exact = false;
        if (frico_gfx_mode_matches_pico4_timing(m, 90u, &exact)) {
            out->has_mode_90hz = true;
            if (idx_90 < 0 || exact || (m->preferred && !exact_90)) {
                idx_90 = (int32_t)i;
                exact_90 = exact;
            }
        }
        exact = false;
        if (frico_gfx_mode_matches_pico4_timing(m, 72u, &exact)) {
            out->has_mode_72hz = true;
            if (idx_72 < 0 || exact) {
                idx_72 = (int32_t)i;
                exact_72 = exact;
            }
        }
        if (m->hdisplay == FRICO_PICO4_SURFACE_WIDTH &&
            m->vdisplay == FRICO_PICO4_SURFACE_HEIGHT &&
            m->refresh_mhz == 0u && !m->has_full_timings) {
            saw_4320x2160_res_only = true;
            if (res_only_idx < 0) {
                res_only_idx = (int32_t)i;
            }
        }
    }

    if ((strcmp(list->connection_status, "unknown") == 0) ||
        (saw_1024x768 && !out->has_mode_90hz && !out->has_mode_72hz && !saw_4320x2160_res_only)) {
        out->unprobed_1024x768_hazard = true;
    }

    /* Validate DRM driver and connector identity when reading DRM sysfs/UAPI/files. */
    if (!is_vk_source && list->driver_name[0] != '\0' && !out->driver_is_msm) {
        snprintf(out->diagnostic, sizeof(out->diagnostic),
                 "incompatible_drm_driver:%s (expected msm)", list->driver_name);
        return;
    }
    if (!is_vk_source && !out->connector_is_dsi) {
        snprintf(out->diagnostic, sizeof(out->diagnostic),
                 "missing_dsi_connector:%s", list->connector_name[0] ? list->connector_name : "none");
        return;
    }
    if (out->unprobed_1024x768_hazard) {
        snprintf(out->diagnostic, sizeof(out->diagnostic),
                 "unprobed_dsi_connector_1024x768_fallback (run pico4-panel-probe / echo detect > status)");
        return;
    }
    if (!is_vk_source && !out->connector_connected) {
        snprintf(out->diagnostic, sizeof(out->diagnostic),
                 "dsi_connector_not_connected:%s",
                 list->connection_status[0] ? list->connection_status : "empty");
        return;
    }

    int32_t chosen = (out->target_hz == 72u) ? idx_72 : idx_90;
    bool chosen_exact = (out->target_hz == 72u) ? exact_72 : exact_90;

    if (chosen >= 0) {
        out->selected_index = chosen;
        out->selected_mode = list->modes[chosen];
        if (out->selected_mode.refresh_mhz == 0u && out->selected_mode.has_full_timings) {
            out->selected_mode.refresh_mhz = frico_gfx_compute_refresh_mhz(
                out->selected_mode.clock_khz,
                out->selected_mode.htotal,
                out->selected_mode.vtotal);
        }
        out->timing_exact_match = chosen_exact;
        out->refresh_verified = true;
        out->ready = true;
        out->mode_advertised = out->is_live_source;
        if (!out->has_mode_72hz) {
            snprintf(out->diagnostic, sizeof(out->diagnostic),
                     "selected_pico4_%uhz_mode_ok (advisory: 72Hz SteamVR default per-app mode absent)",
                     out->target_hz);
        } else if (!out->has_mode_90hz) {
            snprintf(out->diagnostic, sizeof(out->diagnostic),
                     "selected_pico4_%uhz_mode_ok (advisory: 90Hz preferred mode absent)",
                     out->target_hz);
        } else {
            snprintf(out->diagnostic, sizeof(out->diagnostic),
                     "selected_pico4_%uhz_mode_ok (both 90Hz and 72Hz bonded 4320x2160 modes present)",
                     out->target_hz);
        }
        return;
    }

    if (saw_4320x2160_res_only && res_only_idx >= 0) {
        /*
         * Sysfs `modes` only reports WxH without Hz: useful for offline/sysfs checks,
         * but refresh_verified=false and mode_advertised=false so it never implies hardware_ready.
         */
        out->selected_index = res_only_idx;
        out->selected_mode = list->modes[res_only_idx];
        out->refresh_verified = false;
        out->mode_advertised = false;
        out->ready = true;
        snprintf(out->diagnostic, sizeof(out->diagnostic),
                 "bonded_4320x2160_present_sysfs_resolution_only (requested %uHz unverified; use --drm-card or --probe-vk-display)",
                 out->target_hz);
        return;
    }

    snprintf(out->diagnostic, sizeof(out->diagnostic),
             "missing_pico4_bonded_4320x2160_%uhz_mode", out->target_hz);
}

void frico_gfx_evaluate_report(const FricoGfxConfig *cfg, FricoGfxReport *report) {
    if (!cfg || !report) {
        return;
    }
    report->mode = cfg->mode;
    report->gpu_offscreen_ready = false;
    report->live_display_mode_advertised = false;
    report->hardware_ready = false;
    report->scanout_verified = false; /* Actual panel scanout/presentation is never verified here. */
    report->software_test_passed = false;

    /*
     * Evaluate Gamescope mandatory Vulkan device extensions per enumerated device
     * and populate the report-level summary strictly independently of offscreen
     * stereo rendering, direct-display gates, and hardware_ready verdicts.
     */
    for (uint32_t i = 0u; i < report->enumerated_device_count && i < FRICO_MAX_DEVICES; ++i) {
        frico_gfx_evaluate_gamescope_extensions(&report->devices[i].ext,
                                                (int32_t)report->devices[i].device_index,
                                                &report->devices[i].gamescope_ext);
    }
    memset(&report->gamescope_ext, 0, sizeof(report->gamescope_ext));
    report->gamescope_ext.status = FRICO_GAMESCOPE_EXT_UNQUERIED;
    report->gamescope_ext.device_index = -1;
    if (cfg->skip_render) {
        snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "render_skipped");
    } else if (!report->vulkan_loaded) {
        snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "vulkan_init_failed");
    } else if (report->enumerated_device_count == 0u) {
        snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "no_physical_devices");
    } else if (report->selected_device_index < 0 ||
               (uint32_t)report->selected_device_index >= report->enumerated_device_count ||
               (uint32_t)report->selected_device_index >= FRICO_MAX_DEVICES) {
        snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "no_selected_device_for_mode");
    } else {
        const FricoVkDeviceInfo *sel = &report->devices[report->selected_device_index];
        bool mode_matches_sel =
            (cfg->mode == FRICO_RUN_MODE_LAVAPIPE_TEST)
                ? (sel->path_class == FRICO_PATH_SOFTWARE_LAVAPIPE)
                : (sel->path_class == FRICO_PATH_HARDWARE_TURNIP_A650);
        if (!mode_matches_sel) {
            snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "no_selected_device_for_mode");
        } else {
            report->gamescope_ext = sel->gamescope_ext;
            report->gamescope_ext.device_index = report->selected_device_index;
            if (sel->gamescope_ext.status == FRICO_GAMESCOPE_EXT_READY ||
                sel->gamescope_ext.status == FRICO_GAMESCOPE_EXT_MISSING) {
                snprintf(report->gamescope_ext.reason, sizeof(report->gamescope_ext.reason), "selected_device");
            }
        }
    }

    if (report->display_input.populated && !report->display.evaluated) {
        frico_gfx_select_display_mode(&report->display_input, cfg->target_hz, &report->display);
    }

    report->live_display_mode_advertised =
        report->display.evaluated &&
        report->display.ready &&
        report->display.is_live_source &&
        report->display.refresh_verified &&
        report->display.mode_advertised;

    /* Display-only path (--skip-render): supports offline fixture validation or live mode inquiry. */
    if (cfg->skip_render) {
        if (!report->display.evaluated) {
            report->verdict = FRICO_VERDICT_DISPLAY_MODE_NOT_READY;
            snprintf(report->summary, sizeof(report->summary),
                     "Render skipped and no display input provided; hardware_ready=false.");
            return;
        }
        if (!report->display.ready) {
            report->verdict = FRICO_VERDICT_DISPLAY_MODE_NOT_READY;
            snprintf(report->summary, sizeof(report->summary),
                     "Display mode check failed: %.200s", report->display.diagnostic);
            return;
        }
        if (report->live_display_mode_advertised) {
            report->verdict = FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY;
            snprintf(report->summary, sizeof(report->summary),
                     "Live %uHz 4320x2160 mode advertised (%.180s); GPU render skipped and scanout_verified=false, so hardware_ready=false.",
                     cfg->target_hz, report->display.diagnostic);
        } else {
            report->verdict = FRICO_VERDICT_DISPLAY_FIXTURE_OK;
            snprintf(report->summary, sizeof(report->summary),
                     "Offline/sysfs display check passed (%.180s); not a live refresh-verified probe and render skipped, so hardware_ready=false.",
                     report->display.diagnostic);
        }
        return;
    }

    if (!report->vulkan_loaded) {
        report->verdict = FRICO_VERDICT_VULKAN_INIT_FAILED;
        snprintf(report->summary, sizeof(report->summary),
                 "Vulkan loader/instance initialization failed: %.200s",
                 report->error[0] ? report->error : "unavailable");
        return;
    }

    if (cfg->mode == FRICO_RUN_MODE_LAVAPIPE_TEST) {
        if (report->selected_device_index < 0 ||
            (uint32_t)report->selected_device_index >= report->enumerated_device_count) {
            report->verdict = FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT;
            snprintf(report->summary, sizeof(report->summary),
                     "lavapipe-test mode requires Mesa lavapipe (VK_DRIVER_ID_MESA_LLVMPIPE + CPU); refused non-lavapipe devices.");
            return;
        }
        const FricoVkDeviceInfo *dev = &report->devices[report->selected_device_index];
        if (dev->path_class != FRICO_PATH_SOFTWARE_LAVAPIPE) {
            report->verdict = FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT;
            snprintf(report->summary, sizeof(report->summary),
                     "Selected device is %s, not Mesa lavapipe.",
                     frico_gfx_path_class_name(dev->path_class));
            return;
        }
        if (!report->render.attempted || !report->render.passed) {
            report->verdict = FRICO_VERDICT_RENDER_FAILED;
            snprintf(report->summary, sizeof(report->summary),
                     "Software lavapipe offscreen stereo render failed (bad_pixels=%llu).",
                     (unsigned long long)report->render.bad_pixels);
            return;
        }
        if (report->display.evaluated && !report->display.ready) {
            report->verdict = FRICO_VERDICT_DISPLAY_MODE_NOT_READY;
            snprintf(report->summary, sizeof(report->summary),
                     "Lavapipe render passed but offline display validation failed: %.200s",
                     report->display.diagnostic);
            return;
        }
        report->software_test_passed = true;
        report->hardware_ready = false;
        report->verdict = FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY;
        snprintf(report->summary, sizeof(report->summary),
                 "Software-only Mesa lavapipe stereo render verified %llu/%llu pixels (%ux%u); hardware_ready=false (not Turnip/Adreno 650 or scanout).",
                 (unsigned long long)report->render.verified_pixels,
                 (unsigned long long)report->render.total_pixels,
                 report->render.width, report->render.height);
        return;
    }

    /* Hardware Turnip Adreno 650 gate (both --mode hardware and --mode gpu-only). */
    if (report->enumerated_device_count == 0u) {
        if (report->icd_probe.attempted && (!report->icd_probe.dlopen_ok || !report->icd_probe.negotiate_ok)) {
            report->verdict = FRICO_VERDICT_VULKAN_INIT_FAILED;
            snprintf(report->summary, sizeof(report->summary),
                     "Explicit ICD probe failed despite VkInstance creation: %.200s",
                     report->icd_probe.error[0] ? report->icd_probe.error : "ICD negotiation failed");
            return;
        }
        report->verdict = FRICO_VERDICT_ICD_LOADED_NO_GPU;
        if (report->icd_probe.attempted && report->icd_probe.negotiate_ok) {
            snprintf(report->summary, sizeof(report->summary),
                     "Khronos Vulkan loader created instance and ICD '%s' negotiated (v%u), but 0 physical GPUs enumerated (no GPU hardware present); hardware_ready=false.",
                     report->icd_probe.library_path[0] ? report->icd_probe.library_path : "unknown",
                     report->icd_probe.negotiated_version);
        } else {
            snprintf(report->summary, sizeof(report->summary),
                     "Khronos Vulkan loader created instance cleanly, but 0 physical GPUs were enumerated; hardware_ready=false.");
        }
        return;
    }

    if (report->selected_device_index < 0 ||
        (uint32_t)report->selected_device_index >= report->enumerated_device_count) {
        bool saw_software = false;
        bool saw_other_turnip = false;
        for (uint32_t i = 0; i < report->enumerated_device_count && i < FRICO_MAX_DEVICES; ++i) {
            FricoPathClass cls = report->devices[i].path_class;
            if (cls == FRICO_PATH_SOFTWARE_LAVAPIPE || cls == FRICO_PATH_SOFTWARE_OTHER) {
                saw_software = true;
            } else if (cls == FRICO_PATH_TURNIP_NON_A650) {
                saw_other_turnip = true;
            }
        }
        if (saw_other_turnip) {
            report->verdict = FRICO_VERDICT_TURNIP_NON_A650_REJECTED;
            snprintf(report->summary, sizeof(report->summary),
                     "Rejected Mesa Turnip on non-Adreno-650 GPU; PICO 4 hardware gate requires Adreno 650 (0x060500xx).");
        } else if (saw_software) {
            report->verdict = FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED;
            snprintf(report->summary, sizeof(report->summary),
                     "Rejected software/fallback Vulkan renderer; hardware gate requires Mesa Turnip on Adreno 650.");
        } else {
            report->verdict = FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED;
            snprintf(report->summary, sizeof(report->summary),
                     "No compatible Mesa Turnip Adreno 650 GPU found among %u Vulkan device(s).",
                     report->enumerated_device_count);
        }
        return;
    }

    const FricoVkDeviceInfo *dev = &report->devices[report->selected_device_index];
    if (dev->path_class != FRICO_PATH_HARDWARE_TURNIP_A650) {
        report->verdict = (dev->path_class == FRICO_PATH_SOFTWARE_LAVAPIPE ||
                           dev->path_class == FRICO_PATH_SOFTWARE_OTHER)
                              ? FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED
                              : FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED;
        snprintf(report->summary, sizeof(report->summary),
                 "Rejected incompatible path '%s' in %s mode.",
                 frico_gfx_path_class_name(dev->path_class),
                 frico_gfx_mode_name(cfg->mode));
        return;
    }

    if (!dev->direct_display_extensions_ready) {
        report->verdict = FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY;
        snprintf(report->summary, sizeof(report->summary),
                 "Turnip Adreno 650 present, but required direct-display Vulkan extensions are incomplete.");
        return;
    }

    if (cfg->inject_fault != FRICO_FAULT_NONE || !report->render.attempted || !report->render.passed ||
        !report->render.native_pico4_geometry) {
        report->verdict = FRICO_VERDICT_RENDER_FAILED;
        snprintf(report->summary, sizeof(report->summary),
                 "Turnip Adreno 650 offscreen stereo render failed or used non-native geometry (%ux%u, bad=%llu).",
                 report->render.width, report->render.height,
                 (unsigned long long)report->render.bad_pixels);
        return;
    }

    /* Offscreen Turnip Adreno 650 GPU readiness is now established, separate from live display mode. */
    report->gpu_offscreen_ready = true;

    if (cfg->mode == FRICO_RUN_MODE_GPU_ONLY) {
        if (report->display.evaluated && !report->display.ready) {
            report->verdict = FRICO_VERDICT_DISPLAY_MODE_NOT_READY;
            snprintf(report->summary, sizeof(report->summary),
                     "Turnip Adreno 650 offscreen GPU ready, but supplied display check failed: %.200s",
                     report->display.diagnostic);
            return;
        }
        report->verdict = FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY;
        snprintf(report->summary, sizeof(report->summary),
                 "Mesa Turnip Adreno 650 offscreen 4320x2160 stereo GPU check passed; gpu-only mode leaves hardware_ready=false and scanout_verified=false.");
        return;
    }

    /*
     * Strict --mode hardware requires BOTH gpu_offscreen_ready AND a live
     * (drm_uapi_readonly or vk_khr_display) refresh-verified native 4320x2160 mode.
     * Mode files, offline/resolution-only sysfs, or absent/failed live inquiries
     * MUST NOT set hardware_ready=true.
     */
    if (report->display.evaluated && !report->display.ready) {
        report->verdict = FRICO_VERDICT_DISPLAY_MODE_NOT_READY;
        snprintf(report->summary, sizeof(report->summary),
                 "Turnip Adreno 650 offscreen GPU passed, but display check failed: %.200s",
                 report->display.diagnostic);
        return;
    }
    if (!report->live_display_mode_advertised) {
        report->verdict = FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED;
        snprintf(report->summary, sizeof(report->summary),
                 "Turnip Adreno 650 offscreen GPU ready, but live %uHz 4320x2160 mode was not verified (pass --drm-card or --probe-vk-display; offline fixtures/sysfs cannot satisfy hardware_ready).",
                 cfg->target_hz);
        return;
    }

    report->hardware_ready = true;
    report->verdict = FRICO_VERDICT_HARDWARE_READY;
    snprintf(report->summary, sizeof(report->summary),
             "Mesa Turnip Adreno 650 offscreen 4320x2160 stereo render passed and live %uHz bonded mode advertised (scanout_verified=false; panel scanout/presentation not tested).",
             cfg->target_hz);
}
