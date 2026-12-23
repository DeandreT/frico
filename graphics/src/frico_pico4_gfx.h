/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Public PICO 4 (A8110 / phoenix, SM8250 Adreno 650 + bonded dual Sharp
 * LS026B3SA MIPI-DSI panels) Linux graphics & direct-display readiness
 * contract.
 *
 * Hardware parameters are pinned to public FOSS upstream sources:
 *   - overpressure/linux phoenix/7.2 commit dc26a086d9744a3fbc6f0adedd0927ea4422a67f
 *     (drivers/gpu/drm/panel/panel-pico4-ls026b3sa.c)
 *   - overpressure/packages commit a78867170d00cbc4cfc6854eb6968813da10eaf3
 *     (phoenix/pico4-graphics-tests, pico4-swapchain-usage, pico4-session, pico4-base)
 *   - Mesa upstream src/freedreno/common/{freedreno_devices.py,freedreno_dev_info.c},
 *     src/freedreno/vulkan/{tu_device.cc,tu_knl_drm_msm.cc}, and Linux a6xx_catalog.c
 *   - https://docs.overpressure.org/phoenix/docs/internals/{graphics,kernel,session,userspace}/
 *   - Khronos Vulkan 1.2+ specification & Linux DRM UAPI
 */

#ifndef FRICO_PICO4_GFX_H
#define FRICO_PICO4_GFX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FRICO_GFX_SCHEMA_VERSION 2u

/* Documented PICO 4 bonded dual-panel geometry (two 2160x2160 Sharp LS026B3SA panels). */
#define FRICO_PICO4_EYE_WIDTH        2160u
#define FRICO_PICO4_EYE_HEIGHT       2160u
#define FRICO_PICO4_SURFACE_WIDTH    4320u
#define FRICO_PICO4_SURFACE_HEIGHT   2160u
#define FRICO_PICO4_EYE_WIDTH_MM     46u
#define FRICO_PICO4_EYE_HEIGHT_MM    46u
#define FRICO_PICO4_BONDED_WIDTH_MM  92u
#define FRICO_PICO4_BONDED_HEIGHT_MM 46u

/* Documented bonded dual-DSI mode timings from panel-pico4-ls026b3sa.c. */
#define FRICO_PICO4_CLOCK_KHZ       907932u /* 2 * ((2160+54+20+33)*(2160+57+4+4)*90/1000) */
#define FRICO_PICO4_HSYNC_START     4428u   /* 2 * (2160 + 54) */
#define FRICO_PICO4_HSYNC_END       4468u   /* 2 * (2160 + 54 + 20) */
#define FRICO_PICO4_HTOTAL          4534u   /* 2 * (2160 + 54 + 20 + 33) */
#define FRICO_PICO4_VSYNC_START_90  2217u   /* 2160 + 57 */
#define FRICO_PICO4_VSYNC_END_90    2221u   /* 2160 + 57 + 4 */
#define FRICO_PICO4_VTOTAL_90       2225u   /* 2160 + 57 + 4 + 4 */
#define FRICO_PICO4_REFRESH_90_MHZ  90000u  /* 89.99985 Hz */

#define FRICO_PICO4_VSYNC_START_72  2773u   /* 2217 + (2781 - 2225) */
#define FRICO_PICO4_VSYNC_END_72    2777u   /* 2221 + (2781 - 2225) */
#define FRICO_PICO4_VTOTAL_72       2781u   /* ((2225 * 90 + 36) / 72) */
#define FRICO_PICO4_REFRESH_72_MHZ  72006u  /* 72.00635 Hz */

/* Refresh tolerance matching overpressure validate_valve_session (+/-1%). */
#define FRICO_PICO4_REFRESH_TOL_PPM 10000u

/*
 * Upstream Mesa Turnip / Freedreno Adreno 650 identifiers:
 *   - tu_device.cc: vendorID = 0x5143, deviceID = dev_id.chip_id
 *   - freedreno_devices.py + freedreno_dev_info.c: GPUId(650) encodes
 *     chip_id = (core=6<<24)|(major=5<<16)|(minor=0<<8)|0xff with mask 0xffffff00
 *     so patch revisions (e.g. Linux a6xx_catalog.c 0x06050002 on SM8250) match
 *     while sibling minor-ID GPUs (minor != 0) are excluded.
 */
#define FRICO_QCOM_VENDOR_ID                0x5143u
#define FRICO_ADRENO_650_CHIP_MASK          0xFFFFFF00u
#define FRICO_ADRENO_650_CHIP_PREFIX        0x06050000u
#define FRICO_ADRENO_650_SM8250_REV2        0x06050002u

#define FRICO_VK_DRIVER_ID_AMD_PROPRIETARY      1u
#define FRICO_VK_DRIVER_ID_AMD_OPEN_SOURCE      2u
#define FRICO_VK_DRIVER_ID_MESA_RADV            3u
#define FRICO_VK_DRIVER_ID_QUALCOMM_PROPRIETARY 8u
#define FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER   10u
#define FRICO_VK_DRIVER_ID_MESA_LLVMPIPE        13u
#define FRICO_VK_DRIVER_ID_MESA_TURNIP          18u

#define FRICO_VK_DEVICE_TYPE_OTHER          0u
#define FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU 1u
#define FRICO_VK_DEVICE_TYPE_DISCRETE_GPU   2u
#define FRICO_VK_DEVICE_TYPE_VIRTUAL_GPU    3u
#define FRICO_VK_DEVICE_TYPE_CPU            4u

/* DRM_FORMAT_MOD_QCOM_COMPRESSED = fourcc_mod_code(QCOM=0x05, 1). */
#define FRICO_DRM_FORMAT_MOD_QCOM_COMPRESSED UINT64_C(0x0500000000000001)
#define FRICO_DRM_CONNECTOR_TYPE_DSI         16u

#define FRICO_MAX_DISPLAY_MODES 64u
#define FRICO_MAX_DEVICES       16u

typedef enum FricoRunMode {
    FRICO_RUN_MODE_HARDWARE = 0,      /* Requires Turnip A650 offscreen GPU + live advertised mode/Hz */
    FRICO_RUN_MODE_GPU_ONLY = 1,      /* Requires Turnip A650 offscreen GPU + direct-display exts only */
    FRICO_RUN_MODE_LAVAPIPE_TEST = 2  /* Requires Mesa lavapipe CPU software renderer; hardware_ready=false */
} FricoRunMode;

typedef enum FricoFaultInject {
    FRICO_FAULT_NONE = 0,
    FRICO_FAULT_SWAP_EYES = 1,
    FRICO_FAULT_BLEED_SEAM = 2,
    FRICO_FAULT_ZERO_RIGHT = 3
} FricoFaultInject;

typedef enum FricoPathClass {
    FRICO_PATH_NONE = 0,
    FRICO_PATH_HARDWARE_TURNIP_A650 = 1,
    FRICO_PATH_TURNIP_NON_A650 = 2,
    FRICO_PATH_SOFTWARE_LAVAPIPE = 3,
    FRICO_PATH_SOFTWARE_OTHER = 4,
    FRICO_PATH_INCOMPATIBLE_GPU = 5
} FricoPathClass;

typedef enum FricoVerdict {
    FRICO_VERDICT_HARDWARE_READY = 0,
    FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY = 1,
    FRICO_VERDICT_GPU_OFFSCREEN_READY_DISPLAY_UNVERIFIED = 2,
    FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY = 3,
    FRICO_VERDICT_FALLBACK_SOFTWARE_REJECTED = 4,
    FRICO_VERDICT_TURNIP_NON_A650_REJECTED = 5,
    FRICO_VERDICT_INCOMPATIBLE_GPU_REJECTED = 6,
    FRICO_VERDICT_LAVAPIPE_REQUIRED_BUT_ABSENT = 7,
    FRICO_VERDICT_DIRECT_DISPLAY_NOT_READY = 8,
    FRICO_VERDICT_DISPLAY_MODE_NOT_READY = 9,
    FRICO_VERDICT_RENDER_FAILED = 10,
    FRICO_VERDICT_VULKAN_INIT_FAILED = 11,
    FRICO_VERDICT_ICD_LOADED_NO_GPU = 12,
    FRICO_VERDICT_DISPLAY_FIXTURE_OK = 13,
    FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY = 14
} FricoVerdict;

typedef struct FricoEyeRect {
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
} FricoEyeRect;

typedef struct FricoStereoLayout {
    uint32_t surface_width;
    uint32_t surface_height;
    FricoEyeRect left;
    FricoEyeRect right;
    bool native_pico4_geometry;
} FricoStereoLayout;

typedef struct FricoVkExtensionFlags {
    /* Instance extensions relevant to SteamVR/Monado direct mode on msm. */
    bool khr_surface;
    bool khr_display;
    bool ext_direct_mode_display;
    bool ext_acquire_drm_display;
    /* Device extension enumeration state (distinguishes confirmed absent vs unqueried/failed). */
    bool device_extensions_attempted;
    bool device_extensions_queried;
    int32_t device_extensions_enum_result;
    uint32_t device_extension_count;
    /* Device extensions relevant to SteamVR/Turnip compressed direct scanout and Gamescope. */
    bool khr_swapchain;
    bool ext_display_control;
    bool ext_image_drm_format_modifier;
    bool ext_physical_device_drm;
    bool khr_external_semaphore_fd;
    bool khr_external_memory_fd;
    bool ext_external_memory_dma_buf;
    bool ext_robustness2;
    bool khr_present_wait;
} FricoVkExtensionFlags;

/*
 * Mandatory Vulkan device extensions required unconditionally by Gamescope
 * (ValveSoftware/gamescope commit ea3579ed612151eaa005d526a2533e8932854f58,
 * src/rendervulkan.cpp lines 575-607). Reports extension presence only; never
 * implies physical GPU support, scanout, or compositor readiness.
 */
#define FRICO_GAMESCOPE_REQUIRED_EXT_COUNT 4u

typedef enum FricoGamescopeExtStatus {
    FRICO_GAMESCOPE_EXT_UNQUERIED = 0,
    FRICO_GAMESCOPE_EXT_ENUM_FAILED = 1,
    FRICO_GAMESCOPE_EXT_MISSING = 2,
    FRICO_GAMESCOPE_EXT_READY = 3
} FricoGamescopeExtStatus;

typedef struct FricoGamescopeExtReport {
    FricoGamescopeExtStatus status;
    bool queried;
    bool all_required_present;
    int32_t device_index;
    int32_t enum_result;
    uint32_t device_extension_count;
    bool khr_external_memory_fd;
    bool ext_external_memory_dma_buf;
    bool khr_external_semaphore_fd;
    bool ext_robustness2;
    uint32_t missing_count;
    const char *missing_names[FRICO_GAMESCOPE_REQUIRED_EXT_COUNT];
    char reason[64];
} FricoGamescopeExtReport;

typedef struct FricoUbwcProbe {
    bool queried;
    bool qcom_compressed_present;
    bool qcom_compressed_color_attachment;
    bool qcom_compressed_storage_supported;
    uint32_t modifier_count;
} FricoUbwcProbe;

typedef struct FricoVkDeviceInfo {
    uint32_t device_index;
    uint32_t api_version;
    uint32_t driver_version;
    uint32_t vendor_id;
    uint32_t device_id;
    uint32_t device_type;
    uint32_t driver_id;
    uint32_t max_image_dimension_2d;
    uint32_t graphics_queue_family;
    uint32_t graphics_queue_count;
    bool has_graphics_queue;
    bool graphics_queue_has_compute;
    bool has_timeline_semaphore;
    bool has_storage_buffer_8bit_access;
    char device_name[256];
    char driver_name[256];
    char driver_info[256];
    FricoVkExtensionFlags ext;
    FricoGamescopeExtReport gamescope_ext;
    FricoUbwcProbe ubwc_bgra8;
    FricoPathClass path_class;
    bool direct_display_extensions_ready;
} FricoVkDeviceInfo;

typedef struct FricoSamplePixel {
    uint32_t x;
    uint32_t y;
    uint8_t rgba[4];
} FricoSamplePixel;

typedef struct FricoRenderResult {
    bool attempted;
    bool passed;
    bool native_pico4_geometry;
    uint32_t width;
    uint32_t height;
    uint32_t eye_width;
    uint32_t eye_height;
    uint64_t total_pixels;
    uint64_t verified_pixels;
    uint64_t bad_pixels;
    uint64_t left_verified;
    uint64_t left_bad;
    uint64_t right_verified;
    uint64_t right_bad;
    uint64_t seam_verified;
    uint64_t seam_bad;
    bool has_first_mismatch;
    uint32_t first_mismatch_x;
    uint32_t first_mismatch_y;
    uint8_t first_expected[4];
    uint8_t first_actual[4];
    FricoSamplePixel sample_left_outer;
    FricoSamplePixel sample_left_seam;
    FricoSamplePixel sample_right_seam;
    FricoSamplePixel sample_right_outer;
    FricoFaultInject injected_fault;
    char error[256];
} FricoRenderResult;

typedef struct FricoDisplayMode {
    char name[64];
    uint32_t hdisplay;
    uint32_t vdisplay;
    uint32_t clock_khz;     /* 0 if timing details unavailable (e.g. sysfs resolution-only) */
    uint32_t hsync_start;
    uint32_t hsync_end;
    uint32_t htotal;
    uint32_t vsync_start;
    uint32_t vsync_end;
    uint32_t vtotal;
    uint32_t refresh_mhz;   /* millihertz, e.g. 90000 or 72006; 0 if unknown */
    bool preferred;
    bool has_full_timings;
} FricoDisplayMode;

typedef struct FricoDisplayModeList {
    bool populated;
    char source[64];            /* "drm_sysfs", "drm_uapi_readonly", "vk_khr_display", "modes_file" */
    char driver_name[64];       /* expected "msm" for PICO 4 mainline */
    char connector_name[64];    /* e.g. "card0-DSI-1" or "DSI-1" */
    uint32_t connector_type;    /* FRICO_DRM_CONNECTOR_TYPE_DSI == 16 */
    char connection_status[32]; /* "connected", "unknown", "disconnected" */
    uint32_t mm_width;          /* 92 mm bonded */
    uint32_t mm_height;         /* 46 mm */
    uint32_t mode_count;
    FricoDisplayMode modes[FRICO_MAX_DISPLAY_MODES];
} FricoDisplayModeList;

typedef struct FricoDisplaySelection {
    bool evaluated;
    bool ready;                 /* Input satisfied PICO 4 mode validation (fixture, sysfs, or live) */
    bool is_live_source;        /* True ONLY for live drm_uapi_readonly or vk_khr_display */
    bool mode_advertised;       /* True ONLY when live source verified bonded 4320x2160 + requested Hz */
    bool driver_is_msm;
    bool connector_is_dsi;
    bool connector_connected;
    bool unprobed_1024x768_hazard;
    bool physical_size_matches;
    bool has_mode_90hz;
    bool has_mode_72hz;
    bool timing_exact_match;
    bool refresh_verified;
    uint32_t target_hz;
    int32_t selected_index;
    FricoDisplayMode selected_mode;
    char diagnostic[256];
} FricoDisplaySelection;

typedef struct FricoGfxConfig {
    FricoRunMode mode;
    uint32_t target_hz;
    uint32_t width;
    uint32_t height;
    bool skip_render;
    bool probe_vk_display;
    bool format_text;
    FricoFaultInject inject_fault;
    const char *drm_sysfs_dir;
    const char *drm_card_path;
    const char *modes_file;
} FricoGfxConfig;

typedef struct FricoIcdProbe {
    bool attempted;
    bool manifest_ok;
    bool dlopen_ok;
    bool negotiate_ok;
    bool has_get_instance_proc_addr;
    bool has_create_instance;
    uint32_t negotiated_version;
    char manifest_path[256];
    char library_path[256];
    char api_version[32];
    char error[256];
} FricoIcdProbe;

typedef struct FricoGfxReport {
    FricoRunMode mode;
    FricoVerdict verdict;
    bool gpu_offscreen_ready;         /* Turnip A650 + 4320x2160 offscreen render + direct-display exts */
    bool live_display_mode_advertised;/* Live DRM UAPI or VK_KHR_display verified requested Hz (not scanout) */
    bool hardware_ready;              /* True ONLY when gpu_offscreen_ready && live_display_mode_advertised */
    bool scanout_verified;            /* Always false: actual panel scanout/presentation is never verified here */
    bool software_test_passed;        /* True ONLY in lavapipe-test when isolated lavapipe render passed */
    bool vulkan_loaded;
    int32_t vk_create_instance_result;
    int32_t vk_enum_devices_result;
    uint32_t enumerated_device_count;
    int32_t selected_device_index;
    FricoIcdProbe icd_probe;
    FricoGamescopeExtReport gamescope_ext;
    FricoVkDeviceInfo devices[FRICO_MAX_DEVICES];
    FricoRenderResult render;
    FricoDisplayModeList display_input;
    FricoDisplaySelection display;
    char summary[512];
    char error[256];
} FricoGfxReport;

/* Pure geometry & pixel verification API (architecture-independent). */
bool frico_gfx_compute_stereo_layout(uint32_t width, uint32_t height, FricoStereoLayout *out);
void frico_gfx_expected_pixel(uint32_t x, uint32_t y, const FricoStereoLayout *layout, uint8_t out_rgba[4]);
bool frico_gfx_verify_stereo_rgba8(const uint8_t *rgba, const FricoStereoLayout *layout, FricoRenderResult *out);

/* Pure hardware/software classification & gate policy API. */
const char *frico_gfx_mode_name(FricoRunMode mode);
const char *frico_gfx_path_class_name(FricoPathClass cls);
const char *frico_gfx_verdict_name(FricoVerdict v);
const char *frico_gfx_device_type_name(uint32_t device_type);
const char *frico_gfx_driver_id_name(uint32_t driver_id);
const char *frico_gfx_gamescope_ext_status_name(FricoGamescopeExtStatus status);
FricoPathClass frico_gfx_classify_device(const FricoVkDeviceInfo *dev);
bool frico_gfx_direct_display_ext_ready(const FricoVkExtensionFlags *ext);
void frico_gfx_evaluate_gamescope_extensions(const FricoVkExtensionFlags *ext,
                                             int32_t device_index,
                                             FricoGamescopeExtReport *out);
void frico_gfx_evaluate_report(const FricoGfxConfig *cfg, FricoGfxReport *report);

/* Pure non-mutating display mode selection & validation API. */
uint32_t frico_gfx_compute_refresh_mhz(uint32_t clock_khz, uint32_t htotal, uint32_t vtotal);
bool frico_gfx_mode_matches_pico4_timing(const FricoDisplayMode *m, uint32_t target_hz, bool *exact_timing_out);
void frico_gfx_select_display_mode(const FricoDisplayModeList *list, uint32_t target_hz, FricoDisplaySelection *out);

/* Non-mutating display input readers (sysfs, mode descriptor file, opt-in read-only DRM UAPI). */
bool frico_gfx_read_drm_sysfs(const char *sysfs_dir, FricoDisplayModeList *out, char *err, size_t err_cap);
bool frico_gfx_read_modes_file(const char *path, FricoDisplayModeList *out, char *err, size_t err_cap);
bool frico_gfx_read_drm_card_readonly(const char *card_path, FricoDisplayModeList *out, char *err, size_t err_cap);

/* Real Vulkan loader + offscreen stereo render + readiness probe. */
bool frico_gfx_run_vulkan(const FricoGfxConfig *cfg, FricoGfxReport *report);

/* Report formatters. */
void frico_gfx_print_json(FILE *fp, const FricoGfxReport *report);
void frico_gfx_print_text(FILE *fp, const FricoGfxReport *report);

#ifdef __cplusplus
}
#endif

#endif /* FRICO_PICO4_GFX_H */
