// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Frico userspace OpenXR capability probe (no graphics session required).
// Queries genuine OpenXR runtimes via supported Khronos loader APIs.

#ifndef FRICO_XR_PROBE_H
#define FRICO_XR_PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <openxr/openxr.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FRICO_XR_SCHEMA_VERSION "1.0"
#define FRICO_XR_MAX_EXTENSIONS 2048u
#define FRICO_XR_MAX_VIEW_CONFIGS 32u
#define FRICO_XR_MAX_STEREO_VIEWS 8u
#define FRICO_XR_MAX_BLEND_MODES 16u
#define FRICO_XR_MAX_REFRESH_RATES 64u
#define FRICO_XR_INTERACTION_PROFILE_COUNT 5u

typedef enum FricoXrApiPreference {
    FRICO_XR_API_AUTO = 0, // Try OpenXR 1.1 first, fall back to 1.0 on XR_ERROR_API_VERSION_UNSUPPORTED
    FRICO_XR_API_1_0 = 1,
    FRICO_XR_API_1_1 = 2
} FricoXrApiPreference;

typedef enum FricoXrLoaderMode {
    FRICO_XR_LOADER_DIRECT = 0,
    FRICO_XR_LOADER_DLOPEN = 1,
    FRICO_XR_LOADER_INJECTED = 2
} FricoXrLoaderMode;

typedef enum FricoXrLoaderStatus {
    FRICO_XR_LOADER_STATUS_OK = 0,
    FRICO_XR_LOADER_STATUS_OPEN_FAILED = 1,
    FRICO_XR_LOADER_STATUS_SYMBOL_MISSING = 2
} FricoXrLoaderStatus;

typedef enum FricoXrTriState {
    FRICO_XR_TRISTATE_UNAVAILABLE = -1,
    FRICO_XR_TRISTATE_FALSE = 0,
    FRICO_XR_TRISTATE_TRUE = 1
} FricoXrTriState;

typedef enum FricoXrRefreshQueryStatus {
    FRICO_XR_REFRESH_SKIPPED_NO_RUNTIME = 0,
    FRICO_XR_REFRESH_SKIPPED_NO_HMD = 1,
    FRICO_XR_REFRESH_SKIPPED_BY_OPTION = 2,
    FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE = 3,
    FRICO_XR_REFRESH_HEADLESS_SESSION_FAILED = 4,
    FRICO_XR_REFRESH_QUERY_FAILED = 5,
    FRICO_XR_REFRESH_ENUMERATED_HEADLESS = 6
} FricoXrRefreshQueryStatus;

typedef enum FricoXrProfileStatus {
    FRICO_XR_PROFILE_SKIPPED_NO_RUNTIME = 0,
    FRICO_XR_PROFILE_SKIPPED_MISSING_EXTENSION = 1,
    FRICO_XR_PROFILE_ACCEPTED = 2,
    FRICO_XR_PROFILE_UNSUPPORTED = 3,
    FRICO_XR_PROFILE_ERROR = 4
} FricoXrProfileStatus;

typedef enum FricoXrPico4IdentityStatus {
    FRICO_XR_PICO4_IDENTITY_NOT_REQUESTED = 0,
    FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO = 1,
    FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME = 2,
    FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES = 3,
    FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD = 4,
    FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED = 5,
    FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED = 6
} FricoXrPico4IdentityStatus;

typedef struct FricoXrProbeOptions {
    FricoXrApiPreference api_preference;
    bool query_headless_refresh_rates;
    // Opt-in positive PICO 4 OpenXR identity gate (--require-pico4).
    // Fails closed (non-zero) unless direct loader API runtimeName and systemName
    // match the pinned upstream pico4-monado identity, and omits raw runtime/system
    // names from the serialized report.
    bool require_pico4;
    // Optional explicit loader library path used only when built with FRICO_XR_DLOPEN_LOADER.
    // Never emitted into the serialized capability report.
    const char *loader_library_path;
    // Optional pre-resolved loader entry point for in-process deterministic harnesses.
    PFN_xrGetInstanceProcAddr injected_get_instance_proc_addr;
    // Optional Android JNI pointers (used only when compiled with XR_USE_PLATFORM_ANDROID).
    void *android_vm;
    void *android_context;
} FricoXrProbeOptions;

typedef struct FricoXrExtensionEntry {
    char name[XR_MAX_EXTENSION_NAME_SIZE];
    uint32_t version;
} FricoXrExtensionEntry;

typedef struct FricoXrViewReport {
    uint32_t recommended_image_rect_width;
    uint32_t recommended_image_rect_height;
    uint32_t max_image_rect_width;
    uint32_t max_image_rect_height;
    uint32_t recommended_swapchain_sample_count;
    uint32_t max_swapchain_sample_count;
} FricoXrViewReport;

typedef struct FricoXrProfileCheck {
    const char *profile_path;
    const char *prerequisite;
    FricoXrProfileStatus status;
    XrResult xr_result;
    bool has_xr_result;
} FricoXrProfileCheck;

typedef struct FricoXrReport {
    // Loader state
    FricoXrLoaderMode loader_mode;
    FricoXrLoaderStatus loader_status;
    bool loader_available;
    bool android_init_attempted;
    XrResult android_init_result;

    // Runtime & instance state
    bool runtime_available;
    XrResult enumerate_extensions_result;
    bool has_enumerate_extensions_result;
    XrResult create_instance_result;
    bool has_create_instance_result;
    bool create_instance_fallback_minimal;
    bool has_negotiated_api_version;
    uint16_t negotiated_api_major;
    uint16_t negotiated_api_minor;

    bool has_instance_properties;
    XrResult instance_properties_result;
    char runtime_name[XR_MAX_RUNTIME_NAME_SIZE];
    uint16_t runtime_version_major;
    uint16_t runtime_version_minor;
    uint32_t runtime_version_patch;

    // HMD & reported tracking capabilities (omits systemId, vendorId, systemName)
    bool hmd_available;
    bool has_get_system_result;
    XrResult get_system_result;
    bool has_system_properties;
    XrResult system_properties_result;
    FricoXrTriState orientation_tracking;
    FricoXrTriState position_tracking;
    FricoXrTriState hand_tracking_supported;
    FricoXrTriState eye_gaze_interaction_supported;
    FricoXrTriState user_presence_supported;
    uint32_t max_swapchain_image_width;
    uint32_t max_swapchain_image_height;
    uint32_t max_layer_count;

    // Stereo view configuration (runtime-reported render recommendations, not panel hardware verification)
    bool primary_stereo_available;
    uint32_t view_config_count;
    XrViewConfigurationType view_configs[FRICO_XR_MAX_VIEW_CONFIGS];
    bool has_stereo_properties;
    bool stereo_fov_mutable;
    uint32_t blend_mode_count;
    XrEnvironmentBlendMode blend_modes[FRICO_XR_MAX_BLEND_MODES];
    uint32_t stereo_view_count;
    FricoXrViewReport stereo_views[FRICO_XR_MAX_STEREO_VIEWS];

    // Display refresh rate (read-only API query via optional XR_MND_headless session; never sets refresh rate)
    bool refresh_rate_extension_advertised;
    uint32_t refresh_rate_extension_version;
    bool headless_extension_advertised;
    FricoXrRefreshQueryStatus refresh_query_status;
    bool has_refresh_xr_result;
    XrResult refresh_xr_result;
    uint32_t refresh_rate_count;
    float refresh_rates_hz[FRICO_XR_MAX_REFRESH_RATES];
    bool has_current_refresh_rate;
    float current_refresh_rate_hz;

    // Runtime-advertised extensions (sorted deterministically)
    uint32_t extension_count;
    bool extensions_truncated;
    FricoXrExtensionEntry *extensions;

    // Instance-only interaction profile schema checks (never attaches or reads live input)
    FricoXrProfileCheck profile_checks[FRICO_XR_INTERACTION_PROFILE_COUNT];

    // Opt-in positive PICO 4 OpenXR identity check result (direct loader API only;
    // never stores raw systemName, vendorId, systemId, or --require-pico4 runtimeName)
    bool pico4_identity_requested;
    bool pico4_identity_passed;
    FricoXrPico4IdentityStatus pico4_identity_status;
} FricoXrReport;

// Initializes options to safe read-only defaults (auto 1.1->1.0 API negotiation,
// headless read-only refresh query enabled if runtime advertises both required extensions,
// opt-in PICO 4 identity gate disabled).
void frico_xr_default_options(FricoXrProbeOptions *options);

// Runs the read-only OpenXR capability probe and populates *report.
// By default returns 0 if a runtime instance was created and queried (even if no HMD is attached),
// or non-zero if the OpenXR loader or runtime was unavailable / failed instance creation.
// When options->require_pico4 is true, returns 0 only if the opt-in PICO 4 identity check passes
// on direct loader API results, and fails closed (non-zero) otherwise.
int frico_xr_run_probe(const FricoXrProbeOptions *options, FricoXrReport *report);

// Releases dynamically allocated buffers owned by *report.
void frico_xr_report_free(FricoXrReport *report);

// Looks up an extension in report->extensions. Returns pointer or NULL if absent.
const FricoXrExtensionEntry *frico_xr_find_extension(const FricoXrReport *report, const char *name);

// Stable string helpers for OpenXR enums and probe status values.
const char *frico_xr_target_platform(void);
const char *frico_xr_result_to_string(XrResult result);
const char *frico_xr_view_config_to_string(XrViewConfigurationType type);
const char *frico_xr_blend_mode_to_string(XrEnvironmentBlendMode mode);
const char *frico_xr_loader_mode_to_string(FricoXrLoaderMode mode);
const char *frico_xr_loader_status_to_string(FricoXrLoaderStatus status);
const char *frico_xr_refresh_status_to_string(FricoXrRefreshQueryStatus status);
const char *frico_xr_profile_status_to_string(FricoXrProfileStatus status);
const char *frico_xr_pico4_identity_status_to_string(FricoXrPico4IdentityStatus status);

#ifdef __cplusplus
}
#endif

#endif // FRICO_XR_PROBE_H
