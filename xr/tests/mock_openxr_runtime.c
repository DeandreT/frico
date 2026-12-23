// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Bounded, deterministic mock OpenXR runtime implementing the official Khronos
// Loader-Runtime Negotiation ABI (openxr_loader_negotiation.h).
//
// Used strictly offline in automated tests via XR_RUNTIME_JSON with the genuine
// system libopenxr_loader.so to verify real OpenXR call chains, ABI layout,
// version fallback, extension gating, error handling, and identifier omission.

#include <openxr/openxr.h>
#include <openxr/openxr_loader_negotiation.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef XR_API_VERSION_1_0
#define XR_API_VERSION_1_0 XR_MAKE_VERSION(1, 0, 0)
#endif
#ifndef XR_API_VERSION_1_1
#define XR_API_VERSION_1_1 XR_MAKE_VERSION(1, 1, 0)
#endif

// Privacy canary identifiers deliberately placed in XrSystemProperties so tests
// can assert frico-xr-probe NEVER emits systemId, vendorId, or systemName.
#define MOCK_CANARY_SYSTEM_ID ((XrSystemId)0x5EEDBEEF12345678ULL)
#define MOCK_CANARY_VENDOR_ID 0xDEAD5151u
#define MOCK_CANARY_SYSTEM_NAME "CANARY-SERIAL-DO-NOT-LEAK-998877"

typedef struct MockExtDef {
    const char *name;
    uint32_t version;
} MockExtDef;

typedef struct MockProfile {
    const char *id;
    const char *runtime_name;
    const char *system_name; // NULL uses MOCK_CANARY_SYSTEM_NAME
    XrVersion runtime_version;
    bool supports_api_1_1;
    bool hmd_available;
    bool fail_instance_properties;
    bool fail_system_properties;
    bool non_nul_system_name;
    bool orientation_tracking;
    bool position_tracking;
    bool hand_tracking;
    bool eye_gaze;
    bool user_presence;
    uint32_t rec_width;
    uint32_t rec_height;
    uint32_t max_width;
    uint32_t max_height;
    bool fov_mutable;
    bool supports_alpha_blend;
    bool headless_refresh_error;
    bool accept_index_controller;
    const float *refresh_rates;
    uint32_t refresh_rate_count;
    float current_refresh_rate;
    const MockExtDef *extensions;
    uint32_t extension_count;
} MockProfile;

static const float k_rates_steam_frame[] = {72.0f, 90.0f, 120.0f, 144.0f};
static const float k_rates_pico4[] = {72.0f, 90.0f};

static const MockExtDef k_exts_steam_frame[] = {
    {"XR_KHR_binding_modification", 1},
    {"XR_KHR_convert_timespec_time", 1},
    {"XR_KHR_generic_controller", 1},
    {"XR_KHR_locate_spaces", 1},
    {"XR_KHR_opengl_enable", 10},
    {"XR_KHR_opengl_es_enable", 8},
    {"XR_KHR_vulkan_enable", 8},
    {"XR_KHR_vulkan_enable2", 2},
    {"XR_EXT_active_action_set_priority", 1},
    {"XR_EXT_dpad_binding", 1},
    {"XR_EXT_eye_gaze_interaction", 2},
    {"XR_EXT_hand_interaction", 1},
    {"XR_EXT_hand_joints_motion_range", 1},
    {"XR_EXT_hand_tracking", 4},
    {"XR_EXT_hand_tracking_data_source", 1},
    {"XR_EXT_interaction_profile_battery_state_display", 1},
    {"XR_EXT_interaction_render_model", 1},
    {"XR_EXT_local_floor", 1},
    {"XR_EXT_palm_pose", 3},
    {"XR_EXT_user_presence", 1},
    {"XR_FB_display_refresh_rate", 1},
    {"XR_MND_headless", 3},
    {"XR_MNDX_egl_enable", 1},
    {"XR_VALVE_analog_threshold", 2}
};

static const MockExtDef k_exts_pico4[] = {
    {"XR_KHR_convert_timespec_time", 1},
    {"XR_KHR_opengl_es_enable", 8},
    {"XR_KHR_vulkan_enable", 8},
    {"XR_KHR_vulkan_enable2", 2},
    {"XR_BD_controller_interaction", 2},
    {"XR_EXT_eye_gaze_interaction", 2},
    {"XR_EXT_hand_tracking", 4},
    {"XR_FB_display_refresh_rate", 1},
    {"XR_MND_headless", 2}
};

static const MockExtDef k_exts_no_headless[] = {
    {"XR_KHR_vulkan_enable2", 2},
    {"XR_FB_display_refresh_rate", 1}
};

static const MockExtDef k_exts_minimal[] = {
    {"XR_KHR_vulkan_enable", 8}
};

static const MockProfile k_profiles[] = {
    {
        .id = "steam_frame_ref",
        .runtime_name = "Frico Mock SteamFrame Ref",
        .runtime_version = XR_MAKE_VERSION(2, 19, 0),
        .supports_api_1_1 = true,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .hand_tracking = true,
        .eye_gaze = true,
        .user_presence = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .fov_mutable = false,
        .supports_alpha_blend = true,
        .headless_refresh_error = false,
        .accept_index_controller = true,
        .refresh_rates = k_rates_steam_frame,
        .refresh_rate_count = 4,
        .current_refresh_rate = 90.0f,
        .extensions = k_exts_steam_frame,
        .extension_count = (uint32_t)(sizeof(k_exts_steam_frame) / sizeof(k_exts_steam_frame[0]))
    },
    {
        .id = "pico4_baseline",
        .runtime_name = "Frico Mock PICO4 Baseline",
        .runtime_version = XR_MAKE_VERSION(5, 11, 0),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .hand_tracking = true,
        .eye_gaze = false,
        .user_presence = false,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 3120,
        .max_height = 3120,
        .fov_mutable = false,
        .supports_alpha_blend = false,
        .headless_refresh_error = false,
        .accept_index_controller = false,
        .refresh_rates = k_rates_pico4,
        .refresh_rate_count = 2,
        .current_refresh_rate = 72.0f,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "hmd_unavailable",
        .runtime_name = "Frico Mock No-HMD",
        .runtime_version = XR_MAKE_VERSION(1, 4, 2),
        .supports_api_1_1 = true,
        .hmd_available = false,
        .orientation_tracking = false,
        .position_tracking = false,
        .hand_tracking = false,
        .eye_gaze = false,
        .user_presence = false,
        .rec_width = 0,
        .rec_height = 0,
        .max_width = 0,
        .max_height = 0,
        .fov_mutable = false,
        .supports_alpha_blend = false,
        .headless_refresh_error = false,
        .accept_index_controller = true,
        .refresh_rates = NULL,
        .refresh_rate_count = 0,
        .current_refresh_rate = 0.0f,
        .extensions = k_exts_steam_frame,
        .extension_count = (uint32_t)(sizeof(k_exts_steam_frame) / sizeof(k_exts_steam_frame[0]))
    },
    {
        .id = "no_headless",
        .runtime_name = "Frico Mock No-Headless",
        .runtime_version = XR_MAKE_VERSION(1, 0, 5),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .hand_tracking = false,
        .eye_gaze = false,
        .user_presence = false,
        .rec_width = 1832,
        .rec_height = 1920,
        .max_width = 3664,
        .max_height = 3840,
        .fov_mutable = true,
        .supports_alpha_blend = false,
        .headless_refresh_error = false,
        .accept_index_controller = false,
        .refresh_rates = k_rates_pico4,
        .refresh_rate_count = 2,
        .current_refresh_rate = 72.0f,
        .extensions = k_exts_no_headless,
        .extension_count = (uint32_t)(sizeof(k_exts_no_headless) / sizeof(k_exts_no_headless[0]))
    },
    {
        .id = "headless_refresh_error",
        .runtime_name = "Frico Mock RefreshErr",
        .runtime_version = XR_MAKE_VERSION(2, 0, 1),
        .supports_api_1_1 = true,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .hand_tracking = false,
        .eye_gaze = false,
        .user_presence = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .fov_mutable = false,
        .supports_alpha_blend = false,
        .headless_refresh_error = true,
        .accept_index_controller = true,
        .refresh_rates = NULL,
        .refresh_rate_count = 0,
        .current_refresh_rate = 0.0f,
        .extensions = k_exts_steam_frame,
        .extension_count = (uint32_t)(sizeof(k_exts_steam_frame) / sizeof(k_exts_steam_frame[0]))
    },
    {
        .id = "three_dof_only",
        .runtime_name = "Frico Mock 3DoF",
        .runtime_version = XR_MAKE_VERSION(1, 0, 1),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = false,
        .hand_tracking = false,
        .eye_gaze = false,
        .user_presence = false,
        .rec_width = 1440,
        .rec_height = 1440,
        .max_width = 2880,
        .max_height = 2880,
        .fov_mutable = false,
        .supports_alpha_blend = false,
        .headless_refresh_error = false,
        .accept_index_controller = false,
        .refresh_rates = NULL,
        .refresh_rate_count = 0,
        .current_refresh_rate = 0.0f,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "pico4_monado_identity",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .hand_tracking = false,
        .eye_gaze = false,
        .user_presence = false,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .fov_mutable = false,
        .supports_alpha_blend = false,
        .headless_refresh_error = false,
        .accept_index_controller = true,
        .refresh_rates = k_rates_pico4,
        .refresh_rate_count = 2,
        .current_refresh_rate = 90.0f,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "pico4_monado_git_tag",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0-41-g1234abc'",
        .system_name = "Monado: PICO 4",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_simulated_hmd",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: Simulated HMD",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .supports_api_1_1 = false,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 320,
        .rec_height = 240,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_dummy_hmd",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: Dummy HMD",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 640,
        .rec_height = 480,
        .max_width = 2048,
        .max_height = 2048,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "monado_pico4_simulated",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4 Simulated",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "mock_claims_pico4",
        .runtime_name = "Frico Mock PICO4 Runtime",
        .system_name = "Monado: PICO 4",
        .runtime_version = XR_MAKE_VERSION(1, 0, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_pico4_pro",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4 Pro",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_pico4_ultra",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4 Ultra",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_pico4_slam_serial",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4 (SLAM)",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_bare_pico4",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "PICO 4",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "monado_untagged_runtime",
        .runtime_name = "Monado(XRT) by Collabora et al",
        .system_name = "Monado: PICO 4",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_pico4,
        .extension_count = (uint32_t)(sizeof(k_exts_pico4) / sizeof(k_exts_pico4[0]))
    },
    {
        .id = "steamvr_unverified_pico4",
        .runtime_name = "SteamVR/OpenXR",
        .system_name = "PICO 4",
        .runtime_version = XR_MAKE_VERSION(2, 19, 0),
        .supports_api_1_1 = true,
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_steam_frame,
        .extension_count = (uint32_t)(sizeof(k_exts_steam_frame) / sizeof(k_exts_steam_frame[0]))
    },
    {
        .id = "monado_empty_system_name",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "monado_control_char_system_name",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4\n",
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "monado_non_nul_system_name",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = NULL,
        .non_nul_system_name = true,
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "monado_sys_props_error",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4",
        .fail_system_properties = true,
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "monado_inst_props_error",
        .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'",
        .system_name = "Monado: PICO 4",
        .fail_instance_properties = true,
        .runtime_version = XR_MAKE_VERSION(25, 1, 0),
        .hmd_available = true,
        .orientation_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    },
    {
        .id = "canary_raw_names",
        .runtime_name = "CANARY-RT-/secret/home/SN778899",
        .system_name = "CANARY-SYS-/dev/hmd/ROOM-UUID-4455",
        .runtime_version = XR_MAKE_VERSION(1, 2, 3),
        .hmd_available = true,
        .orientation_tracking = true,
        .position_tracking = true,
        .rec_width = 2160,
        .rec_height = 2160,
        .max_width = 4096,
        .max_height = 4096,
        .extensions = k_exts_minimal,
        .extension_count = (uint32_t)(sizeof(k_exts_minimal) / sizeof(k_exts_minimal[0]))
    }
};

#define MOCK_MAX_PATHS 64

typedef struct MockInstanceState {
    const MockProfile *profile;
    XrVersion requested_api_version;
    bool ext_hand_tracking;
    bool ext_eye_gaze;
    bool ext_user_presence;
    bool ext_bd_controller;
    bool ext_khr_generic;
    bool ext_headless;
    bool ext_refresh;
    char paths[MOCK_MAX_PATHS][XR_MAX_PATH_LENGTH];
    uint32_t path_count;
} MockInstanceState;

typedef struct MockSessionState {
    MockInstanceState *instance;
    bool headless;
} MockSessionState;

typedef struct MockActionSetState {
    MockInstanceState *instance;
} MockActionSetState;

typedef struct MockActionState {
    MockActionSetState *action_set;
    XrActionType action_type;
} MockActionState;

static const MockProfile *select_active_profile(void) {
    const char *env = getenv("FRICO_MOCK_PROFILE");
    if (env == NULL || env[0] == '\0') {
        return &k_profiles[0];
    }
    size_t count = sizeof(k_profiles) / sizeof(k_profiles[0]);
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(env, k_profiles[i].id) == 0) {
            return &k_profiles[i];
        }
    }
    return &k_profiles[0];
}

static bool profile_has_extension(const MockProfile *p, const char *name) {
    for (uint32_t i = 0; i < p->extension_count; ++i) {
        if (strcmp(p->extensions[i].name, name) == 0) {
            return true;
        }
    }
    return false;
}

static const char *lookup_path_string(const MockInstanceState *inst, XrPath path) {
    if (path == XR_NULL_PATH || path > inst->path_count) {
        return NULL;
    }
    return inst->paths[path - 1];
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrEnumerateInstanceExtensionProperties(
    const char *layerName,
    uint32_t propertyCapacityInput,
    uint32_t *propertyCountOutput,
    XrExtensionProperties *properties
) {
    if (propertyCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (layerName != NULL && layerName[0] != '\0') {
        return XR_ERROR_API_LAYER_NOT_PRESENT;
    }
    const MockProfile *p = select_active_profile();
    *propertyCountOutput = p->extension_count;
    if (propertyCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (properties == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (propertyCapacityInput < p->extension_count) {
        return XR_ERROR_SIZE_INSUFFICIENT;
    }
    for (uint32_t i = 0; i < p->extension_count; ++i) {
        if (properties[i].type != XR_TYPE_EXTENSION_PROPERTIES) {
            return XR_ERROR_VALIDATION_FAILURE;
        }
        memset(properties[i].extensionName, 0, sizeof(properties[i].extensionName));
        snprintf(
            properties[i].extensionName,
            sizeof(properties[i].extensionName),
            "%s",
            p->extensions[i].name
        );
        properties[i].extensionVersion = p->extensions[i].version;
    }
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrCreateInstance(
    const XrInstanceCreateInfo *createInfo,
    XrInstance *instance
) {
    if (createInfo == NULL || instance == NULL ||
        createInfo->type != XR_TYPE_INSTANCE_CREATE_INFO) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (createInfo->applicationInfo.applicationName[0] == '\0') {
        return XR_ERROR_NAME_INVALID;
    }

    const MockProfile *p = select_active_profile();
    uint16_t req_major = XR_VERSION_MAJOR(createInfo->applicationInfo.apiVersion);
    uint16_t req_minor = XR_VERSION_MINOR(createInfo->applicationInfo.apiVersion);
    if (req_major != 1u) {
        return XR_ERROR_API_VERSION_UNSUPPORTED;
    }
    if (req_minor > 1u || (req_minor == 1u && !p->supports_api_1_1)) {
        return XR_ERROR_API_VERSION_UNSUPPORTED;
    }

    MockInstanceState *state = (MockInstanceState *)calloc(1, sizeof(MockInstanceState));
    if (state == NULL) {
        return XR_ERROR_OUT_OF_MEMORY;
    }
    state->profile = p;
    state->requested_api_version = createInfo->applicationInfo.apiVersion;

    for (uint32_t i = 0; i < createInfo->enabledExtensionCount; ++i) {
        const char *ext = createInfo->enabledExtensionNames[i];
        if (ext == NULL || !profile_has_extension(p, ext)) {
            free(state);
            return XR_ERROR_EXTENSION_NOT_PRESENT;
        }
        if (strcmp(ext, "XR_EXT_hand_tracking") == 0) {
            state->ext_hand_tracking = true;
        } else if (strcmp(ext, "XR_EXT_eye_gaze_interaction") == 0) {
            state->ext_eye_gaze = true;
        } else if (strcmp(ext, "XR_EXT_user_presence") == 0) {
            state->ext_user_presence = true;
        } else if (strcmp(ext, "XR_BD_controller_interaction") == 0) {
            state->ext_bd_controller = true;
        } else if (strcmp(ext, "XR_KHR_generic_controller") == 0) {
            state->ext_khr_generic = true;
        } else if (strcmp(ext, "XR_MND_headless") == 0) {
            state->ext_headless = true;
        } else if (strcmp(ext, "XR_FB_display_refresh_rate") == 0) {
            state->ext_refresh = true;
        }
    }

    *instance = (XrInstance)state;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrDestroyInstance(XrInstance instance) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    free((MockInstanceState *)instance);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetInstanceProperties(
    XrInstance instance,
    XrInstanceProperties *instanceProperties
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (instanceProperties == NULL || instanceProperties->type != XR_TYPE_INSTANCE_PROPERTIES) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    if (state->profile->fail_instance_properties) {
        return XR_ERROR_RUNTIME_FAILURE;
    }
    instanceProperties->runtimeVersion = state->profile->runtime_version;
    memset(instanceProperties->runtimeName, 0, sizeof(instanceProperties->runtimeName));
    snprintf(
        instanceProperties->runtimeName,
        sizeof(instanceProperties->runtimeName),
        "%s",
        state->profile->runtime_name
    );
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetSystem(
    XrInstance instance,
    const XrSystemGetInfo *getInfo,
    XrSystemId *systemId
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (getInfo == NULL || systemId == NULL || getInfo->type != XR_TYPE_SYSTEM_GET_INFO) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (getInfo->formFactor != XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY) {
        return XR_ERROR_FORM_FACTOR_UNSUPPORTED;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    if (!state->profile->hmd_available) {
        *systemId = XR_NULL_SYSTEM_ID;
        return XR_ERROR_FORM_FACTOR_UNAVAILABLE;
    }
    *systemId = MOCK_CANARY_SYSTEM_ID;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetSystemProperties(
    XrInstance instance,
    XrSystemId systemId,
    XrSystemProperties *properties
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    if (properties == NULL || properties->type != XR_TYPE_SYSTEM_PROPERTIES) {
        return XR_ERROR_VALIDATION_FAILURE;
    }

    const MockInstanceState *state = (const MockInstanceState *)instance;
    const MockProfile *p = state->profile;
    if (p->fail_system_properties) {
        return XR_ERROR_RUNTIME_FAILURE;
    }

    properties->systemId = MOCK_CANARY_SYSTEM_ID;
    properties->vendorId = MOCK_CANARY_VENDOR_ID;
    memset(properties->systemName, 0, sizeof(properties->systemName));
    if (p->non_nul_system_name) {
        memset(properties->systemName, 'X', sizeof(properties->systemName));
    } else {
        const char *sys_name = p->system_name != NULL ? p->system_name : MOCK_CANARY_SYSTEM_NAME;
        snprintf(properties->systemName, sizeof(properties->systemName), "%s", sys_name);
    }
    properties->graphicsProperties.maxSwapchainImageWidth = p->max_width;
    properties->graphicsProperties.maxSwapchainImageHeight = p->max_height;
    properties->graphicsProperties.maxLayerCount = 16;
    properties->trackingProperties.orientationTracking = p->orientation_tracking ? XR_TRUE : XR_FALSE;
    properties->trackingProperties.positionTracking = p->position_tracking ? XR_TRUE : XR_FALSE;

    XrBaseOutStructure *node = (XrBaseOutStructure *)properties->next;
    while (node != NULL) {
#ifdef XR_EXT_hand_tracking
        if (node->type == XR_TYPE_SYSTEM_HAND_TRACKING_PROPERTIES_EXT && state->ext_hand_tracking) {
            XrSystemHandTrackingPropertiesEXT *ht = (XrSystemHandTrackingPropertiesEXT *)node;
            ht->supportsHandTracking = p->hand_tracking ? XR_TRUE : XR_FALSE;
        }
#endif
#ifdef XR_EXT_eye_gaze_interaction
        if (node->type == XR_TYPE_SYSTEM_EYE_GAZE_INTERACTION_PROPERTIES_EXT && state->ext_eye_gaze) {
            XrSystemEyeGazeInteractionPropertiesEXT *eg =
                (XrSystemEyeGazeInteractionPropertiesEXT *)node;
            eg->supportsEyeGazeInteraction = p->eye_gaze ? XR_TRUE : XR_FALSE;
        }
#endif
#ifdef XR_EXT_user_presence
        if (node->type == XR_TYPE_SYSTEM_USER_PRESENCE_PROPERTIES_EXT && state->ext_user_presence) {
            XrSystemUserPresencePropertiesEXT *up = (XrSystemUserPresencePropertiesEXT *)node;
            up->supportsUserPresence = p->user_presence ? XR_TRUE : XR_FALSE;
        }
#endif
        node = node->next;
    }

    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrEnumerateViewConfigurations(
    XrInstance instance,
    XrSystemId systemId,
    uint32_t viewConfigurationTypeCapacityInput,
    uint32_t *viewConfigurationTypeCountOutput,
    XrViewConfigurationType *viewConfigurationTypes
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    if (viewConfigurationTypeCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    *viewConfigurationTypeCountOutput = 1;
    if (viewConfigurationTypeCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (viewConfigurationTypes == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    viewConfigurationTypes[0] = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetViewConfigurationProperties(
    XrInstance instance,
    XrSystemId systemId,
    XrViewConfigurationType viewConfigurationType,
    XrViewConfigurationProperties *configurationProperties
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    if (viewConfigurationType != XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO) {
        return XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED;
    }
    if (configurationProperties == NULL ||
        configurationProperties->type != XR_TYPE_VIEW_CONFIGURATION_PROPERTIES) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    configurationProperties->viewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
    configurationProperties->fovMutable = state->profile->fov_mutable ? XR_TRUE : XR_FALSE;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrEnumerateViewConfigurationViews(
    XrInstance instance,
    XrSystemId systemId,
    XrViewConfigurationType viewConfigurationType,
    uint32_t viewCapacityInput,
    uint32_t *viewCountOutput,
    XrViewConfigurationView *views
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    if (viewConfigurationType != XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO) {
        return XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED;
    }
    if (viewCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    *viewCountOutput = 2;
    if (viewCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (views == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (viewCapacityInput < 2) {
        return XR_ERROR_SIZE_INSUFFICIENT;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    const MockProfile *p = state->profile;
    for (uint32_t i = 0; i < 2; ++i) {
        if (views[i].type != XR_TYPE_VIEW_CONFIGURATION_VIEW) {
            return XR_ERROR_VALIDATION_FAILURE;
        }
        views[i].recommendedImageRectWidth = p->rec_width;
        views[i].recommendedImageRectHeight = p->rec_height;
        views[i].maxImageRectWidth = p->max_width;
        views[i].maxImageRectHeight = p->max_height;
        views[i].recommendedSwapchainSampleCount = 1;
        views[i].maxSwapchainSampleCount = 4;
    }
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrEnumerateEnvironmentBlendModes(
    XrInstance instance,
    XrSystemId systemId,
    XrViewConfigurationType viewConfigurationType,
    uint32_t environmentBlendModeCapacityInput,
    uint32_t *environmentBlendModeCountOutput,
    XrEnvironmentBlendMode *environmentBlendModes
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    if (viewConfigurationType != XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO) {
        return XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED;
    }
    if (environmentBlendModeCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    uint32_t count = state->profile->supports_alpha_blend ? 2u : 1u;
    *environmentBlendModeCountOutput = count;
    if (environmentBlendModeCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (environmentBlendModes == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (environmentBlendModeCapacityInput < count) {
        return XR_ERROR_SIZE_INSUFFICIENT;
    }
    environmentBlendModes[0] = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
    if (count > 1u) {
        environmentBlendModes[1] = XR_ENVIRONMENT_BLEND_MODE_ALPHA_BLEND;
    }
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrStringToPath(
    XrInstance instance,
    const char *pathString,
    XrPath *path
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (pathString == NULL || path == NULL || pathString[0] != '/') {
        return XR_ERROR_PATH_FORMAT_INVALID;
    }
    MockInstanceState *state = (MockInstanceState *)instance;
    for (uint32_t i = 0; i < state->path_count; ++i) {
        if (strcmp(state->paths[i], pathString) == 0) {
            *path = (XrPath)(i + 1u);
            return XR_SUCCESS;
        }
    }
    if (state->path_count >= MOCK_MAX_PATHS) {
        return XR_ERROR_PATH_COUNT_EXCEEDED;
    }
    uint32_t idx = state->path_count++;
    snprintf(state->paths[idx], sizeof(state->paths[idx]), "%s", pathString);
    *path = (XrPath)(idx + 1u);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrPathToString(
    XrInstance instance,
    XrPath path,
    uint32_t bufferCapacityInput,
    uint32_t *bufferCountOutput,
    char *buffer
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    const char *s = lookup_path_string(state, path);
    if (s == NULL) {
        return XR_ERROR_PATH_INVALID;
    }
    if (bufferCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    uint32_t len = (uint32_t)strlen(s) + 1u;
    *bufferCountOutput = len;
    if (bufferCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (buffer == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (bufferCapacityInput < len) {
        return XR_ERROR_SIZE_INSUFFICIENT;
    }
    memcpy(buffer, s, len);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrCreateActionSet(
    XrInstance instance,
    const XrActionSetCreateInfo *createInfo,
    XrActionSet *actionSet
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (createInfo == NULL || actionSet == NULL ||
        createInfo->type != XR_TYPE_ACTION_SET_CREATE_INFO) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    MockActionSetState *as = (MockActionSetState *)calloc(1, sizeof(MockActionSetState));
    if (as == NULL) {
        return XR_ERROR_OUT_OF_MEMORY;
    }
    as->instance = (MockInstanceState *)instance;
    *actionSet = (XrActionSet)as;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrDestroyActionSet(XrActionSet actionSet) {
    if (actionSet == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    free((MockActionSetState *)actionSet);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrCreateAction(
    XrActionSet actionSet,
    const XrActionCreateInfo *createInfo,
    XrAction *action
) {
    if (actionSet == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (createInfo == NULL || action == NULL || createInfo->type != XR_TYPE_ACTION_CREATE_INFO) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    MockActionState *act = (MockActionState *)calloc(1, sizeof(MockActionState));
    if (act == NULL) {
        return XR_ERROR_OUT_OF_MEMORY;
    }
    act->action_set = (MockActionSetState *)actionSet;
    act->action_type = createInfo->actionType;
    *action = (XrAction)act;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrDestroyAction(XrAction action) {
    if (action == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    free((MockActionState *)action);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrSuggestInteractionProfileBindings(
    XrInstance instance,
    const XrInteractionProfileSuggestedBinding *suggestedBindings
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (suggestedBindings == NULL ||
        suggestedBindings->type != XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockInstanceState *state = (const MockInstanceState *)instance;
    const char *profile = lookup_path_string(state, suggestedBindings->interactionProfile);
    if (profile == NULL) {
        return XR_ERROR_PATH_INVALID;
    }

    bool api_1_1 = XR_VERSION_MINOR(state->requested_api_version) >= 1u;
    bool profile_supported = false;
    if (strcmp(profile, "/interaction_profiles/khr/simple_controller") == 0 ||
        strcmp(profile, "/interaction_profiles/oculus/touch_controller") == 0) {
        profile_supported = true;
    } else if (strcmp(profile, "/interaction_profiles/bytedance/pico4_controller") == 0) {
        profile_supported = api_1_1 || state->ext_bd_controller;
    } else if (strcmp(profile, "/interaction_profiles/valve/index_controller") == 0) {
        profile_supported = state->profile->accept_index_controller;
    } else if (strcmp(profile, "/interaction_profiles/khr/generic_controller") == 0) {
        profile_supported = state->ext_khr_generic;
    }

    if (!profile_supported) {
        return XR_ERROR_PATH_UNSUPPORTED;
    }

    for (uint32_t i = 0; i < suggestedBindings->countSuggestedBindings; ++i) {
        const char *binding = lookup_path_string(state, suggestedBindings->suggestedBindings[i].binding);
        if (binding == NULL) {
            return XR_ERROR_PATH_INVALID;
        }
        if (strncmp(binding, "/user/hand/", 11) != 0) {
            return XR_ERROR_PATH_UNSUPPORTED;
        }
    }
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrCreateSession(
    XrInstance instance,
    const XrSessionCreateInfo *createInfo,
    XrSession *session
) {
    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (createInfo == NULL || session == NULL || createInfo->type != XR_TYPE_SESSION_CREATE_INFO) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (createInfo->systemId != MOCK_CANARY_SYSTEM_ID) {
        return XR_ERROR_SYSTEM_INVALID;
    }
    MockInstanceState *state = (MockInstanceState *)instance;
    if (createInfo->next == NULL && !state->ext_headless) {
        return XR_ERROR_GRAPHICS_DEVICE_INVALID;
    }
    MockSessionState *sess = (MockSessionState *)calloc(1, sizeof(MockSessionState));
    if (sess == NULL) {
        return XR_ERROR_OUT_OF_MEMORY;
    }
    sess->instance = state;
    sess->headless = (createInfo->next == NULL);
    *session = (XrSession)sess;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrDestroySession(XrSession session) {
    if (session == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    free((MockSessionState *)session);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrEnumerateDisplayRefreshRatesFB(
    XrSession session,
    uint32_t displayRefreshRateCapacityInput,
    uint32_t *displayRefreshRateCountOutput,
    float *displayRefreshRates
) {
    if (session == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (displayRefreshRateCountOutput == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockSessionState *sess = (const MockSessionState *)session;
    if (!sess->instance->ext_refresh) {
        return XR_ERROR_FUNCTION_UNSUPPORTED;
    }
    if (sess->instance->profile->headless_refresh_error) {
        return XR_ERROR_FEATURE_UNSUPPORTED;
    }
    uint32_t count = sess->instance->profile->refresh_rate_count;
    *displayRefreshRateCountOutput = count;
    if (displayRefreshRateCapacityInput == 0) {
        return XR_SUCCESS;
    }
    if (displayRefreshRates == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    if (displayRefreshRateCapacityInput < count) {
        return XR_ERROR_SIZE_INSUFFICIENT;
    }
    for (uint32_t i = 0; i < count; ++i) {
        displayRefreshRates[i] = sess->instance->profile->refresh_rates[i];
    }
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetDisplayRefreshRateFB(
    XrSession session,
    float *displayRefreshRate
) {
    if (session == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }
    if (displayRefreshRate == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    const MockSessionState *sess = (const MockSessionState *)session;
    if (!sess->instance->ext_refresh) {
        return XR_ERROR_FUNCTION_UNSUPPORTED;
    }
    if (sess->instance->profile->headless_refresh_error) {
        return XR_ERROR_FEATURE_UNSUPPORTED;
    }
    *displayRefreshRate = sess->instance->profile->current_refresh_rate;
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrResultToString(
    XrInstance instance,
    XrResult value,
    char buffer[XR_MAX_RESULT_STRING_SIZE]
) {
    (void)instance;
    if (buffer == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    snprintf(buffer, XR_MAX_RESULT_STRING_SIZE, "XR_RESULT_%d", (int)value);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrStructureTypeToString(
    XrInstance instance,
    XrStructureType value,
    char buffer[XR_MAX_STRUCTURE_NAME_SIZE]
) {
    (void)instance;
    if (buffer == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    snprintf(buffer, XR_MAX_STRUCTURE_NAME_SIZE, "XR_TYPE_%d", (int)value);
    return XR_SUCCESS;
}

static XRAPI_ATTR XrResult XRAPI_CALL mock_xrGetInstanceProcAddr(
    XrInstance instance,
    const char *name,
    PFN_xrVoidFunction *function
) {
    if (name == NULL || function == NULL) {
        return XR_ERROR_VALIDATION_FAILURE;
    }
    *function = NULL;

    if (strcmp(name, "xrGetInstanceProcAddr") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetInstanceProcAddr;
        return XR_SUCCESS;
    }
    if (strcmp(name, "xrEnumerateInstanceExtensionProperties") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrEnumerateInstanceExtensionProperties;
        return XR_SUCCESS;
    }
    if (strcmp(name, "xrCreateInstance") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrCreateInstance;
        return XR_SUCCESS;
    }

    if (instance == XR_NULL_HANDLE) {
        return XR_ERROR_HANDLE_INVALID;
    }

    const MockInstanceState *state = (const MockInstanceState *)instance;

    if (strcmp(name, "xrDestroyInstance") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrDestroyInstance;
    } else if (strcmp(name, "xrGetInstanceProperties") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetInstanceProperties;
    } else if (strcmp(name, "xrGetSystem") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetSystem;
    } else if (strcmp(name, "xrGetSystemProperties") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetSystemProperties;
    } else if (strcmp(name, "xrEnumerateViewConfigurations") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrEnumerateViewConfigurations;
    } else if (strcmp(name, "xrGetViewConfigurationProperties") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetViewConfigurationProperties;
    } else if (strcmp(name, "xrEnumerateViewConfigurationViews") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrEnumerateViewConfigurationViews;
    } else if (strcmp(name, "xrEnumerateEnvironmentBlendModes") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrEnumerateEnvironmentBlendModes;
    } else if (strcmp(name, "xrStringToPath") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrStringToPath;
    } else if (strcmp(name, "xrPathToString") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrPathToString;
    } else if (strcmp(name, "xrCreateActionSet") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrCreateActionSet;
    } else if (strcmp(name, "xrDestroyActionSet") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrDestroyActionSet;
    } else if (strcmp(name, "xrCreateAction") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrCreateAction;
    } else if (strcmp(name, "xrDestroyAction") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrDestroyAction;
    } else if (strcmp(name, "xrSuggestInteractionProfileBindings") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrSuggestInteractionProfileBindings;
    } else if (strcmp(name, "xrCreateSession") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrCreateSession;
    } else if (strcmp(name, "xrDestroySession") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrDestroySession;
    } else if (strcmp(name, "xrResultToString") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrResultToString;
    } else if (strcmp(name, "xrStructureTypeToString") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrStructureTypeToString;
    } else if (state->ext_refresh && strcmp(name, "xrEnumerateDisplayRefreshRatesFB") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrEnumerateDisplayRefreshRatesFB;
    } else if (state->ext_refresh && strcmp(name, "xrGetDisplayRefreshRateFB") == 0) {
        *function = (PFN_xrVoidFunction)mock_xrGetDisplayRefreshRateFB;
    } else {
        return XR_ERROR_FUNCTION_UNSUPPORTED;
    }

    return XR_SUCCESS;
}

// Official Khronos OpenXR Loader-Runtime Interface entry point (only exported symbol).
__attribute__((visibility("default")))
XRAPI_ATTR XrResult XRAPI_CALL xrNegotiateLoaderRuntimeInterface(
    const XrNegotiateLoaderInfo *loaderInfo,
    XrNegotiateRuntimeRequest *runtimeRequest
) {
    if (loaderInfo == NULL || runtimeRequest == NULL) {
        return XR_ERROR_INITIALIZATION_FAILED;
    }
    if (loaderInfo->structType != XR_LOADER_INTERFACE_STRUCT_LOADER_INFO ||
        loaderInfo->structVersion != XR_LOADER_INFO_STRUCT_VERSION ||
        loaderInfo->structSize != sizeof(XrNegotiateLoaderInfo)) {
        return XR_ERROR_INITIALIZATION_FAILED;
    }
    if (runtimeRequest->structType != XR_LOADER_INTERFACE_STRUCT_RUNTIME_REQUEST ||
        runtimeRequest->structVersion != XR_RUNTIME_INFO_STRUCT_VERSION ||
        runtimeRequest->structSize != sizeof(XrNegotiateRuntimeRequest)) {
        return XR_ERROR_INITIALIZATION_FAILED;
    }
    if (loaderInfo->minInterfaceVersion > XR_CURRENT_LOADER_RUNTIME_VERSION ||
        loaderInfo->maxInterfaceVersion < XR_CURRENT_LOADER_RUNTIME_VERSION) {
        return XR_ERROR_INITIALIZATION_FAILED;
    }

    const MockProfile *p = select_active_profile();
    XrVersion advertised_api = p->supports_api_1_1 ? XR_API_VERSION_1_1 : XR_API_VERSION_1_0;
    if (advertised_api < loaderInfo->minApiVersion || advertised_api > loaderInfo->maxApiVersion) {
        advertised_api = XR_API_VERSION_1_0;
    }

    runtimeRequest->runtimeInterfaceVersion = XR_CURRENT_LOADER_RUNTIME_VERSION;
    runtimeRequest->runtimeApiVersion = advertised_api;
    runtimeRequest->getInstanceProcAddr = mock_xrGetInstanceProcAddr;
    return XR_SUCCESS;
}
