// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

// Runtime profiles and extension data for the offline fixture.
#pragma once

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
#define PICO_CAPS(profile, available, orientation, position) { \
        .id = profile, .runtime_name = "Monado(XRT) by Collabora et al 'v25.1.0'", \
        .system_name = "Monado: PICO 4", .runtime_version = XR_MAKE_VERSION(25, 1, 0), \
        .hmd_available = available, .orientation_tracking = orientation, \
        .position_tracking = position, .rec_width = 2160, .rec_height = 2160, \
        .max_width = 4096, .max_height = 4096 \
    }
    PICO_CAPS("pico4_orientation_only", true, true, false),
    PICO_CAPS("pico4_position_only", true, false, true),
    PICO_CAPS("pico4_neither", true, false, false),
    PICO_CAPS("pico4_unavailable", false, true, true),
#undef PICO_CAPS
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

