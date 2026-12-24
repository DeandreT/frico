// SPDX-License-Identifier: MIT

use core::ffi::CStr;

const DISPLAY_REFRESH: &[&CStr] = &[c"XR_FB_display_refresh_rate"];

const CONTROLLER_INTERACTION: &[&CStr] = &[
    c"XR_BD_controller_interaction",
    c"XR_BD_ultra_controller_interaction",
    c"XR_KHR_generic_controller",
    c"XR_KHR_binding_modification",
    c"XR_EXT_dpad_binding",
    c"XR_EXT_palm_pose",
    c"XR_EXT_hand_tracking",
    c"XR_EXT_hand_interaction",
    c"XR_EXT_hand_joints_motion_range",
    c"XR_EXT_hand_tracking_data_source",
    c"XR_EXT_active_action_set_priority",
    c"XR_EXT_interaction_profile_battery_state_display",
    c"XR_EXT_interaction_render_model",
    c"XR_VALVE_analog_threshold",
];

const TRACKING_SPACES: &[&CStr] = &[
    c"XR_EXT_local_floor",
    c"XR_EXT_user_presence",
    c"XR_EXT_eye_gaze_interaction",
    c"XR_KHR_locate_spaces",
];

const SESSION_PLATFORM: &[&CStr] = &[
    c"XR_MND_headless",
    c"XR_KHR_vulkan_enable",
    c"XR_KHR_vulkan_enable2",
    c"XR_KHR_opengl_enable",
    c"XR_KHR_opengl_es_enable",
    c"XR_MNDX_egl_enable",
    c"XR_KHR_convert_timespec_time",
    c"XR_KHR_android_create_instance",
    c"XR_KHR_loader_init",
    c"XR_KHR_loader_init_android",
];

pub(super) const GROUPS: &[(&str, &str, &[&CStr])] = &[
    ("display_refresh", "Display Refresh", DISPLAY_REFRESH),
    (
        "controller_interaction",
        "Controller & Interaction",
        CONTROLLER_INTERACTION,
    ),
    ("tracking_and_spaces", "Tracking & Spaces", TRACKING_SPACES),
    (
        "session_and_platform",
        "Session & Platform",
        SESSION_PLATFORM,
    ),
];
