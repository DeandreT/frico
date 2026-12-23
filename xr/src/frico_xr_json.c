// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Dependency-free, locale-independent JSON and text report formatters.

#include "frico_xr_json.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct StrBuf {
    char *data;
    size_t len;
    size_t cap;
    bool oom;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = false;
}

static bool sb_reserve(StrBuf *sb, size_t extra) {
    if (sb->oom) {
        return false;
    }
    if (extra > (size_t)-1 - sb->len - 1u) {
        sb->oom = true;
        return false;
    }
    size_t needed = sb->len + extra + 1u;
    if (needed <= sb->cap) {
        return true;
    }
    size_t new_cap = sb->cap == 0 ? 1024u : sb->cap;
    while (new_cap < needed) {
        if (new_cap > ((size_t)-1) / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    char *next = (char *)realloc(sb->data, new_cap);
    if (next == NULL) {
        sb->oom = true;
        return false;
    }
    sb->data = next;
    sb->cap = new_cap;
    return true;
}

static void sb_append_mem(StrBuf *sb, const char *s, size_t n) {
    if (n == 0 || !sb_reserve(sb, n)) {
        return;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(StrBuf *sb, const char *s) {
    if (s == NULL) {
        return;
    }
    sb_append_mem(sb, s, strlen(s));
}

static void sb_appendf(StrBuf *sb, const char *fmt, ...) {
    if (sb->oom) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        sb->oom = true;
        return;
    }
    if (!sb_reserve(sb, (size_t)needed)) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(sb->data + sb->len, (size_t)needed + 1u, fmt, ap);
    va_end(ap);
    sb->len += (size_t)needed;
}

static void sb_append_json_string(StrBuf *sb, const char *s) {
    if (s == NULL) {
        sb_append(sb, "null");
        return;
    }
    sb_append_mem(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        unsigned char c = *p;
        switch (c) {
            case '"': sb_append_mem(sb, "\\\"", 2); break;
            case '\\': sb_append_mem(sb, "\\\\", 2); break;
            case '\b': sb_append_mem(sb, "\\b", 2); break;
            case '\f': sb_append_mem(sb, "\\f", 2); break;
            case '\n': sb_append_mem(sb, "\\n", 2); break;
            case '\r': sb_append_mem(sb, "\\r", 2); break;
            case '\t': sb_append_mem(sb, "\\t", 2); break;
            default:
                if (c < 0x20u) {
                    sb_appendf(sb, "\\u%04x", (unsigned int)c);
                } else {
                    char ch = (char)c;
                    sb_append_mem(sb, &ch, 1);
                }
                break;
        }
    }
    sb_append_mem(sb, "\"", 1);
}

static void sb_append_bool(StrBuf *sb, bool v) {
    sb_append(sb, v ? "true" : "false");
}

static void sb_append_tristate_json(StrBuf *sb, FricoXrTriState v) {
    if (v == FRICO_XR_TRISTATE_TRUE) {
        sb_append(sb, "true");
    } else if (v == FRICO_XR_TRISTATE_FALSE) {
        sb_append(sb, "false");
    } else {
        sb_append(sb, "null");
    }
}

static const char *tristate_text(FricoXrTriState v) {
    if (v == FRICO_XR_TRISTATE_TRUE) {
        return "true";
    }
    if (v == FRICO_XR_TRISTATE_FALSE) {
        return "false";
    }
    return "n/a (not queried or extension absent)";
}

// Locale-independent JSON/text formatting for positive refresh rates (up to 2 decimal places).
static void sb_append_hz(StrBuf *sb, float hz) {
    long scaled = (long)((double)hz * 100.0 + 0.5);
    if (scaled < 0) {
        scaled = 0;
    }
    long whole = scaled / 100;
    long frac = scaled % 100;
    if (frac == 0) {
        sb_appendf(sb, "%ld.0", whole);
    } else if (frac % 10 == 0) {
        sb_appendf(sb, "%ld.%ld", whole, frac / 10);
    } else {
        sb_appendf(sb, "%ld.%02ld", whole, frac);
    }
}

static const char *const k_ext_display_refresh[] = {
    "XR_FB_display_refresh_rate"
};

static const char *const k_ext_controller_interaction[] = {
    "XR_BD_controller_interaction",
    "XR_BD_ultra_controller_interaction",
    "XR_KHR_generic_controller",
    "XR_KHR_binding_modification",
    "XR_EXT_dpad_binding",
    "XR_EXT_palm_pose",
    "XR_EXT_hand_tracking",
    "XR_EXT_hand_interaction",
    "XR_EXT_hand_joints_motion_range",
    "XR_EXT_hand_tracking_data_source",
    "XR_EXT_active_action_set_priority",
    "XR_EXT_interaction_profile_battery_state_display",
    "XR_EXT_interaction_render_model",
    "XR_VALVE_analog_threshold"
};

static const char *const k_ext_tracking_spaces[] = {
    "XR_EXT_local_floor",
    "XR_EXT_user_presence",
    "XR_EXT_eye_gaze_interaction",
    "XR_KHR_locate_spaces"
};

static const char *const k_ext_session_platform[] = {
    "XR_MND_headless",
    "XR_KHR_vulkan_enable",
    "XR_KHR_vulkan_enable2",
    "XR_KHR_opengl_enable",
    "XR_KHR_opengl_es_enable",
    "XR_MNDX_egl_enable",
    "XR_KHR_convert_timespec_time",
    "XR_KHR_android_create_instance",
    "XR_KHR_loader_init",
    "XR_KHR_loader_init_android"
};

static void append_highlight_group_json(
    StrBuf *sb,
    const FricoXrReport *report,
    const char *group_name,
    const char *const *names,
    size_t count,
    bool trailing_comma
) {
    sb_append(sb, "      ");
    sb_append_json_string(sb, group_name);
    sb_append(sb, ": {\n");
    for (size_t i = 0; i < count; ++i) {
        const FricoXrExtensionEntry *ext = frico_xr_find_extension(report, names[i]);
        sb_append(sb, "        ");
        sb_append_json_string(sb, names[i]);
        sb_append(sb, ": {\"supported\": ");
        sb_append_bool(sb, ext != NULL);
        sb_append(sb, ", \"version\": ");
        if (ext != NULL) {
            sb_appendf(sb, "%u", (unsigned int)ext->version);
        } else {
            sb_append(sb, "null");
        }
        sb_append(sb, (i + 1u < count) ? "},\n" : "}\n");
    }
    sb_append(sb, trailing_comma ? "      },\n" : "      }\n");
}

char *frico_xr_format_json(const FricoXrReport *report) {
    if (report == NULL) {
        return NULL;
    }

    StrBuf sb;
    sb_init(&sb);

    sb_append(&sb, "{\n");
    sb_append(&sb, "  \"schema_version\": ");
    sb_append_json_string(&sb, FRICO_XR_SCHEMA_VERSION);
    sb_append(&sb, ",\n");
    sb_append(&sb, "  \"tool\": \"frico-xr-probe\",\n");
    sb_append(&sb, "  \"target_platform\": ");
    sb_append_json_string(&sb, frico_xr_target_platform());
    sb_append(&sb, ",\n");

    // loader
    sb_append(&sb, "  \"loader\": {\n");
    sb_append(&sb, "    \"mode\": ");
    sb_append_json_string(&sb, frico_xr_loader_mode_to_string(report->loader_mode));
    sb_append(&sb, ",\n    \"available\": ");
    sb_append_bool(&sb, report->loader_available);
    sb_append(&sb, ",\n    \"status\": ");
    sb_append_json_string(&sb, frico_xr_loader_status_to_string(report->loader_status));
    sb_append(&sb, ",\n    \"android_init_attempted\": ");
    sb_append_bool(&sb, report->android_init_attempted);
    sb_append(&sb, ",\n    \"android_init_result\": ");
    if (report->android_init_attempted) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->android_init_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, "\n  },\n");

    // runtime
    sb_append(&sb, "  \"runtime\": {\n");
    sb_append(&sb, "    \"available\": ");
    sb_append_bool(&sb, report->runtime_available);
    sb_append(&sb, ",\n    \"enumerate_extensions_result\": ");
    if (report->has_enumerate_extensions_result) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->enumerate_extensions_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"create_instance_result\": ");
    if (report->has_create_instance_result) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->create_instance_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"create_instance_fallback_minimal\": ");
    sb_append_bool(&sb, report->create_instance_fallback_minimal);
    sb_append(&sb, ",\n    \"negotiated_api_version\": ");
    if (report->has_negotiated_api_version) {
        sb_appendf(
            &sb,
            "\"%u.%u\"",
            (unsigned int)report->negotiated_api_major,
            (unsigned int)report->negotiated_api_minor
        );
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"name\": ");
    if (report->has_instance_properties && !report->pico4_identity_requested) {
        sb_append_json_string(&sb, report->runtime_name);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"version\": ");
    if (report->has_instance_properties) {
        sb_appendf(
            &sb,
            "\"%u.%u.%u\"",
            (unsigned int)report->runtime_version_major,
            (unsigned int)report->runtime_version_minor,
            (unsigned int)report->runtime_version_patch
        );
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"version_major\": ");
    if (report->has_instance_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->runtime_version_major);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"version_minor\": ");
    if (report->has_instance_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->runtime_version_minor);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"version_patch\": ");
    if (report->has_instance_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->runtime_version_patch);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, "\n  },\n");

    // hmd
    sb_append(&sb, "  \"hmd\": {\n");
    sb_append(&sb, "    \"available\": ");
    sb_append_bool(&sb, report->hmd_available);
    sb_append(&sb, ",\n    \"get_system_result\": ");
    if (report->has_get_system_result) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->get_system_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"system_properties_result\": ");
    if (report->hmd_available) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->system_properties_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"tracking_capabilities\": {\n");
    sb_append(&sb, "      \"scope_note\": \"Runtime-reported API flags only; does not verify live 6DoF/3DoF tracking, SLAM cameras, or pose accuracy.\",\n");
    sb_append(&sb, "      \"orientation_tracking\": ");
    sb_append_tristate_json(&sb, report->orientation_tracking);
    sb_append(&sb, ",\n      \"position_tracking\": ");
    sb_append_tristate_json(&sb, report->position_tracking);
    sb_append(&sb, ",\n      \"hand_tracking_supported\": ");
    sb_append_tristate_json(&sb, report->hand_tracking_supported);
    sb_append(&sb, ",\n      \"eye_gaze_interaction_supported\": ");
    sb_append_tristate_json(&sb, report->eye_gaze_interaction_supported);
    sb_append(&sb, ",\n      \"user_presence_supported\": ");
    sb_append_tristate_json(&sb, report->user_presence_supported);
    sb_append(&sb, "\n    },\n");
    sb_append(&sb, "    \"graphics_limits\": {\n");
    sb_append(&sb, "      \"max_swapchain_image_width\": ");
    if (report->has_system_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->max_swapchain_image_width);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n      \"max_swapchain_image_height\": ");
    if (report->has_system_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->max_swapchain_image_height);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n      \"max_layer_count\": ");
    if (report->has_system_properties) {
        sb_appendf(&sb, "%u", (unsigned int)report->max_layer_count);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, "\n    }\n  },\n");

    // stereo_view_configuration
    sb_append(&sb, "  \"stereo_view_configuration\": {\n");
    sb_append(&sb, "    \"scope_note\": \"Runtime-reported swapchain render recommendations only; does not measure physical panel resolution, optics, or display output.\",\n");
    sb_append(&sb, "    \"available\": ");
    sb_append_bool(&sb, report->primary_stereo_available);
    sb_append(&sb, ",\n    \"supported_view_configurations\": [");
    for (uint32_t i = 0; i < report->view_config_count; ++i) {
        if (i > 0) {
            sb_append(&sb, ", ");
        }
        sb_append_json_string(&sb, frico_xr_view_config_to_string(report->view_configs[i]));
    }
    sb_append(&sb, "],\n    \"fov_mutable\": ");
    if (report->has_stereo_properties) {
        sb_append_bool(&sb, report->stereo_fov_mutable);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"environment_blend_modes\": [");
    for (uint32_t i = 0; i < report->blend_mode_count; ++i) {
        if (i > 0) {
            sb_append(&sb, ", ");
        }
        sb_append_json_string(&sb, frico_xr_blend_mode_to_string(report->blend_modes[i]));
    }
    sb_append(&sb, "],\n    \"view_count\": ");
    sb_appendf(&sb, "%u", (unsigned int)report->stereo_view_count);
    sb_append(&sb, ",\n    \"views\": [");
    if (report->stereo_view_count > 0) {
        sb_append(&sb, "\n");
        for (uint32_t i = 0; i < report->stereo_view_count; ++i) {
            const FricoXrViewReport *v = &report->stereo_views[i];
            sb_appendf(
                &sb,
                "      {\"index\": %u, \"recommended_image_rect_width\": %u, "
                "\"recommended_image_rect_height\": %u, \"max_image_rect_width\": %u, "
                "\"max_image_rect_height\": %u, \"recommended_swapchain_sample_count\": %u, "
                "\"max_swapchain_sample_count\": %u}%s\n",
                (unsigned int)i,
                (unsigned int)v->recommended_image_rect_width,
                (unsigned int)v->recommended_image_rect_height,
                (unsigned int)v->max_image_rect_width,
                (unsigned int)v->max_image_rect_height,
                (unsigned int)v->recommended_swapchain_sample_count,
                (unsigned int)v->max_swapchain_sample_count,
                (i + 1u < report->stereo_view_count) ? "," : ""
            );
        }
        sb_append(&sb, "    ]\n");
    } else {
        sb_append(&sb, "]\n");
    }
    sb_append(&sb, "  },\n");

    // display_refresh_rate
    sb_append(&sb, "  \"display_refresh_rate\": {\n");
    sb_append(&sb, "    \"scope_note\": \"Runtime-reported API values only (read-only); never calls xrRequestDisplayRefreshRateFB and does not verify physical panel scanout.\",\n");
    sb_append(&sb, "    \"extension_advertised\": ");
    sb_append_bool(&sb, report->refresh_rate_extension_advertised);
    sb_append(&sb, ",\n    \"extension_version\": ");
    if (report->refresh_rate_extension_advertised) {
        sb_appendf(&sb, "%u", (unsigned int)report->refresh_rate_extension_version);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"headless_extension_advertised\": ");
    sb_append_bool(&sb, report->headless_extension_advertised);
    sb_append(&sb, ",\n    \"query_status\": ");
    sb_append_json_string(&sb, frico_xr_refresh_status_to_string(report->refresh_query_status));
    sb_append(&sb, ",\n    \"xr_result\": ");
    if (report->has_refresh_xr_result) {
        sb_append_json_string(&sb, frico_xr_result_to_string(report->refresh_xr_result));
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, ",\n    \"supported_rates_hz\": [");
    for (uint32_t i = 0; i < report->refresh_rate_count; ++i) {
        if (i > 0) {
            sb_append(&sb, ", ");
        }
        sb_append_hz(&sb, report->refresh_rates_hz[i]);
    }
    sb_append(&sb, "],\n    \"current_rate_hz\": ");
    if (report->has_current_refresh_rate) {
        sb_append_hz(&sb, report->current_refresh_rate_hz);
    } else {
        sb_append(&sb, "null");
    }
    sb_append(&sb, "\n  },\n");

    // extensions
    sb_append(&sb, "  \"extensions\": {\n");
    sb_appendf(&sb, "    \"total_count\": %u,\n", (unsigned int)report->extension_count);
    sb_append(&sb, "    \"truncated\": ");
    sb_append_bool(&sb, report->extensions_truncated);
    sb_append(&sb, ",\n    \"highlights\": {\n");
    append_highlight_group_json(
        &sb,
        report,
        "display_refresh",
        k_ext_display_refresh,
        sizeof(k_ext_display_refresh) / sizeof(k_ext_display_refresh[0]),
        true
    );
    append_highlight_group_json(
        &sb,
        report,
        "controller_interaction",
        k_ext_controller_interaction,
        sizeof(k_ext_controller_interaction) / sizeof(k_ext_controller_interaction[0]),
        true
    );
    append_highlight_group_json(
        &sb,
        report,
        "tracking_and_spaces",
        k_ext_tracking_spaces,
        sizeof(k_ext_tracking_spaces) / sizeof(k_ext_tracking_spaces[0]),
        true
    );
    append_highlight_group_json(
        &sb,
        report,
        "session_and_platform",
        k_ext_session_platform,
        sizeof(k_ext_session_platform) / sizeof(k_ext_session_platform[0]),
        false
    );
    sb_append(&sb, "    },\n    \"all\": [");
    if (report->extension_count > 0) {
        sb_append(&sb, "\n");
        for (uint32_t i = 0; i < report->extension_count; ++i) {
            sb_append(&sb, "      {\"name\": ");
            sb_append_json_string(&sb, report->extensions[i].name);
            sb_appendf(
                &sb,
                ", \"version\": %u}%s\n",
                (unsigned int)report->extensions[i].version,
                (i + 1u < report->extension_count) ? "," : ""
            );
        }
        sb_append(&sb, "    ]\n");
    } else {
        sb_append(&sb, "]\n");
    }
    sb_append(&sb, "  },\n");

    // interaction_profile_checks
    sb_append(&sb, "  \"interaction_profile_checks\": {\n");
    sb_append(&sb, "    \"scope_note\": \"API schema acceptance via xrSuggestInteractionProfileBindings only; does not verify paired controllers, tracking, or live input.\",\n");
    sb_append(&sb, "    \"profiles\": [\n");
    for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
        const FricoXrProfileCheck *pc = &report->profile_checks[i];
        sb_append(&sb, "      {\"profile\": ");
        sb_append_json_string(&sb, pc->profile_path);
        sb_append(&sb, ", \"prerequisite\": ");
        sb_append_json_string(&sb, pc->prerequisite);
        sb_append(&sb, ", \"status\": ");
        sb_append_json_string(&sb, frico_xr_profile_status_to_string(pc->status));
        sb_append(&sb, ", \"xr_result\": ");
        if (pc->has_xr_result) {
            sb_append_json_string(&sb, frico_xr_result_to_string(pc->xr_result));
        } else {
            sb_append(&sb, "null");
        }
        sb_append(&sb, (i + 1u < FRICO_XR_INTERACTION_PROFILE_COUNT) ? "},\n" : "}\n");
    }
    sb_append(&sb, "    ]\n  },\n");

    if (report->pico4_identity_requested) {
        sb_append(&sb, "  \"pico4_identity_check\": {\n");
        sb_append(&sb, "    \"requested\": true,\n");
        sb_append(&sb, "    \"passed\": ");
        sb_append_bool(&sb, report->pico4_identity_passed);
        sb_append(&sb, ",\n    \"status\": ");
        sb_append_json_string(
            &sb,
            frico_xr_pico4_identity_status_to_string(report->pico4_identity_status)
        );
        sb_append(&sb, ",\n    \"matched_runtime_profile\": ");
        if (report->pico4_identity_passed) {
            sb_append(&sb, "\"pico4_monado_openxr\"");
        } else {
            sb_append(&sb, "null");
        }
        sb_append(&sb, ",\n    \"evidence_source\": \"openxr_loader_runtime_and_system_properties\"");
        sb_append(&sb, ",\n    \"physical_tracking_or_rendering_verified\": false");
        sb_append(&sb, ",\n    \"scope_note\": \"Opt-in exact match against pinned upstream pico4-monado OpenXR runtimeName and systemName via loader API only; rejects simulated, dummy, mock, unknown, and other hardware names. Identity alone does not verify physical tracking, controller input, rendering, or panel scanout; proprietary SteamVR and stock PICO OS OpenXR identities remain unverified.\"\n");
        sb_append(&sb, "  },\n");
    }

    // validation_scope
    sb_append(&sb, "  \"validation_scope\": {\n");
    sb_append(&sb, "    \"verified\": [\n");
    sb_append(&sb, "      \"openxr_loader_discovery_and_negotiation\",\n");
    sb_append(&sb, "      \"runtime_name_version_and_api_level\",\n");
    sb_append(&sb, "      \"hmd_form_factor_availability_api\",\n");
    sb_append(&sb, "      \"runtime_reported_tracking_capability_flags\",\n");
    sb_append(&sb, "      \"runtime_reported_stereo_view_recommended_and_max_render_sizes\",\n");
    sb_append(&sb, "      \"runtime_advertised_extensions_and_interaction_profile_schemas\",\n");
    sb_append(&sb, "      \"runtime_reported_refresh_rates_if_headless_supported\"");
    if (report->pico4_identity_requested) {
        sb_append(&sb, ",\n      \"pico4_openxr_runtime_and_system_identity_check\"\n");
    } else {
        sb_append(&sb, "\n");
    }
    sb_append(&sb, "    ],\n");
    sb_append(&sb, "    \"not_verified\": [\n");
    sb_append(&sb, "      \"live_6dof_or_3dof_pose_tracking_accuracy_or_drift\",\n");
    sb_append(&sb, "      \"camera_feeds_slam_passthrough_or_room_guardian_data\",\n");
    sb_append(&sb, "      \"physical_controller_pairing_button_input_or_haptics\",\n");
    sb_append(&sb, "      \"graphics_session_vulkan_opengl_swapchain_rendering_or_compositor_output\",\n");
    sb_append(&sb, "      \"physical_panel_resolution_optics_ipd_or_actual_scanout_refresh_rate\"\n");
    sb_append(&sb, "    ],\n");
    sb_append(&sb, "    \"privacy_and_safety\": {\n");
    sb_append(&sb, "      \"read_only_no_settings_changes\": true,\n");
    sb_append(&sb, "      \"omits_device_and_system_identifiers\": true,\n");
    sb_append(&sb, "      \"no_camera_pose_or_room_queries\": true");
    if (report->pico4_identity_requested) {
        sb_append(&sb, ",\n      \"omits_raw_runtime_and_system_names\": true\n");
    } else {
        sb_append(&sb, "\n");
    }
    sb_append(&sb, "    }\n");
    sb_append(&sb, "  }\n");
    sb_append(&sb, "}\n");

    if (sb.oom) {
        free(sb.data);
        return NULL;
    }
    return sb.data;
}

static void append_highlight_group_text(
    StrBuf *sb,
    const FricoXrReport *report,
    const char *label,
    const char *const *names,
    size_t count
) {
    sb_appendf(sb, "  %s:\n", label);
    for (size_t i = 0; i < count; ++i) {
        const FricoXrExtensionEntry *ext = frico_xr_find_extension(report, names[i]);
        if (ext != NULL) {
            sb_appendf(sb, "    [YES] %s (v%u)\n", names[i], (unsigned int)ext->version);
        } else {
            sb_appendf(sb, "    [no ] %s\n", names[i]);
        }
    }
}

char *frico_xr_format_text(const FricoXrReport *report) {
    if (report == NULL) {
        return NULL;
    }

    StrBuf sb;
    sb_init(&sb);

    sb_appendf(&sb, "Frico OpenXR Capability Probe (schema %s, target %s)\n",
               FRICO_XR_SCHEMA_VERSION, frico_xr_target_platform());
    sb_append(&sb, "=================================================================\n");
    sb_appendf(
        &sb,
        "Loader:  mode=%s available=%s status=%s\n",
        frico_xr_loader_mode_to_string(report->loader_mode),
        report->loader_available ? "true" : "false",
        frico_xr_loader_status_to_string(report->loader_status)
    );
    if (report->android_init_attempted) {
        sb_appendf(
            &sb,
            "Android: xrInitializeLoaderKHR=%s\n",
            frico_xr_result_to_string(report->android_init_result)
        );
    }

    sb_appendf(&sb, "Runtime: available=%s", report->runtime_available ? "true" : "false");
    if (report->has_instance_properties) {
        if (report->pico4_identity_requested) {
            sb_appendf(
                &sb,
                " name=<omitted> version=%u.%u.%u",
                (unsigned int)report->runtime_version_major,
                (unsigned int)report->runtime_version_minor,
                (unsigned int)report->runtime_version_patch
            );
        } else {
            sb_appendf(
                &sb,
                " name=\"%s\" version=%u.%u.%u",
                report->runtime_name,
                (unsigned int)report->runtime_version_major,
                (unsigned int)report->runtime_version_minor,
                (unsigned int)report->runtime_version_patch
            );
        }
    }
    if (report->has_negotiated_api_version) {
        sb_appendf(
            &sb,
            " api=%u.%u",
            (unsigned int)report->negotiated_api_major,
            (unsigned int)report->negotiated_api_minor
        );
    }
    sb_append(&sb, "\n");
    if (!report->runtime_available) {
        if (report->has_enumerate_extensions_result) {
            sb_appendf(
                &sb,
                "  xrEnumerateInstanceExtensionProperties=%s\n",
                frico_xr_result_to_string(report->enumerate_extensions_result)
            );
        }
        if (report->has_create_instance_result) {
            sb_appendf(
                &sb,
                "  xrCreateInstance=%s\n",
                frico_xr_result_to_string(report->create_instance_result)
            );
        }
    }

    sb_appendf(
        &sb,
        "\nHMD Form Factor: available=%s (xrGetSystem=%s)\n",
        report->hmd_available ? "true" : "false",
        report->has_get_system_result
            ? frico_xr_result_to_string(report->get_system_result)
            : "not_called"
    );

    if (report->pico4_identity_requested) {
        sb_append(&sb, "\nPICO 4 Identity Check (--require-pico4, opt-in):\n");
        sb_appendf(&sb, "  passed:          %s\n", report->pico4_identity_passed ? "true" : "false");
        sb_appendf(
            &sb,
            "  status:          %s\n",
            frico_xr_pico4_identity_status_to_string(report->pico4_identity_status)
        );
        sb_appendf(
            &sb,
            "  matched_profile: %s\n",
            report->pico4_identity_passed ? "pico4_monado_openxr" : "none"
        );
        sb_append(&sb, "  evidence_source: openxr_loader_runtime_and_system_properties\n");
        sb_append(&sb, "  physical_proof:  false (identity only; NOT tracking, rendering, or scanout)\n");
    }

    sb_append(&sb, "\nReported Tracking Capabilities (API flags only, NOT live tracking):\n");
    sb_appendf(&sb, "  orientation_tracking:           %s\n", tristate_text(report->orientation_tracking));
    sb_appendf(&sb, "  position_tracking:              %s\n", tristate_text(report->position_tracking));
    sb_appendf(&sb, "  hand_tracking_supported:        %s\n", tristate_text(report->hand_tracking_supported));
    sb_appendf(&sb, "  eye_gaze_interaction_supported: %s\n", tristate_text(report->eye_gaze_interaction_supported));
    sb_appendf(&sb, "  user_presence_supported:        %s\n", tristate_text(report->user_presence_supported));

    if (report->has_system_properties) {
        sb_appendf(
            &sb,
            "  max_swapchain_image:            %ux%u (max_layers=%u)\n",
            (unsigned int)report->max_swapchain_image_width,
            (unsigned int)report->max_swapchain_image_height,
            (unsigned int)report->max_layer_count
        );
    }

    sb_append(&sb, "\nStereo View Configuration (recommended render sizes, NOT physical panel validation):\n");
    sb_appendf(&sb, "  primary_stereo_available: %s\n", report->primary_stereo_available ? "true" : "false");
    if (report->has_stereo_properties) {
        sb_appendf(&sb, "  fov_mutable:              %s\n", report->stereo_fov_mutable ? "true" : "false");
    }
    if (report->blend_mode_count > 0) {
        sb_append(&sb, "  environment_blend_modes:  ");
        for (uint32_t i = 0; i < report->blend_mode_count; ++i) {
            if (i > 0) {
                sb_append(&sb, ", ");
            }
            sb_append(&sb, frico_xr_blend_mode_to_string(report->blend_modes[i]));
        }
        sb_append(&sb, "\n");
    }
    for (uint32_t i = 0; i < report->stereo_view_count; ++i) {
        const FricoXrViewReport *v = &report->stereo_views[i];
        sb_appendf(
            &sb,
            "  view[%u]: recommended=%ux%u (samples=%u), max=%ux%u (samples=%u)\n",
            (unsigned int)i,
            (unsigned int)v->recommended_image_rect_width,
            (unsigned int)v->recommended_image_rect_height,
            (unsigned int)v->recommended_swapchain_sample_count,
            (unsigned int)v->max_image_rect_width,
            (unsigned int)v->max_image_rect_height,
            (unsigned int)v->max_swapchain_sample_count
        );
    }

    sb_append(&sb, "\nDisplay Refresh Rate (read-only API query, NOT physical panel scanout):\n");
    sb_appendf(
        &sb,
        "  XR_FB_display_refresh_rate: %s\n",
        report->refresh_rate_extension_advertised ? "advertised" : "absent"
    );
    sb_appendf(
        &sb,
        "  XR_MND_headless:            %s\n",
        report->headless_extension_advertised ? "advertised" : "absent"
    );
    sb_appendf(
        &sb,
        "  query_status:               %s",
        frico_xr_refresh_status_to_string(report->refresh_query_status)
    );
    if (report->has_refresh_xr_result) {
        sb_appendf(&sb, " (%s)", frico_xr_result_to_string(report->refresh_xr_result));
    }
    sb_append(&sb, "\n");
    if (report->refresh_rate_count > 0) {
        sb_append(&sb, "  supported_rates_hz:         ");
        for (uint32_t i = 0; i < report->refresh_rate_count; ++i) {
            if (i > 0) {
                sb_append(&sb, ", ");
            }
            sb_append_hz(&sb, report->refresh_rates_hz[i]);
            sb_append(&sb, " Hz");
        }
        sb_append(&sb, "\n");
    }
    if (report->has_current_refresh_rate) {
        sb_append(&sb, "  current_rate_hz:            ");
        sb_append_hz(&sb, report->current_refresh_rate_hz);
        sb_append(&sb, " Hz\n");
    }

    sb_appendf(&sb, "\nRuntime-Advertised Extensions (total=%u%s):\n",
               (unsigned int)report->extension_count,
               report->extensions_truncated ? ", truncated" : "");
    append_highlight_group_text(
        &sb,
        report,
        "Display Refresh",
        k_ext_display_refresh,
        sizeof(k_ext_display_refresh) / sizeof(k_ext_display_refresh[0])
    );
    append_highlight_group_text(
        &sb,
        report,
        "Controller & Interaction",
        k_ext_controller_interaction,
        sizeof(k_ext_controller_interaction) / sizeof(k_ext_controller_interaction[0])
    );
    append_highlight_group_text(
        &sb,
        report,
        "Tracking & Spaces",
        k_ext_tracking_spaces,
        sizeof(k_ext_tracking_spaces) / sizeof(k_ext_tracking_spaces[0])
    );
    append_highlight_group_text(
        &sb,
        report,
        "Session & Platform",
        k_ext_session_platform,
        sizeof(k_ext_session_platform) / sizeof(k_ext_session_platform[0])
    );

    sb_append(&sb, "\nInteraction Profile Schema Checks (API schema only, NOT live controller input):\n");
    for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
        const FricoXrProfileCheck *pc = &report->profile_checks[i];
        sb_appendf(
            &sb,
            "  %-50s %s",
            pc->profile_path,
            frico_xr_profile_status_to_string(pc->status)
        );
        if (pc->has_xr_result) {
            sb_appendf(&sb, " (%s)", frico_xr_result_to_string(pc->xr_result));
        }
        sb_append(&sb, "\n");
    }

    sb_append(&sb, "\nScope & Privacy Guarantees:\n");
    sb_append(&sb, "  - Read-only OpenXR query; never changes active runtime or display refresh rate.\n");
    sb_append(&sb, "  - Omits systemId, vendorId, systemName, serials, camera feeds, poses, and room data.\n");
    if (report->pico4_identity_requested) {
        sb_append(&sb, "  - Opt-in --require-pico4 mode omits raw runtime and system names from output.\n");
    }
    sb_append(&sb, "  - Does NOT verify live 6DoF tracking, paired controllers, Vulkan/GL rendering, or panel scanout.\n");

    if (sb.oom) {
        free(sb.data);
        return NULL;
    }
    return sb.data;
}
