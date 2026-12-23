// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Isolated Linux OpenXR controller action pipeline verifier for PICO 4
// (/interaction_profiles/bytedance/pico4_controller).
//
// Exercises real Khronos libopenxr_loader.so + runtime APIs via dlopen without
// a graphics swapchain (XR_MND_headless + XR_KHR_convert_timespec_time +
// XR_BD_controller_interaction / OpenXR 1.1):
//   - Left/right button, trigger (click + float value), and grip/aim pose actions
//   - Deliberately unbound control action
//   - xrSuggestInteractionProfileBindings -> xrAttachSessionActionSets ->
//     xrBeginSession -> xrPollEvent(FOCUSED) -> xrSyncActions ->
//     xrGetCurrentInteractionProfile -> xrGetActionState{Boolean,Float,Pose} ->
//     xrCreateActionSpace -> xrLocateSpace
//   - Negative controls for missing/wrong profile bindings, unfocused session
//     sync, duplicate attach, suggest-after-attach, action type mismatch, and
//     unattached action sets.
//
// Privacy & safety invariants:
//   - Read-only OpenXR client; never invokes haptics or binds /output/haptic.
//   - Never emits raw runtimeName, systemName, systemId, vendorId, serials,
//     host filesystem paths, or raw pose position/orientation coordinates.
//   - Never presents emulated/simulated state as physical PICO 4 hardware.

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <dlfcn.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define XR_NO_PROTOTYPES
#define XR_USE_TIMESPEC
#include <openxr/openxr.h>
#include <openxr/openxr_platform.h>

#ifndef XR_API_VERSION_1_0
#define XR_API_VERSION_1_0 XR_MAKE_VERSION(1, 0, 0)
#endif
#ifndef XR_API_VERSION_1_1
#define XR_API_VERSION_1_1 XR_MAKE_VERSION(1, 1, 0)
#endif

static const char k_profile_pico4[] = "/interaction_profiles/bytedance/pico4_controller";
static const char k_profile_wmr[] = "/interaction_profiles/microsoft/motion_controller";
static const char k_profile_simple[] = "/interaction_profiles/khr/simple_controller";
static const char k_monado_rt_prefix[] = "Monado(XRT) by Collabora et al '";
static const char k_monado_sim_sys[] = "Monado: Simulated HMD";
static const char k_monado_pico4_sys[] = "Monado: PICO 4";

typedef enum ControllerMode {
    MODE_PICO4_ONLY = 0,
    MODE_PICO4_SIMULATED_FALLBACK = 1,
    MODE_NEGATIVE_NO_BD_EXT = 2,
    MODE_NEGATIVE_PROFILES = 3,
    MODE_NEGATIVE_SEQUENCES = 4
} ControllerMode;

typedef struct BoolActionReport {
    bool queried;
    XrResult result;
    bool is_active;
    bool current_state;
    bool changed_since_last_sync;
} BoolActionReport;

typedef struct FloatActionReport {
    bool queried;
    XrResult result;
    bool is_active;
    bool value_finite;
    bool value_in_unit_range;
    bool changed_since_last_sync;
} FloatActionReport;

typedef struct PoseActionReport {
    bool state_queried;
    XrResult state_result;
    bool is_active;
    bool space_created;
    XrResult space_create_result;
    bool located;
    XrResult locate_result;
    bool orientation_valid;
    bool position_valid;
    bool orientation_tracked;
    bool position_tracked;
    bool pose_math_valid;
} PoseActionReport;

typedef struct HandReport {
    bool profile_queried;
    XrResult profile_result;
    const char *active_profile_token; // allowlisted standardized profile token or NULL
    BoolActionReport primary_button;   // left: x/click, right: a/click
    BoolActionReport secondary_button; // left: y/click, right: b/click
    BoolActionReport menu_button;      // left/right: menu/click
    BoolActionReport trigger_click;    // left/right: trigger/click
    FloatActionReport trigger_value;   // left/right: trigger/value
    PoseActionReport grip_pose;        // left/right: grip/pose
    PoseActionReport aim_pose;         // left/right: aim/pose
} HandReport;

static const char *classify_runtime_identity(const char *runtime_name, size_t max_len) {
    if (runtime_name == NULL || memchr(runtime_name, '\0', max_len) == NULL) {
        return "missing_or_malformed";
    }
    size_t prefix_len = sizeof(k_monado_rt_prefix) - 1u;
    size_t len = strlen(runtime_name);
    if (len > prefix_len + 1u &&
        strncmp(runtime_name, k_monado_rt_prefix, prefix_len) == 0 &&
        runtime_name[len - 1u] == '\'') {
        return "monado_openxr";
    }
    return "other_or_unknown";
}

static const char *classify_system_identity(const char *system_name, size_t max_len) {
    if (system_name == NULL || memchr(system_name, '\0', max_len) == NULL) {
        return "missing_or_malformed";
    }
    if (strcmp(system_name, k_monado_sim_sys) == 0) {
        return "simulated_monado_hmd";
    }
    if (strcmp(system_name, k_monado_pico4_sys) == 0) {
        return "pico4_monado_hmd";
    }
    return "other_or_unknown";
}

static const char k_profile_unresolved[] = "unresolved_non_null_profile";

static const char *classify_interaction_profile_token(const char *path_str) {
    if (path_str == NULL || path_str[0] == '\0') {
        return NULL;
    }
    if (strcmp(path_str, k_profile_pico4) == 0) {
        return k_profile_pico4;
    }
    if (strcmp(path_str, k_profile_wmr) == 0) {
        return k_profile_wmr;
    }
    if (strcmp(path_str, k_profile_simple) == 0) {
        return k_profile_simple;
    }
    return "other_interaction_profile";
}

// Resolves a queried current interaction profile path without ever conflating
// a failed/empty xrPathToString conversion on a non-null XrPath with XR_NULL_PATH.
static const char *resolve_interaction_profile_token(
    bool path_is_non_null,
    bool path_to_str_ok,
    const char *path_str
) {
    if (!path_is_non_null) {
        return NULL;
    }
    if (!path_to_str_ok) {
        return k_profile_unresolved;
    }
    const char *tok = classify_interaction_profile_token(path_str);
    return tok != NULL ? tok : k_profile_unresolved;
}

static bool validate_pose_math(const XrSpaceLocation *loc) {
    if (loc == NULL) {
        return false;
    }
    bool orient_valid = (loc->locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT) != 0;
    bool pos_valid = (loc->locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT) != 0;
    if (!orient_valid || !pos_valid) {
        return false;
    }
    const XrQuaternionf q = loc->pose.orientation;
    const XrVector3f p = loc->pose.position;
    if (!isfinite(q.x) || !isfinite(q.y) || !isfinite(q.z) || !isfinite(q.w)) {
        return false;
    }
    if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) {
        return false;
    }
    double norm_sq = (double)q.x * (double)q.x + (double)q.y * (double)q.y +
                     (double)q.z * (double)q.z + (double)q.w * (double)q.w;
    if (!isfinite(norm_sq) || norm_sq < 0.98 || norm_sq > 1.02) {
        return false;
    }
    // Sanity bound for finite local-space coordinates (not emitted).
    if (fabs((double)p.x) > 1000.0 || fabs((double)p.y) > 1000.0 || fabs((double)p.z) > 1000.0) {
        return false;
    }
    return true;
}

static const char *classify_controller_activation(
    bool pico4_bindings_accepted,
    bool sync_succeeded,
    bool simulated_hmd,
    const char *left_profile,
    const char *right_profile,
    bool any_action_active
) {
    if (!pico4_bindings_accepted || !sync_succeeded) {
        return "pipeline_incomplete";
    }
    if (!any_action_active) {
        if (left_profile == NULL && right_profile == NULL) {
            return "accepted_bindings_no_active_controllers";
        }
        return "accepted_bindings_profile_reported_no_active_inputs";
    }
    bool left_is_pico4 = (left_profile != NULL && strcmp(left_profile, k_profile_pico4) == 0);
    bool right_is_pico4 = (right_profile != NULL && strcmp(right_profile, k_profile_pico4) == 0);
    if (simulated_hmd) {
        if (left_is_pico4 || right_is_pico4) {
            return "emulated_simulated_pico4_profile_active";
        }
        return "emulated_simulated_fallback_active";
    }
    if (left_is_pico4 && right_is_pico4) {
        return "pico4_profile_active_non_simulated";
    }
    return "other_or_partial_profile_active";
}

#ifndef FRICO_XR_CONTROLLERS_NO_MAIN

static const char k_profile_unknown[] = "/interaction_profiles/frico/nonexistent_controller";

static const char *xr_result_to_str(XrResult r) {
    switch (r) {
        case XR_SUCCESS: return "XR_SUCCESS";
        case XR_TIMEOUT_EXPIRED: return "XR_TIMEOUT_EXPIRED";
        case XR_SESSION_LOSS_PENDING: return "XR_SESSION_LOSS_PENDING";
        case XR_EVENT_UNAVAILABLE: return "XR_EVENT_UNAVAILABLE";
        case XR_SPACE_BOUNDS_UNAVAILABLE: return "XR_SPACE_BOUNDS_UNAVAILABLE";
        case XR_SESSION_NOT_FOCUSED: return "XR_SESSION_NOT_FOCUSED";
        case XR_FRAME_DISCARDED: return "XR_FRAME_DISCARDED";
        case XR_ERROR_VALIDATION_FAILURE: return "XR_ERROR_VALIDATION_FAILURE";
        case XR_ERROR_RUNTIME_FAILURE: return "XR_ERROR_RUNTIME_FAILURE";
        case XR_ERROR_OUT_OF_MEMORY: return "XR_ERROR_OUT_OF_MEMORY";
        case XR_ERROR_API_VERSION_UNSUPPORTED: return "XR_ERROR_API_VERSION_UNSUPPORTED";
        case XR_ERROR_INITIALIZATION_FAILED: return "XR_ERROR_INITIALIZATION_FAILED";
        case XR_ERROR_FUNCTION_UNSUPPORTED: return "XR_ERROR_FUNCTION_UNSUPPORTED";
        case XR_ERROR_FEATURE_UNSUPPORTED: return "XR_ERROR_FEATURE_UNSUPPORTED";
        case XR_ERROR_EXTENSION_NOT_PRESENT: return "XR_ERROR_EXTENSION_NOT_PRESENT";
        case XR_ERROR_LIMIT_REACHED: return "XR_ERROR_LIMIT_REACHED";
        case XR_ERROR_SIZE_INSUFFICIENT: return "XR_ERROR_SIZE_INSUFFICIENT";
        case XR_ERROR_HANDLE_INVALID: return "XR_ERROR_HANDLE_INVALID";
        case XR_ERROR_INSTANCE_LOST: return "XR_ERROR_INSTANCE_LOST";
        case XR_ERROR_SESSION_RUNNING: return "XR_ERROR_SESSION_RUNNING";
        case XR_ERROR_SESSION_NOT_RUNNING: return "XR_ERROR_SESSION_NOT_RUNNING";
        case XR_ERROR_SESSION_LOST: return "XR_ERROR_SESSION_LOST";
        case XR_ERROR_SYSTEM_INVALID: return "XR_ERROR_SYSTEM_INVALID";
        case XR_ERROR_PATH_INVALID: return "XR_ERROR_PATH_INVALID";
        case XR_ERROR_PATH_COUNT_EXCEEDED: return "XR_ERROR_PATH_COUNT_EXCEEDED";
        case XR_ERROR_PATH_FORMAT_INVALID: return "XR_ERROR_PATH_FORMAT_INVALID";
        case XR_ERROR_PATH_UNSUPPORTED: return "XR_ERROR_PATH_UNSUPPORTED";
        case XR_ERROR_ACTION_TYPE_MISMATCH: return "XR_ERROR_ACTION_TYPE_MISMATCH";
        case XR_ERROR_FORM_FACTOR_UNSUPPORTED: return "XR_ERROR_FORM_FACTOR_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNAVAILABLE: return "XR_ERROR_FORM_FACTOR_UNAVAILABLE";
        case XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED:
            return "XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED";
        case XR_ERROR_REFERENCE_SPACE_UNSUPPORTED: return "XR_ERROR_REFERENCE_SPACE_UNSUPPORTED";
        case XR_ERROR_CALL_ORDER_INVALID: return "XR_ERROR_CALL_ORDER_INVALID";
        case XR_ERROR_ACTIONSET_NOT_ATTACHED: return "XR_ERROR_ACTIONSET_NOT_ATTACHED";
        case XR_ERROR_ACTIONSETS_ALREADY_ATTACHED: return "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED";
        case XR_ERROR_POSE_INVALID: return "XR_ERROR_POSE_INVALID";
        case XR_ERROR_RUNTIME_UNAVAILABLE: return "XR_ERROR_RUNTIME_UNAVAILABLE";
        case XR_ERROR_FILE_ACCESS_ERROR: return "XR_ERROR_FILE_ACCESS_ERROR";
        case XR_ERROR_FILE_CONTENTS_INVALID: return "XR_ERROR_FILE_CONTENTS_INVALID";
        case XR_ERROR_SESSION_NOT_READY: return "XR_ERROR_SESSION_NOT_READY";
        case XR_ERROR_SESSION_NOT_STOPPING: return "XR_ERROR_SESSION_NOT_STOPPING";
        case XR_ERROR_TIME_INVALID: return "XR_ERROR_TIME_INVALID";
        default: return "XR_RESULT_OTHER";
    }
}

static const char *session_state_to_str(XrSessionState s) {
    switch (s) {
        case XR_SESSION_STATE_UNKNOWN: return "UNKNOWN";
        case XR_SESSION_STATE_IDLE: return "IDLE";
        case XR_SESSION_STATE_READY: return "READY";
        case XR_SESSION_STATE_SYNCHRONIZED: return "SYNCHRONIZED";
        case XR_SESSION_STATE_VISIBLE: return "VISIBLE";
        case XR_SESSION_STATE_FOCUSED: return "FOCUSED";
        case XR_SESSION_STATE_STOPPING: return "STOPPING";
        case XR_SESSION_STATE_LOSS_PENDING: return "LOSS_PENDING";
        case XR_SESSION_STATE_EXITING: return "EXITING";
        default: return "OTHER";
    }
}

static const char *mode_to_str(ControllerMode mode) {
    switch (mode) {
        case MODE_PICO4_ONLY: return "pico4-only";
        case MODE_PICO4_SIMULATED_FALLBACK: return "pico4-simulated-fallback";
        case MODE_NEGATIVE_NO_BD_EXT: return "negative-no-bd-ext";
        case MODE_NEGATIVE_PROFILES: return "negative-profiles";
        case MODE_NEGATIVE_SEQUENCES: return "negative-sequences";
        default: return "unknown";
    }
}

static bool resolve_xr(
    PFN_xrGetInstanceProcAddr gipa,
    XrInstance inst,
    const char *name,
    PFN_xrVoidFunction *out_fn
) {
    *out_fn = NULL;
    if (gipa == NULL) {
        return false;
    }
    XrResult r = gipa(inst, name, out_fn);
    return XR_SUCCEEDED(r) && (*out_fn != NULL);
}

static void print_json_str_or_null(const char *s) {
    if (s == NULL) {
        fputs("null", stdout);
        return;
    }
    fputc('"', stdout);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        unsigned char c = *p;
        if (c == '"') {
            fputs("\\\"", stdout);
        } else if (c == '\\') {
            fputs("\\\\", stdout);
        } else if (c >= 0x20u && c != 0x7fu) {
            fputc((int)c, stdout);
        }
    }
    fputc('"', stdout);
}

static void print_xr_res_json(bool has_res, XrResult r) {
    if (!has_res) {
        fputs("null", stdout);
    } else {
        print_json_str_or_null(xr_result_to_str(r));
    }
}

static void print_bool_action_json(const char *indent, const BoolActionReport *a) {
    printf("%s{\n", indent);
    printf("%s  \"queried\": %s,\n", indent, a->queried ? "true" : "false");
    printf("%s  \"result\": ", indent);
    print_xr_res_json(a->queried, a->result);
    printf(",\n%s  \"is_active\": %s,\n", indent, a->is_active ? "true" : "false");
    printf("%s  \"current_state\": %s,\n", indent, a->current_state ? "true" : "false");
    printf("%s  \"changed_since_last_sync\": %s\n", indent, a->changed_since_last_sync ? "true" : "false");
    printf("%s}", indent);
}

static void print_float_action_json(const char *indent, const FloatActionReport *a) {
    printf("%s{\n", indent);
    printf("%s  \"queried\": %s,\n", indent, a->queried ? "true" : "false");
    printf("%s  \"result\": ", indent);
    print_xr_res_json(a->queried, a->result);
    printf(",\n%s  \"is_active\": %s,\n", indent, a->is_active ? "true" : "false");
    printf("%s  \"value_finite\": %s,\n", indent, a->value_finite ? "true" : "false");
    printf("%s  \"value_in_unit_range\": %s,\n", indent, a->value_in_unit_range ? "true" : "false");
    printf("%s  \"changed_since_last_sync\": %s\n", indent, a->changed_since_last_sync ? "true" : "false");
    printf("%s}", indent);
}

static void print_pose_action_json(const char *indent, const PoseActionReport *a) {
    printf("%s{\n", indent);
    printf("%s  \"state_queried\": %s,\n", indent, a->state_queried ? "true" : "false");
    printf("%s  \"state_result\": ", indent);
    print_xr_res_json(a->state_queried, a->state_result);
    printf(",\n%s  \"is_active\": %s,\n", indent, a->is_active ? "true" : "false");
    printf("%s  \"space_created\": %s,\n", indent, a->space_created ? "true" : "false");
    printf("%s  \"space_create_result\": ", indent);
    print_xr_res_json(a->space_created || a->space_create_result != XR_SUCCESS, a->space_create_result);
    printf(",\n%s  \"located\": %s,\n", indent, a->located ? "true" : "false");
    printf("%s  \"locate_result\": ", indent);
    print_xr_res_json(a->located, a->locate_result);
    printf(",\n%s  \"orientation_valid\": %s,\n", indent, a->orientation_valid ? "true" : "false");
    printf("%s  \"position_valid\": %s,\n", indent, a->position_valid ? "true" : "false");
    printf("%s  \"orientation_tracked\": %s,\n", indent, a->orientation_tracked ? "true" : "false");
    printf("%s  \"position_tracked\": %s,\n", indent, a->position_tracked ? "true" : "false");
    printf("%s  \"pose_math_valid\": %s\n", indent, a->pose_math_valid ? "true" : "false");
    printf("%s}", indent);
}

static void print_hand_json(const char *name, const HandReport *h, bool trailing_comma) {
    printf("    \"%s\": {\n", name);
    printf("      \"profile_queried\": %s,\n", h->profile_queried ? "true" : "false");
    printf("      \"profile_result\": ");
    print_xr_res_json(h->profile_queried, h->profile_result);
    printf(",\n      \"current_interaction_profile\": ");
    print_json_str_or_null(h->active_profile_token);
    printf(",\n      \"primary_button\":\n");
    print_bool_action_json("        ", &h->primary_button);
    printf(",\n      \"secondary_button\":\n");
    print_bool_action_json("        ", &h->secondary_button);
    printf(",\n      \"menu_button\":\n");
    print_bool_action_json("        ", &h->menu_button);
    printf(",\n      \"trigger_click\":\n");
    print_bool_action_json("        ", &h->trigger_click);
    printf(",\n      \"trigger_value\":\n");
    print_float_action_json("        ", &h->trigger_value);
    printf(",\n      \"grip_pose\":\n");
    print_pose_action_json("        ", &h->grip_pose);
    printf(",\n      \"aim_pose\":\n");
    print_pose_action_json("        ", &h->aim_pose);
    printf("\n    }%s\n", trailing_comma ? "," : "");
}

static void query_bool_action(
    PFN_xrGetActionStateBoolean pfn,
    XrSession session,
    XrAction action,
    XrPath subaction_path,
    BoolActionReport *out
) {
    memset(out, 0, sizeof(*out));
    XrActionStateGetInfo gi;
    memset(&gi, 0, sizeof(gi));
    gi.type = XR_TYPE_ACTION_STATE_GET_INFO;
    gi.action = action;
    gi.subactionPath = subaction_path;

    XrActionStateBoolean st;
    memset(&st, 0, sizeof(st));
    st.type = XR_TYPE_ACTION_STATE_BOOLEAN;

    out->queried = true;
    out->result = pfn(session, &gi, &st);
    if (XR_SUCCEEDED(out->result)) {
        out->is_active = (st.isActive == XR_TRUE);
        out->current_state = (st.currentState == XR_TRUE);
        out->changed_since_last_sync = (st.changedSinceLastSync == XR_TRUE);
    }
}

static void query_float_action(
    PFN_xrGetActionStateFloat pfn,
    XrSession session,
    XrAction action,
    XrPath subaction_path,
    FloatActionReport *out
) {
    memset(out, 0, sizeof(*out));
    XrActionStateGetInfo gi;
    memset(&gi, 0, sizeof(gi));
    gi.type = XR_TYPE_ACTION_STATE_GET_INFO;
    gi.action = action;
    gi.subactionPath = subaction_path;

    XrActionStateFloat st;
    memset(&st, 0, sizeof(st));
    st.type = XR_TYPE_ACTION_STATE_FLOAT;

    out->queried = true;
    out->result = pfn(session, &gi, &st);
    if (XR_SUCCEEDED(out->result)) {
        out->is_active = (st.isActive == XR_TRUE);
        out->value_finite = isfinite(st.currentState) != 0;
        out->value_in_unit_range =
            out->value_finite && st.currentState >= 0.0f && st.currentState <= 1.0f;
        out->changed_since_last_sync = (st.changedSinceLastSync == XR_TRUE);
    }
}

static void query_pose_action(
    PFN_xrGetActionStatePose pfn_pose,
    PFN_xrCreateActionSpace pfn_create_space,
    PFN_xrLocateSpace pfn_locate,
    PFN_xrDestroySpace pfn_destroy_space,
    XrSession session,
    XrAction action,
    XrPath subaction_path,
    XrSpace base_space,
    XrTime locate_time,
    PoseActionReport *out
) {
    memset(out, 0, sizeof(*out));
    XrActionStateGetInfo gi;
    memset(&gi, 0, sizeof(gi));
    gi.type = XR_TYPE_ACTION_STATE_GET_INFO;
    gi.action = action;
    gi.subactionPath = subaction_path;

    XrActionStatePose st;
    memset(&st, 0, sizeof(st));
    st.type = XR_TYPE_ACTION_STATE_POSE;

    out->state_queried = true;
    out->state_result = pfn_pose(session, &gi, &st);
    if (XR_SUCCEEDED(out->state_result)) {
        out->is_active = (st.isActive == XR_TRUE);
    }

    XrActionSpaceCreateInfo spci;
    memset(&spci, 0, sizeof(spci));
    spci.type = XR_TYPE_ACTION_SPACE_CREATE_INFO;
    spci.action = action;
    spci.subactionPath = subaction_path;
    spci.poseInActionSpace.orientation.w = 1.0f;

    XrSpace action_space = XR_NULL_HANDLE;
    out->space_create_result = pfn_create_space(session, &spci, &action_space);
    if (XR_SUCCEEDED(out->space_create_result) && action_space != XR_NULL_HANDLE) {
        out->space_created = true;
        if (base_space != XR_NULL_HANDLE && locate_time > 0) {
            XrSpaceLocation loc;
            memset(&loc, 0, sizeof(loc));
            loc.type = XR_TYPE_SPACE_LOCATION;
            out->located = true;
            out->locate_result = pfn_locate(action_space, base_space, locate_time, &loc);
            if (XR_SUCCEEDED(out->locate_result)) {
                out->orientation_valid =
                    (loc.locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT) != 0;
                out->position_valid =
                    (loc.locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT) != 0;
                out->orientation_tracked =
                    (loc.locationFlags & XR_SPACE_LOCATION_ORIENTATION_TRACKED_BIT) != 0;
                out->position_tracked =
                    (loc.locationFlags & XR_SPACE_LOCATION_POSITION_TRACKED_BIT) != 0;
                out->pose_math_valid = validate_pose_math(&loc);
            }
        }
        if (pfn_destroy_space != NULL) {
            (void)pfn_destroy_space(action_space);
        }
    }
}

static bool hand_queries_succeeded(const HandReport *h) {
    bool profile_resolved =
        (h->active_profile_token == NULL ||
         strcmp(h->active_profile_token, k_profile_unresolved) != 0);
    return h->profile_queried && XR_SUCCEEDED(h->profile_result) && profile_resolved &&
           h->primary_button.queried && XR_SUCCEEDED(h->primary_button.result) &&
           h->secondary_button.queried && XR_SUCCEEDED(h->secondary_button.result) &&
           h->menu_button.queried && XR_SUCCEEDED(h->menu_button.result) &&
           h->trigger_click.queried && XR_SUCCEEDED(h->trigger_click.result) &&
           h->trigger_value.queried && XR_SUCCEEDED(h->trigger_value.result) &&
           h->trigger_value.value_finite &&
           h->grip_pose.state_queried && XR_SUCCEEDED(h->grip_pose.state_result) &&
           h->grip_pose.space_created && h->grip_pose.located && XR_SUCCEEDED(h->grip_pose.locate_result) &&
           h->aim_pose.state_queried && XR_SUCCEEDED(h->aim_pose.state_result) &&
           h->aim_pose.space_created && h->aim_pose.located && XR_SUCCEEDED(h->aim_pose.locate_result);
}

static bool has_extension(const XrExtensionProperties *exts, uint32_t count, const char *name) {
    for (uint32_t i = 0; i < count; ++i) {
        if (strcmp(exts[i].extensionName, name) == 0) {
            return true;
        }
    }
    return false;
}

static void print_usage(FILE *out) {
    fprintf(
        out,
        "Usage: frico-xr-controller-actions [OPTIONS]\n"
        "\n"
        "Read-only OpenXR controller action pipeline verifier for PICO 4.\n"
        "Never activates haptics or emits raw poses, serials, or paths.\n"
        "\n"
        "Options:\n"
        "  --mode <pico4-only|pico4-simulated-fallback|negative-no-bd-ext|negative-profiles|negative-sequences>\n"
        "                                 Execution mode (default: pico4-only)\n"
        "  --allow-simulated-fallback-profile\n"
        "                                 Explicit opt-in required for pico4-simulated-fallback\n"
        "  --loader <path>                Override libopenxr_loader.so path (never emitted)\n"
        "  -h, --help                     Show this help and exit\n"
    );
}

int main(int argc, char **argv) {
    ControllerMode mode = MODE_PICO4_ONLY;
    bool allow_sim_fallback = false;
    const char *loader_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--mode") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --mode requires an argument\n");
                return 2;
            }
            ++i;
            if (strcmp(argv[i], "pico4-only") == 0) {
                mode = MODE_PICO4_ONLY;
            } else if (strcmp(argv[i], "pico4-simulated-fallback") == 0) {
                mode = MODE_PICO4_SIMULATED_FALLBACK;
            } else if (strcmp(argv[i], "negative-no-bd-ext") == 0) {
                mode = MODE_NEGATIVE_NO_BD_EXT;
            } else if (strcmp(argv[i], "negative-profiles") == 0) {
                mode = MODE_NEGATIVE_PROFILES;
            } else if (strcmp(argv[i], "negative-sequences") == 0) {
                mode = MODE_NEGATIVE_SEQUENCES;
            } else {
                fprintf(stderr, "error: unknown mode '%s'\n", argv[i]);
                return 2;
            }
            continue;
        }
        if (strcmp(argv[i], "--allow-simulated-fallback-profile") == 0) {
            allow_sim_fallback = true;
            continue;
        }
        if (strcmp(argv[i], "--loader") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --loader requires a path\n");
                return 2;
            }
            loader_path = argv[++i];
            continue;
        }
        fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
        return 2;
    }

    if (mode == MODE_PICO4_SIMULATED_FALLBACK && !allow_sim_fallback) {
        fprintf(
            stderr,
            "error: --mode pico4-simulated-fallback requires explicit --allow-simulated-fallback-profile\n"
        );
        return 2;
    }

    // Report state
    bool loader_ok = false;
    bool has_enum_ext = false;
    XrResult enum_ext_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    uint32_t ext_count = 0;
    bool ext_headless_adv = false;
    bool ext_timespec_adv = false;
    bool ext_bd_ctrl_adv = false;

    bool has_create_inst = false;
    XrResult create_inst_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    uint16_t api_major = 0;
    uint16_t api_minor = 0;

    const char *runtime_class = "unavailable";
    char runtime_version_buf[32];
    runtime_version_buf[0] = '\0';
    bool has_get_sys = false;
    XrResult get_sys_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_sys_props = false;
    XrResult sys_props_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    const char *system_class = "unavailable";
    bool simulated_hmd = false;

    bool has_suggest_pico4 = false;
    XrResult suggest_pico4_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_suggest_fallback = false;
    XrResult suggest_fallback_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_create_session = false;
    XrResult create_session_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_attach = false;
    XrResult attach_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool saw_ready = false;
    bool saw_focused = false;
    bool saw_profile_changed = false;
    XrSessionState final_session_state = XR_SESSION_STATE_UNKNOWN;
    bool has_begin_session = false;
    XrResult begin_session_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_sync = false;
    XrResult sync_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_end_session = false;
    XrResult end_session_res = XR_ERROR_RUNTIME_UNAVAILABLE;

    HandReport hand_left;
    HandReport hand_right;
    BoolActionReport unbound_action;
    memset(&hand_left, 0, sizeof(hand_left));
    memset(&hand_right, 0, sizeof(hand_right));
    memset(&unbound_action, 0, sizeof(unbound_action));

    // Negative profile check results
    bool has_neg_no_bd_ext = false;
    XrResult neg_no_bd_ext_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_unknown_profile = false;
    XrResult neg_unknown_profile_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_wrong_hand_path = false;
    XrResult neg_wrong_hand_path_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_wrong_comp_path = false;
    XrResult neg_wrong_comp_path_res = XR_ERROR_RUNTIME_UNAVAILABLE;

    // Negative sequence check results
    bool has_neg_sync_before_attach = false;
    XrResult neg_sync_before_attach_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_profile_before_attach = false;
    XrResult neg_profile_before_attach_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_state_before_attach = false;
    XrResult neg_state_before_attach_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_attach_duplicate = false;
    XrResult neg_attach_duplicate_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_suggest_after_attach = false;
    XrResult neg_suggest_after_attach_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_sync_unfocused = false;
    XrResult neg_sync_unfocused_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool neg_unfocused_state_inactive = false;
    bool has_neg_type_mismatch = false;
    XrResult neg_type_mismatch_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_neg_sync_unattached_set = false;
    XrResult neg_sync_unattached_set_res = XR_ERROR_RUNTIME_UNAVAILABLE;

    const char *error_detail = NULL;
    bool overall_ok = false;

    void *dl = NULL;
    PFN_xrGetInstanceProcAddr gipa = NULL;
    XrInstance inst = XR_NULL_HANDLE;
    XrSession session = XR_NULL_HANDLE;
    XrSpace local_space = XR_NULL_HANDLE;
    XrActionSet aset = XR_NULL_HANDLE;
    XrActionSet unattached_aset = XR_NULL_HANDLE;
    PFN_xrDestroyInstance pfn_destroy_inst = NULL;
    PFN_xrDestroySession pfn_destroy_session = NULL;
    PFN_xrDestroySpace pfn_destroy_space = NULL;
    PFN_xrDestroyActionSet pfn_destroy_aset = NULL;
    PFN_xrRequestExitSession pfn_req_exit_session = NULL;
    PFN_xrPollEvent pfn_poll_event = NULL;
    PFN_xrEndSession pfn_end_session = NULL;
    bool session_begun = false;

    if (loader_path != NULL && loader_path[0] != '\0') {
        dl = dlopen(loader_path, RTLD_NOW | RTLD_LOCAL);
    } else {
        dl = dlopen("libopenxr_loader.so.1", RTLD_NOW | RTLD_LOCAL);
        if (dl == NULL) {
            dl = dlopen("libopenxr_loader.so", RTLD_NOW | RTLD_LOCAL);
        }
    }
    if (dl == NULL) {
        error_detail = "dlopen_openxr_loader_failed";
        goto emit_json;
    }

    void *sym = dlsym(dl, "xrGetInstanceProcAddr");
    if (sym == NULL) {
        error_detail = "dlsym_xrGetInstanceProcAddr_failed";
        goto emit_json;
    }
    memcpy(&gipa, &sym, sizeof(gipa));
    loader_ok = true;

    PFN_xrVoidFunction fn = NULL;
    if (!resolve_xr(gipa, XR_NULL_HANDLE, "xrEnumerateInstanceExtensionProperties", &fn)) {
        error_detail = "resolve_xrEnumerateInstanceExtensionProperties_failed";
        goto emit_json;
    }
    PFN_xrEnumerateInstanceExtensionProperties pfn_enum_ext =
        (PFN_xrEnumerateInstanceExtensionProperties)fn;

    enum_ext_res = pfn_enum_ext(NULL, 0, &ext_count, NULL);
    has_enum_ext = true;
    if (XR_FAILED(enum_ext_res)) {
        error_detail = "enumerate_instance_extensions_failed";
        goto emit_json;
    }

    if (ext_count > 0 && ext_count <= 2048u) {
        XrExtensionProperties *exts =
            (XrExtensionProperties *)calloc(ext_count, sizeof(XrExtensionProperties));
        if (exts == NULL) {
            error_detail = "alloc_extensions_failed";
            goto emit_json;
        }
        for (uint32_t i = 0; i < ext_count; ++i) {
            exts[i].type = XR_TYPE_EXTENSION_PROPERTIES;
        }
        uint32_t written = 0;
        enum_ext_res = pfn_enum_ext(NULL, ext_count, &written, exts);
        if (XR_SUCCEEDED(enum_ext_res)) {
            uint32_t n = written < ext_count ? written : ext_count;
            ext_headless_adv = has_extension(exts, n, "XR_MND_headless");
            ext_timespec_adv = has_extension(exts, n, "XR_KHR_convert_timespec_time");
            ext_bd_ctrl_adv = has_extension(exts, n, "XR_BD_controller_interaction");
        }
        free(exts);
        if (XR_FAILED(enum_ext_res)) {
            error_detail = "enumerate_instance_extensions_read_failed";
            goto emit_json;
        }
    }

    if (!resolve_xr(gipa, XR_NULL_HANDLE, "xrCreateInstance", &fn)) {
        error_detail = "resolve_xrCreateInstance_failed";
        goto emit_json;
    }
    PFN_xrCreateInstance pfn_create_inst = (PFN_xrCreateInstance)fn;

    if (!ext_headless_adv || (mode != MODE_NEGATIVE_NO_BD_EXT && !ext_bd_ctrl_adv)) {
        error_detail = "required_openxr_extensions_missing";
        goto emit_json;
    }

    const char *enabled_exts[3];
    uint32_t enabled_ext_count = 0;
    enabled_exts[enabled_ext_count++] = "XR_MND_headless";
    if (ext_timespec_adv) {
        enabled_exts[enabled_ext_count++] = "XR_KHR_convert_timespec_time";
    }
    if (mode != MODE_NEGATIVE_NO_BD_EXT) {
        enabled_exts[enabled_ext_count++] = "XR_BD_controller_interaction";
    }

    XrInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.type = XR_TYPE_INSTANCE_CREATE_INFO;
    snprintf(ici.applicationInfo.applicationName, sizeof(ici.applicationInfo.applicationName),
             "frico-xr-controller-actions");
    snprintf(ici.applicationInfo.engineName, sizeof(ici.applicationInfo.engineName), "frico");
    ici.applicationInfo.apiVersion = XR_API_VERSION_1_0;
    ici.enabledExtensionCount = enabled_ext_count;
    ici.enabledExtensionNames = enabled_exts;

    create_inst_res = pfn_create_inst(&ici, &inst);
    has_create_inst = true;
    if (XR_FAILED(create_inst_res)) {
        error_detail = "create_instance_failed";
        goto emit_json;
    }
    api_major = 1;
    api_minor = 0;

    if (resolve_xr(gipa, inst, "xrDestroyInstance", &fn)) {
        pfn_destroy_inst = (PFN_xrDestroyInstance)fn;
    }
    if (resolve_xr(gipa, inst, "xrDestroySession", &fn)) {
        pfn_destroy_session = (PFN_xrDestroySession)fn;
    }
    if (resolve_xr(gipa, inst, "xrDestroySpace", &fn)) {
        pfn_destroy_space = (PFN_xrDestroySpace)fn;
    }
    if (resolve_xr(gipa, inst, "xrDestroyActionSet", &fn)) {
        pfn_destroy_aset = (PFN_xrDestroyActionSet)fn;
    }
    if (resolve_xr(gipa, inst, "xrRequestExitSession", &fn)) {
        pfn_req_exit_session = (PFN_xrRequestExitSession)fn;
    }
    if (resolve_xr(gipa, inst, "xrEndSession", &fn)) {
        pfn_end_session = (PFN_xrEndSession)fn;
    }

    // Classify runtime without emitting raw runtimeName.
    if (resolve_xr(gipa, inst, "xrGetInstanceProperties", &fn)) {
        PFN_xrGetInstanceProperties pfn_gip = (PFN_xrGetInstanceProperties)fn;
        XrInstanceProperties ip;
        memset(&ip, 0, sizeof(ip));
        ip.type = XR_TYPE_INSTANCE_PROPERTIES;
        if (XR_SUCCEEDED(pfn_gip(inst, &ip))) {
            runtime_class = classify_runtime_identity(ip.runtimeName, sizeof(ip.runtimeName));
            snprintf(
                runtime_version_buf,
                sizeof(runtime_version_buf),
                "%u.%u.%u",
                (unsigned)XR_VERSION_MAJOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_MINOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_PATCH(ip.runtimeVersion)
            );
        }
    }

    // Resolve required OpenXR action & session entry points.
    PFN_xrGetSystem pfn_get_sys = resolve_xr(gipa, inst, "xrGetSystem", &fn) ? (PFN_xrGetSystem)fn : NULL;
    PFN_xrGetSystemProperties pfn_get_sys_props = resolve_xr(gipa, inst, "xrGetSystemProperties", &fn) ? (PFN_xrGetSystemProperties)fn : NULL;
    PFN_xrStringToPath pfn_str_to_path = resolve_xr(gipa, inst, "xrStringToPath", &fn) ? (PFN_xrStringToPath)fn : NULL;
    PFN_xrPathToString pfn_path_to_str = resolve_xr(gipa, inst, "xrPathToString", &fn) ? (PFN_xrPathToString)fn : NULL;
    PFN_xrCreateActionSet pfn_create_aset = resolve_xr(gipa, inst, "xrCreateActionSet", &fn) ? (PFN_xrCreateActionSet)fn : NULL;
    PFN_xrCreateAction pfn_create_act = resolve_xr(gipa, inst, "xrCreateAction", &fn) ? (PFN_xrCreateAction)fn : NULL;
    PFN_xrSuggestInteractionProfileBindings pfn_suggest = resolve_xr(gipa, inst, "xrSuggestInteractionProfileBindings", &fn) ? (PFN_xrSuggestInteractionProfileBindings)fn : NULL;
    PFN_xrCreateSession pfn_create_sess = resolve_xr(gipa, inst, "xrCreateSession", &fn) ? (PFN_xrCreateSession)fn : NULL;
    PFN_xrAttachSessionActionSets pfn_attach = resolve_xr(gipa, inst, "xrAttachSessionActionSets", &fn) ? (PFN_xrAttachSessionActionSets)fn : NULL;
    pfn_poll_event = resolve_xr(gipa, inst, "xrPollEvent", &fn) ? (PFN_xrPollEvent)fn : NULL;
    PFN_xrBeginSession pfn_begin_sess = resolve_xr(gipa, inst, "xrBeginSession", &fn) ? (PFN_xrBeginSession)fn : NULL;
    PFN_xrSyncActions pfn_sync = resolve_xr(gipa, inst, "xrSyncActions", &fn) ? (PFN_xrSyncActions)fn : NULL;
    PFN_xrGetCurrentInteractionProfile pfn_get_cur_prof = resolve_xr(gipa, inst, "xrGetCurrentInteractionProfile", &fn) ? (PFN_xrGetCurrentInteractionProfile)fn : NULL;
    PFN_xrGetActionStateBoolean pfn_get_bool = resolve_xr(gipa, inst, "xrGetActionStateBoolean", &fn) ? (PFN_xrGetActionStateBoolean)fn : NULL;
    PFN_xrGetActionStateFloat pfn_get_float = resolve_xr(gipa, inst, "xrGetActionStateFloat", &fn) ? (PFN_xrGetActionStateFloat)fn : NULL;
    PFN_xrGetActionStatePose pfn_get_pose = resolve_xr(gipa, inst, "xrGetActionStatePose", &fn) ? (PFN_xrGetActionStatePose)fn : NULL;
    PFN_xrCreateActionSpace pfn_create_act_space = resolve_xr(gipa, inst, "xrCreateActionSpace", &fn) ? (PFN_xrCreateActionSpace)fn : NULL;
    PFN_xrCreateReferenceSpace pfn_create_ref_space = resolve_xr(gipa, inst, "xrCreateReferenceSpace", &fn) ? (PFN_xrCreateReferenceSpace)fn : NULL;
    PFN_xrLocateSpace pfn_locate_space = resolve_xr(gipa, inst, "xrLocateSpace", &fn) ? (PFN_xrLocateSpace)fn : NULL;
    PFN_xrConvertTimespecTimeToTimeKHR pfn_conv_time =
        ext_timespec_adv && resolve_xr(gipa, inst, "xrConvertTimespecTimeToTimeKHR", &fn)
            ? (PFN_xrConvertTimespecTimeToTimeKHR)fn
            : NULL;

    if (!pfn_get_sys || !pfn_get_sys_props || !pfn_str_to_path || !pfn_path_to_str ||
        !pfn_create_aset || !pfn_create_act || !pfn_suggest || !pfn_create_sess ||
        !pfn_attach || !pfn_poll_event || !pfn_begin_sess || !pfn_sync ||
        !pfn_get_cur_prof || !pfn_get_bool || !pfn_get_float || !pfn_get_pose ||
        !pfn_create_act_space || !pfn_create_ref_space || !pfn_locate_space) {
        error_detail = "resolve_openxr_action_procs_failed";
        goto cleanup;
    }

    XrSystemGetInfo sgi;
    memset(&sgi, 0, sizeof(sgi));
    sgi.type = XR_TYPE_SYSTEM_GET_INFO;
    sgi.formFactor = XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY;
    XrSystemId sys_id = XR_NULL_SYSTEM_ID;
    get_sys_res = pfn_get_sys(inst, &sgi, &sys_id);
    has_get_sys = true;
    if (XR_FAILED(get_sys_res) || sys_id == XR_NULL_SYSTEM_ID) {
        error_detail = "get_system_failed";
        goto cleanup;
    }

    XrSystemProperties sp;
    memset(&sp, 0, sizeof(sp));
    sp.type = XR_TYPE_SYSTEM_PROPERTIES;
    sys_props_res = pfn_get_sys_props(inst, sys_id, &sp);
    has_sys_props = true;
    if (XR_SUCCEEDED(sys_props_res)) {
        system_class = classify_system_identity(sp.systemName, sizeof(sp.systemName));
        simulated_hmd = (strcmp(system_class, "simulated_monado_hmd") == 0);
    }

    // Create action set and left/right PICO 4 controller actions (read-only: zero haptic outputs).
    XrPath hand_left_path = XR_NULL_PATH;
    XrPath hand_right_path = XR_NULL_PATH;
    if (XR_FAILED(pfn_str_to_path(inst, "/user/hand/left", &hand_left_path)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right", &hand_right_path))) {
        error_detail = "hand_subaction_paths_failed";
        goto cleanup;
    }
    XrPath hands[2] = {hand_left_path, hand_right_path};

    XrActionSetCreateInfo asci;
    memset(&asci, 0, sizeof(asci));
    asci.type = XR_TYPE_ACTION_SET_CREATE_INFO;
    snprintf(asci.actionSetName, sizeof(asci.actionSetName), "pico4_ctrl_verify");
    snprintf(asci.localizedActionSetName, sizeof(asci.localizedActionSetName), "PICO 4 Controller Verify");
    if (XR_FAILED(pfn_create_aset(inst, &asci, &aset))) {
        error_detail = "create_action_set_failed";
        goto cleanup;
    }

    XrAction act_left_x = XR_NULL_HANDLE;
    XrAction act_left_y = XR_NULL_HANDLE;
    XrAction act_right_a = XR_NULL_HANDLE;
    XrAction act_right_b = XR_NULL_HANDLE;
    XrAction act_menu = XR_NULL_HANDLE;
    XrAction act_trig_click = XR_NULL_HANDLE;
    XrAction act_trig_value = XR_NULL_HANDLE;
    XrAction act_grip_pose = XR_NULL_HANDLE;
    XrAction act_aim_pose = XR_NULL_HANDLE;
    XrAction act_unbound = XR_NULL_HANDLE;

    XrActionCreateInfo aci;
    memset(&aci, 0, sizeof(aci));
    aci.type = XR_TYPE_ACTION_CREATE_INFO;
    aci.actionType = XR_ACTION_TYPE_BOOLEAN_INPUT;
    snprintf(aci.actionName, sizeof(aci.actionName), "left_x_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Left X");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_left_x))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "left_y_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Left Y");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_left_y))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "right_a_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Right A");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_right_a))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "right_b_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Right B");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_right_b))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "unbound_control_btn");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Unbound Control");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_unbound))) { error_detail = "create_action_failed"; goto cleanup; }

    aci.countSubactionPaths = 2;
    aci.subactionPaths = hands;
    snprintf(aci.actionName, sizeof(aci.actionName), "menu_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Menu");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_menu))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "trigger_click");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Trigger Click");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_trig_click))) { error_detail = "create_action_failed"; goto cleanup; }

    aci.actionType = XR_ACTION_TYPE_FLOAT_INPUT;
    snprintf(aci.actionName, sizeof(aci.actionName), "trigger_value");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Trigger Value");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_trig_value))) { error_detail = "create_action_failed"; goto cleanup; }

    aci.actionType = XR_ACTION_TYPE_POSE_INPUT;
    snprintf(aci.actionName, sizeof(aci.actionName), "grip_pose");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Grip Pose");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_grip_pose))) { error_detail = "create_action_failed"; goto cleanup; }

    snprintf(aci.actionName, sizeof(aci.actionName), "aim_pose");
    snprintf(aci.localizedActionName, sizeof(aci.localizedActionName), "Aim Pose");
    if (XR_FAILED(pfn_create_act(aset, &aci, &act_aim_pose))) { error_detail = "create_action_failed"; goto cleanup; }

    // Resolve PICO 4 interaction profile & component paths.
    XrPath p_pico4 = XR_NULL_PATH;
    XrPath p_lx = XR_NULL_PATH, p_ly = XR_NULL_PATH, p_ra = XR_NULL_PATH, p_rb = XR_NULL_PATH;
    XrPath p_lmenu = XR_NULL_PATH, p_rmenu = XR_NULL_PATH;
    XrPath p_ltclick = XR_NULL_PATH, p_rtclick = XR_NULL_PATH;
    XrPath p_ltval = XR_NULL_PATH, p_rtval = XR_NULL_PATH;
    XrPath p_lgrip = XR_NULL_PATH, p_rgrip = XR_NULL_PATH;
    XrPath p_laim = XR_NULL_PATH, p_raim = XR_NULL_PATH;

    if (XR_FAILED(pfn_str_to_path(inst, k_profile_pico4, &p_pico4)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/x/click", &p_lx)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/y/click", &p_ly)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/a/click", &p_ra)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/b/click", &p_rb)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/menu/click", &p_lmenu)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/menu/click", &p_rmenu)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/trigger/click", &p_ltclick)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/trigger/click", &p_rtclick)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/trigger/value", &p_ltval)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/trigger/value", &p_rtval)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/grip/pose", &p_lgrip)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/grip/pose", &p_rgrip)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/left/input/aim/pose", &p_laim)) ||
        XR_FAILED(pfn_str_to_path(inst, "/user/hand/right/input/aim/pose", &p_raim))) {
        error_detail = "string_to_path_failed";
        goto cleanup;
    }

    if (mode == MODE_NEGATIVE_NO_BD_EXT) {
        XrActionSuggestedBinding b_noext[1] = {{act_left_x, p_lx}};
        XrInteractionProfileSuggestedBinding sb_noext;
        memset(&sb_noext, 0, sizeof(sb_noext));
        sb_noext.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        sb_noext.interactionProfile = p_pico4;
        sb_noext.countSuggestedBindings = 1;
        sb_noext.suggestedBindings = b_noext;
        neg_no_bd_ext_res = pfn_suggest(inst, &sb_noext);
        has_neg_no_bd_ext = true;
        overall_ok = (neg_no_bd_ext_res == XR_ERROR_PATH_UNSUPPORTED);
        goto cleanup;
    }

    if (mode == MODE_NEGATIVE_PROFILES) {
        XrPath p_unknown = XR_NULL_PATH;
        XrPath p_left_a = XR_NULL_PATH;
        XrPath p_left_select = XR_NULL_PATH;
        (void)pfn_str_to_path(inst, k_profile_unknown, &p_unknown);
        (void)pfn_str_to_path(inst, "/user/hand/left/input/a/click", &p_left_a);
        (void)pfn_str_to_path(inst, "/user/hand/left/input/select/click", &p_left_select);

        XrActionSuggestedBinding b_unk[1] = {{act_left_x, p_lx}};
        XrInteractionProfileSuggestedBinding sb_unk;
        memset(&sb_unk, 0, sizeof(sb_unk));
        sb_unk.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        sb_unk.interactionProfile = p_unknown;
        sb_unk.countSuggestedBindings = 1;
        sb_unk.suggestedBindings = b_unk;
        neg_unknown_profile_res = pfn_suggest(inst, &sb_unk);
        has_neg_unknown_profile = true;

        XrActionSuggestedBinding b_wh[1] = {{act_left_x, p_left_a}};
        XrInteractionProfileSuggestedBinding sb_wh;
        memset(&sb_wh, 0, sizeof(sb_wh));
        sb_wh.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        sb_wh.interactionProfile = p_pico4;
        sb_wh.countSuggestedBindings = 1;
        sb_wh.suggestedBindings = b_wh;
        neg_wrong_hand_path_res = pfn_suggest(inst, &sb_wh);
        has_neg_wrong_hand_path = true;

        XrActionSuggestedBinding b_wc[1] = {{act_left_x, p_left_select}};
        XrInteractionProfileSuggestedBinding sb_wc;
        memset(&sb_wc, 0, sizeof(sb_wc));
        sb_wc.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        sb_wc.interactionProfile = p_pico4;
        sb_wc.countSuggestedBindings = 1;
        sb_wc.suggestedBindings = b_wc;
        neg_wrong_comp_path_res = pfn_suggest(inst, &sb_wc);
        has_neg_wrong_comp_path = true;

        overall_ok =
            has_neg_unknown_profile && neg_unknown_profile_res == XR_ERROR_PATH_UNSUPPORTED &&
            has_neg_wrong_hand_path && neg_wrong_hand_path_res == XR_ERROR_PATH_UNSUPPORTED &&
            has_neg_wrong_comp_path && neg_wrong_comp_path_res == XR_ERROR_PATH_UNSUPPORTED;
        goto cleanup;
    }

    // Suggest full PICO 4 bindings (both left & right hands; act_unbound intentionally omitted).
    XrActionSuggestedBinding pico4_bindings[] = {
        {act_left_x, p_lx},
        {act_left_y, p_ly},
        {act_right_a, p_ra},
        {act_right_b, p_rb},
        {act_menu, p_lmenu},
        {act_menu, p_rmenu},
        {act_trig_click, p_ltclick},
        {act_trig_click, p_rtclick},
        {act_trig_value, p_ltval},
        {act_trig_value, p_rtval},
        {act_grip_pose, p_lgrip},
        {act_grip_pose, p_rgrip},
        {act_aim_pose, p_laim},
        {act_aim_pose, p_raim}
    };
    XrInteractionProfileSuggestedBinding sb_pico4;
    memset(&sb_pico4, 0, sizeof(sb_pico4));
    sb_pico4.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
    sb_pico4.interactionProfile = p_pico4;
    sb_pico4.countSuggestedBindings =
        (uint32_t)(sizeof(pico4_bindings) / sizeof(pico4_bindings[0]));
    sb_pico4.suggestedBindings = pico4_bindings;

    suggest_pico4_res = pfn_suggest(inst, &sb_pico4);
    has_suggest_pico4 = true;
    if (XR_FAILED(suggest_pico4_res)) {
        error_detail = "suggest_pico4_bindings_failed";
        goto cleanup;
    }

    if (mode == MODE_PICO4_SIMULATED_FALLBACK) {
        XrPath p_wmr = XR_NULL_PATH;
        if (XR_FAILED(pfn_str_to_path(inst, k_profile_wmr, &p_wmr))) {
            error_detail = "wmr_profile_path_failed";
            goto cleanup;
        }
        XrActionSuggestedBinding wmr_bindings[] = {
            {act_menu, p_lmenu},
            {act_menu, p_rmenu},
            {act_trig_value, p_ltval},
            {act_trig_value, p_rtval},
            {act_grip_pose, p_lgrip},
            {act_grip_pose, p_rgrip},
            {act_aim_pose, p_laim},
            {act_aim_pose, p_raim}
        };
        XrInteractionProfileSuggestedBinding sb_wmr;
        memset(&sb_wmr, 0, sizeof(sb_wmr));
        sb_wmr.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        sb_wmr.interactionProfile = p_wmr;
        sb_wmr.countSuggestedBindings =
            (uint32_t)(sizeof(wmr_bindings) / sizeof(wmr_bindings[0]));
        sb_wmr.suggestedBindings = wmr_bindings;

        suggest_fallback_res = pfn_suggest(inst, &sb_wmr);
        has_suggest_fallback = true;
        if (XR_FAILED(suggest_fallback_res)) {
            error_detail = "suggest_simulated_fallback_bindings_failed";
            goto cleanup;
        }
    }

    // Create headless OpenXR session (no graphics binding needed for action pipeline checks).
    XrSessionCreateInfo sci;
    memset(&sci, 0, sizeof(sci));
    sci.type = XR_TYPE_SESSION_CREATE_INFO;
    sci.systemId = sys_id;
    create_session_res = pfn_create_sess(inst, &sci, &session);
    has_create_session = true;
    if (XR_FAILED(create_session_res) || session == XR_NULL_HANDLE) {
        error_detail = "create_session_failed";
        goto cleanup;
    }

    XrActiveActionSet active_set;
    memset(&active_set, 0, sizeof(active_set));
    active_set.actionSet = aset;
    active_set.subactionPath = XR_NULL_PATH;
    XrActionsSyncInfo sync_info;
    memset(&sync_info, 0, sizeof(sync_info));
    sync_info.type = XR_TYPE_ACTIONS_SYNC_INFO;
    sync_info.countActiveActionSets = 1;
    sync_info.activeActionSets = &active_set;

    if (mode == MODE_NEGATIVE_SEQUENCES) {
        // Create a second action set that will never be attached.
        XrActionSetCreateInfo asci2;
        memset(&asci2, 0, sizeof(asci2));
        asci2.type = XR_TYPE_ACTION_SET_CREATE_INFO;
        snprintf(asci2.actionSetName, sizeof(asci2.actionSetName), "unattached_set");
        snprintf(asci2.localizedActionSetName, sizeof(asci2.localizedActionSetName), "Unattached Set");
        if (XR_FAILED(pfn_create_aset(inst, &asci2, &unattached_aset))) {
            error_detail = "create_unattached_action_set_failed";
            goto cleanup;
        }

        // 1. Sync / profile / state before attach -> XR_ERROR_ACTIONSET_NOT_ATTACHED.
        neg_sync_before_attach_res = pfn_sync(session, &sync_info);
        has_neg_sync_before_attach = true;

        XrInteractionProfileState ips0;
        memset(&ips0, 0, sizeof(ips0));
        ips0.type = XR_TYPE_INTERACTION_PROFILE_STATE;
        neg_profile_before_attach_res = pfn_get_cur_prof(session, hand_left_path, &ips0);
        has_neg_profile_before_attach = true;

        XrActionStateGetInfo gi0;
        memset(&gi0, 0, sizeof(gi0));
        gi0.type = XR_TYPE_ACTION_STATE_GET_INFO;
        gi0.action = act_left_x;
        XrActionStateBoolean bs0;
        memset(&bs0, 0, sizeof(bs0));
        bs0.type = XR_TYPE_ACTION_STATE_BOOLEAN;
        neg_state_before_attach_res = pfn_get_bool(session, &gi0, &bs0);
        has_neg_state_before_attach = true;

        // 2. Attach once, then verify duplicate attach and suggest-after-attach fail.
        XrSessionActionSetsAttachInfo asai;
        memset(&asai, 0, sizeof(asai));
        asai.type = XR_TYPE_SESSION_ACTION_SETS_ATTACH_INFO;
        asai.countActionSets = 1;
        asai.actionSets = &aset;
        attach_res = pfn_attach(session, &asai);
        has_attach = true;

        neg_attach_duplicate_res = pfn_attach(session, &asai);
        has_neg_attach_duplicate = true;

        neg_suggest_after_attach_res = pfn_suggest(inst, &sb_pico4);
        has_neg_suggest_after_attach = true;

        // 3. Sync while session is unfocused (before xrBeginSession) -> XR_SESSION_NOT_FOCUSED.
        neg_sync_unfocused_res = pfn_sync(session, &sync_info);
        has_neg_sync_unfocused = true;

        memset(&bs0, 0, sizeof(bs0));
        bs0.type = XR_TYPE_ACTION_STATE_BOOLEAN;
        if (XR_SUCCEEDED(pfn_get_bool(session, &gi0, &bs0)) && bs0.isActive == XR_FALSE) {
            neg_unfocused_state_inactive = true;
        }

        // 4. Action type mismatch: query boolean state on FLOAT trigger_value action.
        XrActionStateGetInfo gi_mis;
        memset(&gi_mis, 0, sizeof(gi_mis));
        gi_mis.type = XR_TYPE_ACTION_STATE_GET_INFO;
        gi_mis.action = act_trig_value;
        gi_mis.subactionPath = hand_left_path;
        memset(&bs0, 0, sizeof(bs0));
        bs0.type = XR_TYPE_ACTION_STATE_BOOLEAN;
        neg_type_mismatch_res = pfn_get_bool(session, &gi_mis, &bs0);
        has_neg_type_mismatch = true;

        // 5. Advance to FOCUSED and attempt xrSyncActions with unattached_aset.
        for (int iter = 0; iter < 50 && final_session_state != XR_SESSION_STATE_FOCUSED; ++iter) {
            XrEventDataBuffer ev;
            memset(&ev, 0, sizeof(ev));
            ev.type = XR_TYPE_EVENT_DATA_BUFFER;
            while (pfn_poll_event(inst, &ev) == XR_SUCCESS) {
                if (ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                    const XrEventDataSessionStateChanged *sc =
                        (const XrEventDataSessionStateChanged *)&ev;
                    final_session_state = sc->state;
                    if (final_session_state == XR_SESSION_STATE_READY && !session_begun) {
                        saw_ready = true;
                        XrSessionBeginInfo sbi;
                        memset(&sbi, 0, sizeof(sbi));
                        sbi.type = XR_TYPE_SESSION_BEGIN_INFO;
                        sbi.primaryViewConfigurationType =
                            XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
                        begin_session_res = pfn_begin_sess(session, &sbi);
                        has_begin_session = true;
                        if (XR_SUCCEEDED(begin_session_res)) {
                            session_begun = true;
                        }
                    } else if (final_session_state == XR_SESSION_STATE_FOCUSED) {
                        saw_focused = true;
                    }
                }
                memset(&ev, 0, sizeof(ev));
                ev.type = XR_TYPE_EVENT_DATA_BUFFER;
            }
            if (final_session_state != XR_SESSION_STATE_FOCUSED) {
                struct timespec ts = {0, 20000000L};
                nanosleep(&ts, NULL);
            }
        }

        if (saw_focused) {
            XrActiveActionSet bad_set;
            memset(&bad_set, 0, sizeof(bad_set));
            bad_set.actionSet = unattached_aset;
            bad_set.subactionPath = XR_NULL_PATH;
            XrActionsSyncInfo bad_sync;
            memset(&bad_sync, 0, sizeof(bad_sync));
            bad_sync.type = XR_TYPE_ACTIONS_SYNC_INFO;
            bad_sync.countActiveActionSets = 1;
            bad_sync.activeActionSets = &bad_set;
            neg_sync_unattached_set_res = pfn_sync(session, &bad_sync);
            has_neg_sync_unattached_set = true;
        }

        overall_ok =
            has_neg_sync_before_attach && neg_sync_before_attach_res == XR_ERROR_ACTIONSET_NOT_ATTACHED &&
            has_neg_profile_before_attach && neg_profile_before_attach_res == XR_ERROR_ACTIONSET_NOT_ATTACHED &&
            has_neg_state_before_attach && neg_state_before_attach_res == XR_ERROR_ACTIONSET_NOT_ATTACHED &&
            has_attach && XR_SUCCEEDED(attach_res) &&
            has_neg_attach_duplicate && neg_attach_duplicate_res == XR_ERROR_ACTIONSETS_ALREADY_ATTACHED &&
            has_neg_suggest_after_attach && neg_suggest_after_attach_res == XR_ERROR_ACTIONSETS_ALREADY_ATTACHED &&
            has_neg_sync_unfocused && neg_sync_unfocused_res == XR_SESSION_NOT_FOCUSED &&
            neg_unfocused_state_inactive &&
            has_neg_type_mismatch && neg_type_mismatch_res == XR_ERROR_ACTION_TYPE_MISMATCH &&
            saw_focused &&
            has_neg_sync_unattached_set && neg_sync_unattached_set_res == XR_ERROR_ACTIONSET_NOT_ATTACHED;
        goto cleanup;
    }

    // Normal positive / simulated-fallback path: attach action set, begin session, reach FOCUSED.
    XrSessionActionSetsAttachInfo asai;
    memset(&asai, 0, sizeof(asai));
    asai.type = XR_TYPE_SESSION_ACTION_SETS_ATTACH_INFO;
    asai.countActionSets = 1;
    asai.actionSets = &aset;
    attach_res = pfn_attach(session, &asai);
    has_attach = true;
    if (XR_FAILED(attach_res)) {
        error_detail = "attach_action_sets_failed";
        goto cleanup;
    }

    for (int iter = 0; iter < 60 && final_session_state != XR_SESSION_STATE_FOCUSED; ++iter) {
        XrEventDataBuffer ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        while (pfn_poll_event(inst, &ev) == XR_SUCCESS) {
            if (ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                const XrEventDataSessionStateChanged *sc =
                    (const XrEventDataSessionStateChanged *)&ev;
                final_session_state = sc->state;
                if (final_session_state == XR_SESSION_STATE_READY && !session_begun) {
                    saw_ready = true;
                    XrSessionBeginInfo sbi;
                    memset(&sbi, 0, sizeof(sbi));
                    sbi.type = XR_TYPE_SESSION_BEGIN_INFO;
                    sbi.primaryViewConfigurationType =
                        XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
                    begin_session_res = pfn_begin_sess(session, &sbi);
                    has_begin_session = true;
                    if (XR_SUCCEEDED(begin_session_res)) {
                        session_begun = true;
                    }
                } else if (final_session_state == XR_SESSION_STATE_FOCUSED) {
                    saw_focused = true;
                }
            } else if (ev.type == XR_TYPE_EVENT_DATA_INTERACTION_PROFILE_CHANGED) {
                saw_profile_changed = true;
            }
            memset(&ev, 0, sizeof(ev));
            ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        }
        if (final_session_state != XR_SESSION_STATE_FOCUSED) {
            struct timespec ts = {0, 20000000L};
            nanosleep(&ts, NULL);
        }
    }

    if (!saw_focused) {
        error_detail = "session_did_not_reach_focused";
        goto cleanup;
    }

    sync_res = pfn_sync(session, &sync_info);
    has_sync = true;
    if (sync_res != XR_SUCCESS) {
        error_detail = "sync_actions_did_not_succeed";
        goto cleanup;
    }

    // Drain any queued interaction profile change events after sync.
    {
        XrEventDataBuffer ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        while (pfn_poll_event(inst, &ev) == XR_SUCCESS) {
            if (ev.type == XR_TYPE_EVENT_DATA_INTERACTION_PROFILE_CHANGED) {
                saw_profile_changed = true;
            }
            memset(&ev, 0, sizeof(ev));
            ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        }
    }

    // Query active interaction profile for left and right hands (allowlisted tokens only).
    HandReport *hand_reports[2] = {&hand_left, &hand_right};
    for (int h = 0; h < 2; ++h) {
        XrInteractionProfileState ips;
        memset(&ips, 0, sizeof(ips));
        ips.type = XR_TYPE_INTERACTION_PROFILE_STATE;
        hand_reports[h]->profile_queried = true;
        hand_reports[h]->profile_result = pfn_get_cur_prof(session, hands[h], &ips);
        if (XR_SUCCEEDED(hand_reports[h]->profile_result)) {
            bool non_null = (ips.interactionProfile != XR_NULL_PATH);
            bool path_ok = false;
            char pbuf[256];
            memset(pbuf, 0, sizeof(pbuf));
            if (non_null) {
                uint32_t out_len = 0;
                XrResult pr = pfn_path_to_str(
                    inst, ips.interactionProfile, (uint32_t)sizeof(pbuf), &out_len, pbuf
                );
                if (XR_SUCCEEDED(pr)) {
                    pbuf[sizeof(pbuf) - 1u] = '\0';
                    path_ok = true;
                }
            }
            hand_reports[h]->active_profile_token =
                resolve_interaction_profile_token(non_null, path_ok, pbuf);
        }
    }

    // Prepare LOCAL reference space + monotonic XrTime for action space location checks.
    XrReferenceSpaceCreateInfo rsci;
    memset(&rsci, 0, sizeof(rsci));
    rsci.type = XR_TYPE_REFERENCE_SPACE_CREATE_INFO;
    rsci.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_LOCAL;
    rsci.poseInReferenceSpace.orientation.w = 1.0f;
    (void)pfn_create_ref_space(session, &rsci, &local_space);

    XrTime locate_time = 0;
    if (pfn_conv_time != NULL) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            (void)pfn_conv_time(inst, &now, &locate_time);
        }
    }

    // Query left, right, and unbound actions.
    query_bool_action(pfn_get_bool, session, act_left_x, XR_NULL_PATH, &hand_left.primary_button);
    query_bool_action(pfn_get_bool, session, act_left_y, XR_NULL_PATH, &hand_left.secondary_button);
    query_bool_action(pfn_get_bool, session, act_right_a, XR_NULL_PATH, &hand_right.primary_button);
    query_bool_action(pfn_get_bool, session, act_right_b, XR_NULL_PATH, &hand_right.secondary_button);
    query_bool_action(pfn_get_bool, session, act_unbound, XR_NULL_PATH, &unbound_action);

    for (int h = 0; h < 2; ++h) {
        query_bool_action(pfn_get_bool, session, act_menu, hands[h], &hand_reports[h]->menu_button);
        query_bool_action(
            pfn_get_bool, session, act_trig_click, hands[h], &hand_reports[h]->trigger_click
        );
        query_float_action(
            pfn_get_float, session, act_trig_value, hands[h], &hand_reports[h]->trigger_value
        );
        query_pose_action(
            pfn_get_pose,
            pfn_create_act_space,
            pfn_locate_space,
            pfn_destroy_space,
            session,
            act_grip_pose,
            hands[h],
            local_space,
            locate_time,
            &hand_reports[h]->grip_pose
        );
        query_pose_action(
            pfn_get_pose,
            pfn_create_act_space,
            pfn_locate_space,
            pfn_destroy_space,
            session,
            act_aim_pose,
            hands[h],
            local_space,
            locate_time,
            &hand_reports[h]->aim_pose
        );
    }

    overall_ok =
        hand_queries_succeeded(&hand_left) &&
        hand_queries_succeeded(&hand_right) &&
        unbound_action.queried &&
        XR_SUCCEEDED(unbound_action.result) &&
        !unbound_action.is_active;
    if (!overall_ok) {
        error_detail = "action_or_space_query_failed";
    }

cleanup:
    if (session != XR_NULL_HANDLE && session_begun && pfn_end_session != NULL) {
        if (pfn_req_exit_session != NULL && pfn_poll_event != NULL) {
            (void)pfn_req_exit_session(session);
            XrSessionState exit_state = final_session_state;
            for (int iter = 0; iter < 30 && exit_state != XR_SESSION_STATE_STOPPING; ++iter) {
                XrEventDataBuffer ev;
                memset(&ev, 0, sizeof(ev));
                ev.type = XR_TYPE_EVENT_DATA_BUFFER;
                while (pfn_poll_event(inst, &ev) == XR_SUCCESS) {
                    if (ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                        exit_state = ((const XrEventDataSessionStateChanged *)&ev)->state;
                    }
                    memset(&ev, 0, sizeof(ev));
                    ev.type = XR_TYPE_EVENT_DATA_BUFFER;
                }
                if (exit_state != XR_SESSION_STATE_STOPPING) {
                    struct timespec ts = {0, 10000000L};
                    nanosleep(&ts, NULL);
                }
            }
        }
        end_session_res = pfn_end_session(session);
        has_end_session = true;
    }
    if (local_space != XR_NULL_HANDLE && pfn_destroy_space != NULL) {
        (void)pfn_destroy_space(local_space);
    }
    if (session != XR_NULL_HANDLE && pfn_destroy_session != NULL) {
        (void)pfn_destroy_session(session);
    }
    if (unattached_aset != XR_NULL_HANDLE && pfn_destroy_aset != NULL) {
        (void)pfn_destroy_aset(unattached_aset);
    }
    if (aset != XR_NULL_HANDLE && pfn_destroy_aset != NULL) {
        (void)pfn_destroy_aset(aset);
    }
    if (inst != XR_NULL_HANDLE && pfn_destroy_inst != NULL) {
        (void)pfn_destroy_inst(inst);
    }

emit_json:
    if (dl != NULL) {
        dlclose(dl);
    }

    bool any_active =
        hand_left.primary_button.is_active || hand_left.secondary_button.is_active ||
        hand_left.menu_button.is_active || hand_left.trigger_click.is_active ||
        hand_left.trigger_value.is_active || hand_left.grip_pose.is_active ||
        hand_left.aim_pose.is_active ||
        hand_right.primary_button.is_active || hand_right.secondary_button.is_active ||
        hand_right.menu_button.is_active || hand_right.trigger_click.is_active ||
        hand_right.trigger_value.is_active || hand_right.grip_pose.is_active ||
        hand_right.aim_pose.is_active;

    const char *activation_class = classify_controller_activation(
        has_suggest_pico4 && XR_SUCCEEDED(suggest_pico4_res),
        has_sync && sync_res == XR_SUCCESS,
        simulated_hmd,
        hand_left.active_profile_token,
        hand_right.active_profile_token,
        any_active
    );

    printf("{\n");
    printf("  \"tool\": \"frico-xr-controller-actions\",\n");
    printf("  \"mode\": "); print_json_str_or_null(mode_to_str(mode)); printf(",\n");
    printf("  \"overall_ok\": %s,\n", overall_ok ? "true" : "false");
    printf("  \"error_detail\": "); print_json_str_or_null(error_detail); printf(",\n");
    printf("  \"emulation_boundaries\": {\n");
    printf("    \"runtime_classification\": "); print_json_str_or_null(runtime_class); printf(",\n");
    printf("    \"runtime_version\": ");
    print_json_str_or_null(runtime_version_buf[0] != '\0' ? runtime_version_buf : NULL);
    printf(",\n    \"system_classification\": "); print_json_str_or_null(system_class); printf(",\n");
    printf("    \"simulated_hmd_system\": %s,\n", simulated_hmd ? "true" : "false");
    printf("    \"allow_simulated_fallback_profile\": %s,\n", allow_sim_fallback ? "true" : "false");
    printf("    \"controller_input_classification\": "); print_json_str_or_null(activation_class); printf(",\n");
    printf("    \"physical_pico4_controllers_verified\": false,\n");
    printf("    \"haptics_invoked\": false,\n");
    printf("    \"raw_pose_values_omitted\": true,\n");
    printf("    \"identifiers_and_paths_omitted\": true\n");
    printf("  },\n");
    printf("  \"loader_ok\": %s,\n", loader_ok ? "true" : "false");
    printf("  \"enumerate_extensions_result\": "); print_xr_res_json(has_enum_ext, enum_ext_res); printf(",\n");
    printf("  \"extension_count\": %u,\n", (unsigned)ext_count);
    printf("  \"extensions_advertised\": {\n");
    printf("    \"XR_MND_headless\": %s,\n", ext_headless_adv ? "true" : "false");
    printf("    \"XR_KHR_convert_timespec_time\": %s,\n", ext_timespec_adv ? "true" : "false");
    printf("    \"XR_BD_controller_interaction\": %s\n", ext_bd_ctrl_adv ? "true" : "false");
    printf("  },\n");
    printf("  \"create_instance_result\": "); print_xr_res_json(has_create_inst, create_inst_res); printf(",\n");
    printf("  \"negotiated_api_version\": ");
    if (api_major > 0) {
        printf("\"%u.%u\"", (unsigned)api_major, (unsigned)api_minor);
    } else {
        printf("null");
    }
    printf(",\n  \"get_system_result\": "); print_xr_res_json(has_get_sys, get_sys_res); printf(",\n");
    printf("  \"get_system_properties_result\": "); print_xr_res_json(has_sys_props, sys_props_res); printf(",\n");
    printf("  \"bindings\": {\n");
    printf("    \"target_profile\": \"%s\",\n", k_profile_pico4);
    printf("    \"pico4_profile_suggest_result\": "); print_xr_res_json(has_suggest_pico4, suggest_pico4_res); printf(",\n");
    printf("    \"pico4_profile_bindings_accepted\": %s,\n",
           (has_suggest_pico4 && XR_SUCCEEDED(suggest_pico4_res)) ? "true" : "false");
    printf("    \"simulated_fallback_profile\": ");
    print_json_str_or_null(mode == MODE_PICO4_SIMULATED_FALLBACK ? k_profile_wmr : NULL);
    printf(",\n    \"simulated_fallback_suggest_result\": ");
    print_xr_res_json(has_suggest_fallback, suggest_fallback_res);
    printf("\n  },\n");
    printf("  \"session\": {\n");
    printf("    \"create_session_result\": "); print_xr_res_json(has_create_session, create_session_res); printf(",\n");
    printf("    \"attach_action_sets_result\": "); print_xr_res_json(has_attach, attach_res); printf(",\n");
    printf("    \"saw_ready\": %s,\n", saw_ready ? "true" : "false");
    printf("    \"begin_session_result\": "); print_xr_res_json(has_begin_session, begin_session_res); printf(",\n");
    printf("    \"saw_focused\": %s,\n", saw_focused ? "true" : "false");
    printf("    \"saw_interaction_profile_changed\": %s,\n", saw_profile_changed ? "true" : "false");
    printf("    \"final_state\": \"%s\",\n", session_state_to_str(final_session_state));
    printf("    \"sync_actions_result\": "); print_xr_res_json(has_sync, sync_res); printf(",\n");
    printf("    \"end_session_result\": "); print_xr_res_json(has_end_session, end_session_res); printf("\n");
    printf("  },\n");
    printf("  \"hands\": {\n");
    print_hand_json("left", &hand_left, true);
    print_hand_json("right", &hand_right, false);
    printf("  },\n");
    printf("  \"unbound_control_action\":\n");
    print_bool_action_json("    ", &unbound_action);
    printf(",\n  \"negative_profile_checks\": {\n");
    printf("    \"pico4_without_bd_extension_result\": "); print_xr_res_json(has_neg_no_bd_ext, neg_no_bd_ext_res); printf(",\n");
    printf("    \"unknown_profile_result\": "); print_xr_res_json(has_neg_unknown_profile, neg_unknown_profile_res); printf(",\n");
    printf("    \"wrong_hand_component_result\": "); print_xr_res_json(has_neg_wrong_hand_path, neg_wrong_hand_path_res); printf(",\n");
    printf("    \"wrong_profile_component_result\": "); print_xr_res_json(has_neg_wrong_comp_path, neg_wrong_comp_path_res); printf("\n");
    printf("  },\n");
    printf("  \"negative_sequence_checks\": {\n");
    printf("    \"sync_before_attach_result\": "); print_xr_res_json(has_neg_sync_before_attach, neg_sync_before_attach_res); printf(",\n");
    printf("    \"get_profile_before_attach_result\": "); print_xr_res_json(has_neg_profile_before_attach, neg_profile_before_attach_res); printf(",\n");
    printf("    \"get_state_before_attach_result\": "); print_xr_res_json(has_neg_state_before_attach, neg_state_before_attach_res); printf(",\n");
    printf("    \"attach_duplicate_result\": "); print_xr_res_json(has_neg_attach_duplicate, neg_attach_duplicate_res); printf(",\n");
    printf("    \"suggest_after_attach_result\": "); print_xr_res_json(has_neg_suggest_after_attach, neg_suggest_after_attach_res); printf(",\n");
    printf("    \"sync_unfocused_result\": "); print_xr_res_json(has_neg_sync_unfocused, neg_sync_unfocused_res); printf(",\n");
    printf("    \"unfocused_action_inactive\": %s,\n", neg_unfocused_state_inactive ? "true" : "false");
    printf("    \"get_bool_on_float_result\": "); print_xr_res_json(has_neg_type_mismatch, neg_type_mismatch_res); printf(",\n");
    printf("    \"sync_unattached_action_set_result\": "); print_xr_res_json(has_neg_sync_unattached_set, neg_sync_unattached_set_res); printf("\n");
    printf("  }\n");
    printf("}\n");

    return overall_ok ? 0 : 1;
}

#endif // FRICO_XR_CONTROLLERS_NO_MAIN
