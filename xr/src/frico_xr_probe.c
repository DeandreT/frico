// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Core read-only userspace OpenXR capability probe.
// Uses only official Khronos OpenXR public headers and documented loader APIs.

#if defined(FRICO_XR_DLOPEN_LOADER) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "frico_xr_probe.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifdef FRICO_XR_DLOPEN_LOADER
#include <dlfcn.h>
#endif

#ifdef XR_USE_PLATFORM_ANDROID
#include <jni.h>
#include <openxr/openxr_platform.h>
#endif

#ifndef XR_API_VERSION_1_0
#define XR_API_VERSION_1_0 XR_MAKE_VERSION(1, 0, 0)
#endif

#ifndef XR_API_VERSION_1_1
#define XR_API_VERSION_1_1 XR_MAKE_VERSION(1, 1, 0)
#endif

#ifndef XR_BD_CONTROLLER_INTERACTION_EXTENSION_NAME
#define XR_BD_CONTROLLER_INTERACTION_EXTENSION_NAME "XR_BD_controller_interaction"
#endif

#ifndef XR_KHR_GENERIC_CONTROLLER_EXTENSION_NAME
#define XR_KHR_GENERIC_CONTROLLER_EXTENSION_NAME "XR_KHR_generic_controller"
#endif

#ifndef XR_MND_HEADLESS_EXTENSION_NAME
#define XR_MND_HEADLESS_EXTENSION_NAME "XR_MND_headless"
#endif

#ifndef XR_FB_DISPLAY_REFRESH_RATE_EXTENSION_NAME
#define XR_FB_DISPLAY_REFRESH_RATE_EXTENSION_NAME "XR_FB_display_refresh_rate"
#endif

#ifndef XR_EXT_HAND_TRACKING_EXTENSION_NAME
#define XR_EXT_HAND_TRACKING_EXTENSION_NAME "XR_EXT_hand_tracking"
#endif

#ifndef XR_EXT_EYE_GAZE_INTERACTION_EXTENSION_NAME
#define XR_EXT_EYE_GAZE_INTERACTION_EXTENSION_NAME "XR_EXT_eye_gaze_interaction"
#endif

#ifndef XR_EXT_USER_PRESENCE_EXTENSION_NAME
#define XR_EXT_USER_PRESENCE_EXTENSION_NAME "XR_EXT_user_presence"
#endif

#ifndef XR_KHR_ANDROID_CREATE_INSTANCE_EXTENSION_NAME
#define XR_KHR_ANDROID_CREATE_INSTANCE_EXTENSION_NAME "XR_KHR_android_create_instance"
#endif

typedef struct ProfileSpec {
    const char *profile_path;
    const char *prerequisite;
    const char *pose_binding_path;
    const char *bool_binding_path;
} ProfileSpec;

static const ProfileSpec k_profile_specs[FRICO_XR_INTERACTION_PROFILE_COUNT] = {
    {
        "/interaction_profiles/khr/simple_controller",
        "OpenXR 1.0 core",
        "/user/hand/left/input/grip/pose",
        "/user/hand/left/input/select/click"
    },
    {
        "/interaction_profiles/bytedance/pico4_controller",
        "OpenXR 1.1 or XR_BD_controller_interaction",
        "/user/hand/left/input/grip/pose",
        "/user/hand/left/input/trigger/click"
    },
    {
        "/interaction_profiles/oculus/touch_controller",
        "OpenXR 1.0 core",
        "/user/hand/left/input/grip/pose",
        "/user/hand/left/input/x/click"
    },
    {
        "/interaction_profiles/valve/index_controller",
        "OpenXR 1.0 core",
        "/user/hand/left/input/grip/pose",
        "/user/hand/left/input/a/click"
    },
    {
        "/interaction_profiles/khr/generic_controller",
        "XR_KHR_generic_controller",
        "/user/hand/left/input/grip/pose",
        "/user/hand/left/input/primary/click"
    }
};

static int compare_ext_entries(const void *a, const void *b) {
    const FricoXrExtensionEntry *ea = (const FricoXrExtensionEntry *)a;
    const FricoXrExtensionEntry *eb = (const FricoXrExtensionEntry *)b;
    return strcmp(ea->name, eb->name);
}

static void sanitize_string_copy(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) {
        return;
    }
    size_t out = 0;
    for (size_t i = 0; src[i] != '\0' && out + 1 < dst_size; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c != 0x7fu) {
            dst[out++] = (char)c;
        } else {
            dst[out++] = ' ';
        }
    }
    dst[out] = '\0';
}

static bool resolve_xr_proc(
    PFN_xrGetInstanceProcAddr gipa,
    XrInstance instance,
    const char *name,
    PFN_xrVoidFunction *out_fn
) {
    *out_fn = NULL;
    if (gipa == NULL) {
        return false;
    }
    XrResult r = gipa(instance, name, out_fn);
    return XR_SUCCEEDED(r) && (*out_fn != NULL);
}

static bool is_valid_refresh_rate(float hz) {
    return isfinite(hz) && hz > 0.0f && hz <= 10000.0f;
}

// Pinned upstream pico4-monado (overpressure/packages 2026.12.6, Monado v25.1.0-41)
// OpenXR loader API identity verified directly from libopenxr_monado.so and monado-service:
//   XrInstanceProperties.runtimeName == "Monado(XRT) by Collabora et al '<version-tag>'"
//   XrSystemProperties.systemName    == "Monado: PICO 4"
// Proprietary SteamVR OpenXR and stock PICO OS OpenXR identities are not verified here
// and intentionally remain unaccepted rather than matching broad substrings.
static const char k_pico4_monado_runtime_prefix[] = "Monado(XRT) by Collabora et al '";
static const char k_pico4_monado_system_name[] = "Monado: PICO 4";

static unsigned char ascii_tolower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c - 'A' + 'a');
    }
    return c;
}

static bool contains_ascii_icase(const char *haystack, const char *needle) {
    if (haystack == NULL || needle == NULL || needle[0] == '\0') {
        return false;
    }
    size_t needle_len = strlen(needle);
    size_t hay_len = strlen(haystack);
    if (needle_len > hay_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= hay_len; ++i) {
        size_t j = 0;
        while (j < needle_len &&
               ascii_tolower((unsigned char)haystack[i + j]) ==
                   ascii_tolower((unsigned char)needle[j])) {
            ++j;
        }
        if (j == needle_len) {
            return true;
        }
    }
    return false;
}

static bool extract_valid_xr_name(
    const char *src,
    size_t src_size,
    char *dst,
    size_t dst_size
) {
    if (src == NULL || dst == NULL || src_size == 0 || dst_size == 0) {
        return false;
    }
    dst[0] = '\0';
    const void *nul = memchr(src, '\0', src_size);
    if (nul == NULL) {
        return false;
    }
    size_t len = (size_t)((const char *)nul - src);
    if (len == 0 || len >= dst_size) {
        return false;
    }
    bool has_non_space = false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c == 0x7fu) {
            return false;
        }
        if (c != ' ') {
            has_non_space = true;
        }
    }
    if (!has_non_space) {
        return false;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return true;
}

static bool is_simulated_or_fixture_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    static const char *const k_sim_tokens[] = {
        "simulated",
        "simulator",
        "dummy",
        "mock",
        "fixture",
        "fake",
        "stub",
        "emulat",
        "synthetic",
        "virtual hmd",
        "null hmd",
        "test hmd"
    };
    size_t count = sizeof(k_sim_tokens) / sizeof(k_sim_tokens[0]);
    for (size_t i = 0; i < count; ++i) {
        if (contains_ascii_icase(name, k_sim_tokens[i])) {
            return true;
        }
    }
    return false;
}

static bool is_monado_runtime_name(const char *runtime_name) {
    if (runtime_name == NULL) {
        return false;
    }
    size_t prefix_len = sizeof(k_pico4_monado_runtime_prefix) - 1u;
    size_t total_len = strlen(runtime_name);
    if (total_len <= prefix_len + 1u) {
        return false;
    }
    if (strncmp(runtime_name, k_pico4_monado_runtime_prefix, prefix_len) != 0) {
        return false;
    }
    if (runtime_name[total_len - 1u] != '\'') {
        return false;
    }
    const char *tag = runtime_name + prefix_len;
    size_t tag_len = total_len - prefix_len - 1u;
    size_t pos = 0;
    if (tag[pos] == 'v' || tag[pos] == 'V') {
        ++pos;
    }
    if (pos >= tag_len || tag[pos] < '0' || tag[pos] > '9') {
        return false;
    }
    for (size_t i = pos; i < tag_len; ++i) {
        unsigned char c = (unsigned char)tag[i];
        bool ok =
            (c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            c == '.' || c == '-' || c == '_' || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static FricoXrPico4IdentityStatus classify_pico4_identity(
    const FricoXrReport *report,
    const char *runtime_name,
    const char *system_name
) {
    if (!report->loader_available || !report->runtime_available) {
        return FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME;
    }
    if (!report->has_instance_properties ||
        XR_FAILED(report->instance_properties_result) ||
        runtime_name == NULL || runtime_name[0] == '\0') {
        return FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES;
    }
    if (!report->hmd_available ||
        !report->has_get_system_result ||
        XR_FAILED(report->get_system_result)) {
        return FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD;
    }
    if (!report->has_system_properties ||
        XR_FAILED(report->system_properties_result) ||
        system_name == NULL || system_name[0] == '\0') {
        return FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES;
    }
    if (is_simulated_or_fixture_name(runtime_name) ||
        is_simulated_or_fixture_name(system_name)) {
        return FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED;
    }
    if (is_monado_runtime_name(runtime_name) &&
        strcmp(system_name, k_pico4_monado_system_name) == 0) {
        return FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO;
    }
    return FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED;
}

void frico_xr_default_options(FricoXrProbeOptions *options) {
    if (options == NULL) {
        return;
    }
    memset(options, 0, sizeof(*options));
    options->api_preference = FRICO_XR_API_AUTO;
    options->query_headless_refresh_rates = true;
    options->require_pico4 = false;
    options->loader_library_path = NULL;
    options->injected_get_instance_proc_addr = NULL;
    options->android_vm = NULL;
    options->android_context = NULL;
}

void frico_xr_report_free(FricoXrReport *report) {
    if (report == NULL) {
        return;
    }
    free(report->extensions);
    report->extensions = NULL;
    report->extension_count = 0;
}

const FricoXrExtensionEntry *frico_xr_find_extension(const FricoXrReport *report, const char *name) {
    if (report == NULL || report->extensions == NULL || name == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < report->extension_count; ++i) {
        if (strcmp(report->extensions[i].name, name) == 0) {
            return &report->extensions[i];
        }
    }
    return NULL;
}

static void init_empty_report(FricoXrReport *report) {
    memset(report, 0, sizeof(*report));
    report->orientation_tracking = FRICO_XR_TRISTATE_UNAVAILABLE;
    report->position_tracking = FRICO_XR_TRISTATE_UNAVAILABLE;
    report->hand_tracking_supported = FRICO_XR_TRISTATE_UNAVAILABLE;
    report->eye_gaze_interaction_supported = FRICO_XR_TRISTATE_UNAVAILABLE;
    report->user_presence_supported = FRICO_XR_TRISTATE_UNAVAILABLE;
    report->refresh_query_status = FRICO_XR_REFRESH_SKIPPED_NO_RUNTIME;
    report->pico4_identity_requested = false;
    report->pico4_identity_passed = false;
    report->pico4_identity_status = FRICO_XR_PICO4_IDENTITY_NOT_REQUESTED;

    for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
        report->profile_checks[i].profile_path = k_profile_specs[i].profile_path;
        report->profile_checks[i].prerequisite = k_profile_specs[i].prerequisite;
        report->profile_checks[i].status = FRICO_XR_PROFILE_SKIPPED_NO_RUNTIME;
        report->profile_checks[i].xr_result = XR_SUCCESS;
        report->profile_checks[i].has_xr_result = false;
    }
}

static XrResult attempt_create_instance(
    PFN_xrCreateInstance pfn_create_instance,
    XrVersion api_version,
    const char *const *enabled_extensions,
    uint32_t enabled_extension_count,
    const void *next_chain,
    XrInstance *out_instance
) {
    XrInstanceCreateInfo create_info;
    memset(&create_info, 0, sizeof(create_info));
    create_info.type = XR_TYPE_INSTANCE_CREATE_INFO;
    create_info.next = next_chain;
    create_info.createFlags = 0;
    sanitize_string_copy(
        create_info.applicationInfo.applicationName,
        sizeof(create_info.applicationInfo.applicationName),
        "frico-xr-probe"
    );
    create_info.applicationInfo.applicationVersion = 1;
    sanitize_string_copy(
        create_info.applicationInfo.engineName,
        sizeof(create_info.applicationInfo.engineName),
        "frico"
    );
    create_info.applicationInfo.engineVersion = 1;
    create_info.applicationInfo.apiVersion = api_version;
    create_info.enabledApiLayerCount = 0;
    create_info.enabledApiLayerNames = NULL;
    create_info.enabledExtensionCount = enabled_extension_count;
    create_info.enabledExtensionNames = enabled_extension_count > 0 ? enabled_extensions : NULL;

    *out_instance = XR_NULL_HANDLE;
    return pfn_create_instance(&create_info, out_instance);
}

static XrResult create_instance_with_version_pref(
    PFN_xrCreateInstance pfn_create_instance,
    FricoXrApiPreference pref,
    const char *const *enabled_extensions,
    uint32_t enabled_extension_count,
    const void *next_chain,
    XrInstance *out_instance,
    uint16_t *out_major,
    uint16_t *out_minor
) {
    if (pref == FRICO_XR_API_1_0) {
        XrResult r = attempt_create_instance(
            pfn_create_instance,
            XR_API_VERSION_1_0,
            enabled_extensions,
            enabled_extension_count,
            next_chain,
            out_instance
        );
        if (XR_SUCCEEDED(r)) {
            *out_major = 1;
            *out_minor = 0;
        }
        return r;
    }

    if (pref == FRICO_XR_API_1_1) {
        XrResult r = attempt_create_instance(
            pfn_create_instance,
            XR_API_VERSION_1_1,
            enabled_extensions,
            enabled_extension_count,
            next_chain,
            out_instance
        );
        if (XR_SUCCEEDED(r)) {
            *out_major = 1;
            *out_minor = 1;
        }
        return r;
    }

    // FRICO_XR_API_AUTO: try OpenXR 1.1 first, then cleanly fall back to 1.0
    XrResult r = attempt_create_instance(
        pfn_create_instance,
        XR_API_VERSION_1_1,
        enabled_extensions,
        enabled_extension_count,
        next_chain,
        out_instance
    );
    if (XR_SUCCEEDED(r)) {
        *out_major = 1;
        *out_minor = 1;
        return r;
    }
    if (r == XR_ERROR_API_VERSION_UNSUPPORTED) {
        r = attempt_create_instance(
            pfn_create_instance,
            XR_API_VERSION_1_0,
            enabled_extensions,
            enabled_extension_count,
            next_chain,
            out_instance
        );
        if (XR_SUCCEEDED(r)) {
            *out_major = 1;
            *out_minor = 0;
        }
    }
    return r;
}

static void probe_interaction_profiles(
    PFN_xrGetInstanceProcAddr gipa,
    XrInstance instance,
    bool has_api_1_1,
    bool ext_bd_controller_enabled,
    bool ext_khr_generic_enabled,
    FricoXrReport *report
) {
    PFN_xrStringToPath pfn_string_to_path = NULL;
    PFN_xrCreateActionSet pfn_create_action_set = NULL;
    PFN_xrDestroyActionSet pfn_destroy_action_set = NULL;
    PFN_xrCreateAction pfn_create_action = NULL;
    PFN_xrDestroyAction pfn_destroy_action = NULL;
    PFN_xrSuggestInteractionProfileBindings pfn_suggest = NULL;

    PFN_xrVoidFunction fn = NULL;
    if (resolve_xr_proc(gipa, instance, "xrStringToPath", &fn)) {
        pfn_string_to_path = (PFN_xrStringToPath)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrCreateActionSet", &fn)) {
        pfn_create_action_set = (PFN_xrCreateActionSet)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrDestroyActionSet", &fn)) {
        pfn_destroy_action_set = (PFN_xrDestroyActionSet)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrCreateAction", &fn)) {
        pfn_create_action = (PFN_xrCreateAction)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrDestroyAction", &fn)) {
        pfn_destroy_action = (PFN_xrDestroyAction)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrSuggestInteractionProfileBindings", &fn)) {
        pfn_suggest = (PFN_xrSuggestInteractionProfileBindings)fn;
    }

    if (pfn_string_to_path == NULL || pfn_create_action_set == NULL ||
        pfn_destroy_action_set == NULL || pfn_create_action == NULL ||
        pfn_destroy_action == NULL || pfn_suggest == NULL) {
        for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
            report->profile_checks[i].status = FRICO_XR_PROFILE_ERROR;
            report->profile_checks[i].xr_result = XR_ERROR_FUNCTION_UNSUPPORTED;
            report->profile_checks[i].has_xr_result = true;
        }
        return;
    }

    XrActionSetCreateInfo set_info;
    memset(&set_info, 0, sizeof(set_info));
    set_info.type = XR_TYPE_ACTION_SET_CREATE_INFO;
    sanitize_string_copy(set_info.actionSetName, sizeof(set_info.actionSetName), "frico_probe_actions");
    sanitize_string_copy(
        set_info.localizedActionSetName,
        sizeof(set_info.localizedActionSetName),
        "Frico Probe Action Set"
    );
    set_info.priority = 0;

    XrActionSet action_set = XR_NULL_HANDLE;
    XrResult r = pfn_create_action_set(instance, &set_info, &action_set);
    if (XR_FAILED(r)) {
        for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
            report->profile_checks[i].status = FRICO_XR_PROFILE_ERROR;
            report->profile_checks[i].xr_result = r;
            report->profile_checks[i].has_xr_result = true;
        }
        return;
    }

    XrActionCreateInfo pose_info;
    memset(&pose_info, 0, sizeof(pose_info));
    pose_info.type = XR_TYPE_ACTION_CREATE_INFO;
    sanitize_string_copy(pose_info.actionName, sizeof(pose_info.actionName), "probe_grip_pose");
    pose_info.actionType = XR_ACTION_TYPE_POSE_INPUT;
    sanitize_string_copy(
        pose_info.localizedActionName,
        sizeof(pose_info.localizedActionName),
        "Probe Grip Pose"
    );

    XrActionCreateInfo bool_info;
    memset(&bool_info, 0, sizeof(bool_info));
    bool_info.type = XR_TYPE_ACTION_CREATE_INFO;
    sanitize_string_copy(bool_info.actionName, sizeof(bool_info.actionName), "probe_primary_click");
    bool_info.actionType = XR_ACTION_TYPE_BOOLEAN_INPUT;
    sanitize_string_copy(
        bool_info.localizedActionName,
        sizeof(bool_info.localizedActionName),
        "Probe Primary Click"
    );

    XrAction pose_action = XR_NULL_HANDLE;
    XrAction bool_action = XR_NULL_HANDLE;
    XrResult r_pose = pfn_create_action(action_set, &pose_info, &pose_action);
    XrResult r_bool = XR_SUCCEEDED(r_pose) ? pfn_create_action(action_set, &bool_info, &bool_action) : r_pose;
    if (XR_FAILED(r_bool)) {
        for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
            report->profile_checks[i].status = FRICO_XR_PROFILE_ERROR;
            report->profile_checks[i].xr_result = r_bool;
            report->profile_checks[i].has_xr_result = true;
        }
        if (pose_action != XR_NULL_HANDLE) {
            (void)pfn_destroy_action(pose_action);
        }
        (void)pfn_destroy_action_set(action_set);
        return;
    }

    for (uint32_t i = 0; i < FRICO_XR_INTERACTION_PROFILE_COUNT; ++i) {
        const ProfileSpec *spec = &k_profile_specs[i];
        FricoXrProfileCheck *out = &report->profile_checks[i];

        bool eligible = true;
        if (strcmp(spec->profile_path, "/interaction_profiles/bytedance/pico4_controller") == 0) {
            eligible = has_api_1_1 || ext_bd_controller_enabled;
        } else if (strcmp(spec->profile_path, "/interaction_profiles/khr/generic_controller") == 0) {
            eligible = ext_khr_generic_enabled;
        }

        if (!eligible) {
            out->status = FRICO_XR_PROFILE_SKIPPED_MISSING_EXTENSION;
            out->has_xr_result = false;
            continue;
        }

        XrPath profile_path = XR_NULL_PATH;
        XrPath pose_path = XR_NULL_PATH;
        XrPath bool_path = XR_NULL_PATH;

        XrResult pr = pfn_string_to_path(instance, spec->profile_path, &profile_path);
        if (XR_SUCCEEDED(pr)) {
            pr = pfn_string_to_path(instance, spec->pose_binding_path, &pose_path);
        }
        if (XR_SUCCEEDED(pr)) {
            pr = pfn_string_to_path(instance, spec->bool_binding_path, &bool_path);
        }
        if (XR_FAILED(pr)) {
            out->status = FRICO_XR_PROFILE_ERROR;
            out->xr_result = pr;
            out->has_xr_result = true;
            continue;
        }

        XrActionSuggestedBinding bindings[2];
        bindings[0].action = pose_action;
        bindings[0].binding = pose_path;
        bindings[1].action = bool_action;
        bindings[1].binding = bool_path;

        XrInteractionProfileSuggestedBinding suggested;
        memset(&suggested, 0, sizeof(suggested));
        suggested.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
        suggested.next = NULL;
        suggested.interactionProfile = profile_path;
        suggested.countSuggestedBindings = 2;
        suggested.suggestedBindings = bindings;

        XrResult sr = pfn_suggest(instance, &suggested);
        out->xr_result = sr;
        out->has_xr_result = true;
        if (XR_SUCCEEDED(sr)) {
            out->status = FRICO_XR_PROFILE_ACCEPTED;
        } else if (sr == XR_ERROR_PATH_UNSUPPORTED) {
            out->status = FRICO_XR_PROFILE_UNSUPPORTED;
        } else {
            out->status = FRICO_XR_PROFILE_ERROR;
        }
    }

    (void)pfn_destroy_action(bool_action);
    (void)pfn_destroy_action(pose_action);
    (void)pfn_destroy_action_set(action_set);
}

static void probe_headless_refresh_rates(
    PFN_xrGetInstanceProcAddr gipa,
    XrInstance instance,
    XrSystemId system_id,
    bool option_enabled,
    bool ext_headless_enabled,
    bool ext_refresh_enabled,
    FricoXrReport *report
) {
    if (!option_enabled) {
        report->refresh_query_status = FRICO_XR_REFRESH_SKIPPED_BY_OPTION;
        return;
    }
    if (!ext_headless_enabled || !ext_refresh_enabled) {
        report->refresh_query_status = FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE;
        return;
    }

    PFN_xrCreateSession pfn_create_session = NULL;
    PFN_xrDestroySession pfn_destroy_session = NULL;
    PFN_xrEnumerateDisplayRefreshRatesFB pfn_enum_rates = NULL;
    PFN_xrGetDisplayRefreshRateFB pfn_get_rate = NULL;

    PFN_xrVoidFunction fn = NULL;
    if (resolve_xr_proc(gipa, instance, "xrCreateSession", &fn)) {
        pfn_create_session = (PFN_xrCreateSession)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrDestroySession", &fn)) {
        pfn_destroy_session = (PFN_xrDestroySession)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrEnumerateDisplayRefreshRatesFB", &fn)) {
        pfn_enum_rates = (PFN_xrEnumerateDisplayRefreshRatesFB)fn;
    }
    if (resolve_xr_proc(gipa, instance, "xrGetDisplayRefreshRateFB", &fn)) {
        pfn_get_rate = (PFN_xrGetDisplayRefreshRateFB)fn;
    }

    if (pfn_create_session == NULL || pfn_destroy_session == NULL || pfn_enum_rates == NULL) {
        report->refresh_query_status = FRICO_XR_REFRESH_QUERY_FAILED;
        report->refresh_xr_result = XR_ERROR_FUNCTION_UNSUPPORTED;
        report->has_refresh_xr_result = true;
        return;
    }

    // XR_MND_headless allows creating a displayless session with next == NULL
    // and no graphics binding. We NEVER call xrBeginSession or xrRequestDisplayRefreshRateFB.
    XrSessionCreateInfo session_info;
    memset(&session_info, 0, sizeof(session_info));
    session_info.type = XR_TYPE_SESSION_CREATE_INFO;
    session_info.next = NULL;
    session_info.createFlags = 0;
    session_info.systemId = system_id;

    XrSession session = XR_NULL_HANDLE;
    XrResult r = pfn_create_session(instance, &session_info, &session);
    if (XR_FAILED(r)) {
        report->refresh_query_status = FRICO_XR_REFRESH_HEADLESS_SESSION_FAILED;
        report->refresh_xr_result = r;
        report->has_refresh_xr_result = true;
        return;
    }

    uint32_t count = 0;
    r = pfn_enum_rates(session, 0, &count, NULL);
    if (XR_FAILED(r)) {
        report->refresh_query_status = FRICO_XR_REFRESH_QUERY_FAILED;
        report->refresh_xr_result = r;
        report->has_refresh_xr_result = true;
        (void)pfn_destroy_session(session);
        return;
    }

    if (count > 0) {
        uint32_t capped = count > FRICO_XR_MAX_REFRESH_RATES ? FRICO_XR_MAX_REFRESH_RATES : count;
        float tmp_rates[FRICO_XR_MAX_REFRESH_RATES];
        uint32_t out_count = 0;
        r = pfn_enum_rates(session, capped, &out_count, tmp_rates);
        if (XR_FAILED(r)) {
            report->refresh_query_status = FRICO_XR_REFRESH_QUERY_FAILED;
            report->refresh_xr_result = r;
            report->has_refresh_xr_result = true;
            (void)pfn_destroy_session(session);
            return;
        }
        uint32_t written = 0;
        uint32_t limit = out_count < capped ? out_count : capped;
        for (uint32_t i = 0; i < limit; ++i) {
            if (is_valid_refresh_rate(tmp_rates[i])) {
                report->refresh_rates_hz[written++] = tmp_rates[i];
            }
        }
        report->refresh_rate_count = written;
    }

    if (pfn_get_rate != NULL) {
        float current_hz = 0.0f;
        XrResult gr = pfn_get_rate(session, &current_hz);
        if (XR_SUCCEEDED(gr) && is_valid_refresh_rate(current_hz)) {
            report->has_current_refresh_rate = true;
            report->current_refresh_rate_hz = current_hz;
        }
    }

    report->refresh_query_status = FRICO_XR_REFRESH_ENUMERATED_HEADLESS;
    report->refresh_xr_result = XR_SUCCESS;
    report->has_refresh_xr_result = true;

    (void)pfn_destroy_session(session);
}

int frico_xr_run_probe(const FricoXrProbeOptions *options_in, FricoXrReport *report) {
    if (report == NULL) {
        return 2;
    }

    FricoXrProbeOptions opts;
    if (options_in != NULL) {
        opts = *options_in;
    } else {
        frico_xr_default_options(&opts);
    }

    init_empty_report(report);
    report->pico4_identity_requested = opts.require_pico4;

    PFN_xrGetInstanceProcAddr gipa = NULL;
#ifdef FRICO_XR_DLOPEN_LOADER
    void *dl_handle = NULL;
#endif
    int exit_code = 1;
    XrInstance instance = XR_NULL_HANDLE;
    PFN_xrDestroyInstance pfn_destroy_instance = NULL;
    bool has_raw_runtime_name = false;
    char raw_runtime_name[XR_MAX_RUNTIME_NAME_SIZE];
    memset(raw_runtime_name, 0, sizeof(raw_runtime_name));
    bool has_raw_system_name = false;
    char raw_system_name[XR_MAX_SYSTEM_NAME_SIZE];
    memset(raw_system_name, 0, sizeof(raw_system_name));

    if (opts.injected_get_instance_proc_addr != NULL) {
        report->loader_mode = FRICO_XR_LOADER_INJECTED;
        report->loader_status = FRICO_XR_LOADER_STATUS_OK;
        report->loader_available = true;
        gipa = opts.injected_get_instance_proc_addr;
    } else {
#ifdef FRICO_XR_DLOPEN_LOADER
        report->loader_mode = FRICO_XR_LOADER_DLOPEN;
        if (opts.loader_library_path != NULL && opts.loader_library_path[0] != '\0') {
            dl_handle = dlopen(opts.loader_library_path, RTLD_NOW | RTLD_LOCAL);
        } else {
#ifdef __ANDROID__
            dl_handle = dlopen("libopenxr_loader.so", RTLD_NOW | RTLD_LOCAL);
            if (dl_handle == NULL) {
                dl_handle = dlopen("libopenxr_loader.so.1", RTLD_NOW | RTLD_LOCAL);
            }
#else
            dl_handle = dlopen("libopenxr_loader.so.1", RTLD_NOW | RTLD_LOCAL);
            if (dl_handle == NULL) {
                dl_handle = dlopen("libopenxr_loader.so", RTLD_NOW | RTLD_LOCAL);
            }
#endif
        }
        if (dl_handle == NULL) {
            report->loader_status = FRICO_XR_LOADER_STATUS_OPEN_FAILED;
            report->loader_available = false;
            goto cleanup;
        }
        void *sym = dlsym(dl_handle, "xrGetInstanceProcAddr");
        if (sym == NULL) {
            report->loader_status = FRICO_XR_LOADER_STATUS_SYMBOL_MISSING;
            report->loader_available = false;
            goto cleanup;
        }
        memcpy(&gipa, &sym, sizeof(gipa));
        report->loader_status = FRICO_XR_LOADER_STATUS_OK;
        report->loader_available = true;
#else
        report->loader_mode = FRICO_XR_LOADER_DIRECT;
        report->loader_status = FRICO_XR_LOADER_STATUS_OK;
        report->loader_available = true;
        gipa = xrGetInstanceProcAddr;
#endif
    }

#ifdef XR_USE_PLATFORM_ANDROID
    if (opts.android_vm != NULL && opts.android_context != NULL) {
        PFN_xrVoidFunction init_fn = NULL;
        if (resolve_xr_proc(gipa, XR_NULL_HANDLE, "xrInitializeLoaderKHR", &init_fn)) {
            PFN_xrInitializeLoaderKHR pfn_init_loader = (PFN_xrInitializeLoaderKHR)init_fn;
            XrLoaderInitInfoAndroidKHR init_info;
            memset(&init_info, 0, sizeof(init_info));
            init_info.type = XR_TYPE_LOADER_INIT_INFO_ANDROID_KHR;
            init_info.next = NULL;
            init_info.applicationVM = opts.android_vm;
            init_info.applicationContext = opts.android_context;
            report->android_init_attempted = true;
            report->android_init_result =
                pfn_init_loader((const XrLoaderInitInfoBaseHeaderKHR *)&init_info);
            if (XR_FAILED(report->android_init_result)) {
                goto cleanup;
            }
        }
    }
#endif

    // 1. Enumerate runtime-advertised instance extensions (no instance or graphics required).
    PFN_xrVoidFunction fn = NULL;
    if (!resolve_xr_proc(gipa, XR_NULL_HANDLE, "xrEnumerateInstanceExtensionProperties", &fn)) {
        report->loader_status = FRICO_XR_LOADER_STATUS_SYMBOL_MISSING;
        report->loader_available = false;
        goto cleanup;
    }
    PFN_xrEnumerateInstanceExtensionProperties pfn_enum_ext =
        (PFN_xrEnumerateInstanceExtensionProperties)fn;

    uint32_t ext_count = 0;
    XrResult r = pfn_enum_ext(NULL, 0, &ext_count, NULL);
    report->enumerate_extensions_result = r;
    report->has_enumerate_extensions_result = true;
    if (XR_FAILED(r)) {
        goto cleanup;
    }

    if (ext_count > FRICO_XR_MAX_EXTENSIONS) {
        report->extensions_truncated = true;
        report->enumerate_extensions_result = XR_ERROR_LIMIT_REACHED;
        goto cleanup;
    }

    if (ext_count > 0) {
        XrExtensionProperties *raw_exts =
            (XrExtensionProperties *)calloc(ext_count, sizeof(XrExtensionProperties));
        if (raw_exts == NULL) {
            goto cleanup;
        }
        for (uint32_t i = 0; i < ext_count; ++i) {
            raw_exts[i].type = XR_TYPE_EXTENSION_PROPERTIES;
            raw_exts[i].next = NULL;
        }
        uint32_t written_count = 0;
        r = pfn_enum_ext(NULL, ext_count, &written_count, raw_exts);
        report->enumerate_extensions_result = r;
        if (XR_FAILED(r)) {
            free(raw_exts);
            goto cleanup;
        }
        uint32_t copy_count = written_count < ext_count ? written_count : ext_count;
        if (copy_count > 0) {
            report->extensions =
                (FricoXrExtensionEntry *)calloc(copy_count, sizeof(FricoXrExtensionEntry));
            if (report->extensions == NULL) {
                free(raw_exts);
                goto cleanup;
            }
            for (uint32_t i = 0; i < copy_count; ++i) {
                sanitize_string_copy(
                    report->extensions[i].name,
                    sizeof(report->extensions[i].name),
                    raw_exts[i].extensionName
                );
                report->extensions[i].version = raw_exts[i].extensionVersion;
            }
            report->extension_count = copy_count;
            qsort(
                report->extensions,
                report->extension_count,
                sizeof(FricoXrExtensionEntry),
                compare_ext_entries
            );
        }
        free(raw_exts);
    }

    const FricoXrExtensionEntry *refresh_ext =
        frico_xr_find_extension(report, XR_FB_DISPLAY_REFRESH_RATE_EXTENSION_NAME);
    if (refresh_ext != NULL) {
        report->refresh_rate_extension_advertised = true;
        report->refresh_rate_extension_version = refresh_ext->version;
    }
    report->headless_extension_advertised =
        frico_xr_find_extension(report, XR_MND_HEADLESS_EXTENSION_NAME) != NULL;

    // 2. Select only advertised read-only capability extensions for xrCreateInstance.
    const char *desired_extensions[16];
    uint32_t desired_count = 0;
    const char *minimal_extensions[2];
    uint32_t minimal_count = 0;

    const void *create_next = NULL;
#ifdef XR_USE_PLATFORM_ANDROID
    XrInstanceCreateInfoAndroidKHR android_create_info;
    memset(&android_create_info, 0, sizeof(android_create_info));
    if (opts.android_vm != NULL && opts.android_context != NULL &&
        frico_xr_find_extension(report, XR_KHR_ANDROID_CREATE_INSTANCE_EXTENSION_NAME) != NULL) {
        android_create_info.type = XR_TYPE_INSTANCE_CREATE_INFO_ANDROID_KHR;
        android_create_info.next = NULL;
        android_create_info.applicationVM = opts.android_vm;
        android_create_info.applicationActivity = opts.android_context;
        create_next = &android_create_info;
        desired_extensions[desired_count++] = XR_KHR_ANDROID_CREATE_INSTANCE_EXTENSION_NAME;
        minimal_extensions[minimal_count++] = XR_KHR_ANDROID_CREATE_INSTANCE_EXTENSION_NAME;
    }
#endif

    bool ext_hand_tracking_enabled = false;
    bool ext_eye_gaze_enabled = false;
    bool ext_user_presence_enabled = false;
    bool ext_bd_controller_enabled = false;
    bool ext_khr_generic_enabled = false;
    bool ext_headless_enabled = false;
    bool ext_refresh_enabled = false;

    if (frico_xr_find_extension(report, XR_EXT_HAND_TRACKING_EXTENSION_NAME) != NULL) {
        desired_extensions[desired_count++] = XR_EXT_HAND_TRACKING_EXTENSION_NAME;
        ext_hand_tracking_enabled = true;
    }
    if (frico_xr_find_extension(report, XR_EXT_EYE_GAZE_INTERACTION_EXTENSION_NAME) != NULL) {
        desired_extensions[desired_count++] = XR_EXT_EYE_GAZE_INTERACTION_EXTENSION_NAME;
        ext_eye_gaze_enabled = true;
    }
    if (frico_xr_find_extension(report, XR_EXT_USER_PRESENCE_EXTENSION_NAME) != NULL) {
        desired_extensions[desired_count++] = XR_EXT_USER_PRESENCE_EXTENSION_NAME;
        ext_user_presence_enabled = true;
    }
    if (frico_xr_find_extension(report, XR_BD_CONTROLLER_INTERACTION_EXTENSION_NAME) != NULL) {
        desired_extensions[desired_count++] = XR_BD_CONTROLLER_INTERACTION_EXTENSION_NAME;
        ext_bd_controller_enabled = true;
    }
    if (frico_xr_find_extension(report, XR_KHR_GENERIC_CONTROLLER_EXTENSION_NAME) != NULL) {
        desired_extensions[desired_count++] = XR_KHR_GENERIC_CONTROLLER_EXTENSION_NAME;
        ext_khr_generic_enabled = true;
    }
    if (opts.query_headless_refresh_rates &&
        report->headless_extension_advertised &&
        report->refresh_rate_extension_advertised) {
        desired_extensions[desired_count++] = XR_MND_HEADLESS_EXTENSION_NAME;
        desired_extensions[desired_count++] = XR_FB_DISPLAY_REFRESH_RATE_EXTENSION_NAME;
        ext_headless_enabled = true;
        ext_refresh_enabled = true;
    }

    if (!resolve_xr_proc(gipa, XR_NULL_HANDLE, "xrCreateInstance", &fn)) {
        report->loader_status = FRICO_XR_LOADER_STATUS_SYMBOL_MISSING;
        report->loader_available = false;
        goto cleanup;
    }
    PFN_xrCreateInstance pfn_create_instance = (PFN_xrCreateInstance)fn;

    uint16_t neg_major = 0;
    uint16_t neg_minor = 0;
    r = create_instance_with_version_pref(
        pfn_create_instance,
        opts.api_preference,
        desired_extensions,
        desired_count,
        create_next,
        &instance,
        &neg_major,
        &neg_minor
    );
    if (XR_FAILED(r) && desired_count > minimal_count &&
        (r == XR_ERROR_EXTENSION_NOT_PRESENT ||
#ifdef XR_VERSION_1_1
         r == XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED ||
#endif
         r == XR_ERROR_INITIALIZATION_FAILED)) {
        // Fallback to minimal extension set so optional query extensions never block core probing.
        r = create_instance_with_version_pref(
            pfn_create_instance,
            opts.api_preference,
            minimal_extensions,
            minimal_count,
            create_next,
            &instance,
            &neg_major,
            &neg_minor
        );
        if (XR_SUCCEEDED(r)) {
            report->create_instance_fallback_minimal = true;
            ext_hand_tracking_enabled = false;
            ext_eye_gaze_enabled = false;
            ext_user_presence_enabled = false;
            ext_bd_controller_enabled = false;
            ext_khr_generic_enabled = false;
            ext_headless_enabled = false;
            ext_refresh_enabled = false;
        }
    }

    report->create_instance_result = r;
    report->has_create_instance_result = true;
    if (XR_FAILED(r)) {
        goto cleanup;
    }

    report->runtime_available = true;
    report->has_negotiated_api_version = true;
    report->negotiated_api_major = neg_major;
    report->negotiated_api_minor = neg_minor;
    exit_code = 0;

    if (resolve_xr_proc(gipa, instance, "xrDestroyInstance", &fn)) {
        pfn_destroy_instance = (PFN_xrDestroyInstance)fn;
    }

    // 3. Query runtime name and version via xrGetInstanceProperties.
    if (resolve_xr_proc(gipa, instance, "xrGetInstanceProperties", &fn)) {
        PFN_xrGetInstanceProperties pfn_get_inst_props = (PFN_xrGetInstanceProperties)fn;
        XrInstanceProperties inst_props;
        memset(&inst_props, 0, sizeof(inst_props));
        inst_props.type = XR_TYPE_INSTANCE_PROPERTIES;
        inst_props.next = NULL;
        r = pfn_get_inst_props(instance, &inst_props);
        report->instance_properties_result = r;
        if (XR_SUCCEEDED(r)) {
            report->has_instance_properties = true;
            has_raw_runtime_name = extract_valid_xr_name(
                inst_props.runtimeName,
                sizeof(inst_props.runtimeName),
                raw_runtime_name,
                sizeof(raw_runtime_name)
            );
            if (!opts.require_pico4) {
                sanitize_string_copy(
                    report->runtime_name,
                    sizeof(report->runtime_name),
                    inst_props.runtimeName
                );
            }
            report->runtime_version_major = XR_VERSION_MAJOR(inst_props.runtimeVersion);
            report->runtime_version_minor = XR_VERSION_MINOR(inst_props.runtimeVersion);
            report->runtime_version_patch = XR_VERSION_PATCH(inst_props.runtimeVersion);
        }
    }

    // 4. Instance-only interaction profile schema checks (never binds a session or reads input).
    probe_interaction_profiles(
        gipa,
        instance,
        (neg_major > 1u || (neg_major == 1u && neg_minor >= 1u)),
        ext_bd_controller_enabled,
        ext_khr_generic_enabled,
        report
    );

    // 5. Query HMD form factor availability via xrGetSystem (never emit systemId).
    XrSystemId system_id = XR_NULL_SYSTEM_ID;
    if (resolve_xr_proc(gipa, instance, "xrGetSystem", &fn)) {
        PFN_xrGetSystem pfn_get_system = (PFN_xrGetSystem)fn;
        XrSystemGetInfo sys_get_info;
        memset(&sys_get_info, 0, sizeof(sys_get_info));
        sys_get_info.type = XR_TYPE_SYSTEM_GET_INFO;
        sys_get_info.next = NULL;
        sys_get_info.formFactor = XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY;
        r = pfn_get_system(instance, &sys_get_info, &system_id);
        report->get_system_result = r;
        report->has_get_system_result = true;
        if (XR_SUCCEEDED(r) && system_id != XR_NULL_SYSTEM_ID) {
            report->hmd_available = true;
        }
    }

    if (!report->hmd_available) {
        report->refresh_query_status = FRICO_XR_REFRESH_SKIPPED_NO_HMD;
        goto cleanup;
    }

    // 6. Query reported HMD tracking capabilities & swapchain limits (omit systemId/vendorId/systemName).
    if (resolve_xr_proc(gipa, instance, "xrGetSystemProperties", &fn)) {
        PFN_xrGetSystemProperties pfn_get_sys_props = (PFN_xrGetSystemProperties)fn;
        XrSystemProperties sys_props;
        memset(&sys_props, 0, sizeof(sys_props));
        sys_props.type = XR_TYPE_SYSTEM_PROPERTIES;
        void *next_ptr = NULL;

#ifdef XR_EXT_hand_tracking
        XrSystemHandTrackingPropertiesEXT hand_props;
        memset(&hand_props, 0, sizeof(hand_props));
        if (ext_hand_tracking_enabled) {
            hand_props.type = XR_TYPE_SYSTEM_HAND_TRACKING_PROPERTIES_EXT;
            hand_props.next = next_ptr;
            next_ptr = &hand_props;
        }
#endif

#ifdef XR_EXT_eye_gaze_interaction
        XrSystemEyeGazeInteractionPropertiesEXT eye_props;
        memset(&eye_props, 0, sizeof(eye_props));
        if (ext_eye_gaze_enabled) {
            eye_props.type = XR_TYPE_SYSTEM_EYE_GAZE_INTERACTION_PROPERTIES_EXT;
            eye_props.next = next_ptr;
            next_ptr = &eye_props;
        }
#endif

#ifdef XR_EXT_user_presence
        XrSystemUserPresencePropertiesEXT presence_props;
        memset(&presence_props, 0, sizeof(presence_props));
        if (ext_user_presence_enabled) {
            presence_props.type = XR_TYPE_SYSTEM_USER_PRESENCE_PROPERTIES_EXT;
            presence_props.next = next_ptr;
            next_ptr = &presence_props;
        }
#endif

        sys_props.next = next_ptr;
        r = pfn_get_sys_props(instance, system_id, &sys_props);
        report->system_properties_result = r;
        if (XR_SUCCEEDED(r)) {
            report->has_system_properties = true;
            has_raw_system_name = extract_valid_xr_name(
                sys_props.systemName,
                sizeof(sys_props.systemName),
                raw_system_name,
                sizeof(raw_system_name)
            );
            report->orientation_tracking = sys_props.trackingProperties.orientationTracking
                ? FRICO_XR_TRISTATE_TRUE
                : FRICO_XR_TRISTATE_FALSE;
            report->position_tracking = sys_props.trackingProperties.positionTracking
                ? FRICO_XR_TRISTATE_TRUE
                : FRICO_XR_TRISTATE_FALSE;
            report->max_swapchain_image_width = sys_props.graphicsProperties.maxSwapchainImageWidth;
            report->max_swapchain_image_height = sys_props.graphicsProperties.maxSwapchainImageHeight;
            report->max_layer_count = sys_props.graphicsProperties.maxLayerCount;

#ifdef XR_EXT_hand_tracking
            if (ext_hand_tracking_enabled) {
                report->hand_tracking_supported = hand_props.supportsHandTracking
                    ? FRICO_XR_TRISTATE_TRUE
                    : FRICO_XR_TRISTATE_FALSE;
            }
#endif
#ifdef XR_EXT_eye_gaze_interaction
            if (ext_eye_gaze_enabled) {
                report->eye_gaze_interaction_supported = eye_props.supportsEyeGazeInteraction
                    ? FRICO_XR_TRISTATE_TRUE
                    : FRICO_XR_TRISTATE_FALSE;
            }
#endif
#ifdef XR_EXT_user_presence
            if (ext_user_presence_enabled) {
                report->user_presence_supported = presence_props.supportsUserPresence
                    ? FRICO_XR_TRISTATE_TRUE
                    : FRICO_XR_TRISTATE_FALSE;
            }
#endif
        }
    }

    // 7. Query view configurations, stereo view recommended/max sizes, and environment blend modes.
    if (resolve_xr_proc(gipa, instance, "xrEnumerateViewConfigurations", &fn)) {
        PFN_xrEnumerateViewConfigurations pfn_enum_vc = (PFN_xrEnumerateViewConfigurations)fn;
        uint32_t vc_count = 0;
        r = pfn_enum_vc(instance, system_id, 0, &vc_count, NULL);
        if (XR_SUCCEEDED(r) && vc_count > 0) {
            uint32_t cap = vc_count > FRICO_XR_MAX_VIEW_CONFIGS ? FRICO_XR_MAX_VIEW_CONFIGS : vc_count;
            uint32_t out_count = 0;
            r = pfn_enum_vc(instance, system_id, cap, &out_count, report->view_configs);
            if (XR_SUCCEEDED(r)) {
                report->view_config_count = out_count < cap ? out_count : cap;
                for (uint32_t i = 0; i < report->view_config_count; ++i) {
                    if (report->view_configs[i] == XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO) {
                        report->primary_stereo_available = true;
                    }
                }
            }
        }
    }

    if (report->primary_stereo_available) {
        if (resolve_xr_proc(gipa, instance, "xrGetViewConfigurationProperties", &fn)) {
            PFN_xrGetViewConfigurationProperties pfn_vc_props =
                (PFN_xrGetViewConfigurationProperties)fn;
            XrViewConfigurationProperties vc_props;
            memset(&vc_props, 0, sizeof(vc_props));
            vc_props.type = XR_TYPE_VIEW_CONFIGURATION_PROPERTIES;
            vc_props.next = NULL;
            if (XR_SUCCEEDED(pfn_vc_props(
                    instance,
                    system_id,
                    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                    &vc_props
                ))) {
                report->has_stereo_properties = true;
                report->stereo_fov_mutable = vc_props.fovMutable != XR_FALSE;
            }
        }

        if (resolve_xr_proc(gipa, instance, "xrEnumerateViewConfigurationViews", &fn)) {
            PFN_xrEnumerateViewConfigurationViews pfn_enum_views =
                (PFN_xrEnumerateViewConfigurationViews)fn;
            uint32_t view_count = 0;
            r = pfn_enum_views(
                instance,
                system_id,
                XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                0,
                &view_count,
                NULL
            );
            if (XR_SUCCEEDED(r) && view_count > 0) {
                uint32_t cap = view_count > FRICO_XR_MAX_STEREO_VIEWS
                    ? FRICO_XR_MAX_STEREO_VIEWS
                    : view_count;
                XrViewConfigurationView raw_views[FRICO_XR_MAX_STEREO_VIEWS];
                memset(raw_views, 0, sizeof(raw_views));
                for (uint32_t i = 0; i < cap; ++i) {
                    raw_views[i].type = XR_TYPE_VIEW_CONFIGURATION_VIEW;
                    raw_views[i].next = NULL;
                }
                uint32_t out_count = 0;
                r = pfn_enum_views(
                    instance,
                    system_id,
                    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                    cap,
                    &out_count,
                    raw_views
                );
                if (XR_SUCCEEDED(r)) {
                    uint32_t limit = out_count < cap ? out_count : cap;
                    report->stereo_view_count = limit;
                    for (uint32_t i = 0; i < limit; ++i) {
                        report->stereo_views[i].recommended_image_rect_width =
                            raw_views[i].recommendedImageRectWidth;
                        report->stereo_views[i].recommended_image_rect_height =
                            raw_views[i].recommendedImageRectHeight;
                        report->stereo_views[i].max_image_rect_width =
                            raw_views[i].maxImageRectWidth;
                        report->stereo_views[i].max_image_rect_height =
                            raw_views[i].maxImageRectHeight;
                        report->stereo_views[i].recommended_swapchain_sample_count =
                            raw_views[i].recommendedSwapchainSampleCount;
                        report->stereo_views[i].max_swapchain_sample_count =
                            raw_views[i].maxSwapchainSampleCount;
                    }
                }
            }
        }

        if (resolve_xr_proc(gipa, instance, "xrEnumerateEnvironmentBlendModes", &fn)) {
            PFN_xrEnumerateEnvironmentBlendModes pfn_enum_blends =
                (PFN_xrEnumerateEnvironmentBlendModes)fn;
            uint32_t blend_count = 0;
            r = pfn_enum_blends(
                instance,
                system_id,
                XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                0,
                &blend_count,
                NULL
            );
            if (XR_SUCCEEDED(r) && blend_count > 0) {
                uint32_t cap = blend_count > FRICO_XR_MAX_BLEND_MODES
                    ? FRICO_XR_MAX_BLEND_MODES
                    : blend_count;
                uint32_t out_count = 0;
                r = pfn_enum_blends(
                    instance,
                    system_id,
                    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                    cap,
                    &out_count,
                    report->blend_modes
                );
                if (XR_SUCCEEDED(r)) {
                    report->blend_mode_count = out_count < cap ? out_count : cap;
                }
            }
        }
    }

    // 8. Optional read-only display refresh rate enumeration via XR_MND_headless (no graphics session).
    probe_headless_refresh_rates(
        gipa,
        instance,
        system_id,
        opts.query_headless_refresh_rates,
        ext_headless_enabled,
        ext_refresh_enabled,
        report
    );

cleanup:
    if (opts.require_pico4) {
        report->pico4_identity_requested = true;
        report->pico4_identity_status = classify_pico4_identity(
            report,
            has_raw_runtime_name ? raw_runtime_name : NULL,
            has_raw_system_name ? raw_system_name : NULL
        );
        report->pico4_identity_passed =
            (report->pico4_identity_status == FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO);
        exit_code = report->pico4_identity_passed ? 0 : 1;
    }
    if (instance != XR_NULL_HANDLE && pfn_destroy_instance != NULL) {
        (void)pfn_destroy_instance(instance);
    }
#ifdef FRICO_XR_DLOPEN_LOADER
    if (dl_handle != NULL) {
        dlclose(dl_handle);
    }
#endif
    return exit_code;
}

const char *frico_xr_target_platform(void) {
#if defined(__ANDROID__)
#if defined(__aarch64__)
    return "android-arm64-v8a";
#elif defined(__arm__)
    return "android-armeabi-v7a";
#elif defined(__x86_64__)
    return "android-x86_64";
#else
    return "android-unknown";
#endif
#elif defined(__linux__)
#if defined(__aarch64__)
    return "linux-aarch64";
#elif defined(__x86_64__)
    return "linux-x86_64";
#elif defined(__riscv)
    return "linux-riscv64";
#else
    return "linux-unknown";
#endif
#else
    return "unknown";
#endif
}

const char *frico_xr_result_to_string(XrResult result) {
    switch (result) {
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
        case XR_ERROR_LAYER_INVALID: return "XR_ERROR_LAYER_INVALID";
        case XR_ERROR_LAYER_LIMIT_EXCEEDED: return "XR_ERROR_LAYER_LIMIT_EXCEEDED";
        case XR_ERROR_API_LAYER_NOT_PRESENT: return "XR_ERROR_API_LAYER_NOT_PRESENT";
        case XR_ERROR_CALL_ORDER_INVALID: return "XR_ERROR_CALL_ORDER_INVALID";
        case XR_ERROR_GRAPHICS_DEVICE_INVALID: return "XR_ERROR_GRAPHICS_DEVICE_INVALID";
        case XR_ERROR_FORM_FACTOR_UNSUPPORTED: return "XR_ERROR_FORM_FACTOR_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNAVAILABLE: return "XR_ERROR_FORM_FACTOR_UNAVAILABLE";
        case XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED:
            return "XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED";
        case XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED:
            return "XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED";
        case XR_ERROR_NAME_DUPLICATED: return "XR_ERROR_NAME_DUPLICATED";
        case XR_ERROR_NAME_INVALID: return "XR_ERROR_NAME_INVALID";
        case XR_ERROR_ACTIONSET_NOT_ATTACHED: return "XR_ERROR_ACTIONSET_NOT_ATTACHED";
        case XR_ERROR_ACTIONSETS_ALREADY_ATTACHED: return "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED";
        case XR_ERROR_LOCALIZED_NAME_DUPLICATED: return "XR_ERROR_LOCALIZED_NAME_DUPLICATED";
        case XR_ERROR_LOCALIZED_NAME_INVALID: return "XR_ERROR_LOCALIZED_NAME_INVALID";
        case XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING:
            return "XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING";
        case XR_ERROR_RUNTIME_UNAVAILABLE: return "XR_ERROR_RUNTIME_UNAVAILABLE";
        case XR_ERROR_FILE_ACCESS_ERROR: return "XR_ERROR_FILE_ACCESS_ERROR";
        case XR_ERROR_FILE_CONTENTS_INVALID: return "XR_ERROR_FILE_CONTENTS_INVALID";
#ifdef XR_VERSION_1_1
        case XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED:
            return "XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED";
#endif
#ifdef XR_FB_display_refresh_rate
        case XR_ERROR_DISPLAY_REFRESH_RATE_UNSUPPORTED_FB:
            return "XR_ERROR_DISPLAY_REFRESH_RATE_UNSUPPORTED_FB";
#endif
        default: return "XR_RESULT_OTHER";
    }
}

const char *frico_xr_view_config_to_string(XrViewConfigurationType type) {
    switch (type) {
        case XR_VIEW_CONFIGURATION_TYPE_PRIMARY_MONO: return "PRIMARY_MONO";
        case XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO: return "PRIMARY_STEREO";
#ifdef XR_VARJO_foveated_rendering
        case XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO_WITH_FOVEATED_INSET:
            return "PRIMARY_STEREO_WITH_FOVEATED_INSET";
#endif
        default: return "OTHER";
    }
}

const char *frico_xr_blend_mode_to_string(XrEnvironmentBlendMode mode) {
    switch (mode) {
        case XR_ENVIRONMENT_BLEND_MODE_OPAQUE: return "OPAQUE";
        case XR_ENVIRONMENT_BLEND_MODE_ADDITIVE: return "ADDITIVE";
        case XR_ENVIRONMENT_BLEND_MODE_ALPHA_BLEND: return "ALPHA_BLEND";
        default: return "OTHER";
    }
}

const char *frico_xr_loader_mode_to_string(FricoXrLoaderMode mode) {
    switch (mode) {
        case FRICO_XR_LOADER_DIRECT: return "direct";
        case FRICO_XR_LOADER_DLOPEN: return "dlopen";
        case FRICO_XR_LOADER_INJECTED: return "injected";
        default: return "unknown";
    }
}

const char *frico_xr_loader_status_to_string(FricoXrLoaderStatus status) {
    switch (status) {
        case FRICO_XR_LOADER_STATUS_OK: return "ok";
        case FRICO_XR_LOADER_STATUS_OPEN_FAILED: return "open_failed";
        case FRICO_XR_LOADER_STATUS_SYMBOL_MISSING: return "symbol_missing";
        default: return "unknown";
    }
}

const char *frico_xr_refresh_status_to_string(FricoXrRefreshQueryStatus status) {
    switch (status) {
        case FRICO_XR_REFRESH_SKIPPED_NO_RUNTIME: return "skipped_no_runtime";
        case FRICO_XR_REFRESH_SKIPPED_NO_HMD: return "skipped_no_hmd";
        case FRICO_XR_REFRESH_SKIPPED_BY_OPTION: return "skipped_by_option";
        case FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE: return "skipped_extension_unavailable";
        case FRICO_XR_REFRESH_HEADLESS_SESSION_FAILED: return "headless_session_failed";
        case FRICO_XR_REFRESH_QUERY_FAILED: return "query_failed";
        case FRICO_XR_REFRESH_ENUMERATED_HEADLESS: return "enumerated_headless";
        default: return "unknown";
    }
}

const char *frico_xr_profile_status_to_string(FricoXrProfileStatus status) {
    switch (status) {
        case FRICO_XR_PROFILE_SKIPPED_NO_RUNTIME: return "skipped_no_runtime";
        case FRICO_XR_PROFILE_SKIPPED_MISSING_EXTENSION: return "skipped_missing_extension";
        case FRICO_XR_PROFILE_ACCEPTED: return "accepted";
        case FRICO_XR_PROFILE_UNSUPPORTED: return "unsupported";
        case FRICO_XR_PROFILE_ERROR: return "error";
        default: return "unknown";
    }
}

const char *frico_xr_pico4_identity_status_to_string(FricoXrPico4IdentityStatus status) {
    switch (status) {
        case FRICO_XR_PICO4_IDENTITY_NOT_REQUESTED: return "not_requested";
        case FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO: return "matched_pico4_monado";
        case FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME: return "failed_no_runtime";
        case FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES: return "failed_missing_properties";
        case FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD: return "failed_no_hmd";
        case FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED: return "rejected_simulated";
        case FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED: return "rejected_unrecognized";
        default: return "unknown";
    }
}
