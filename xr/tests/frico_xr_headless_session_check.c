// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Test-only isolated OpenXR 1.0/1.1 XR_MND_headless software session verifier.
// Intended ONLY for isolated simulated-HMD / null-compositor service tests (never
// for production telemetry or hardware claims). Queries genuine OpenXR loader +
// runtime APIs via dlopen(libopenxr_loader.so.1) without graphics/Vulkan calls:
//   xrEnumerateInstanceExtensionProperties -> xrCreateInstance(XR_MND_headless,
//   XR_KHR_convert_timespec_time, XR_BD_controller_interaction, XR_FB_display_refresh_rate)
//   -> xrGetInstanceProperties -> xrGetSystem -> xrGetSystemProperties
//   -> xrEnumerateViewConfigurationViews(PRIMARY_STEREO)
//   -> xrSuggestInteractionProfileBindings -> xrCreateSession(headless)
//   -> xrEnumerateDisplayRefreshRatesFB / xrGetDisplayRefreshRateFB
//   -> xrCreateReferenceSpace(LOCAL, VIEW) -> xrPollEvent(READY)
//   -> xrBeginSession -> xrConvertTimespecTimeToTimeKHR
//   -> xrWaitFrame / xrBeginFrame (exact observed headless behavior)
//   -> xrLocateViews -> xrLocateSpace -> xrEndFrame (if begin succeeded)
//   -> xrRequestExitSession -> xrEndSession -> destroy.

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

static const char *xr_result_known_str(XrResult r) {
    switch (r) {
        case XR_SUCCESS: return "XR_SUCCESS";
        case XR_TIMEOUT_EXPIRED: return "XR_TIMEOUT_EXPIRED";
        case XR_SESSION_LOSS_PENDING: return "XR_SESSION_LOSS_PENDING";
        case XR_EVENT_UNAVAILABLE: return "XR_EVENT_UNAVAILABLE";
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
        case XR_ERROR_PATH_UNSUPPORTED: return "XR_ERROR_PATH_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNSUPPORTED: return "XR_ERROR_FORM_FACTOR_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNAVAILABLE: return "XR_ERROR_FORM_FACTOR_UNAVAILABLE";
        case XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED: return "XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED";
        case XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED: return "XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED";
        case XR_ERROR_REFERENCE_SPACE_UNSUPPORTED: return "XR_ERROR_REFERENCE_SPACE_UNSUPPORTED";
        case XR_ERROR_GRAPHICS_DEVICE_INVALID: return "XR_ERROR_GRAPHICS_DEVICE_INVALID";
        case XR_ERROR_CALL_ORDER_INVALID: return "XR_ERROR_CALL_ORDER_INVALID";
        case XR_ERROR_LAYER_INVALID: return "XR_ERROR_LAYER_INVALID";
        case XR_ERROR_POSE_INVALID: return "XR_ERROR_POSE_INVALID";
        case XR_ERROR_RUNTIME_UNAVAILABLE: return "XR_ERROR_RUNTIME_UNAVAILABLE";
        case XR_ERROR_SESSION_NOT_READY: return "XR_ERROR_SESSION_NOT_READY";
        case XR_ERROR_SESSION_NOT_STOPPING: return "XR_ERROR_SESSION_NOT_STOPPING";
        case XR_ERROR_TIME_INVALID: return "XR_ERROR_TIME_INVALID";
        case XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING: return "XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING";
        default: return NULL;
    }
}

static void print_xr_result_json(bool has_res, XrResult r) {
    if (!has_res) {
        printf("null");
        return;
    }
    const char *known = xr_result_known_str(r);
    if (known != NULL) {
        printf("\"%s\"", known);
    } else {
        printf("\"XR_RESULT(%d)\"", (int)r);
    }
}

static void print_json_escaped(const char *s) {
    putchar('"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                putchar('\\');
                putchar((int)*p);
            } else if (*p >= 0x20u && *p != 0x7fu) {
                putchar((int)*p);
            } else {
                putchar(' ');
            }
        }
    }
    putchar('"');
}

static void copy_cstr(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) {
        return;
    }
    size_t i = 0;
    if (src != NULL) {
        while (i + 1 < dst_size && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

static bool resolve_fn(PFN_xrGetInstanceProcAddr gipa, XrInstance inst, const char *name, PFN_xrVoidFunction *out) {
    *out = NULL;
    XrResult r = gipa(inst, name, out);
    return XR_SUCCEEDED(r) && (*out != NULL);
}

static bool quat_valid(XrQuaternionf q) {
    if (!isfinite(q.x) || !isfinite(q.y) || !isfinite(q.z) || !isfinite(q.w)) {
        return false;
    }
    double n = sqrt((double)q.x * q.x + (double)q.y * q.y + (double)q.z * q.z + (double)q.w * q.w);
    return fabs(n - 1.0) <= 1e-2;
}

static bool vec3_valid(XrVector3f v) {
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool fov_valid(XrFovf f) {
    return isfinite(f.angleLeft) && isfinite(f.angleRight) &&
           isfinite(f.angleDown) && isfinite(f.angleUp) &&
           f.angleLeft < f.angleRight && f.angleDown < f.angleUp;
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

int main(void) {
    bool loader_ok = false;
    bool headless_ext = false;
    bool timespec_ext = false;
    bool bd_controller_ext = false;
    bool refresh_ext = false;
    uint32_t ext_count = 0;

    XrResult enum_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    XrResult create_inst_res = XR_ERROR_INITIALIZATION_FAILED;
    bool has_create_inst = false;
    const char *negotiated_api_version = NULL;
    XrResult get_sys_res = XR_ERROR_SYSTEM_INVALID;
    bool has_get_sys = false;
    XrResult get_sys_props_res = XR_ERROR_SYSTEM_INVALID;
    bool has_sys_props = false;

    char runtime_name[XR_MAX_RUNTIME_NAME_SIZE] = "";
    char runtime_version[64] = "";
    char system_name[XR_MAX_SYSTEM_NAME_SIZE] = "";
    bool orient_tracking = false;
    bool pos_tracking = false;
    uint32_t stereo_view_count = 0;
    uint32_t rec_w = 0, rec_h = 0;

    bool simple_profile_ok = false;
    bool pico4_profile_ok = false;

    bool has_create_session = false;
    XrResult create_session_res = XR_ERROR_INITIALIZATION_FAILED;
    bool has_enum_refresh = false;
    XrResult enum_refresh_res = XR_ERROR_FUNCTION_UNSUPPORTED;
    float enum_refresh_rates[16];
    uint32_t enum_refresh_count = 0;
    bool has_get_refresh = false;
    XrResult get_refresh_res = XR_ERROR_FUNCTION_UNSUPPORTED;
    bool refresh_queried = false;
    float current_refresh_hz = 0.0f;

    bool saw_ready = false;
    bool has_begin_session = false;
    XrResult begin_session_res = XR_ERROR_SESSION_NOT_READY;
    bool has_convert_timespec = false;
    XrResult convert_timespec_res = XR_ERROR_FUNCTION_UNSUPPORTED;
    XrTime converted_time = 0;
    bool has_wait_frame = false;
    XrResult wait_frame_res = XR_ERROR_SESSION_NOT_RUNNING;
    bool wait_frame_should_render = false;
    int64_t predicted_time = 0;
    int64_t predicted_period = 0;
    bool has_begin_frame = false;
    XrResult begin_frame_res = XR_ERROR_SESSION_NOT_RUNNING;
    XrTime locate_time = 0;
    const char *locate_time_source = NULL;
    bool has_locate_views = false;
    XrResult locate_views_res = XR_ERROR_SESSION_NOT_RUNNING;
    uint32_t located_view_count = 0;
    bool views_orientation_valid = false;
    bool views_position_valid = false;
    bool views_math_valid = false;
    bool has_view_separation = false;
    double view_separation_m = 0.0;
    bool has_locate_space = false;
    XrResult locate_space_res = XR_ERROR_SESSION_NOT_RUNNING;
    bool space_orientation_valid = false;
    bool space_position_valid = false;
    bool space_math_valid = false;
    bool has_end_frame = false;
    XrResult end_frame_res = XR_ERROR_SESSION_NOT_RUNNING;
    bool has_end_session = false;
    XrResult end_session_res = XR_ERROR_SESSION_NOT_STOPPING;

    void *dl = dlopen("libopenxr_loader.so.1", RTLD_NOW | RTLD_LOCAL);
    if (dl == NULL) {
        dl = dlopen("libopenxr_loader.so", RTLD_NOW | RTLD_LOCAL);
    }

    PFN_xrGetInstanceProcAddr gipa = NULL;
    if (dl != NULL) {
        void *sym = dlsym(dl, "xrGetInstanceProcAddr");
        if (sym != NULL) {
            memcpy(&gipa, &sym, sizeof(gipa));
            loader_ok = true;
        }
    }

    XrInstance instance = XR_NULL_HANDLE;
    XrSession session = XR_NULL_HANDLE;
    XrSpace local_space = XR_NULL_HANDLE;
    XrSpace view_space = XR_NULL_HANDLE;

    PFN_xrDestroySpace pfn_destroy_space = NULL;
    PFN_xrDestroySession pfn_destroy_session = NULL;
    PFN_xrDestroyInstance pfn_destroy_instance = NULL;

    if (!loader_ok) {
        goto emit;
    }

    PFN_xrVoidFunction fn = NULL;
    if (!resolve_fn(gipa, XR_NULL_HANDLE, "xrEnumerateInstanceExtensionProperties", &fn)) {
        loader_ok = false;
        goto emit;
    }
    PFN_xrEnumerateInstanceExtensionProperties pfn_enum_ext =
        (PFN_xrEnumerateInstanceExtensionProperties)fn;

    enum_res = pfn_enum_ext(NULL, 0, &ext_count, NULL);
    if (XR_FAILED(enum_res)) {
        goto emit;
    }
    if (ext_count > 0 && ext_count <= 2048u) {
        XrExtensionProperties *exts = calloc(ext_count, sizeof(XrExtensionProperties));
        if (exts != NULL) {
            for (uint32_t i = 0; i < ext_count; ++i) {
                exts[i].type = XR_TYPE_EXTENSION_PROPERTIES;
            }
            uint32_t out_n = 0;
            enum_res = pfn_enum_ext(NULL, ext_count, &out_n, exts);
            if (XR_SUCCEEDED(enum_res)) {
                for (uint32_t i = 0; i < out_n && i < ext_count; ++i) {
                    if (strcmp(exts[i].extensionName, XR_MND_HEADLESS_EXTENSION_NAME) == 0) {
                        headless_ext = true;
                    } else if (strcmp(exts[i].extensionName, XR_KHR_CONVERT_TIMESPEC_TIME_EXTENSION_NAME) == 0) {
                        timespec_ext = true;
                    } else if (strcmp(exts[i].extensionName, "XR_BD_controller_interaction") == 0) {
                        bd_controller_ext = true;
                    } else if (strcmp(exts[i].extensionName, "XR_FB_display_refresh_rate") == 0) {
                        refresh_ext = true;
                    }
                }
            }
            free(exts);
        }
    }
    if (XR_FAILED(enum_res) || !headless_ext) {
        goto emit;
    }

    if (!resolve_fn(gipa, XR_NULL_HANDLE, "xrCreateInstance", &fn)) {
        goto emit;
    }
    PFN_xrCreateInstance pfn_create_inst = (PFN_xrCreateInstance)fn;

    const char *enabled_exts[4];
    uint32_t enabled_ext_count = 0;
    enabled_exts[enabled_ext_count++] = XR_MND_HEADLESS_EXTENSION_NAME;
    if (timespec_ext) {
        enabled_exts[enabled_ext_count++] = XR_KHR_CONVERT_TIMESPEC_TIME_EXTENSION_NAME;
    }
    if (bd_controller_ext) {
        enabled_exts[enabled_ext_count++] = "XR_BD_controller_interaction";
    }
    if (refresh_ext) {
        enabled_exts[enabled_ext_count++] = "XR_FB_display_refresh_rate";
    }

    XrInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.type = XR_TYPE_INSTANCE_CREATE_INFO;
    copy_cstr(ici.applicationInfo.applicationName, sizeof(ici.applicationInfo.applicationName), "frico-xr-headless-check");
    ici.applicationInfo.applicationVersion = 1;
    copy_cstr(ici.applicationInfo.engineName, sizeof(ici.applicationInfo.engineName), "frico");
    ici.applicationInfo.engineVersion = 1;
    ici.enabledExtensionCount = enabled_ext_count;
    ici.enabledExtensionNames = enabled_exts;

#ifdef XR_API_VERSION_1_1
    ici.applicationInfo.apiVersion = XR_API_VERSION_1_1;
    create_inst_res = pfn_create_inst(&ici, &instance);
    if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
        negotiated_api_version = "1.1";
    } else if (create_inst_res == XR_ERROR_API_VERSION_UNSUPPORTED) {
        ici.applicationInfo.apiVersion = XR_API_VERSION_1_0;
        create_inst_res = pfn_create_inst(&ici, &instance);
        if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
            negotiated_api_version = "1.0";
        }
    }
#else
    ici.applicationInfo.apiVersion = XR_API_VERSION_1_0;
    create_inst_res = pfn_create_inst(&ici, &instance);
    if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
        negotiated_api_version = "1.0";
    }
#endif
    has_create_inst = true;
    if (XR_FAILED(create_inst_res) || instance == XR_NULL_HANDLE) {
        goto emit;
    }

    if (resolve_fn(gipa, instance, "xrDestroyInstance", &fn)) {
        pfn_destroy_instance = (PFN_xrDestroyInstance)fn;
    }

    if (resolve_fn(gipa, instance, "xrGetInstanceProperties", &fn)) {
        PFN_xrGetInstanceProperties pfn_ip = (PFN_xrGetInstanceProperties)fn;
        XrInstanceProperties ip;
        memset(&ip, 0, sizeof(ip));
        ip.type = XR_TYPE_INSTANCE_PROPERTIES;
        if (XR_SUCCEEDED(pfn_ip(instance, &ip))) {
            copy_cstr(runtime_name, sizeof(runtime_name), ip.runtimeName);
            snprintf(
                runtime_version,
                sizeof(runtime_version),
                "%u.%u.%u",
                (unsigned)XR_VERSION_MAJOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_MINOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_PATCH(ip.runtimeVersion)
            );
        }
    }

    if (!resolve_fn(gipa, instance, "xrGetSystem", &fn)) {
        goto emit;
    }
    PFN_xrGetSystem pfn_get_sys = (PFN_xrGetSystem)fn;
    XrSystemGetInfo sgi;
    memset(&sgi, 0, sizeof(sgi));
    sgi.type = XR_TYPE_SYSTEM_GET_INFO;
    sgi.formFactor = XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY;
    XrSystemId sys_id = XR_NULL_SYSTEM_ID;
    get_sys_res = pfn_get_sys(instance, &sgi, &sys_id);
    has_get_sys = true;
    if (XR_FAILED(get_sys_res) || sys_id == XR_NULL_SYSTEM_ID) {
        goto emit;
    }

    if (resolve_fn(gipa, instance, "xrGetSystemProperties", &fn)) {
        PFN_xrGetSystemProperties pfn_sp = (PFN_xrGetSystemProperties)fn;
        XrSystemProperties sp;
        memset(&sp, 0, sizeof(sp));
        sp.type = XR_TYPE_SYSTEM_PROPERTIES;
        get_sys_props_res = pfn_sp(instance, sys_id, &sp);
        has_sys_props = true;
        if (XR_SUCCEEDED(get_sys_props_res)) {
            copy_cstr(system_name, sizeof(system_name), sp.systemName);
            orient_tracking = (sp.trackingProperties.orientationTracking == XR_TRUE);
            pos_tracking = (sp.trackingProperties.positionTracking == XR_TRUE);
        }
    }

    if (resolve_fn(gipa, instance, "xrEnumerateViewConfigurationViews", &fn)) {
        PFN_xrEnumerateViewConfigurationViews pfn_evcv = (PFN_xrEnumerateViewConfigurationViews)fn;
        uint32_t vc = 0;
        if (XR_SUCCEEDED(pfn_evcv(instance, sys_id, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO, 0, &vc, NULL)) &&
            vc > 0 && vc <= 8u) {
            XrViewConfigurationView views[8];
            memset(views, 0, sizeof(views));
            for (uint32_t i = 0; i < vc; ++i) {
                views[i].type = XR_TYPE_VIEW_CONFIGURATION_VIEW;
            }
            uint32_t out_vc = 0;
            if (XR_SUCCEEDED(pfn_evcv(instance, sys_id, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO, vc, &out_vc, views))) {
                stereo_view_count = out_vc;
                if (out_vc > 0) {
                    rec_w = views[0].recommendedImageRectWidth;
                    rec_h = views[0].recommendedImageRectHeight;
                }
            }
        }
    }

    // Check interaction profile schema binding acceptance (simple_controller + pico4_controller)
    PFN_xrStringToPath pfn_s2p = NULL;
    PFN_xrCreateActionSet pfn_cas = NULL;
    PFN_xrDestroyActionSet pfn_das = NULL;
    PFN_xrCreateAction pfn_ca = NULL;
    PFN_xrSuggestInteractionProfileBindings pfn_sipb = NULL;
    if (resolve_fn(gipa, instance, "xrStringToPath", &fn)) pfn_s2p = (PFN_xrStringToPath)fn;
    if (resolve_fn(gipa, instance, "xrCreateActionSet", &fn)) pfn_cas = (PFN_xrCreateActionSet)fn;
    if (resolve_fn(gipa, instance, "xrDestroyActionSet", &fn)) pfn_das = (PFN_xrDestroyActionSet)fn;
    if (resolve_fn(gipa, instance, "xrCreateAction", &fn)) pfn_ca = (PFN_xrCreateAction)fn;
    if (resolve_fn(gipa, instance, "xrSuggestInteractionProfileBindings", &fn)) pfn_sipb = (PFN_xrSuggestInteractionProfileBindings)fn;

    if (pfn_s2p && pfn_cas && pfn_das && pfn_ca && pfn_sipb) {
        XrActionSetCreateInfo asci;
        memset(&asci, 0, sizeof(asci));
        asci.type = XR_TYPE_ACTION_SET_CREATE_INFO;
        strcpy(asci.actionSetName, "frico_check_set");
        strcpy(asci.localizedActionSetName, "Frico Check");
        XrActionSet aset = XR_NULL_HANDLE;
        if (XR_SUCCEEDED(pfn_cas(instance, &asci, &aset))) {
            XrActionCreateInfo aci;
            memset(&aci, 0, sizeof(aci));
            aci.type = XR_TYPE_ACTION_CREATE_INFO;
            aci.actionType = XR_ACTION_TYPE_POSE_INPUT;
            strcpy(aci.actionName, "hand_pose");
            strcpy(aci.localizedActionName, "Hand Pose");
            XrAction pose_act = XR_NULL_HANDLE;
            if (XR_SUCCEEDED(pfn_ca(aset, &aci, &pose_act))) {
                XrPath p_prof = XR_NULL_PATH, p_bind = XR_NULL_PATH;
                if (XR_SUCCEEDED(pfn_s2p(instance, "/interaction_profiles/khr/simple_controller", &p_prof)) &&
                    XR_SUCCEEDED(pfn_s2p(instance, "/user/hand/left/input/grip/pose", &p_bind))) {
                    XrActionSuggestedBinding sb = {pose_act, p_bind};
                    XrInteractionProfileSuggestedBinding ipsb;
                    memset(&ipsb, 0, sizeof(ipsb));
                    ipsb.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
                    ipsb.interactionProfile = p_prof;
                    ipsb.countSuggestedBindings = 1;
                    ipsb.suggestedBindings = &sb;
                    simple_profile_ok = XR_SUCCEEDED(pfn_sipb(instance, &ipsb));
                }
                if (XR_SUCCEEDED(pfn_s2p(instance, "/interaction_profiles/bytedance/pico4_controller", &p_prof)) &&
                    XR_SUCCEEDED(pfn_s2p(instance, "/user/hand/left/input/grip/pose", &p_bind))) {
                    XrActionSuggestedBinding sb = {pose_act, p_bind};
                    XrInteractionProfileSuggestedBinding ipsb;
                    memset(&ipsb, 0, sizeof(ipsb));
                    ipsb.type = XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING;
                    ipsb.interactionProfile = p_prof;
                    ipsb.countSuggestedBindings = 1;
                    ipsb.suggestedBindings = &sb;
                    pico4_profile_ok = XR_SUCCEEDED(pfn_sipb(instance, &ipsb));
                }
            }
            pfn_das(aset);
        }
    }

    // Create headless session (XR_MND_headless: next == NULL)
    if (!resolve_fn(gipa, instance, "xrCreateSession", &fn)) {
        goto emit;
    }
    PFN_xrCreateSession pfn_create_session = (PFN_xrCreateSession)fn;
    if (resolve_fn(gipa, instance, "xrDestroySession", &fn)) {
        pfn_destroy_session = (PFN_xrDestroySession)fn;
    }
    if (resolve_fn(gipa, instance, "xrDestroySpace", &fn)) {
        pfn_destroy_space = (PFN_xrDestroySpace)fn;
    }

    XrSessionCreateInfo sci;
    memset(&sci, 0, sizeof(sci));
    sci.type = XR_TYPE_SESSION_CREATE_INFO;
    sci.next = NULL;
    sci.systemId = sys_id;
    create_session_res = pfn_create_session(instance, &sci, &session);
    has_create_session = true;
    if (XR_FAILED(create_session_res) || session == XR_NULL_HANDLE) {
        goto emit;
    }

    if (refresh_ext && resolve_fn(gipa, instance, "xrEnumerateDisplayRefreshRatesFB", &fn)) {
        PFN_xrEnumerateDisplayRefreshRatesFB pfn_edrr = (PFN_xrEnumerateDisplayRefreshRatesFB)fn;
        uint32_t rc_out = 0;
        enum_refresh_res = pfn_edrr(session, 0, &rc_out, NULL);
        has_enum_refresh = true;
        if (XR_SUCCEEDED(enum_refresh_res) && rc_out > 0) {
            uint32_t cap = rc_out < 16u ? rc_out : 16u;
            uint32_t out2 = 0;
            enum_refresh_res = pfn_edrr(session, cap, &out2, enum_refresh_rates);
            if (XR_SUCCEEDED(enum_refresh_res)) {
                enum_refresh_count = out2 < cap ? out2 : cap;
            }
        }
    }

    if (refresh_ext && resolve_fn(gipa, instance, "xrGetDisplayRefreshRateFB", &fn)) {
        PFN_xrGetDisplayRefreshRateFB pfn_gdrr = (PFN_xrGetDisplayRefreshRateFB)fn;
        float hz = 0.0f;
        get_refresh_res = pfn_gdrr(session, &hz);
        has_get_refresh = true;
        if (XR_SUCCEEDED(get_refresh_res) && isfinite(hz) && hz > 0.0f) {
            refresh_queried = true;
            current_refresh_hz = hz;
        }
    }

    PFN_xrCreateReferenceSpace pfn_crs = NULL;
    PFN_xrPollEvent pfn_pe = NULL;
    PFN_xrBeginSession pfn_bs = NULL;
    PFN_xrEndSession pfn_es = NULL;
    PFN_xrRequestExitSession pfn_res = NULL;
    PFN_xrWaitFrame pfn_wf = NULL;
    PFN_xrBeginFrame pfn_bf = NULL;
    PFN_xrEndFrame pfn_ef = NULL;
    PFN_xrLocateViews pfn_lv = NULL;
    PFN_xrLocateSpace pfn_ls = NULL;
    PFN_xrConvertTimespecTimeToTimeKHR pfn_ct2t = NULL;

    if (resolve_fn(gipa, instance, "xrCreateReferenceSpace", &fn)) pfn_crs = (PFN_xrCreateReferenceSpace)fn;
    if (resolve_fn(gipa, instance, "xrPollEvent", &fn)) pfn_pe = (PFN_xrPollEvent)fn;
    if (resolve_fn(gipa, instance, "xrBeginSession", &fn)) pfn_bs = (PFN_xrBeginSession)fn;
    if (resolve_fn(gipa, instance, "xrEndSession", &fn)) pfn_es = (PFN_xrEndSession)fn;
    if (resolve_fn(gipa, instance, "xrRequestExitSession", &fn)) pfn_res = (PFN_xrRequestExitSession)fn;
    if (resolve_fn(gipa, instance, "xrWaitFrame", &fn)) pfn_wf = (PFN_xrWaitFrame)fn;
    if (resolve_fn(gipa, instance, "xrBeginFrame", &fn)) pfn_bf = (PFN_xrBeginFrame)fn;
    if (resolve_fn(gipa, instance, "xrEndFrame", &fn)) pfn_ef = (PFN_xrEndFrame)fn;
    if (resolve_fn(gipa, instance, "xrLocateViews", &fn)) pfn_lv = (PFN_xrLocateViews)fn;
    if (resolve_fn(gipa, instance, "xrLocateSpace", &fn)) pfn_ls = (PFN_xrLocateSpace)fn;
    if (timespec_ext && resolve_fn(gipa, instance, "xrConvertTimespecTimeToTimeKHR", &fn)) {
        pfn_ct2t = (PFN_xrConvertTimespecTimeToTimeKHR)fn;
    }

    if (!pfn_crs || !pfn_pe || !pfn_bs || !pfn_es || !pfn_wf || !pfn_bf || !pfn_ef || !pfn_lv || !pfn_ls) {
        goto emit;
    }

    XrReferenceSpaceCreateInfo rsci;
    memset(&rsci, 0, sizeof(rsci));
    rsci.type = XR_TYPE_REFERENCE_SPACE_CREATE_INFO;
    rsci.poseInReferenceSpace.orientation.w = 1.0f;
    rsci.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_LOCAL;
    if (XR_FAILED(pfn_crs(session, &rsci, &local_space))) {
        goto emit;
    }
    rsci.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_VIEW;
    if (XR_FAILED(pfn_crs(session, &rsci, &view_space))) {
        goto emit;
    }

    // Bounded poll waiting for XR_SESSION_STATE_READY
    XrSessionState cur_state = XR_SESSION_STATE_UNKNOWN;
    for (int iter = 0; iter < 40 && !saw_ready; ++iter) {
        XrEventDataBuffer ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        XrResult pr = pfn_pe(instance, &ev);
        if (pr == XR_SUCCESS) {
            if (ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                const XrEventDataSessionStateChanged *sc = (const XrEventDataSessionStateChanged *)&ev;
                cur_state = sc->state;
                if (cur_state == XR_SESSION_STATE_READY) {
                    saw_ready = true;
                }
            }
        } else if (pr == XR_EVENT_UNAVAILABLE) {
            sleep_ms(20);
        } else {
            break;
        }
    }

    XrSessionBeginInfo sbi;
    memset(&sbi, 0, sizeof(sbi));
    sbi.type = XR_TYPE_SESSION_BEGIN_INFO;
    sbi.primaryViewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
    begin_session_res = pfn_bs(session, &sbi);
    has_begin_session = true;
    if (XR_FAILED(begin_session_res)) {
        goto emit;
    }

    // Convert current monotonic time to runtime XrTime (standard headless timing path)
    if (pfn_ct2t != NULL) {
        struct timespec mono_ts;
        if (clock_gettime(CLOCK_MONOTONIC, &mono_ts) == 0) {
            convert_timespec_res = pfn_ct2t(instance, &mono_ts, &converted_time);
            has_convert_timespec = true;
        }
    }

    // Probe frame loop explicitly and record exact runtime response (do not fabricate)
    XrFrameWaitInfo fwi;
    memset(&fwi, 0, sizeof(fwi));
    fwi.type = XR_TYPE_FRAME_WAIT_INFO;
    XrFrameState fs;
    memset(&fs, 0, sizeof(fs));
    fs.type = XR_TYPE_FRAME_STATE;
    wait_frame_res = pfn_wf(session, &fwi, &fs);
    has_wait_frame = true;
    if (XR_SUCCEEDED(wait_frame_res)) {
        wait_frame_should_render = (fs.shouldRender == XR_TRUE);
        predicted_time = fs.predictedDisplayTime;
        predicted_period = fs.predictedDisplayPeriod;
    }

    XrFrameBeginInfo fbi;
    memset(&fbi, 0, sizeof(fbi));
    fbi.type = XR_TYPE_FRAME_BEGIN_INFO;
    begin_frame_res = pfn_bf(session, &fbi);
    has_begin_frame = true;

    // Select genuine runtime-provided XrTime for stereo view & pose location
    if (XR_SUCCEEDED(wait_frame_res) && predicted_time > 0) {
        locate_time = predicted_time;
        locate_time_source = "wait_frame";
    } else if (has_convert_timespec && XR_SUCCEEDED(convert_timespec_res) && converted_time > 0) {
        locate_time = converted_time;
        locate_time_source = "convert_timespec";
    }

    if (locate_time > 0) {
        XrViewLocateInfo vli;
        memset(&vli, 0, sizeof(vli));
        vli.type = XR_TYPE_VIEW_LOCATE_INFO;
        vli.viewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
        vli.displayTime = locate_time;
        vli.space = local_space;

        XrViewState vs;
        memset(&vs, 0, sizeof(vs));
        vs.type = XR_TYPE_VIEW_STATE;
        XrView views[2];
        memset(views, 0, sizeof(views));
        views[0].type = XR_TYPE_VIEW;
        views[1].type = XR_TYPE_VIEW;

        locate_views_res = pfn_lv(session, &vli, &vs, 2u, &located_view_count, views);
        has_locate_views = true;
        if (XR_SUCCEEDED(locate_views_res)) {
            views_orientation_valid = (vs.viewStateFlags & XR_VIEW_STATE_ORIENTATION_VALID_BIT) != 0;
            views_position_valid = (vs.viewStateFlags & XR_VIEW_STATE_POSITION_VALID_BIT) != 0;
            if (located_view_count == 2u) {
                views_math_valid =
                    quat_valid(views[0].pose.orientation) && vec3_valid(views[0].pose.position) &&
                    fov_valid(views[0].fov) &&
                    quat_valid(views[1].pose.orientation) && vec3_valid(views[1].pose.position) &&
                    fov_valid(views[1].fov);
                if (views_math_valid) {
                    double dx = (double)views[1].pose.position.x - (double)views[0].pose.position.x;
                    double dy = (double)views[1].pose.position.y - (double)views[0].pose.position.y;
                    double dz = (double)views[1].pose.position.z - (double)views[0].pose.position.z;
                    view_separation_m = sqrt(dx * dx + dy * dy + dz * dz);
                    has_view_separation = isfinite(view_separation_m);
                }
            }
        }

        XrSpaceLocation loc;
        memset(&loc, 0, sizeof(loc));
        loc.type = XR_TYPE_SPACE_LOCATION;
        locate_space_res = pfn_ls(view_space, local_space, locate_time, &loc);
        has_locate_space = true;
        if (XR_SUCCEEDED(locate_space_res)) {
            space_orientation_valid = (loc.locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT) != 0;
            space_position_valid = (loc.locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT) != 0;
            space_math_valid = quat_valid(loc.pose.orientation) && vec3_valid(loc.pose.position);
        }
    }

    if (XR_SUCCEEDED(begin_frame_res)) {
        XrFrameEndInfo fei;
        memset(&fei, 0, sizeof(fei));
        fei.type = XR_TYPE_FRAME_END_INFO;
        fei.displayTime = locate_time;
        fei.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
        fei.layerCount = 0;
        fei.layers = NULL;
        end_frame_res = pfn_ef(session, &fei);
        has_end_frame = true;
    }

    // Request clean session exit -> poll to STOPPING -> xrEndSession
    if (pfn_res != NULL) {
        (void)pfn_res(session);
        bool saw_stopping = false;
        for (int iter = 0; iter < 40 && !saw_stopping; ++iter) {
            XrEventDataBuffer ev;
            memset(&ev, 0, sizeof(ev));
            ev.type = XR_TYPE_EVENT_DATA_BUFFER;
            XrResult pr = pfn_pe(instance, &ev);
            if (pr == XR_SUCCESS && ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                const XrEventDataSessionStateChanged *sc = (const XrEventDataSessionStateChanged *)&ev;
                if (sc->state == XR_SESSION_STATE_STOPPING) {
                    saw_stopping = true;
                }
            } else if (pr == XR_EVENT_UNAVAILABLE) {
                sleep_ms(20);
            } else {
                break;
            }
        }
    }

    end_session_res = pfn_es(session);
    has_end_session = true;

emit:
    if (view_space != XR_NULL_HANDLE && pfn_destroy_space != NULL) {
        pfn_destroy_space(view_space);
    }
    if (local_space != XR_NULL_HANDLE && pfn_destroy_space != NULL) {
        pfn_destroy_space(local_space);
    }
    if (session != XR_NULL_HANDLE && pfn_destroy_session != NULL) {
        pfn_destroy_session(session);
    }
    if (instance != XR_NULL_HANDLE && pfn_destroy_instance != NULL) {
        pfn_destroy_instance(instance);
    }
    if (dl != NULL) {
        dlclose(dl);
    }

    bool frame_loop_supported =
        has_wait_frame && XR_SUCCEEDED(wait_frame_res) &&
        predicted_time > 0 && predicted_period > 0 &&
        has_begin_frame && XR_SUCCEEDED(begin_frame_res) &&
        has_end_frame && XR_SUCCEEDED(end_frame_res);

    bool frame_cleanup_consistent =
        !has_begin_frame || !XR_SUCCEEDED(begin_frame_res) ||
        (has_end_frame && XR_SUCCEEDED(end_frame_res));

    bool full_ok =
        loader_ok &&
        XR_SUCCEEDED(enum_res) &&
        headless_ext &&
        has_create_inst && XR_SUCCEEDED(create_inst_res) &&
        has_get_sys && XR_SUCCEEDED(get_sys_res) &&
        has_sys_props && XR_SUCCEEDED(get_sys_props_res) &&
        stereo_view_count == 2u &&
        simple_profile_ok &&
        pico4_profile_ok &&
        has_create_session && XR_SUCCEEDED(create_session_res) &&
        saw_ready &&
        has_begin_session && XR_SUCCEEDED(begin_session_res) &&
        locate_time > 0 && locate_time_source != NULL &&
        has_locate_views && XR_SUCCEEDED(locate_views_res) &&
        located_view_count == 2u && views_orientation_valid && views_position_valid && views_math_valid &&
        has_locate_space && XR_SUCCEEDED(locate_space_res) &&
        space_orientation_valid && space_position_valid && space_math_valid &&
        frame_cleanup_consistent &&
        has_end_session && XR_SUCCEEDED(end_session_res);

    printf("{\n");
    printf("  \"tool\": \"frico-xr-headless-session-check\",\n");
    printf("  \"scope_note\": \"Test-only XR_MND_headless software session check; proves IPC, session lifecycle, and simulated stereo view/pose APIs only, never real PICO 4 tracking, controller input, or physical display Hz.\",\n");
    printf("  \"loader_ok\": %s,\n", loader_ok ? "true" : "false");
    printf("  \"enumerate_extensions_result\": "); print_xr_result_json(true, enum_res); printf(",\n");
    printf("  \"extension_count\": %u,\n", (unsigned)ext_count);
    printf("  \"headless_extension_advertised\": %s,\n", headless_ext ? "true" : "false");
    printf("  \"timespec_extension_advertised\": %s,\n", timespec_ext ? "true" : "false");
    printf("  \"bd_controller_extension_advertised\": %s,\n", bd_controller_ext ? "true" : "false");
    printf("  \"refresh_extension_advertised\": %s,\n", refresh_ext ? "true" : "false");
    printf("  \"create_instance_result\": "); print_xr_result_json(has_create_inst, create_inst_res); printf(",\n");
    printf("  \"negotiated_api_version\": ");
    if (negotiated_api_version != NULL) print_json_escaped(negotiated_api_version); else printf("null");
    printf(",\n");
    printf("  \"runtime_name\": ");
    if (runtime_name[0] != '\0') print_json_escaped(runtime_name); else printf("null");
    printf(",\n");
    printf("  \"runtime_version\": ");
    if (runtime_version[0] != '\0') print_json_escaped(runtime_version); else printf("null");
    printf(",\n");
    printf("  \"get_system_result\": "); print_xr_result_json(has_get_sys, get_sys_res); printf(",\n");
    printf("  \"get_system_properties_result\": "); print_xr_result_json(has_sys_props, get_sys_props_res); printf(",\n");
    printf("  \"system_name\": ");
    if (system_name[0] != '\0') print_json_escaped(system_name); else printf("null");
    printf(",\n");
    printf("  \"orientation_tracking\": %s,\n", orient_tracking ? "true" : "false");
    printf("  \"position_tracking\": %s,\n", pos_tracking ? "true" : "false");
    printf("  \"stereo_view_count\": %u,\n", (unsigned)stereo_view_count);
    printf("  \"recommended_view_size\": [%u, %u],\n", (unsigned)rec_w, (unsigned)rec_h);
    printf("  \"simple_controller_profile_accepted\": %s,\n", simple_profile_ok ? "true" : "false");
    printf("  \"pico4_controller_profile_accepted\": %s,\n", pico4_profile_ok ? "true" : "false");
    printf("  \"create_session_result\": "); print_xr_result_json(has_create_session, create_session_res); printf(",\n");
    printf("  \"enumerate_refresh_rates_result\": "); print_xr_result_json(has_enum_refresh, enum_refresh_res); printf(",\n");
    printf("  \"enumerated_refresh_rates_hz\": [");
    for (uint32_t i = 0; i < enum_refresh_count; ++i) {
        if (i > 0) printf(", ");
        printf("%.2f", (double)enum_refresh_rates[i]);
    }
    printf("],\n");
    printf("  \"get_refresh_rate_result\": "); print_xr_result_json(has_get_refresh, get_refresh_res); printf(",\n");
    printf("  \"refresh_rate_queried\": %s,\n", refresh_queried ? "true" : "false");
    if (refresh_queried) {
        printf("  \"reported_refresh_rate_hz\": %.2f,\n", (double)current_refresh_hz);
    } else {
        printf("  \"reported_refresh_rate_hz\": null,\n");
    }
    printf("  \"saw_session_ready\": %s,\n", saw_ready ? "true" : "false");
    printf("  \"begin_session_result\": "); print_xr_result_json(has_begin_session, begin_session_res); printf(",\n");
    printf("  \"convert_timespec_result\": "); print_xr_result_json(has_convert_timespec, convert_timespec_res); printf(",\n");
    printf("  \"converted_display_time\": %lld,\n", (long long)converted_time);
    printf("  \"wait_frame_result\": "); print_xr_result_json(has_wait_frame, wait_frame_res); printf(",\n");
    printf("  \"wait_frame_should_render\": %s,\n", wait_frame_should_render ? "true" : "false");
    printf("  \"predicted_display_time\": %lld,\n", (long long)predicted_time);
    printf("  \"predicted_display_period\": %lld,\n", (long long)predicted_period);
    printf("  \"begin_frame_result\": "); print_xr_result_json(has_begin_frame, begin_frame_res); printf(",\n");
    printf("  \"locate_time_source\": ");
    if (locate_time_source != NULL) print_json_escaped(locate_time_source); else printf("null");
    printf(",\n");
    printf("  \"locate_display_time\": %lld,\n", (long long)locate_time);
    printf("  \"locate_views_result\": "); print_xr_result_json(has_locate_views, locate_views_res); printf(",\n");
    printf("  \"located_view_count\": %u,\n", (unsigned)located_view_count);
    printf("  \"views_orientation_valid\": %s,\n", views_orientation_valid ? "true" : "false");
    printf("  \"views_position_valid\": %s,\n", views_position_valid ? "true" : "false");
    printf("  \"views_math_valid\": %s,\n", views_math_valid ? "true" : "false");
    if (has_view_separation) {
        printf("  \"stereo_view_separation_m\": %.4f,\n", view_separation_m);
    } else {
        printf("  \"stereo_view_separation_m\": null,\n");
    }
    printf("  \"locate_space_result\": "); print_xr_result_json(has_locate_space, locate_space_res); printf(",\n");
    printf("  \"space_orientation_valid\": %s,\n", space_orientation_valid ? "true" : "false");
    printf("  \"space_position_valid\": %s,\n", space_position_valid ? "true" : "false");
    printf("  \"space_math_valid\": %s,\n", space_math_valid ? "true" : "false");
    printf("  \"end_frame_result\": "); print_xr_result_json(has_end_frame, end_frame_res); printf(",\n");
    printf("  \"frame_loop_supported\": %s,\n", frame_loop_supported ? "true" : "false");
    printf("  \"end_session_result\": "); print_xr_result_json(has_end_session, end_session_res); printf(",\n");
    printf("  \"session_lifecycle_ok\": %s\n", full_ok ? "true" : "false");
    printf("}\n");

    return full_ok ? 0 : 1;
}
