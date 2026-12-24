// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Device-free OpenXR fixture. Exposes the loader entry point directly and the
// Khronos negotiation entry point for use behind an actual OpenXR loader.

#define _POSIX_C_SOURCE 200809L
#define XR_NO_PROTOTYPES
#define XR_USE_TIMESPEC
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openxr/openxr.h>
#include <openxr/openxr_loader_negotiation.h>
#include <openxr/openxr_platform.h>

#define NEED_TYPE(record, expected) assert((record)->type == (expected) && (record)->next == NULL)
#define PICO4 "/interaction_profiles/bytedance/pico4_controller"
#define WMR "/interaction_profiles/microsoft/motion_controller"

static const char *const names[] = {
    "left_x_click", "left_y_click", "right_a_click", "right_b_click", "unbound_control_btn",
    "menu_click", "trigger_click", "trigger_value", "grip_pose", "aim_pose",
};

static const struct {
    unsigned action;
    const char *path;
    bool fallback;
} components[] = {
    {0, "/user/hand/left/input/x/click", false},
    {1, "/user/hand/left/input/y/click", false},
    {2, "/user/hand/right/input/a/click", false},
    {3, "/user/hand/right/input/b/click", false},
    {5, "/user/hand/left/input/menu/click", true},
    {5, "/user/hand/right/input/menu/click", true},
    {6, "/user/hand/left/input/trigger/click", false},
    {6, "/user/hand/right/input/trigger/click", false},
    {7, "/user/hand/left/input/trigger/value", true},
    {7, "/user/hand/right/input/trigger/value", true},
    {8, "/user/hand/left/input/grip/pose", true},
    {8, "/user/hand/right/input/grip/pose", true},
    {9, "/user/hand/left/input/aim/pose", true},
    {9, "/user/hand/right/input/aim/pose", true},
};

struct XrInstance_T { bool bd_enabled; };
struct XrSession_T { bool live, attached, focused, ending, stopping, synced; };
struct XrActionSet_T { bool live; };
struct XrAction_T { unsigned index; XrActionType type; };
struct XrSpace_T { bool live; };

static struct XrInstance_T instance;
static struct XrSession_T session;
static struct XrActionSet_T main_set;
static struct XrActionSet_T unattached_set;
static struct XrAction_T actions[sizeof(names) / sizeof(names[0])];
static struct XrSpace_T reference_space;
static struct XrSpace_T action_space;
static uint32_t action_count;
static char paths[32][XR_MAX_PATH_LENGTH];
static XrPath path_count;
static bool wmr_suggested;
static bool pico4_suggested;
static XrTime locate_time;
static unsigned focus_polls;

static const char *scenario(void) {
    const char *name = getenv("FRICO_TEST_OPENXR_CASE");
    return name == NULL ? "" : name;
}

static bool test_case(const char *name) {
    return strcmp(scenario(), name) == 0;
}

static const char *path_name(XrPath path) {
    assert(path > 0 && path <= path_count);
    return paths[path - 1];
}

static XrResult mock_extensions(const char *layer, uint32_t capacity, uint32_t *count, XrExtensionProperties *properties) {
    assert(layer == NULL && count != NULL);
    static const char *const names[] = {
        "XR_MND_headless", "XR_BD_controller_interaction", "XR_KHR_convert_timespec_time",
    };
    *count = test_case("no-timespec") ? 2u : 3u;
    if (capacity != 0) {
        if (capacity < *count) {
            return XR_ERROR_SIZE_INSUFFICIENT;
        }
        for (uint32_t index = 0; index < *count; ++index) {
            NEED_TYPE(&properties[index], XR_TYPE_EXTENSION_PROPERTIES);
            strcpy(properties[index].extensionName, names[index]);
            properties[index].extensionVersion = 1;
        }
    }
    return XR_SUCCESS;
}

static XrResult mock_create_instance(const XrInstanceCreateInfo *info, XrInstance *out) {
    NEED_TYPE(info, XR_TYPE_INSTANCE_CREATE_INFO);
    assert(info->createFlags == 0 && info->enabledApiLayerCount == 0);
    assert(XR_VERSION_MAJOR(info->applicationInfo.apiVersion) == 1);
    assert(XR_VERSION_MINOR(info->applicationInfo.apiVersion) == 0);
    assert(strcmp(info->applicationInfo.applicationName, "frico-xr-controller-actions") == 0);
    assert(strcmp(info->applicationInfo.engineName, "frico") == 0);
    assert(info->enabledExtensionCount >= 1);
    assert(strcmp(info->enabledExtensionNames[0], "XR_MND_headless") == 0);
    for (uint32_t index = 1; index < info->enabledExtensionCount; ++index) {
        const char *name = info->enabledExtensionNames[index];
        assert(strcmp(name, "XR_KHR_convert_timespec_time") == 0 ||
               strcmp(name, "XR_BD_controller_interaction") == 0);
        instance.bd_enabled |= strcmp(name, "XR_BD_controller_interaction") == 0;
    }
    if (test_case("no-service")) {
        return XR_ERROR_RUNTIME_FAILURE;
    }
    *out = &instance;
    return XR_SUCCESS;
}

static XrResult mock_destroy_instance(XrInstance handle) {
    assert(handle == &instance);
    assert(!session.live && !main_set.live && !unattached_set.live && !action_space.live && !reference_space.live);
    return XR_SUCCESS;
}

static XrResult mock_instance_properties(XrInstance handle, XrInstanceProperties *out) {
    assert(handle == &instance);
    NEED_TYPE(out, XR_TYPE_INSTANCE_PROPERTIES);
    strcpy(out->runtimeName, "Monado(XRT) by Collabora et al 'fixture'");
    out->runtimeVersion = XR_MAKE_VERSION(25, 1, 0);
    return XR_SUCCESS;
}

static XrResult mock_system(XrInstance handle, const XrSystemGetInfo *info, XrSystemId *out) {
    assert(handle == &instance);
    NEED_TYPE(info, XR_TYPE_SYSTEM_GET_INFO);
    assert(info->formFactor == XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY);
    *out = 77;
    return XR_SUCCESS;
}

static XrResult mock_system_properties(XrInstance handle, XrSystemId id, XrSystemProperties *out) {
    assert(handle == &instance && id == 77);
    NEED_TYPE(out, XR_TYPE_SYSTEM_PROPERTIES);
    out->systemId = id;
    out->vendorId = 12345;
    strcpy(out->systemName, "Monado: Simulated HMD");
    out->trackingProperties.positionTracking = XR_TRUE;
    return XR_SUCCESS;
}

static XrResult mock_intern(XrInstance handle, const char *name, XrPath *out) {
    assert(handle == &instance);
    assert(strlen(name) < sizeof(paths[0]));
    for (XrPath index = 0; index < path_count; ++index) {
        if (strcmp(paths[index], name) == 0) {
            *out = index + 1;
            return XR_SUCCESS;
        }
    }
    assert(path_count < sizeof(paths) / sizeof(paths[0]));
    strcpy(paths[path_count++], name);
    *out = path_count;
    return XR_SUCCESS;
}

static XrResult mock_path_string(XrInstance handle, XrPath path, uint32_t capacity, uint32_t *written, char *out) {
    assert(handle == &instance && capacity == 256);
    if (test_case("unresolved-profile")) {
        return XR_ERROR_PATH_INVALID;
    }
    const char *name = path_name(path);
    *written = (uint32_t)strlen(name) + 1;
    memcpy(out, name, *written);
    return XR_SUCCESS;
}

static XrResult mock_create_set(XrInstance handle, const XrActionSetCreateInfo *info, XrActionSet *out) {
    assert(handle == &instance);
    NEED_TYPE(info, XR_TYPE_ACTION_SET_CREATE_INFO);
    assert(info->priority == 0);
    if (strcmp(info->actionSetName, "pico4_ctrl_verify") == 0) {
        assert(strcmp(info->localizedActionSetName, "PICO 4 Controller Verify") == 0);
        *out = &main_set;
    } else {
        assert(strcmp(info->actionSetName, "unattached_set") == 0);
        assert(strcmp(info->localizedActionSetName, "Unattached Set") == 0);
        assert(session.live && !session.attached);
        *out = &unattached_set;
    }
    (*out)->live = true;
    return XR_SUCCESS;
}

static XrResult mock_destroy_set(XrActionSet set) {
    assert((set == &main_set || set == &unattached_set) && set->live && !session.live);
    set->live = false;
    return XR_SUCCESS;
}

static XrResult mock_create_action(XrActionSet set, const XrActionCreateInfo *info, XrAction *out) {
    assert(set == &main_set && set->live && action_count < sizeof(actions) / sizeof(actions[0]));
    NEED_TYPE(info, XR_TYPE_ACTION_CREATE_INFO);
    assert(strcmp(info->actionName, names[action_count]) == 0);
    assert(info->actionType == (action_count < 7 ? XR_ACTION_TYPE_BOOLEAN_INPUT :
                                action_count == 7 ? XR_ACTION_TYPE_FLOAT_INPUT : XR_ACTION_TYPE_POSE_INPUT));
    if (action_count < 5) {
        assert(info->countSubactionPaths == 0 && info->subactionPaths == NULL);
    } else {
        assert(info->countSubactionPaths == 2);
        assert(strcmp(path_name(info->subactionPaths[0]), "/user/hand/left") == 0);
        assert(strcmp(path_name(info->subactionPaths[1]), "/user/hand/right") == 0);
    }
    actions[action_count] = (struct XrAction_T){action_count, info->actionType};
    *out = &actions[action_count++];
    return XR_SUCCESS;
}

static XrResult mock_suggest(XrInstance handle, const XrInteractionProfileSuggestedBinding *info) {
    assert(handle == &instance);
    NEED_TYPE(info, XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING);
    if (session.attached) {
        return XR_ERROR_ACTIONSETS_ALREADY_ATTACHED;
    }
    const char *profile = path_name(info->interactionProfile);
    bool pico4 = strcmp(profile, PICO4) == 0;
    bool wmr = strcmp(profile, WMR) == 0;
    if (info->countSuggestedBindings == 1) {
        assert(info->suggestedBindings[0].action == &actions[0]);
        const char *path = path_name(info->suggestedBindings[0].binding);
        bool bad_component = strcmp(path, "/user/hand/left/input/a/click") == 0 ||
                             strcmp(path, "/user/hand/left/input/select/click") == 0;
        assert((pico4 && bad_component) ||
               ((!instance.bd_enabled || !pico4) && strcmp(path, components[0].path) == 0));
        if (test_case("broken-profile-control")) {
            return XR_SUCCESS;
        }
        assert(pico4 || strcmp(profile, "/interaction_profiles/frico/nonexistent_controller") == 0);
        return XR_ERROR_PATH_UNSUPPORTED;
    }
    assert(instance.bd_enabled && (pico4 || wmr));
    assert(info->countSuggestedBindings == (pico4 ? 14u : 8u));
    unsigned binding = 0;
    for (unsigned index = 0; index < sizeof(components) / sizeof(components[0]); ++index) {
        if (wmr && !components[index].fallback) {
            continue;
        }
        const XrActionSuggestedBinding *actual = &info->suggestedBindings[binding++];
        assert(actual->action == &actions[components[index].action]);
        assert(strcmp(path_name(actual->binding), components[index].path) == 0);
    }
    assert(pico4 || pico4_suggested);
    pico4_suggested |= pico4;
    wmr_suggested |= wmr;
    return XR_SUCCESS;
}

static XrResult mock_create_session(XrInstance handle, const XrSessionCreateInfo *info, XrSession *out) {
    assert(handle == &instance && pico4_suggested);
    NEED_TYPE(info, XR_TYPE_SESSION_CREATE_INFO);
    assert(info->systemId == 77 && info->createFlags == 0);
    session.live = true;
    *out = &session;
    return XR_SUCCESS;
}

static XrResult mock_destroy_session(XrSession handle) {
    assert(handle == &session && session.live && !reference_space.live && !action_space.live);
    assert(!session.focused);
    session.live = false;
    return XR_SUCCESS;
}

static XrResult mock_attach(XrSession handle, const XrSessionActionSetsAttachInfo *info) {
    assert(handle == &session && session.live);
    NEED_TYPE(info, XR_TYPE_SESSION_ACTION_SETS_ATTACH_INFO);
    assert(info->countActionSets == 1 && info->actionSets[0] == &main_set);
    if (session.attached) {
        return XR_ERROR_ACTIONSETS_ALREADY_ATTACHED;
    }
    session.attached = true;
    return XR_SUCCESS;
}

static XrResult mock_begin(XrSession handle, const XrSessionBeginInfo *info) {
    assert(handle == &session && session.attached);
    NEED_TYPE(info, XR_TYPE_SESSION_BEGIN_INFO);
    assert(info->primaryViewConfigurationType == XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO);
    session.focused = true;
    return XR_SUCCESS;
}

static XrResult mock_event(XrInstance handle, XrEventDataBuffer *out) {
    assert(handle == &instance && session.live);
    NEED_TYPE(out, XR_TYPE_EVENT_DATA_BUFFER);
    XrSessionState state;
    if (!session.focused) {
        state = XR_SESSION_STATE_READY;
    } else if (session.ending && !session.stopping) {
        state = XR_SESSION_STATE_STOPPING;
        session.stopping = true;
    } else if (focus_polls == 0) {
        // Require the client to wait between event batches.
        ++focus_polls;
        return XR_EVENT_UNAVAILABLE;
    } else if (focus_polls == 1 && !test_case("no-focus")) {
        state = XR_SESSION_STATE_FOCUSED;
        ++focus_polls;
    } else if (session.synced && wmr_suggested && focus_polls == 2) {
        out->type = XR_TYPE_EVENT_DATA_INTERACTION_PROFILE_CHANGED;
        ++focus_polls;
        return XR_SUCCESS;
    } else {
        return XR_EVENT_UNAVAILABLE;
    }
    const XrEventDataSessionStateChanged event = {
        .type = XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED,
        .session = &session,
        .state = state,
    };
    memcpy(out, &event, sizeof(event));
    return XR_SUCCESS;
}

static XrResult mock_request_exit(XrSession handle) {
    assert(handle == &session && session.focused);
    session.ending = true;
    return XR_SUCCESS;
}

static XrResult mock_end(XrSession handle) {
    assert(handle == &session && session.stopping);
    session.focused = false;
    return XR_SUCCESS;
}

static XrResult mock_sync(XrSession handle, const XrActionsSyncInfo *info) {
    assert(handle == &session && session.live);
    NEED_TYPE(info, XR_TYPE_ACTIONS_SYNC_INFO);
    assert(info->countActiveActionSets == 1 && info->activeActionSets[0].subactionPath == XR_NULL_PATH);
    const XrActionSet requested = info->activeActionSets[0].actionSet;
    if (!session.attached || requested == &unattached_set) {
        assert(requested == &main_set || (session.focused && focus_polls == 2 && unattached_set.live));
        return XR_ERROR_ACTIONSET_NOT_ATTACHED;
    }
    assert(requested == &main_set);
    if (!session.focused || test_case("sync-not-focused")) {
        return XR_SESSION_NOT_FOCUSED;
    }
    assert(focus_polls == 2);
    session.synced = true;
    return XR_SUCCESS;
}

static XrResult mock_profile(XrSession handle, XrPath hand, XrInteractionProfileState *out) {
    assert(handle == &session && session.live);
    NEED_TYPE(out, XR_TYPE_INTERACTION_PROFILE_STATE);
    assert(strcmp(path_name(hand), "/user/hand/left") == 0 || strcmp(path_name(hand), "/user/hand/right") == 0);
    if (!session.attached) {
        return XR_ERROR_ACTIONSET_NOT_ATTACHED;
    }
    assert(session.synced);
    if (wmr_suggested) {
        return mock_intern(&instance, WMR, &out->interactionProfile);
    }
    out->interactionProfile = XR_NULL_PATH;
    return XR_SUCCESS;
}

static XrAction validate_action(const XrActionStateGetInfo *info) {
    NEED_TYPE(info, XR_TYPE_ACTION_STATE_GET_INFO);
    assert(info->action->index < action_count);
    if (info->action->index < 5) {
        assert(info->subactionPath == XR_NULL_PATH);
    } else {
        const char *hand = path_name(info->subactionPath);
        assert(strcmp(hand, "/user/hand/left") == 0 || strcmp(hand, "/user/hand/right") == 0);
    }
    return info->action;
}

static XrResult mock_bool(XrSession handle, const XrActionStateGetInfo *info, XrActionStateBoolean *out) {
    assert(handle == &session && session.live);
    NEED_TYPE(out, XR_TYPE_ACTION_STATE_BOOLEAN);
    XrAction action = validate_action(info);
    if (!session.attached) {
        return XR_ERROR_ACTIONSET_NOT_ATTACHED;
    }
    if (action->type != XR_ACTION_TYPE_BOOLEAN_INPUT) {
        return XR_ERROR_ACTION_TYPE_MISMATCH;
    }
    out->isActive = (wmr_suggested && action->index == 5) ||
                    (test_case("active-unbound") && action->index == 4);
    out->currentState = out->isActive;
    out->changedSinceLastSync = out->isActive;
    return XR_SUCCESS;
}

static XrResult mock_float(XrSession handle, const XrActionStateGetInfo *info, XrActionStateFloat *out) {
    assert(handle == &session && session.synced);
    NEED_TYPE(out, XR_TYPE_ACTION_STATE_FLOAT);
    assert(validate_action(info)->type == XR_ACTION_TYPE_FLOAT_INPUT);
    out->isActive = wmr_suggested;
    out->currentState = test_case("nan-float") ? NAN : wmr_suggested ? 0.5f : 0.0f;
    out->changedSinceLastSync = wmr_suggested;
    return XR_SUCCESS;
}

static XrResult mock_pose(XrSession handle, const XrActionStateGetInfo *info, XrActionStatePose *out) {
    assert(handle == &session && session.synced);
    NEED_TYPE(out, XR_TYPE_ACTION_STATE_POSE);
    assert(validate_action(info)->type == XR_ACTION_TYPE_POSE_INPUT);
    out->isActive = wmr_suggested;
    return XR_SUCCESS;
}

static void assert_identity(const XrPosef *pose) {
    assert(pose->orientation.x == 0.0f && pose->orientation.y == 0.0f &&
           pose->orientation.z == 0.0f && pose->orientation.w == 1.0f);
    assert(pose->position.x == 0.0f && pose->position.y == 0.0f && pose->position.z == 0.0f);
}

static XrResult mock_reference_space(XrSession handle, const XrReferenceSpaceCreateInfo *info, XrSpace *out) {
    assert(handle == &session && session.synced);
    NEED_TYPE(info, XR_TYPE_REFERENCE_SPACE_CREATE_INFO);
    assert(info->referenceSpaceType == XR_REFERENCE_SPACE_TYPE_LOCAL);
    assert_identity(&info->poseInReferenceSpace);
    reference_space.live = true;
    *out = &reference_space;
    return XR_SUCCESS;
}

static XrResult mock_action_space(XrSession handle, const XrActionSpaceCreateInfo *info, XrSpace *out) {
    assert(handle == &session && session.synced && reference_space.live && !action_space.live);
    NEED_TYPE(info, XR_TYPE_ACTION_SPACE_CREATE_INFO);
    assert(info->action->type == XR_ACTION_TYPE_POSE_INPUT && info->subactionPath != XR_NULL_PATH);
    assert_identity(&info->poseInActionSpace);
    action_space.live = true;
    *out = &action_space;
    return XR_SUCCESS;
}

static XrResult mock_destroy_space(XrSpace space) {
    assert((space == &action_space || space == &reference_space) && space->live && session.live);
    space->live = false;
    return XR_SUCCESS;
}

static XrResult mock_time(XrInstance handle, const struct timespec *now, XrTime *out) {
    assert(handle == &instance && now->tv_sec > 0 && now->tv_nsec >= 0 && now->tv_nsec < 1000000000);
    locate_time = (XrTime)now->tv_sec * 1000000000 + now->tv_nsec;
    *out = test_case("invalid-time") ? 0 : locate_time;
    return XR_SUCCESS;
}

static XrResult mock_locate(XrSpace space, XrSpace base, XrTime time, XrSpaceLocation *out) {
    assert(space == &action_space && base == &reference_space && space->live && base->live);
    assert(time == locate_time && time > 0);
    NEED_TYPE(out, XR_TYPE_SPACE_LOCATION);
    if (wmr_suggested) {
        out->locationFlags = XR_SPACE_LOCATION_ORIENTATION_VALID_BIT | XR_SPACE_LOCATION_POSITION_VALID_BIT |
                             XR_SPACE_LOCATION_ORIENTATION_TRACKED_BIT | XR_SPACE_LOCATION_POSITION_TRACKED_BIT;
        out->pose.orientation.w = test_case("invalid-pose") ? 2.0f : 1.0f;
        out->pose.position = (XrVector3f){0.2f, 1.4f, -0.3f};
    }
    return XR_SUCCESS;
}

static XrResult mock_gipa(XrInstance handle, const char *name, PFN_xrVoidFunction *out) {
    assert(handle == XR_NULL_HANDLE || handle == &instance);
    *out = NULL;
#define PROC(xr_name, mock) \
    if (strcmp(name, "xr" #xr_name) == 0) { \
        PFN_xr##xr_name typed = mock; \
        *out = (PFN_xrVoidFunction)typed; \
        return XR_SUCCESS; \
    }
    PROC(GetInstanceProcAddr, mock_gipa)
    PROC(EnumerateInstanceExtensionProperties, mock_extensions)
    PROC(CreateInstance, mock_create_instance)
    PROC(DestroyInstance, mock_destroy_instance)
    PROC(GetInstanceProperties, mock_instance_properties)
    PROC(GetSystem, mock_system)
    PROC(GetSystemProperties, mock_system_properties)
    PROC(StringToPath, mock_intern)
    PROC(PathToString, mock_path_string)
    PROC(CreateActionSet, mock_create_set)
    PROC(DestroyActionSet, mock_destroy_set)
    PROC(CreateAction, mock_create_action)
    PROC(SuggestInteractionProfileBindings, mock_suggest)
    PROC(CreateSession, mock_create_session)
    PROC(DestroySession, mock_destroy_session)
    PROC(AttachSessionActionSets, mock_attach)
    PROC(PollEvent, mock_event)
    PROC(BeginSession, mock_begin)
    PROC(RequestExitSession, mock_request_exit)
    PROC(EndSession, mock_end)
    PROC(SyncActions, mock_sync)
    PROC(GetCurrentInteractionProfile, mock_profile)
    PROC(GetActionStateBoolean, mock_bool)
    PROC(GetActionStateFloat, mock_float)
    PROC(GetActionStatePose, mock_pose)
    PROC(CreateActionSpace, mock_action_space)
    PROC(CreateReferenceSpace, mock_reference_space)
    PROC(DestroySpace, mock_destroy_space)
    PROC(ConvertTimespecTimeToTimeKHR, mock_time)
    PROC(LocateSpace, mock_locate)
#undef PROC
    return XR_ERROR_FUNCTION_UNSUPPORTED;
}

XRAPI_ATTR XrResult XRAPI_CALL xrGetInstanceProcAddr(XrInstance handle, const char *name, PFN_xrVoidFunction *out) {
    return mock_gipa(handle, name, out);
}

XRAPI_ATTR XrResult XRAPI_CALL xrNegotiateLoaderRuntimeInterface(
    const XrNegotiateLoaderInfo *loader, XrNegotiateRuntimeRequest *request
) {
    assert(loader->structType == XR_LOADER_INTERFACE_STRUCT_LOADER_INFO);
    assert(request->structType == XR_LOADER_INTERFACE_STRUCT_RUNTIME_REQUEST);
    assert(loader->minInterfaceVersion <= 1 && loader->maxInterfaceVersion >= 1);
    request->runtimeInterfaceVersion = 1;
    request->runtimeApiVersion = XR_MAKE_VERSION(1, 0, 0);
    request->getInstanceProcAddr = mock_gipa;
    return XR_SUCCESS;
}
