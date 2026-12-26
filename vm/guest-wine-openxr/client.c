// SPDX-License-Identifier: MIT
#include <windows.h>
#include <stdio.h>
#include <math.h>
#include <openxr/openxr.h>
#include <vulkan/vulkan.h>
#define XR_USE_GRAPHICS_API_VULKAN
#include <openxr/openxr_platform.h>

#define REQUIRE(ok)                                                                                \
    do {                                                                                           \
        if (!(ok)) {                                                                               \
            fprintf(stderr, "WinXR failed: %s\n", #ok);                                            \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)
#define XR(call)                                                                                   \
    do {                                                                                           \
        XrResult r = (call);                                                                       \
        if (r != XR_SUCCESS) {                                                                     \
            fprintf(stderr, "WinXR %s: %d\n", #call, r);                                           \
            exit(2);                                                                               \
        }                                                                                          \
    } while (0)
#define STEREO XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO
#include "stereo.h"

static XrTime wait_state(XrInstance instance, XrSession session, XrSessionState state) {
    for (int i = 0; i < 1000; ++i) {
        XrEventDataBuffer event = {XR_TYPE_EVENT_DATA_BUFFER};
        XrResult result = xrPollEvent(instance, &event);
        if (result == XR_EVENT_UNAVAILABLE) {
            Sleep(10);
            continue;
        }
        REQUIRE(result == XR_SUCCESS);
        if (event.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
            XrEventDataSessionStateChanged *s = (void *)&event;
            REQUIRE(s->session == session);
            if (s->state == state)
                return s->time;
        }
    }
    fprintf(stderr, "WinXR state timeout %d\n", state);
    exit(3);
}

static void validate(XrPosef pose) {
    XrQuaternionf q = pose.orientation;
    REQUIRE(fabsf(q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w - 1) < 0.01f);
    REQUIRE(isfinite(pose.position.x) && isfinite(pose.position.y) && isfinite(pose.position.z));
}

int main(int argc, char **argv) {
    // Register only in the guest's disposable Wine prefix. The Windows loader
    // ignores environment overrides when Wine presents an elevated token.
    if (argc == 2 && !strcmp(argv[1], "absent")) {
        HKEY key;
        const char manifest[] = "Z:\\etc\\frico\\windows.json";
        REQUIRE(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Khronos\\OpenXR\\1", 0, NULL, 0,
                                KEY_SET_VALUE, NULL, &key, NULL) == ERROR_SUCCESS);
        REQUIRE(RegSetValueExA(key, "ActiveRuntime", 0, REG_SZ, (const BYTE *)manifest,
                               sizeof manifest) == ERROR_SUCCESS);
        REQUIRE(RegCloseKey(key) == ERROR_SUCCESS);
    }
    int render = argc == 2 && !strcmp(argv[1], "stereo");
    uint32_t layers = 0, count = 0;
    XR(xrEnumerateApiLayerProperties(0, &layers, NULL));
    REQUIRE(!layers);
    XrExtensionProperties extensions[32] = {0};
    for (int n = 0; n < 32; ++n)
        extensions[n].type = XR_TYPE_EXTENSION_PROPERTIES;
    XR(xrEnumerateInstanceExtensionProperties(NULL, 32, &count, extensions));
    const char *extension = render ? "XR_KHR_vulkan_enable" : "XR_MND_headless";
    int found = 0;
    for (unsigned n = 0; n < count; ++n)
        found |= !strcmp(extensions[n].extensionName, extension);
    REQUIRE(found);
    fprintf(stderr, "WinXR discovered %u extensions, %u layers\n", count, layers);
    XrInstanceCreateInfo ci = {XR_TYPE_INSTANCE_CREATE_INFO};
    strcpy(ci.applicationInfo.applicationName, "Frico Windows XR");
    ci.applicationInfo.apiVersion = XR_MAKE_VERSION(1, 0, 0);
    ci.enabledExtensionCount = 1;
    ci.enabledExtensionNames = &extension;
    XrInstance instance = XR_NULL_HANDLE;
    if (argc == 2 && !strcmp(argv[1], "absent")) {
        XrResult result = xrCreateInstance(&ci, &instance);
        fprintf(stderr, "WinXR without service: %d\n", result);
        REQUIRE(result == XR_ERROR_RUNTIME_FAILURE && instance == XR_NULL_HANDLE);
        return 42;
    }
    XR(xrCreateInstance(&ci, &instance));
    XrInstanceProperties ip = {XR_TYPE_INSTANCE_PROPERTIES};
    XR(xrGetInstanceProperties(instance, &ip));
    REQUIRE(!strncmp(ip.runtimeName, "Monado", 6) &&
            ip.runtimeVersion == XR_MAKE_VERSION(25, 1, 0));
    XrSystemGetInfo si = {XR_TYPE_SYSTEM_GET_INFO, NULL, XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY};
    XrSystemId id;
    XR(xrGetSystem(instance, &si, &id));
    XrSystemProperties props = {XR_TYPE_SYSTEM_PROPERTIES};
    XR(xrGetSystemProperties(instance, id, &props));
    fprintf(stderr, "WinXR runtime %s, device %s\n", ip.runtimeName, props.systemName);
    REQUIRE(id && props.systemId == id && !strcmp(props.systemName, "Monado: Simulated HMD"));
    REQUIRE(props.trackingProperties.orientationTracking &&
            props.trackingProperties.positionTracking);
    XrViewConfigurationView cfg[2] = {{XR_TYPE_VIEW_CONFIGURATION_VIEW},
                                      {XR_TYPE_VIEW_CONFIGURATION_VIEW}};
    XR(xrEnumerateViewConfigurationViews(instance, id, STEREO, 2, &count, cfg));
    REQUIRE(count == 2 && cfg[0].recommendedImageRectWidth && cfg[1].recommendedImageRectWidth);
    XrSessionCreateInfo sci = {XR_TYPE_SESSION_CREATE_INFO, NULL, 0, id};
    if (render) {
        graphics(instance, id);
        sci.next = &gpu.binding;
    }
    XrSession session;
    XR(xrCreateSession(instance, &sci, &session));
    if (render)
        swapchains(session);
    XrTime time = wait_state(instance, session, XR_SESSION_STATE_READY);
    XrSessionBeginInfo begin = {XR_TYPE_SESSION_BEGIN_INFO, NULL, STEREO};
    XR(xrBeginSession(session, &begin));
    XrReferenceSpaceCreateInfo space = {XR_TYPE_REFERENCE_SPACE_CREATE_INFO, NULL,
                                        XR_REFERENCE_SPACE_TYPE_LOCAL};
    space.poseInReferenceSpace.orientation.w = 1;
    XrSpace local, head;
    XR(xrCreateReferenceSpace(session, &space, &local));
    space.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_VIEW;
    XR(xrCreateReferenceSpace(session, &space, &head));
    unsigned submitted = 0;
    float dist = 0;
    for (int attempt = 0; attempt < 64; ++attempt) {
        // Monado updates visibility as the application consumes state changes.
        for (int n = 0; render && n < 16; ++n) {
            XrEventDataBuffer event = {XR_TYPE_EVENT_DATA_BUFFER};
            XrResult status = xrPollEvent(instance, &event);
            if (status == XR_EVENT_UNAVAILABLE)
                break;
            REQUIRE(status == XR_SUCCESS);
            if (event.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
                XrEventDataSessionStateChanged *change = (void *)&event;
                REQUIRE(change->session == session && change->state < XR_SESSION_STATE_STOPPING);
            }
        }
        XrFrameEndInfo end = {XR_TYPE_FRAME_END_INFO};
        if (render) {
            XrFrameWaitInfo wait = {XR_TYPE_FRAME_WAIT_INFO};
            XrFrameState frame = {XR_TYPE_FRAME_STATE};
            XR(xrWaitFrame(session, &wait, &frame));
            XrFrameBeginInfo start = {XR_TYPE_FRAME_BEGIN_INFO};
            XR(xrBeginFrame(session, &start));
            REQUIRE(frame.predictedDisplayTime > time);
            time = end.displayTime = frame.predictedDisplayTime;
            end.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
            if (!frame.shouldRender) {
                XR(xrEndFrame(session, &end));
                continue;
            }
        }
        REQUIRE(time > 0);
        XrSpaceLocation location = {XR_TYPE_SPACE_LOCATION};
        XR(xrLocateSpace(head, local, time, &location));
        REQUIRE((location.locationFlags & 3) == 3);
        validate(location.pose);
        XrView views[2] = {{XR_TYPE_VIEW}, {XR_TYPE_VIEW}};
        XrViewState state = {XR_TYPE_VIEW_STATE};
        XrViewLocateInfo locate = {XR_TYPE_VIEW_LOCATE_INFO, NULL, STEREO, time, local};
        XR(xrLocateViews(session, &locate, &state, 2, &count, views));
        REQUIRE(count == 2 && (state.viewStateFlags & 3) == 3);
        for (int n = 0; n < 2; ++n) {
            validate(views[n].pose);
            REQUIRE(views[n].fov.angleLeft < views[n].fov.angleRight &&
                    views[n].fov.angleDown < views[n].fov.angleUp);
        }
        XrVector3f a = views[0].pose.position, b = views[1].pose.position;
        dist = sqrtf((b.x - a.x) * (b.x - a.x) + (b.y - a.y) * (b.y - a.y) +
                     (b.z - a.z) * (b.z - a.z));
        REQUIRE(dist > 0 && dist < .25f);
        if (!render)
            break;
        XrCompositionLayerProjectionView eyes[2] = {{XR_TYPE_COMPOSITION_LAYER_PROJECTION_VIEW},
                                                    {XR_TYPE_COMPOSITION_LAYER_PROJECTION_VIEW}};
        for (unsigned eye = 0; eye < 2; ++eye) {
            draw(eye, submitted);
            eyes[eye].pose = views[eye].pose;
            eyes[eye].fov = views[eye].fov;
            eyes[eye].subImage.swapchain = gpu.chain[eye];
            eyes[eye].subImage.imageRect.extent = (XrExtent2Di){WIDTH, HEIGHT};
        }
        XrCompositionLayerProjection projection = {
            XR_TYPE_COMPOSITION_LAYER_PROJECTION, NULL, 0, local, 2, eyes};
        const XrCompositionLayerBaseHeader *layer = (const void *)&projection;
        end.layerCount = 1;
        end.layers = &layer;
        XR(xrEndFrame(session, &end));
        if (++submitted == 2)
            break;
    }
    REQUIRE(!render || submitted == 2);
    FILE *out = fopen("Z:\\run\\gfx\\pending", "wb");
    REQUIRE(out);
    fprintf(out, "%u %u %lld %u %u", layers, count, (long long)time,
            (unsigned)(dist * 1000000 + .5f), submitted);
    REQUIRE(!fclose(out) && MoveFileA("Z:\\run\\gfx\\pending", "Z:\\run\\gfx\\located"));
    for (int i = 0; GetFileAttributesA("Z:\\run\\gfx\\ack") == INVALID_FILE_ATTRIBUTES; ++i) {
        REQUIRE(i < 600);
        Sleep(50);
    }
    XR(xrRequestExitSession(session));
    wait_state(instance, session, XR_SESSION_STATE_STOPPING);
    XR(xrEndSession(session));
    if (render)
        for (unsigned i = 0; i < 2; ++i)
            XR(xrDestroySwapchain(gpu.chain[i]));
    XR(xrDestroySpace(head));
    XR(xrDestroySpace(local));
    XR(xrDestroySession(session));
    if (render)
        close_graphics();
    XR(xrDestroyInstance(instance));
    return 0;
}
