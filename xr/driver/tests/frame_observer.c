// SPDX-License-Identifier: MIT
// Disposable ARM64 guest only. Observe an already-running SteamVR server.
#define _DEFAULT_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "openvr_capi.h"

// The SDK's generated C header leaves its global entry points disabled.
typedef uint32_t (*Init)(EVRInitError *, EVRApplicationType);
typedef intptr_t (*GetInterface)(const char *, EVRInitError *);
typedef void (*Shutdown)(void);

static bool quitting(struct VR_IVRSystem_FnTable *system) {
    struct VREvent_t event;
    while (system->PollNextEvent(&event, sizeof(event))) {
        if (event.eventType == EVREventType_VREvent_Quit) {
            puts("FRAME-QUIT");
            system->AcknowledgeQuit_Exiting();
            return true;
        }
    }
    return false;
}

static int observe(struct VR_IVRSystem_FnTable *system, bool ongoing) {
    TrackedDevicePose_t poses[64];
    HmdMatrix34_t first[64] = {0};
    unsigned valid[64] = {0}, changed[64] = {0};
    unsigned left[64] = {0}, right[64] = {0};
    for (int i = 0; i < 40; i++) {
        if (ongoing && quitting(system))
            return 11;
        system->GetDeviceToAbsoluteTrackingPose(
            ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated, 0, poses, 64);
        for (int j = 0; j < 64; j++) {
            if (!poses[j].bPoseIsValid || !poses[j].bDeviceIsConnected)
                continue;
            HmdMatrix34_t m = poses[j].mDeviceToAbsoluteTracking;
            for (int a = 0; a < 3; a++)
                for (int b = 0; b < 4; b++)
                    if (!isfinite(m.m[a][b]))
                        return 9;
            if (!valid[j])
                first[j] = m;
            else if (memcmp(&first[j], &m, sizeof(m)))
                changed[j]++;
            // Monado target_builder_simulated.c fixes the two grip centers.
            // A valid bit alone also passes with the unsupported head fallback.
            if (fabsf(m.m[1][3] - 1.3f) < .001f && fabsf(m.m[2][3] + .5f) < .001f) {
                left[j] += fabsf(m.m[0][3] + .2f) < .001f;
                right[j] += fabsf(m.m[0][3] - .2f) < .001f;
            }
            valid[j]++;
        }
        usleep(100000);
    }
    const char *models[] = {"Simulated HMD", "WinMR Left Controller (Simulated)",
                            "WinMR Right Controller (Simulated)"};
    unsigned mask = 0;
    for (int j = 0; j < 64; j++) {
        ETrackedDeviceClass device = system->GetTrackedDeviceClass(j);
        if (device == ETrackedDeviceClass_TrackedDeviceClass_Invalid)
            continue;
        ETrackedControllerRole role = system->GetControllerRoleForTrackedDeviceIndex(j);
        bool live = system->IsTrackedDeviceConnected(j);
        char model[128] = {0};
        ETrackedPropertyError error = 0;
        system->GetStringTrackedDeviceProperty(j, ETrackedDeviceProperty_Prop_ModelNumber_String,
                                               model, sizeof(model), &error);
        int index = -1;
        if (j == 0 && device == ETrackedDeviceClass_TrackedDeviceClass_HMD)
            index = 0;
        if (device == ETrackedDeviceClass_TrackedDeviceClass_Controller) {
            if (role == ETrackedControllerRole_TrackedControllerRole_LeftHand)
                index = 1;
            if (role == ETrackedControllerRole_TrackedControllerRole_RightHand)
                index = 2;
        }
        bool match = index >= 0 && !error && !strcmp(model, models[index]);
        unsigned expected = index == 1 ? left[j] : index == 2 ? right[j] : changed[j];
        printf("FRAME-DEVICE %d class=%d role=%d connected=%d valid=%u changed=%u match=%d "
               "expected=%u\n",
               j, device, role, live, valid[j], changed[j], match, expected);
        if (match && live && valid[j] >= 3 && (index ? expected == valid[j] : changed[j] > 0))
            mask |= 1u << index;
    }
    return mask == 7 ? 0 : 10;
}

int main(int argc, char **argv) {
    bool wait_quit = argc == 2 && !strcmp(argv[1], "--wait-quit");
    if (argc > 2 || (argc == 2 && !wait_quit && strcmp(argv[1], "--ongoing")))
        return 2;
    setbuf(stdout, NULL);
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    if (!api)
        return 5;
    Init init = dlsym(api, "VR_InitInternal");
    GetInterface get = dlsym(api, "VR_GetGenericInterface");
    Shutdown stop = dlsym(api, "VR_ShutdownInternal");
    if (!init || !get || !stop)
        return 6;
    EVRInitError error = 0;
    uint32_t token = init(&error, EVRApplicationType_VRApplication_Background);
    printf("FRAME-INIT %d\n", error);
    if (!token || error)
        return 7;
    struct VR_IVRSystem_FnTable *system =
        (struct VR_IVRSystem_FnTable *)get("FnTable:IVRSystem_023", &error);
    printf("FRAME-API %d\n", error);
    int result = system && !error ? observe(system, argc == 2) : 8;
    if (!result && wait_quit) {
        puts("FRAME-WAIT-QUIT");
        result = 12;
        for (int i = 0; i < 350; i++) {
            if (quitting(system)) {
                result = 0;
                break;
            }
            usleep(100000);
        }
    } else if (!result && argc == 2) {
        for (int i = 0; i < 40 && !result; i++) {
            if (quitting(system))
                result = 11;
            else
                usleep(100000);
        }
        if (!result) {
            puts("FRAME-SECOND-WINDOW");
            result = observe(system, true);
        }
    }
    stop();
    printf("FRAME-CLIENT-STOP result=%d\n", result);
    return result;
}
