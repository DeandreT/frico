// SPDX-License-Identifier: MIT
// x86-64 application for disposable FEX guests.
#include "openvr_capi.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(_WIN64) && defined(__x86_64__)
#include <windows.h>
#include <stdbool.h>
extern const char *VR_GetVRInitErrorAsSymbol(EVRInitError);
#elif !defined(__linux__) || (!defined(__x86_64__) && !(defined(__aarch64__) && defined(FRICO_PICO_ACTIONS)))
#error Build the application for Linux or Windows x86-64
#endif

extern uint32_t VR_InitInternal(EVRInitError *, EVRApplicationType);
extern void VR_ShutdownInternal(void);
extern void *VR_GetGenericInterface(const char *, EVRInitError *);
extern bool VR_GetRuntimePath(char *, uint32_t, uint32_t *);

#ifdef FRICO_PICO_HAPTICS
#if !defined(FRICO_PICO_ACTIONS) || !defined(__linux__) || !defined(__x86_64__) || defined(FRICO_WMR_ACTIONS)
#error Only the isolated Linux x86-64 PICO observer supports inert feedback
#endif
static bool feedback(struct VR_IVRInput_FnTable *input, VRInputValueHandle_t left,
                     VRInputValueHandle_t right) {
    // The outer observer grants this PID only after verifying live mappings.
    if (access("/run/pico-haptics", F_OK)) return false;
    FILE *file = fopen("/home/steamos/motor-ready", "r");
    if (!file) return false;
    int pid = 0;
    int fields = fscanf(file, "%d", &pid);
    fclose(file);
    if (fields != 1 || pid != getpid()) return false;
    VRActionHandle_t pulse = 0, unbound = 0;
    if (input->GetActionHandle("/actions/test/out/pulse", &pulse) ||
        input->GetActionHandle("/actions/test/out/unbound", &unbound) ||
        !pulse || !unbound || pulse == unbound) return false;

    // API acceptance alone cannot establish delivery, including for the
    // declared output with no binding. Give each request a distinct pulse.
    EVRInputError error = input->TriggerHapticVibrationAction(unbound, 0, .0625f, 100, .25f, left);
    printf("HAPTIC unbound result=%d\n", error);
    if (error && error != EVRInputError_VRInputError_InvalidDevice &&
        error != EVRInputError_VRInputError_NoData) return false;
    usleep(300000);
    error = input->TriggerHapticVibrationAction(pulse, 0, .125f, 100, .5f, left);
    printf("HAPTIC left result=%d\n", error);
    if (error) return false;
    usleep(300000);
    error = input->TriggerHapticVibrationAction(pulse, 0, .0625f, 100, .75f, right);
    printf("HAPTIC right result=%d\n", error);
    usleep(300000);
    return !error;
}
#endif

#if defined(FRICO_WMR_ACTIONS) || defined(FRICO_PICO_ACTIONS)
#include "wmr_actions.h"
#endif

#ifndef FRICO_PICO_ACTIONS
static bool stereo(struct VR_IVRSystem_FnTable *sys) {
    uint32_t w = 0, h = 0;
    sys->GetRecommendedRenderTargetSize(&w, &h);
    printf("APP target=%ux%u\n", w, h);
    float x[2];
    for (int eye = 0; eye < 2; ++eye) {
        HmdMatrix34_t m = sys->GetEyeToHeadTransform(eye);
        x[eye] = m.m[0][3];
        float l, r, t, b;
        sys->GetProjectionRaw(eye, &l, &r, &t, &b);
        printf("APP eye=%d x=%f tangents=%f,%f,%f,%f\n", eye, x[eye], l, r, t, b);
        if (!isfinite(l) || !isfinite(r) || !isfinite(t) || !isfinite(b) ||
            !(l < 0 && r > 0 && t < 0 && b > 0))
            return false;
    }
    return w && h && x[0] < 0 && x[1] > 0 && fabsf(x[1] - x[0] - .063f) < .002f;
}

static bool devices(struct VR_IVRSystem_FnTable *sys) {
    const char *models[] = {"Simulated HMD", "WinMR Left Controller (Simulated)",
                            "WinMR Right Controller (Simulated)"};
    unsigned samples[3] = {0}, states[3] = {0}, changed = 0, active = 0;
    HmdMatrix34_t first = {0};
    for (int i = 0; i < 50; ++i) {
        struct VREvent_t event;
        while (sys->PollNextEvent(&event, sizeof(event))) {
            if (event.eventType == EVREventType_VREvent_Quit) {
                sys->AcknowledgeQuit_Exiting();
                return false;
            }
        }
        TrackedDevicePose_t pose[64];
        sys->GetDeviceToAbsoluteTrackingPose(
            ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated, 0, pose, 64);
        for (int role = 0; role <= 2; ++role) {
            uint32_t id = role ? sys->GetTrackedDeviceIndexForControllerRole(role) : 0;
            if (id >= 64 || !pose[id].bPoseIsValid || !pose[id].bDeviceIsConnected)
                continue;
            char model[128] = {0};
            ETrackedPropertyError err = 0;
            sys->GetStringTrackedDeviceProperty(id, ETrackedDeviceProperty_Prop_ModelNumber_String,
                                                model, sizeof(model), &err);
            if (err || strcmp(model, models[role]))
                return false;
            HmdMatrix34_t m = pose[id].mDeviceToAbsoluteTracking;
            for (int a = 0; a < 3; ++a)
                for (int b = 0; b < 4; ++b)
                    if (!isfinite(m.m[a][b]))
                        return false;
            if (!samples[role])
                printf("APP device=%u model=%s xyz=%f,%f,%f\n", id, model, m.m[0][3], m.m[1][3],
                       m.m[2][3]);
            if (role) {
                if (fabsf(m.m[0][3] - (role == 1 ? -.2f : .2f)) > .001f ||
                    fabsf(m.m[1][3] - 1.3f) > .001f || fabsf(m.m[2][3] + .5f) > .001f)
                    return false;
                VRControllerState_t state = {0};
                if (sys->GetControllerState(id, &state, sizeof(state))) {
                    active += !!(state.ulButtonPressed | state.ulButtonTouched);
                    if (!states[role]++)
                        printf("APP role=%d packet=%u pressed=%llu touched=%llu\n", role,
                               state.unPacketNum, (unsigned long long)state.ulButtonPressed,
                               (unsigned long long)state.ulButtonTouched);
                }
            } else if (!samples[0])
                first = m;
            else if (memcmp(&first, &m, sizeof(m)))
                ++changed;
            ++samples[role];
        }
#ifdef _WIN64
        Sleep(100);
#else
        usleep(100000);
#endif
    }
    printf("APP samples=%u,%u,%u changed=%u states=%u,%u\n", samples[0], samples[1], samples[2],
           changed, states[1], states[2]);
    printf("APP pressed_or_touched_samples=%u\n", active);
    return changed && samples[0] >= 3 && samples[1] >= 3 && samples[2] >= 3 && states[1] >= 3 &&
           states[2] >= 3;
}

#endif
int main(void) {
    setbuf(stdout, NULL);
    char path[256] = {0};
    uint32_t required = 0;
#ifdef _WIN64
    if (access("Z:\\run\\frico-openvr-guest", F_OK))
        return 2;
    bool found = VR_GetRuntimePath(path, sizeof(path), &required);
    if (found && required > sizeof(path))
        return 2;
    printf("APP PE64 runtime=%s\n", found ? path : "missing");
#else
    if (access("/run/frico-display-guest", F_OK) || getuid() != 1000 ||
        !VR_GetRuntimePath(path, sizeof(path), &required) || required > sizeof(path) ||
        strcmp(path, "/opt/steamvr"))
        return 2;
    printf("APP pid=%d runtime=%s\n", getpid(), path);
#endif
    EVRInitError err = 0;
    uint32_t token = VR_InitInternal(&err, EVRApplicationType_VRApplication_Background);
    printf("APP init=%d\n", err);
#ifdef _WIN64
    if (err)
        printf("APP error=%s\n", VR_GetVRInitErrorAsSymbol(err));
#endif
    if (!token || err)
        return 3;
    struct VR_IVRSystem_FnTable *sys = VR_GetGenericInterface("FnTable:IVRSystem_023", &err);
    bool ok = sys && !err;
    if (ok) {
        const char *version = sys->GetRuntimeVersion();
        printf("APP version=%s\n", version ? version : "missing");
        struct VR_IVRInput_FnTable *input = VR_GetGenericInterface("FnTable:IVRInput_010", &err);
        VRInputValueHandle_t left = 0, right = 0;
        bool hands = input && !err && !input->GetInputSourceHandle("/user/hand/left", &left) &&
                     !input->GetInputSourceHandle("/user/hand/right", &right) && left && right &&
                     left != right;
        printf("APP hand_sources=%d\n", hands);
#ifdef FRICO_PICO_ACTIONS
        ok = version && !strcmp(version, "2.17.10") && hands &&
             observe_actions(sys, input, left, right);
#ifdef FRICO_PICO_HAPTICS
        if (ok) ok = feedback(input, left, right);
#endif
#else
#ifdef FRICO_WMR_ACTIONS
        bool actions = hands && observe_actions(sys, input, left, right);
#endif
        bool geometry = stereo(sys);
        bool tracked = devices(sys);
        printf("APP stereo=%d tracked=%d\n", geometry, tracked);
        ok = version && !strcmp(version, "2.17.10") && hands && geometry && tracked;
#ifdef FRICO_WMR_ACTIONS
        ok = ok && actions;
#endif
#endif
    }
    VR_ShutdownInternal();
    puts("APP shutdown");
    return ok ? 0 : 4;
}
