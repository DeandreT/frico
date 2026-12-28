// SPDX-License-Identifier: MIT
// Background application in the disposable PICO guest. Never request a compositor.
#define _DEFAULT_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "openvr_capi.h"

static int64_t now(void) {
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(void) {
    if (getuid() != 1000 || access("/run/pico-test", F_OK)) return 2;
    void *lib = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    assert(lib);
    uint32_t (*init)(EVRInitError *, EVRApplicationType) = dlsym(lib, "VR_InitInternal");
    intptr_t (*get)(const char *, EVRInitError *) = dlsym(lib, "VR_GetGenericInterface");
    void (*stop)(void) = dlsym(lib, "VR_ShutdownInternal");
    assert(init && get && stop);
    EVRInitError error = 0;
    uint32_t token = init(&error, EVRApplicationType_VRApplication_Background);
    fprintf(stderr, "native init=%d\n", error);
    if (!token || error) return 3;
    struct VR_IVRSystem_FnTable *vr = (void *)get("FnTable:IVRSystem_023", &error);
    if (!vr || error) {
        stop();
        return 4;
    }
    // tmpfs only. Nine significant digits round-trip each native float.
    FILE *out = fopen("native.txt", "wx");
    assert(out);
    int64_t end = now() + 13000000000LL;
    while (now() < end) {
        TrackedDevicePose_t p = {0};
        int64_t begin = now();
        vr->GetDeviceToAbsoluteTrackingPose(
            ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated, 0, &p, 1);
        int64_t finish = now();
        fprintf(out, "%ld %ld %d %d %d %d", begin, finish, vr->GetTrackedDeviceClass(0),
                p.bDeviceIsConnected, p.bPoseIsValid, p.eTrackingResult);
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < 4; j++)
                fprintf(out, " %.9g", p.mDeviceToAbsoluteTracking.m[i][j]);
        for (int i = 0; i < 3; i++) fprintf(out, " %.9g", p.vVelocity.v[i]);
        for (int i = 0; i < 3; i++) fprintf(out, " %.9g", p.vAngularVelocity.v[i]);
        fputc('\n', out);
        usleep(10000);
    }
    assert(!fclose(out));
    stop();
    return 0;
}
