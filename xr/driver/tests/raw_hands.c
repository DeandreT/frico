// SPDX-License-Identifier: MIT
// Native background observer. Role lookups can disappear on disconnect.
#undef NDEBUG
#include "openvr_capi.h"
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static int64_t now(void) {
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

int main(void) {
    if (getuid() != 1000 || access("/run/pico-test", F_OK))
        return 2;
    void *lib = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    assert(lib);
    uint32_t (*init)(EVRInitError *, EVRApplicationType) = dlsym(lib, "VR_InitInternal");
    intptr_t (*get)(const char *, EVRInitError *) = dlsym(lib, "VR_GetGenericInterface");
    void (*stop)(void) = dlsym(lib, "VR_ShutdownInternal");
    assert(init && get && stop);
    EVRInitError error = 0;
    if (!init(&error, EVRApplicationType_VRApplication_Background) || error)
        return 3;
    struct VR_IVRSystem_FnTable *vr = (void *)get("FnTable:IVRSystem_023", &error);
    if (!vr || error) {
        stop();
        return 4;
    }
    TrackedDevicePose_t p[64];
    const ETrackingUniverseOrigin space =
        ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated;
    int64_t deadline = now() + 5000000000L;
    do {
        if (now() >= deadline) {
            stop();
            return 5;
        }
        usleep(10000);
        vr->GetDeviceToAbsoluteTrackingPose(space, 0, p, 64);
    } while (!p[0].bDeviceIsConnected || !p[0].bPoseIsValid || p[0].eTrackingResult != 200);
    FILE *out = fopen("hands.txt", "wx"), *sync = fopen("/run/user/1000/start.tmp", "wx");
    assert(out && sync);
    int64_t before = now(), tick;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(tick));
    int64_t after = now(), start = (before + after) / 2 + 250000000;
    fprintf(out, "%ld %ld %ld\n", before, tick, after);
    fprintf(sync, "%ld\n", tick + 4800000);
    assert(!fclose(sync));
    assert(!rename("/run/user/1000/start.tmp", "/run/user/1000/start.tick"));
    while (now() < start)
        usleep(1000);
    // Record connected and disconnected slots, even before roles first resolve.
    while (now() < start + 18000000000L) {
        unsigned left = vr->GetTrackedDeviceIndexForControllerRole(1);
        unsigned right = vr->GetTrackedDeviceIndexForControllerRole(2);
        int64_t a = now();
        vr->GetDeviceToAbsoluteTrackingPose(space, 0, p, 64);
        int64_t b = now();
        fprintf(out, "%ld %ld %u %u", a, b, left, right);
        for (unsigned i = 0; i < 64; i++) {
            int cls = vr->GetTrackedDeviceClass(i);
            if (i > 2 && !cls && i != left && i != right && !p[i].bDeviceIsConnected)
                continue;
            fprintf(out, " | %u %d %d %d %d %d", i, cls,
                    vr->GetControllerRoleForTrackedDeviceIndex(i), p[i].bDeviceIsConnected,
                    p[i].bPoseIsValid, p[i].eTrackingResult);
            for (int j = 0; j < 3; j++)
                for (int k = 0; k < 4; k++)
                    fprintf(out, " %.9g", p[i].mDeviceToAbsoluteTracking.m[j][k]);
            for (int j = 0; j < 3; j++)
                fprintf(out, " %.9g", p[i].vVelocity.v[j]);
            for (int j = 0; j < 3; j++)
                fprintf(out, " %.9g", p[i].vAngularVelocity.v[j]);
        }
        fputc('\n', out);
        usleep(10000);
    }
    assert(!fclose(out));
    stop();
    return 0;
}
