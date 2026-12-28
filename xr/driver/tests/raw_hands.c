// SPDX-License-Identifier: MIT
// Native background observer. Role lookups can disappear on disconnect.
#undef NDEBUG
#include "openvr_capi.h"
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "hand_writer.h"

static int64_t now(void) {
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

// Keep sparse lifecycle evidence separate from buffered pose rows.
static void mark(const char *event) {
    fprintf(stderr, "HANDS client-event %s %ld\n", event, now());
}

static bool quitting(struct VR_IVRSystem_FnTable *vr) {
    struct VREvent_t event;
    while (vr->PollNextEvent(&event, sizeof(event))) {
        if (event.eventType == EVREventType_VREvent_Quit) {
            mark("quit-received");
            vr->AcknowledgeQuit_Exiting();
            mark("quit-ack-returned");
            return true;
        }
    }
    return false;
}

int main(void) {
    if (getuid() != 1000 || access("/run/pico-test", F_OK))
        return 2;
    mark("main");
    void *lib = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    assert(lib);
    uint32_t (*init)(EVRInitError *, EVRApplicationType) = dlsym(lib, "VR_InitInternal");
    intptr_t (*get)(const char *, EVRInitError *) = dlsym(lib, "VR_GetGenericInterface");
    void (*stop)(void) = dlsym(lib, "VR_ShutdownInternal");
    assert(init && get && stop);
    EVRInitError error = 0;
    mark("init-enter");
    if (!init(&error, EVRApplicationType_VRApplication_Background) || error)
        return 3;
    mark("init-returned");
    FILE *out = NULL;
    int result = 4;
    struct VR_IVRSystem_FnTable *vr = (void *)get("FnTable:IVRSystem_023", &error);
    if (!vr || error)
        goto shutdown;
    result = 6; // Quit before the scheduled observation completed.
    TrackedDevicePose_t p[64];
    const ETrackingUniverseOrigin space =
        ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated;
    int64_t deadline = now() + 5000000000L;
    do {
        if (now() >= deadline) {
            result = 5;
            goto shutdown;
        }
        usleep(10000);
        if (quitting(vr))
            goto shutdown;
        vr->GetDeviceToAbsoluteTrackingPose(space, 0, p, 64);
    } while (!p[0].bDeviceIsConnected || !p[0].bPoseIsValid || p[0].eTrackingResult != 200);
    mark("hmd-ready");
    out = fopen("hands.txt", "wx");
    FILE *sync = fopen("/run/user/1000/start.tmp", "wx");
    assert(out && sync);
    assert(!setvbuf(out, NULL, _IOLBF, 0));
    int64_t before = now(), tick;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(tick));
    int64_t after = now(), start = (before + after) / 2 + 250000000;
    fprintf(out, "%ld %ld %ld\n", before, tick, after);
    fprintf(sync, "%ld\n", tick + 4800000);
    if (hand_writer_failed(sync)) {
        result = 7;
        goto shutdown;
    }
    assert(!rename("/run/user/1000/start.tmp", "/run/user/1000/start.tick"));
    while (now() < start) {
        if (quitting(vr))
            goto shutdown;
        usleep(1000);
    }
    mark("sampling-start");
    // Record connected and disconnected slots, even before roles first resolve.
    while (now() < start + 18000000000L) {
        if (quitting(vr))
            goto shutdown;
        if (now() >= start + 18000000000L)
            break;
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
    result = 0;
    mark("sampling-complete");
    (void)quitting(vr);
shutdown:
    if (result == 6)
        mark("sampling-incomplete");
    if (out && hand_writer_failed(out))
        result = 7;
    mark("shutdown-enter");
    stop();
    mark("shutdown-returned");
    return result;
}
