// SPDX-License-Identifier: MIT
// Guest-only. Request native C++ interfaces, never dereference them as C tables.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "openvr_capi.h"

typedef uint32_t (*Init)(EVRInitError *, EVRApplicationType, const char *);
typedef void *(*Get)(const char *, EVRInitError *);
typedef bool (*Valid)(const char *);
typedef void (*Shutdown)(void);

static bool lookup(Get get, const char *name, int sample, EVRInitError *error) {
    *error = EVRInitError_VRInitError_None;
    void *ptr = get(name, error);
    printf("OVERLAY sample=%d interface=%s present=%d error=%d\n",
           sample, name, ptr != NULL, *error);
    return ptr != NULL;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    bool absent = argc == 2 && !strcmp(argv[1], "--absent");
    if ((argc != 1 && !absent) || getuid() != 1000 || access("/run/pico-test", F_OK) ||
        strcmp(IVRSystem_Version, "IVRSystem_023") || strcmp(IVROverlay_Version, "IVROverlay_028"))
        return 2;
    if (absent && setenv("VR_OVERRIDE", "/run/nonexistent-steamvr", 1))
        return 3;
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    if (!api) return 4;
    Init init = dlsym(api, "VR_InitInternal2");
    Get get = dlsym(api, "VR_GetGenericInterface");
    Valid valid = dlsym(api, "VR_IsInterfaceVersionValid");
    Shutdown stop = dlsym(api, "VR_ShutdownInternal");
    if (!init || !get || !valid || !stop) return 5;

    EVRInitError error = EVRInitError_VRInitError_None;
    uint32_t token = init(&error, EVRApplicationType_VRApplication_Background, NULL);
    printf("OVERLAY absent=%d initialized=%d error=%d\n", absent, token != 0, error);
    if (absent) {
        if (token) stop();
        return !token && error == EVRInitError_VRInitError_Init_InstallationNotFound ? 0 : 6;
    }
    if (!token || error) return 7;
    bool selected = dlopen("/opt/steamvr/bin/linuxarm64/vrclient.so", RTLD_NOW | RTLD_NOLOAD) != NULL;
    bool system = valid(IVRSystem_Version);
    printf("OVERLAY selected=%d system_valid=%d\n", selected, system);
    bool ok = selected && system;
    int connected = 0, unavailable = 0;
    for (int i = 0; i < 3; i++) {
        if (i) sleep(1);
        ok &= lookup(get, IVRSystem_Version, i, &error) && !error;
        // Gamescope requests the optional IPC resource manager before VROverlay.
        if (!i) lookup(get, IVRIPCResourceManagerClient_Version, i, &error);
        bool present = lookup(get, IVROverlay_Version, i, &error);
        connected += present && !error;
        unavailable += !present && error == EVRInitError_VRInitError_IPC_CompositorInvalidConnectResponse;
    }
    bool overlay = valid(IVROverlay_Version);
    printf("OVERLAY overlay_valid=%d\n", overlay);
    ok &= !lookup(get, "IVROverlay_999", 3, &error) &&
          error == EVRInitError_VRInitError_Init_InterfaceNotFound;
    stop();
    if (!ok || !overlay) return 8;
    if (unavailable == 3) return 9;
    return connected == 3 ? 0 : 10;
}
