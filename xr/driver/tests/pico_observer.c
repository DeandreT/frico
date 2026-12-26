// SPDX-License-Identifier: MIT
// Public OpenVR client for a disposable ARM64 guest, never a driver host.
#define _DEFAULT_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/uinput.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "openvr_capi.h"

typedef uint32_t (*Init)(EVRInitError *, EVRApplicationType);
typedef intptr_t (*GetInterface)(const char *, EVRInitError *);
typedef void (*Shutdown)(void);

static int keys;
static struct VR_IVRSystem_FnTable *vr;
static struct VR_IVRInput_FnTable *input;
static VRActiveActionSet_t set;
static VRActionHandle_t actions[3];

static void create_keys(void) {
    struct uinput_setup device = {.id.bustype = BUS_HOST, .name = "Fixture headset keys"};
    keys = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    assert(keys >= 0);
    assert(!ioctl(keys, UI_SET_EVBIT, EV_KEY));
    assert(!ioctl(keys, UI_SET_KEYBIT, KEY_VOLUMEUP));
    assert(!ioctl(keys, UI_SET_KEYBIT, KEY_VOLUMEDOWN));
    assert(!ioctl(keys, UI_DEV_SETUP, &device));
    assert(!ioctl(keys, UI_DEV_CREATE));
}

static void key(int code, int value) {
    struct input_event events[] = {{.type = EV_KEY, .code = code, .value = value},
                                   {.type = EV_SYN, .code = SYN_REPORT}};
    assert(write(keys, events, sizeof(events)) == sizeof(events));
}

static int bind_actions(GetInterface get) {
    EVRInitError error = 0;
    input = (void *)get("FnTable:IVRInput_010", &error);
    if (!input || error)
        return -1;
    int result = input->SetActionManifestPath("/run/actions.json");
    if (!result)
        result = input->GetActionSetHandle("/actions/test", &set.ulActionSet);
    char *paths[] = {"/actions/test/in/head", "/actions/test/in/up", "/actions/test/in/down"};
    for (int i = 0; i < 3 && !result; i++)
        result = input->GetActionHandle(paths[i], &actions[i]);
    return result;
}

static void window(const char *phase, int frames) {
    int valid = 0, connected = 0, ok = 0, active = 0, state = 0, errors = 0, hand = 0;
    float low = 2, high = -2;
    for (int n = 0; n < frames; n++) {
        usleep(50000);
        TrackedDevicePose_t poses[64] = {0};
        vr->GetDeviceToAbsoluteTrackingPose(
            ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated, 0, poses, 64);
        connected += poses[0].bDeviceIsConnected;
        ok += poses[0].eTrackingResult == ETrackingResult_TrackingResult_Running_OK;
        if (poses[0].bPoseIsValid) {
            valid++;
            float yaw = poses[0].mDeviceToAbsoluteTracking.m[0][2];
            assert(isfinite(yaw));
            if (yaw < low) low = yaw;
            if (yaw > high) high = yaw;
        }
        for (int j = 1; j < 64; j++)
            if (poses[j].bDeviceIsConnected &&
                vr->GetTrackedDeviceClass(j) == ETrackedDeviceClass_TrackedDeviceClass_Controller)
                hand++;
        if (!input || n < frames / 2)
            continue;
        int e = input->UpdateActionState(&set, sizeof(set), 1);
        for (int i = 0; i < 3 && !e; i++) {
            InputDigitalActionData_t data = {0};
            e = input->GetDigitalActionData(actions[i], &data, sizeof(data), 0);
            if (!e && data.bActive) {
                active |= 1 << i;
                if (data.bState) state |= 1 << i;
            }
        }
        if (e) errors = e;
    }
    printf("PICO %s n=%d connected=%d valid=%d ok=%d yawSpan=%.3f hands=%d active=%d bits=%d error=%d\n",
           phase, frames, connected, valid, ok, valid ? high-low : 0, hand, active, state, errors);
}

static void flag(const char *path, bool enable) {
    if (enable) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        assert(fd >= 0);
        close(fd);
    } else assert(!unlink(path));
}

int main(void) {
    setbuf(stdout, NULL);
    if (getuid() != 1000 || access("/run/pico-test", F_OK))
        return 2;
    create_keys();
    flag("/run/user/1000/ready", true);
    for (int n = 0; n < 200 && access("/run/user/1000/start", F_OK); n++)
        usleep(100000);
    if (access("/run/user/1000/start", F_OK)) return 3;
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    assert(api);
    Init init = dlsym(api, "VR_InitInternal");
    GetInterface get = dlsym(api, "VR_GetGenericInterface");
    Shutdown stop = dlsym(api, "VR_ShutdownInternal");
    assert(init && get && stop);
    EVRInitError error = 0;
    uint32_t token = init(&error, EVRApplicationType_VRApplication_Background);
    printf("PICO init=%d\n", error);
    if (!token || error) return 7;
    vr = (void *)get("FnTable:IVRSystem_023", &error);
    assert(vr && !error);
    char model[128] = {0}, type[128] = {0};
    ETrackedPropertyError prop = 0;
    vr->GetStringTrackedDeviceProperty(0, ETrackedDeviceProperty_Prop_ModelNumber_String,
                                       model, sizeof(model), &prop);
    vr->GetStringTrackedDeviceProperty(0, ETrackedDeviceProperty_Prop_ControllerType_String,
                                       type, sizeof(type), &prop);
    int binding = bind_actions(get);
    if (binding) input = NULL;
    printf("PICO class=%d modelMatch=%d typeMatch=%d binding=%d\n", vr->GetTrackedDeviceClass(0),
           !strcmp(model, "PICO 4"), !strcmp(type, "pico4_hmd"), binding);
    window("warm", 60);
    // A background-only server can time out while waiting for a foreground app.
    if (!access("/run/request-shutdown", F_OK)) goto shutdown;
    key(KEY_VOLUMEUP, 1); window("up", 20);
    key(KEY_VOLUMEUP, 0); window("released", 20);
    key(KEY_VOLUMEDOWN, 1); window("down", 20);
    key(KEY_VOLUMEDOWN, 0); window("released", 20);
    flag("/run/user/1000/hand", true); window("hand", 26);
    key(KEY_VOLUMEUP, 1); window("suppressed", 20);
    key(KEY_VOLUMEUP, 0);
    flag("/run/user/1000/hand", false); window("away", 26);
    key(KEY_VOLUMEUP, 1); window("again", 20);
    key(KEY_VOLUMEUP, 0);
    flag("/run/user/1000/lost", true); window("loss", 46);
    flag("/run/user/1000/lost", false); window("recovery", 60);
shutdown:
    if (!access("/run/hold-client", F_OK)) {
        // Remain a real background client until the server asks us to quit.
        flag("/run/user/1000/observed", true);
        bool quit = false;
        for (int n = 0; n < 1000 && !quit; n++) {
            struct VREvent_t event;
            while (vr->PollNextEvent(&event, sizeof(event))) {
                if (event.eventType == EVREventType_VREvent_Quit) {
                    vr->AcknowledgeQuit_Exiting();
                    puts("PICO quit acknowledged");
                    quit = true;
                    break;
                }
            }
            if (!quit) usleep(25000);
        }
        if (!quit) {
            stop();
            return 11;
        }
    }
    stop();
    puts("PICO client stopped");
    return 0;
}
