// SPDX-License-Identifier: MIT
// Reuse the #472 guest's key device and public SDK declarations.
#define main tracking_observer_main
#include "pico_observer.c"
#undef main
#include <stdlib.h>

enum { HEAD, LEFT, RIGHT, SOURCES };
enum { SELECT, TOGGLE, SWITCH, AIM, ACTIONS };
static char *paths[] = {"/user/head", "/user/hand/left", "/user/hand/right"};
static VRInputValueHandle_t devices[SOURCES];
static VRActionHandle_t handles[ACTIONS];
static VRActiveActionSet_t sets[3];
static bool digital_ok = true;
static bool query_pose;
static Shutdown shutdown_client;
#ifdef SPLIT_BUTTONS
static unsigned edges, observed;
#endif

static unsigned index_for(int i) {
    if (i == HEAD) return 0;
    return vr->GetTrackedDeviceIndexForControllerRole(i == LEFT ?
        ETrackedControllerRole_TrackedControllerRole_LeftHand :
        ETrackedControllerRole_TrackedControllerRole_RightHand);
}

static bool identity(int i) {
    unsigned idx = index_for(i);
    if (idx >= 64 || !vr->IsTrackedDeviceConnected(idx)) return false;
    char type[128] = {0};
    ETrackedPropertyError err = 0;
    vr->GetStringTrackedDeviceProperty(idx, ETrackedDeviceProperty_Prop_ControllerType_String,
                                      type, sizeof(type), &err);
    return !err && !strcmp(type, i == HEAD ? "pico4_hmd" : "pico_controller") &&
           vr->GetTrackedDeviceClass(idx) == (i == HEAD ? ETrackedDeviceClass_TrackedDeviceClass_HMD :
               ETrackedDeviceClass_TrackedDeviceClass_Controller);
}

static bool matches(VRInputValueHandle_t origin, int i) {
    InputOriginInfo_t info = {0};
    return origin && !input->GetOriginTrackedDeviceInfo(origin, &info, sizeof(info)) &&
           info.devicePath == devices[i] && info.trackedDeviceIndex == index_for(i);
}

static void describe(int action, int group) {
    VRInputValueHandle_t origins[16] = {0};
    InputBindingInfo_t bindings[16] = {0};
    uint32_t count = 0;
    int oe = input->GetActionOrigins(sets[group].ulActionSet, handles[action], origins, 16);
    int be = input->GetActionBindingInfo(handles[action], bindings, sizeof(*bindings), 16, &count);
    unsigned sources = 0, bound = 0;
    for (int i = 0; i < SOURCES; i++) {
        for (int j = 0; !oe && j < 16 && origins[j]; j++)
            if (matches(origins[j], i)) sources |= 1u << i;
        for (unsigned j = 0; !be && j < count && j < 16; j++)
            if (!strncmp(bindings[j].rchDevicePathName, paths[i], sizeof(bindings[j].rchDevicePathName)))
                bound |= 1u << i;
    }
    printf("FIRST action=%d origins=%u error=%d bindings=%u error=%d count=%u\n",
           action, sources, oe, bound, be, count);
}

// Bits 1/2/4 identify head/left/right. Check every settled sample. Pose
// validity and attribution are separate observations, never inferred from clicks.
static void phase(const char *name, unsigned connected, bool secondary, unsigned pressed,
                  bool toggle, int frames) {
    unsigned active = 7, down = 0, changed = 0, origin = 0, seen = 0;
    unsigned pose = 0, valid = 0, pose_origin = 0;
    int error = 0, pose_error = 0, ok = 1;
    int action = secondary ? SWITCH : SELECT;
#ifdef SPLIT_BUTTONS
    observed = 0;
#endif
    for (int n = 0; n < frames; ++n) {
        usleep(40000);
        struct VREvent_t event;
        while (vr->PollNextEvent(&event, sizeof(event))) {
            if (event.eventType == EVREventType_VREvent_Quit) {
                printf("FIRST early-quit phase=%s frame=%d\n", name, n);
                vr->AcknowledgeQuit_Exiting();
                shutdown_client();
                exit(9);
            }
        }
        int e = input->UpdateActionState(sets + (secondary ? 2 : 0), sizeof(*sets), secondary ? 1 : 2);
        if (e) { error = e; continue; }
        unsigned state = 0, live = 0, ids = 0;
        for (int i = 0; i < SOURCES; ++i) {
            unsigned bit = 1u << i;
            InputDigitalActionData_t d = {0};
            e = input->GetDigitalActionData(handles[action], &d, sizeof(d), devices[i]);
            if (e) error = e;
            if (d.bChanged) changed |= bit;
#ifdef SPLIT_BUTTONS
            if (d.bState) {
                observed |= bit;
                if (n >= frames / 2 && !d.bActive) ok = 0;
            }
#endif
            if (n < frames / 2) continue;
            if (identity(i)) ids |= bit;
            if (d.bActive) live |= bit;
            if (d.bState) state |= bit;
            if (d.bActive && d.bState && matches(d.activeOrigin, i)) origin |= bit;
#ifdef SPLIT_BUTTONS
            else if (d.bState) ok = 0;
#endif
            if (secondary || !query_pose) continue;
            InputPoseActionData_t p = {0};
            e = input->GetPoseActionDataRelativeToNow(handles[AIM],
                ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated, 0, &p, sizeof(p), devices[i]);
            if (e) pose_error = e;
            if (e || !p.bActive) continue;
            pose |= bit;
            if (matches(p.activeOrigin, i)) pose_origin |= bit;
            bool finite = true;
            for (int j = 0; j < 3; j++)
                for (int k = 0; k < 4; k++)
                    finite &= isfinite(p.pose.mDeviceToAbsoluteTracking.m[j][k]);
            if (finite && p.pose.bPoseIsValid && p.pose.bDeviceIsConnected) valid |= bit;
        }
        InputDigitalActionData_t menu = {0};
        if (!secondary) {
            e = input->GetDigitalActionData(handles[TOGGLE], &menu, sizeof(menu), devices[HEAD]);
            if (e) error = e;
            if (menu.bChanged) changed |= 8;
        }
#ifdef SPLIT_BUTTONS
        if (menu.bState) observed |= 8;
#endif
        if (n < frames / 2) continue;
        if (menu.bState) state |= 8;
        if (menu.bState && matches(menu.activeOrigin, HEAD)) origin |= 8;
#ifdef SPLIT_BUTTONS
        else if (menu.bState) ok = 0;
#endif
        seen |= ids;
        active &= live;
        down |= state;
        ok &= ids == connected && (live & connected) == connected &&
              state == (pressed | (toggle ? 8 : 0)) && (secondary || menu.bActive);
    }
    ok &= error == 0;
#ifdef SPLIT_BUTTONS
    edges = changed;
#endif
    digital_ok &= ok;
    printf("FIRST %s ids=%u active=%u down=%u changed=%u origin=%u err=%d digital=%d "
           "pose=%u valid=%u source=%u pose_err=%d\n", name, seen, active, down, changed,
           origin, error, ok, pose, valid, pose_origin, pose_error);
}

#ifdef SPLIT_BUTTONS
#include "split_buttons.h"
#endif
#ifndef SPLIT_CONTROLS
#ifdef SPLIT_BUTTONS
static int observe(void) {
#else
int main(void) {
#endif
    setbuf(stdout, NULL);
    if (getuid() != 1000 || access("/run/pico-test", F_OK)) return 2;
    FILE *pid = fopen("/run/user/1000/first-client", "wx");
    if (!pid) return 2;
    fprintf(pid, "%d\n", getpid());
    if (fclose(pid)) return 2;
#ifndef SPLIT_BUTTONS
    query_pose = !access("/run/first-use-pose", F_OK);
    printf("FIRST pose_queries=%d\n", query_pose);
    create_keys();
    flag("/run/user/1000/ready", true);
#endif
    for (int n = 0; n < 200 && access("/run/user/1000/start", F_OK); n++) usleep(100000);
    if (access("/run/user/1000/start", F_OK)) return 3;
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    if (!api) return 4;
    Init init = dlsym(api, "VR_InitInternal");
    GetInterface get = dlsym(api, "VR_GetGenericInterface");
    Shutdown stop = dlsym(api, "VR_ShutdownInternal");
    if (!init || !get || !stop) return 5;
    shutdown_client = stop;
    EVRInitError err = 0;
    if (!init(&err, EVRApplicationType_VRApplication_Background) || err) return 6;
    vr = (void *)get("FnTable:IVRSystem_023", &err);
    if (!vr || err) goto fail;
    input = (void *)get("FnTable:IVRInput_010", &err);
    if (!input || err || input->SetActionManifestPath("/run/first_use.json")) goto fail;
    char *groups[] = {"/actions/point", "/actions/menu", "/actions/handoff"};
    char *names[] = {"/actions/point/in/select", "/actions/menu/in/toggle",
                     "/actions/handoff/in/switch", "/actions/point/in/aim"};
    for (int i = 0; i < SOURCES; i++)
        if (input->GetInputSourceHandle(paths[i], &devices[i]) || !devices[i] ||
            input->GetActionSetHandle(groups[i], &sets[i].ulActionSet)) goto fail;
    for (int i = 0; i < ACTIONS; i++)
        if (input->GetActionHandle(names[i], &handles[i])) goto fail;

#ifdef SPLIT_BUTTONS
    split_sequence();
#else
    phase("head", 1, false, 0, false, 40);
    describe(SELECT, 0); describe(TOGGLE, 1); describe(AIM, 0);
    key(KEY_VOLUMEUP, 1); phase("up", 1, false, 1, false, 12);
    key(KEY_VOLUMEUP, 0); phase("up-off", 1, false, 0, false, 12);
    key(KEY_VOLUMEDOWN, 1); phase("down", 1, false, 0, true, 12);
    key(KEY_VOLUMEDOWN, 0); phase("down-off", 1, false, 0, false, 12);
    phase("head-switch", 1, true, 1, false, 12);
    describe(SWITCH, 2);
    flag("/run/user/1000/left", true);
    phase("left", 3, false, 0, false, 32);
    key(KEY_VOLUMEUP, 1); key(KEY_VOLUMEDOWN, 1);
    phase("suppressed", 3, false, 0, false, 12);
    key(KEY_VOLUMEUP, 0); key(KEY_VOLUMEDOWN, 0);
    flag("/run/user/1000/right", true);
    phase("both", 7, false, 0, false, 32);
    describe(SELECT, 0); describe(AIM, 0);
    for (int group = 0; group < 2; group++) {
        phase(group ? "switch-idle" : "idle", 7, group, 0, false, 12);
        if (group) describe(SWITCH, 2);
        for (int i = LEFT; i <= RIGHT; i++) {
            const char *file = i == LEFT ? "/run/user/1000/press-left" : "/run/user/1000/press-right";
            flag(file, true);
            phase(i == LEFT ? "left-on" : "right-on", 7, group, 1u << i, false, 12);
            flag(file, false);
            phase(i == LEFT ? "left-off" : "right-off", 7, group, 0, false, 12);
        }
    }
    flag("/run/user/1000/left", false);
    flag("/run/user/1000/right", false);
    phase("back-switch", 1, true, 1, false, 28);
    key(KEY_VOLUMEUP, 1); phase("back-up", 1, false, 1, false, 12);
    key(KEY_VOLUMEUP, 0); phase("back-off", 1, false, 0, false, 12);
#endif
    stop();
    printf("FIRST stopped digital=%d\n", digital_ok);
    return digital_ok ? 0 : 8;
fail:
    stop();
    return 7;
}
#endif
