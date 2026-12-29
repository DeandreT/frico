// SPDX-License-Identifier: MIT
// Generated controls only. Run in a new private directory with no SteamVR.
#undef NDEBUG
#include "openvr_capi.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "wake_schedule.h"

static int64_t stamp = 42;
static int64_t now(void) { return stamp; }
#include "wake_input.h"

static EVRInputError manifest(char *s) {
    assert(!strcmp(s, "/run/first_use.json"));
    return 0;
}

static EVRInputError handle(char *s, uint64_t *out) {
    const char *names[] = {"/actions/point", "/actions/handoff", "/actions/point/in/select",
                           "/actions/handoff/in/switch", "/user/hand/left", "/user/hand/right"};
    for (unsigned i = 0; i < 6; i++)
        if (!strcmp(s, names[i])) {
            *out = i + 1;
            return 0;
        }
    assert(0);
}

static int pass, calls;
static EVRInputError update(VRActiveActionSet_t *s, uint32_t size, uint32_t count) {
    assert(count == 1 && size == sizeof(*s) && s->ulActionSet == (pass ? 2u : 1u));
    return pass == 2 ? 1 : 0;
}

static EVRInputError read_action(uint64_t action, InputDigitalActionData_t *d,
                                 uint32_t size, uint64_t who) {
    assert(size == sizeof(*d) && action == (unsigned)pass + 3 && who == 5u + calls++ % 2);
    d->bActive = true;
    d->activeOrigin = who + 10;
    d->bChanged = d->bState = who == (unsigned)pass + 5;
    return 0;
}

static EVRInputError origin(uint64_t id, InputOriginInfo_t *info, uint32_t size) {
    assert(size == sizeof(*info));
    info->devicePath = id - 10;
    info->trackedDeviceIndex = id - 14;
    return 0;
}

static intptr_t get(const char *name, EVRInitError *e) {
    static struct VR_IVRInput_FnTable table = {
        .SetActionManifestPath = manifest, .GetActionSetHandle = handle, .GetActionHandle = handle,
        .GetInputSourceHandle = handle, .UpdateActionState = update,
        .GetDigitalActionData = read_action, .GetOriginTrackedDeviceInfo = origin};
    assert(!strcmp(name, "FnTable:IVRInput_010") && !*e);
    return (intptr_t)&table;
}

static void imu(uint8_t *p, int hand, int i, int z) {
    int16_t data[] = {1000, 0, 0, z, 0, 0, -1024, 0, i};
    p[0] = 21;
    p[2] = 128 + hand;
    memcpy(p + 3, data, sizeof(data));
}

int main(void) {
    assert(wake_setup(get));
    wake_step(1, 0);
    pass = 1;
    stamp = 9000000001L;
    wake_step(8999999999L, 0);
    pass = 2;
    wake_step(9000000001L, 0);
    assert(!fclose(wake_log) && calls == 4);
    for (int i = 0; i < 4500; i++) {
        uint8_t p[200] = {0};
        wake_packet(p, i, 192000000L + (4 * i + 1) * 19200L, imu);
        printf("%d:", wake_link(i / 125));
        if (p[12])
            for (int j = 0; j < 13 + p[12]; j++) printf("%02x", p[j]);
        puts("");
    }
    return 0;
}
