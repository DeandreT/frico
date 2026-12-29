// SPDX-License-Identifier: MIT
// Join each raw sample to one subsequent action update by its raw entry time.
static FILE *wake_log;
static struct VR_IVRInput_FnTable *input;
static VRActiveActionSet_t sets[2];
static VRActionHandle_t actions[2];
static VRInputValueHandle_t sources[2];

static bool wake_setup(intptr_t (*get)(const char *, EVRInitError *)) {
    EVRInitError error = 0;
    input = (void *)get("FnTable:IVRInput_010", &error);
    if (!input || error || input->SetActionManifestPath("/run/first_use.json"))
        return false;
    char *groups[] = {"/actions/point", "/actions/handoff"};
    char *names[] = {"/actions/point/in/select", "/actions/handoff/in/switch"};
    char *paths[] = {"/user/hand/left", "/user/hand/right"};
    for (int i = 0; i < 2; i++)
        if (input->GetActionSetHandle(groups[i], &sets[i].ulActionSet) || !sets[i].ulActionSet ||
            input->GetActionHandle(names[i], &actions[i]) || !actions[i] ||
            input->GetInputSourceHandle(paths[i], &sources[i]) || !sources[i])
            return false;
    wake_log = fopen("wake.txt", "wx");
    return sources[0] != sources[1] && wake_log && !setvbuf(wake_log, NULL, _IOLBF, 0);
}

static void wake_step(int64_t raw, int64_t start) {
    int64_t before = now();
    int pass = before - start >= 9000000000L;
    int update = input->UpdateActionState(&sets[pass], sizeof(*sets), 1);
    fprintf(wake_log, "%ld %ld %d %d", raw, before, pass, update);
    for (int i = 0; i < 2; i++) {
        InputDigitalActionData_t d = {0};
        int read = update ? -1 : input->GetDigitalActionData(actions[pass], &d, sizeof(d), sources[i]);
        InputOriginInfo_t info = {0};
        int origin = read || !d.activeOrigin ? -1 :
            input->GetOriginTrackedDeviceInfo(d.activeOrigin, &info, sizeof(info));
        fprintf(wake_log, " %d %d %d %d %d %d %u", read, d.bActive, d.bState, d.bChanged,
                origin, !origin && info.devicePath == sources[i], info.trackedDeviceIndex);
    }
    fprintf(wake_log, " %ld\n", now());
}
