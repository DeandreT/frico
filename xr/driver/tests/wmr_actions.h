// SPDX-License-Identifier: MIT
// Read the same actions twice, restricting each query to one hand.
static bool origin_matches(struct VR_IVRInput_FnTable *input, VRInputValueHandle_t origin,
                           VRInputValueHandle_t hand, uint32_t index) {
    InputOriginInfo_t info = {0};
    return origin && !input->GetOriginTrackedDeviceInfo(origin, &info, sizeof(info)) &&
           info.devicePath == hand && info.trackedDeviceIndex == index;
}

static bool observe_actions(struct VR_IVRSystem_FnTable *sys, struct VR_IVRInput_FnTable *input,
                            VRInputValueHandle_t left, VRInputValueHandle_t right) {
    VRActiveActionSet_t set = {0};
    VRActionHandle_t grab = 0, pull = 0;
    VRInputValueHandle_t hands[] = {left, right};
    uint32_t ids[] = {
        sys->GetTrackedDeviceIndexForControllerRole(ETrackedControllerRole_TrackedControllerRole_LeftHand),
        sys->GetTrackedDeviceIndexForControllerRole(ETrackedControllerRole_TrackedControllerRole_RightHand),
    };
    if (ids[0] >= 64 || ids[1] >= 64 || ids[0] == ids[1] ||
        input->SetActionManifestPath("/home/steamos/wmr_actions.json") ||
        input->GetActionSetHandle("/actions/test", &set.ulActionSet) ||
        input->GetActionHandle("/actions/test/in/grab", &grab) ||
        input->GetActionHandle("/actions/test/in/pull", &pull))
        return false;
    printf("ACTION roles=%u,%u\n", ids[0], ids[1]);

    // Start at a measured idle interval, regardless of the simulator's phase.
    unsigned idle = 0, pressed = 0, released = 0, verified = 0, previous = 0;
    for (int sample = 0; sample < 320; ++sample) {
        usleep(25000);
        struct VREvent_t event;
        while (sys->PollNextEvent(&event, sizeof(event))) {
            if (event.eventType == EVREventType_VREvent_Quit) {
                sys->AcknowledgeQuit_Exiting();
                return false;
            }
        }
        if (input->UpdateActionState(&set, sizeof(set), 1))
            return false;
        InputDigitalActionData_t d[2] = {0};
        InputAnalogActionData_t a[2] = {0};
        unsigned active = 0, down = 0, changed = 0;
        for (int i = 0; i < 2; ++i) {
            if (input->GetDigitalActionData(grab, &d[i], sizeof(d[i]), hands[i]) ||
                input->GetAnalogActionData(pull, &a[i], sizeof(a[i]), hands[i]) ||
                !isfinite(a[i].x))
                return false;
            if (d[i].bActive && a[i].bActive) active |= 1u << i;
            if (d[i].bState) down |= 1u << i;
            if (d[i].bChanged) changed |= 1u << i;
        }
        if (changed || sample % 40 == 0)
            printf("ACTION active=%u down=%u changed=%u pull=%.3f,%.3f\n",
                   active, down, changed, a[0].x, a[1].x);
        bool rest = !down && fabsf(a[0].x) < .001f && fabsf(a[1].x) < .001f;
        if (idle < 3) {
            idle = active == 3 && rest ? idle + 1 : 0;
            continue;
        }
        if (active != 3 || down == 3)
            return false;
        pressed |= down & ~previous & changed;
        released |= previous & ~down & changed & pressed;
        previous = down;
        if (down) {
            int i = down == 1 ? 0 : 1;
            if (fabsf(a[1-i].x) > .001f)
                return false;
            if (fabsf(a[i].x - (i ? .875f : .375f)) < .01f) {
                if (!origin_matches(input, d[i].activeOrigin, hands[i], ids[i]) ||
                    !origin_matches(input, a[i].activeOrigin, hands[i], ids[i]))
                    return false;
                verified |= down;
            }
        }
        if (rest && released == 3 && verified == 3) {
            puts("ACTION PASS idle left right release origins");
            return true;
        }
    }
    return false;
}
