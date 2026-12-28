// SPDX-License-Identifier: MIT
#include "pico4_aimgrip.h"

int check_grips(const char *json) {
    struct xrt_pose grip;
    char reason[128];
    return pico4_aimgrip_parse(json, true, &grip, reason, sizeof reason) &&
           pico4_aimgrip_parse(json, false, &grip, reason, sizeof reason);
}
