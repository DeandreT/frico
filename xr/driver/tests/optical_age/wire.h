// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>

// Little-endian, scalar fields only. Pose arrays are XYZ then WXYZ.
struct Reading {
    int64_t request, sample, stamp, enter, leave, overhead;
    int32_t device, hand, flags, valid, placed, three, optical, status;
    double model[7], velocity[3], omega[3], aim[7];
};
static_assert(sizeof(Reading) == 240);
