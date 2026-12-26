// SPDX-License-Identifier: MIT
// Exercise the pinned camera parser and fit, without opening a capture device.
#include "pico4_tcam.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    if (geteuid() != 1000 || getegid() != 1000)
        return 1;
    for (int i = 0; i < PICO4_TCAM_COUNT; ++i) {
        char path[128];
        snprintf(path, sizeof(path),
                 "/usr/share/qcom/pico4/calibration/pvr/mav0/cam%d/sensor.yaml", i);
        FILE *file = fopen(path, "rb");
        if (!file)
            return errno == EACCES ? 10 : errno == ENOENT ? 11 : 2;
        char text[65536] = {0};
        size_t len = fread(text, 1, sizeof(text) - 1, file);
        if (ferror(file) || fclose(file) || !len)
            return 3;
        struct pico4_tcam_omni camera;
        struct pico4_tcam_kb4 fit;
        if (!pico4_tcam_parse_yaml(text, &camera))
            return 12;
        if (fabs(camera.T_BS[3] - i * 0.01) > 1e-9)
            return 4;
        if (!pico4_tcam_fit_kb4(&camera, &fit))
            return 13;
        if (!isfinite(fit.rms_px) || !(fit.fx > 0 && fit.fy > 0))
            return 5;
    }
    return 0;
}
