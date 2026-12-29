// SPDX-License-Identifier: MIT
// Link only the combined synthetic sensors.so, with its close diagnostic.
#define _GNU_SOURCE
#undef NDEBUG
#include "pico4_station.h"
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <string.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    void *lib = dlopen("sensors.so", RTLD_NOW | RTLD_NOLOAD);
    assert(lib && dlsym(lib, "pico4_station_motor") == (void *)pico4_station_motor);
    struct pico4_station *token = NULL;
    assert(!pico4_station_open(&token, NULL) && token);
    if (!strcmp(argv[1], "both")) {
        assert(pico4_station_motor(token, PICO4_STATION_HAND_LEFT, 1, 10) == -ENODEV);
        assert(pico4_station_motor(token, PICO4_STATION_HAND_RIGHT, 2, 20) == -ENODEV);
    } else {
        assert(!strcmp(argv[1], "zero"));
    }
    pico4_station_close(token);
    return 0;
}
