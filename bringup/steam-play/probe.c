// SPDX-License-Identifier: MIT
// Build for both Linux x86-64 and Windows x86-64. No Steam SDK required.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef __x86_64__
#error Build this probe for x86-64
#endif

#ifdef _WIN32
#define MARKER "windows.result"
#define STATUS 38
#else
#include <unistd.h>
#define MARKER "linux.result"
#define STATUS 37
#endif

int main(int argc, char **argv) {
    if (argc != 4 || strcmp(argv[1], "two words") || *argv[2] ||
        strcmp(argv[3], "$HOME;*")) {
        return 80;
    }
#ifndef _WIN32
    if (getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 ||
        !getenv("HOME") || strcmp(getenv("HOME"), "/home/steamos")) {
        return 81;
    }
#endif
    FILE *out = fopen(MARKER, "wb");
    if (!out || fputs("argv-ok\n", out) < 0 || fclose(out)) {
        return 82;
    }
    return STATUS;
}
