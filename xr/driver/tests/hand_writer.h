// SPDX-License-Identifier: MIT
#include <stdio.h>

// A failed line-buffered write can leave no pending bytes for fclose.
static int hand_writer_failed(FILE *out) {
    int failed = ferror(out);
    return fclose(out) != 0 || failed;
}
