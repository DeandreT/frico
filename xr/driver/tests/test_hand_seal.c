// SPDX-License-Identifier: MIT
// Run in an empty disposable directory.
#undef NDEBUG
#include <assert.h>
#include <unistd.h>
#define HZ 19200000LL
#include "hand_seal.h"

int main(void) {
    FILE *log = tmpfile();
    assert(log && fputs("row\n", log) >= 0);
    seal_window(&log, "test.tmp", "test.closed", HZ, 19 * HZ - 1);
    assert(log && access("test.closed", F_OK) != 0);
    seal_window(&log, "test.tmp", "test.closed", HZ, 19 * HZ);
    assert(!log && access("test.tmp", F_OK) != 0);
    seal_window(&log, "test.tmp", "test.closed", HZ, 20 * HZ);
    FILE *receipt = fopen("test.closed", "r");
    long start, end, bytes;
    assert(receipt && fscanf(receipt, "%ld %ld %ld", &start, &end, &bytes) == 3);
    assert(start == HZ && end == 19 * HZ && bytes == 4);
    assert(!fclose(receipt) && !remove("test.closed"));
    log = fopen("/dev/full", "w");
    assert(log);
    fputs("lost\n", log);
    seal_window(&log, "test.tmp", "test.closed", HZ, 19 * HZ);
    assert(!log && access("test.closed", F_OK) != 0);
}
