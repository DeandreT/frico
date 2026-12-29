// SPDX-License-Identifier: MIT
// Run in an empty disposable directory.
#define _POSIX_C_SOURCE 200809L
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <unistd.h>
#define HZ 19200000LL
#include "hand_seal.h"
#include "hand_writer.h"

static FILE *lost_line(void) {
    FILE *out = fopen("/dev/full", "w");
    assert(out && !setvbuf(out, NULL, _IOLBF, 0));
    assert(fputs("lost row\n", out) == EOF && ferror(out));
    return out;
}

int main(void) {
    assert(fclose(lost_line()) == 0); // The old close-only check misses this.
    FILE *out = lost_line();
    int fd = fileno(out);
    assert(hand_writer_failed(out));
    assert(close(fd) == -1 && errno == EBADF);
    out = fopen("/dev/full", "w");
    assert(out && fputs("buffered", out) >= 0 && !ferror(out));
    assert(hand_writer_failed(out));
    out = tmpfile();
    assert(out && fputs("ok\n", out) >= 0 && !hand_writer_failed(out));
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
