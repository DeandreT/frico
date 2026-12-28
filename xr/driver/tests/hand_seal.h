// SPDX-License-Identifier: MIT
// One sequential producer per trace, as for the transport's FILE and sample index.
#include <stdio.h>

static void seal_window(FILE **stream, const char *temporary, const char *receipt,
                        long start, long tick) {
    if (!*stream || !start || tick < start + 18 * HZ)
        return;
    FILE *log = *stream;
    *stream = NULL;
    long bytes = ftell(log);
    int failed = ferror(log);
    if (fclose(log) || failed || bytes <= 0)
        return;
    FILE *out = fopen(temporary, "wx");
    if (!out)
        return;
    int n = fprintf(out, "%ld %ld %ld\n", start, tick, bytes);
    if (!fclose(out) && n > 0)
        rename(temporary, receipt);
}
