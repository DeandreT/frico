// SPDX-License-Identifier: MIT
#pragma once
#include <glob.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

// Return only fixed labels. Neither kernel arguments nor interface names
// belong in the serial evidence.
static inline const char *opt_in(FILE *cmd)
{
    if (!cmd)
        return "cmdline-open";
    char word[4096];
    bool enabled = false, quoted = false;
    while (fscanf(cmd, "%4095s", word) == 1) {
        if (strlen(word) == sizeof word - 1)
            return "cmdline-length";
        if (!quoted && !strcmp(word, "--"))
            break;
        if (!quoted && !strcmp(word, "frico.seat-keys=once"))
            enabled = true;
        for (char *p = word; *p; p++)
            if (*p == '"')
                quoted = !quoted;
    }
    if (ferror(cmd))
        return "cmdline-read";
    return enabled ? NULL : "opt-in";
}

static inline const char *loopback_only(int result, const glob_t *net)
{
    if (result == GLOB_NOMATCH || (!result && !net->gl_pathc))
        return "net-empty";
    if (result)
        return "net-enumeration";
    if (net->gl_pathc != 1)
        return "net-extra";
    if (strcmp(net->gl_pathv[0], "/sys/class/net/lo"))
        return "net-loopback";
    return NULL;
}

#ifdef __aarch64__
static inline const char *guest_guard(void)
{
    static const char expected[] = "linux,dummy-virt";
    char compatible[sizeof expected + 1];
    FILE *dt = fopen("/sys/firmware/devicetree/base/compatible", "r");
    if (!dt)
        return "virt-open";
    size_t n = fread(compatible, 1, sizeof compatible, dt);
    bool failed = ferror(dt);
    fclose(dt);
    if (failed)
        return "virt-read";
    if (n != sizeof expected || memcmp(compatible, expected, sizeof expected))
        return "virt-machine";

    FILE *cmd = fopen("/proc/cmdline", "r");
    const char *reason = opt_in(cmd);
    if (cmd)
        fclose(cmd);
    if (reason)
        return reason;

    glob_t net = {0};
    int result = glob("/sys/class/net/*", GLOB_ERR, NULL, &net);
    reason = loopback_only(result, &net);
    globfree(&net);
    return reason;
}
#endif
