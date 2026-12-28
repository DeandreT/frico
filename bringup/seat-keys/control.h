// SPDX-License-Identifier: MIT
#pragma once
#include <linux/input.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

enum { UP, DOWN, NODES };
struct holders {
    unsigned reader, manager, logind;
};

static inline bool isolated(struct holders h, bool extra)
{
    return h.reader == 2u + extra && h.manager == 1 && h.logind == 1;
}
static const struct {
    const char *name;
    struct input_id id;
    unsigned code;
} spec[] = {
    {"pm8941_resin", {0, 0, 0, 0}, KEY_VOLUMEUP},
    {"gpio-keys", {BUS_HOST, 1, 1, 0x100}, KEY_VOLUMEDOWN},
};

static inline bool identity(int i, const char *name, struct input_id id,
                            const unsigned char *bits)
{
    if (strcmp(name, spec[i].name) || memcmp(&id, &spec[i].id, sizeof id))
        return false;
    for (unsigned k = 0; k <= KEY_MAX; k++)
        if (!!(bits[k / 8] & (1u << (k % 8))) != (k == spec[i].code))
            return false;
    return true;
}

static inline bool tags(const char *input, const char *key, const char *keyboard,
                        const char *seat, const char *ignore)
{
    return input && !strcmp(input, "1") && key && !strcmp(key, "1") &&
           !keyboard && (!seat || !strcmp(seat, "seat0")) &&
           (!ignore || !strcmp(ignore, "0"));
}

static inline bool allowed(const char *requested, const char *bound,
                           const struct stat *st, dev_t dev, bool active, int fd)
{
    return active && fd < 0 && !strcmp(requested, bound) &&
           S_ISCHR(st->st_mode) && st->st_rdev == dev;
}

enum { RAW = 1, LIB = 2, GRAB = 4 };
struct edge {
    int node, value;
    unsigned want;
};
static const struct edge script[] = {
    {UP, 1, RAW | LIB}, {UP, 0, RAW | LIB},
    {DOWN, 1, RAW | LIB}, {DOWN, 0, RAW | LIB},
    {UP, 1, GRAB}, {UP, 0, RAW},
    {UP, 1, RAW | LIB}, {UP, 0, RAW | LIB},
    {DOWN, 1, RAW | LIB}, {DOWN, 0, RAW | LIB},
};
#define STEPS (sizeof script / sizeof script[0])
#define EDGE_US 2000000
#define QUIET_US 300000

struct sample {
    struct edge edge;
    unsigned seen;
    uint64_t start, last;
};

static inline bool receipt(struct sample *s, unsigned source, int node, unsigned code,
                           int value, uint64_t stamp, uint64_t now)
{
    if (!(s->edge.want & source) || (s->seen & source) || node != s->edge.node ||
        code != spec[s->edge.node].code || value != s->edge.value ||
        stamp < s->start || stamp > now || now - s->start >= EDGE_US)
        return false;
    s->seen |= source;
    s->last = now;
    return true;
}

enum outcome { PENDING, MISSING, QUIET };
static inline enum outcome outcome(const struct sample *s, uint64_t now)
{
    if (now - s->start >= EDGE_US + QUIET_US)
        return MISSING;
    if (s->seen != s->edge.want)
        return now - s->start >= EDGE_US ? MISSING : PENDING;
    return now - s->last >= QUIET_US ? QUIET : PENDING;
}
