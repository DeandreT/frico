// SPDX-License-Identifier: MIT
// Included only by the diskless headset_keys guest.
namespace controls {
enum Kind { Button, Scalar, Output };
struct Component {
    uint64_t container;
    char path[96];
    Kind kind;
    float value;
    bool seen;
};
static Component inputs[128];
static uint64_t containers[2], outputs[2];
static void *devices[2];
static vr::VREvent_t pending;

static void role(uint64_t c, const vr::PropertyWrite_t &p) {
    assert(p.writeType == vr::PropertyWrite_Set && p.unTag == vr::k_unInt32PropertyTag);
    int32_t value;
    assert(p.pvBuffer && p.unBufferSize == sizeof(value));
    memcpy(&value, p.pvBuffer, sizeof(value));
    assert(value == vr::TrackedControllerRole_LeftHand || value == vr::TrackedControllerRole_RightHand);
    auto &slot = containers[value == vr::TrackedControllerRole_RightHand];
    assert(c >= 2 && c <= 3 && !slot);
    slot = c;
}

static void component(uint64_t c, const char *path, uint64_t h, Kind kind) {
    if (c == 1) return;
    assert(h && h < 128 && !inputs[h].container);
    // Keep our own copy: component names are borrowed only during creation.
    assert(strlen(path) < sizeof(inputs[h].path));
    inputs[h].container = c;
    inputs[h].kind = kind;
    strcpy(inputs[h].path, path);
}

static void update(uint64_t h, float value, Kind kind) {
    assert(h && h < 128);
    auto &in = inputs[h];
    if (!in.container) return; // headset
    assert(in.kind == kind);
    in.value = value;
    in.seen = true;
}

static uint64_t find(int side, const char *path, Kind kind) {
    for (unsigned h = 1; h < 128; ++h) {
        auto &in = inputs[h];
        if (in.container == containers[side] && !strcmp(in.path, path)) {
            assert(in.kind == kind);
            return h;
        }
    }
    printf("HAND missing side=%d path=%s\n", side, path);
    abort();
}

// Pinned pico4_blemcu.c: two nine-byte key records, including Y before X.
// Independent hands first, then simultaneous changes with distinct button patterns.
struct Keys { uint8_t trigger, y, x, grip, buttons, touch; };
static constexpr Keys neutral = {0, 128, 128, 0, 0, 0};
static constexpr Keys samples[][2] = {
    {neutral, neutral},
    {{51, 0, 255, 204, 0x86, 0}, neutral},
    {{153, 255, 128, 102, 0x38, 0}, neutral},
    {neutral, {204, 128, 0, 51, 0x19, 0}},
    {neutral, {102, 0, 128, 153, 0xa4, 0}},
    {{255, 128, 128, 0, 0x24, 0}, {0, 128, 255, 255, 0x88, 0}},
    {{0, 128, 0, 255, 0x12, 0}, {255, 255, 128, 0, 0x21, 0}},
};
static int phase = -1;
static int read(pico4_ssc_sample *out, int capacity) {
    usleep(10000);
    int n = __atomic_load_n(&phase, __ATOMIC_ACQUIRE);
    if (n < 0 || capacity < 1) return 0;
    *out = {};
    out->suid = {3, 0};
    out->count = 3;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(out->ticks));
    out->raw[0] = 0x5a;
    out->raw[12] = 18;
    out->raw_len = 31;
    static_assert(sizeof(Keys) == 6);
    for (int i = 0; i < 2; ++i) {
        auto *record = out->raw + 13 + 9 * i;
        record[0] = 9;
        record[1] = 1;
        record[2] = i + 1;
        memcpy(record + 3, &samples[n][i], sizeof(Keys));
    }
    return 1;
}

static bool poll(vr::VREvent_t *event, uint32_t size) {
    if (!pending.eventType) return false;
    assert(size == sizeof(*event));
    *event = pending;
    pending = {};
    return true;
}
static unsigned calls, level, duration;
static pico4_station_hand target;
} // namespace controls

// Terminal sink. No station implementation, transport or actuator is called.
extern "C" int pico4_station_motor(pico4_station *, pico4_station_hand hand, unsigned strength, unsigned ms) {
    ++controls::calls;
    controls::target = hand;
    controls::level = strength;
    controls::duration = ms;
    return 0;
}
