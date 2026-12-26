// SPDX-License-Identifier: MIT
// Init for the disposable ARM64 key fixture only. No devices are passed through.
#undef NDEBUG
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "pico4_ssc.h"
#include "pico4_station.h"
#include <openvr/openvr_driver.h>

static void headset_property(uint64_t, const vr::PropertyWrite_t &);
static void headset_component(uint64_t, const char *, uint64_t);
static void headset_update(uint64_t, bool);
#define FRICO_HEADSET_KEYS_TEST
#include "../src/frico_openvr_lifecycle.cpp"

static void *hmd, *provider;
static float frequency, rates[2];
static bool runtime_change;
static void headset_property(uint64_t container, const vr::PropertyWrite_t &p) {
    if (container != 1) return; // HMD index zero maps to property container one.
    auto capture = [&](auto &value, vr::PropertyTypeTag_t tag) {
        assert(p.writeType == vr::PropertyWrite_Set && p.unTag == tag);
        assert(p.pvBuffer && p.unBufferSize == sizeof(value));
        memcpy(&value, p.pvBuffer, sizeof(value));
    };
    if (p.prop == vr::Prop_DisplayFrequency_Float)
        capture(frequency, vr::k_unFloatPropertyTag);
    if (p.prop == vr::Prop_DisplayAvailableFrameRates_Float_Array)
        capture(rates, vr::k_unFloatPropertyTag);
    if (p.prop == vr::Prop_DisplaySupportsRuntimeFramerateChange_Bool)
        capture(runtime_change, vr::k_unBoolPropertyTag);
}

static void check_display() {
    auto *device = static_cast<vr::ITrackedDeviceServerDriver *>(hmd);
    // Phoenix uses _003. Its added inverse-distortion method follows the
    // public geometry methods declared by the pinned host SDK.
    auto *display = static_cast<vr::IVRDisplayComponent *>(
        device->GetComponent(vr::IVRDisplayComponent_Version3));
    printf("DISPLAY %s present=%d frequency=%.6f Hz rates=%g,%g runtime-change=%d\n",
           vr::IVRDisplayComponent_Version3, !!display, frequency, rates[0], rates[1], runtime_change);
    assert(display);
    int32_t x = -1, y = -1;
    uint32_t w = 0, h = 0, rw = 0, rh = 0;
    display->GetWindowBounds(&x, &y, &w, &h);
    display->GetRecommendedRenderTargetSize(&rw, &rh);
    printf("DISPLAY bounds=%d,%d %ux%u recommended-per-eye=%ux%u\n", x, y, w, h, rw, rh);
    // DRM modes specify an extent, not a desktop window position.
    bool match = w == 4320 && h == 2160;
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t left = UINT32_MAX, top = UINT32_MAX, width = 0, height = 0;
        display->GetEyeOutputViewport(i ? vr::Eye_Right : vr::Eye_Left,
                                      &left, &top, &width, &height);
        printf("DISPLAY %s=%u,%u %ux%u\n", i ? "right" : "left", left, top, width, height);
        match &= left == i * 2160 && top == 0 && width == 2160 && height == 2160;
    }
    // Bonded Sharp LS026B3SA: graphics/tests/fixtures/modes_pico4_full.txt.
    // The render recommendation is independent of the visible pixel grid.
    assert(match && rw && rh);
    assert((rates[0] == 72 && rates[1] == 90) || (rates[0] == 90 && rates[1] == 72));
    // The driver converts a whole-nanosecond frame interval to float Hz.
    assert((frequency > 89.99f && frequency < 90.01f) ||
           (frequency > 71.99f && frequency < 72.01f));
}
static int hands, lookups, connected;
static bool ble;
static int pipes[2];
static ino_t nodes[2];
static unsigned grabs, buttons, changes;
static uint64_t handles[3];
static const char *names[] = {"/input/volume_up/click", "/input/volume_down/click",
                              "/input/head_control/click"};
static void headset_component(uint64_t c, const char *name, uint64_t handle) {
    if (c == 1) {
        for (int i = 0; i < 3; ++i)
            if (!strcmp(name, names[i])) handles[i] = handle;
    }
}
static void headset_update(uint64_t handle, bool down) {
    for (int i = 0; i < 3; ++i) {
        if (handles[i] != handle) continue;
        printf("IVRDriverInput_003 %s %d\n", names[i], down);
        if (down) __atomic_fetch_or(&buttons, 1u << i, __ATOMIC_SEQ_CST);
        else __atomic_fetch_and(&buttons, ~(1u << i), __ATOMIC_SEQ_CST);
        __atomic_fetch_add(&changes, 1, __ATOMIC_SEQ_CST);
    }
}

extern "C" {
bool frico_lifecycle_registered(const void *, const char *, int kind, void *device) {
    if (kind == 1) hmd = device;
    else if (kind == 2) ++hands;
    return true;
}
void frico_lifecycle_pose(const void *, uint32_t, const LifecyclePose *) {}
void frico_lifecycle_eye_transform(const void *, uint32_t) {}
void frico_lifecycle_poll(const void *, bool) {}
void frico_lifecycle_log(const void *, const char *) {}
void frico_lifecycle_input_requested(const void *) {}
uint64_t frico_lifecycle_container(const void *, uint32_t i) { return i + 1; }
bool frico_lifecycle_property(const void *, uint64_t) { return true; }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) {
    static uint64_t next;
    return ++next;
}
bool frico_lifecycle_input_update(const void *, uint64_t) { return true; }

// Supply only the discovery and connection boundaries. The plugin runs its
// own prober, connection loop, key reader, HMD activation and input updates.
int pico4_ssc_open(pico4_ssc **out, int) {
    *out = reinterpret_cast<pico4_ssc *>(&ble);
    return 0;
}
void pico4_ssc_close(pico4_ssc **out) { *out = nullptr; }
int pico4_ssc_find(pico4_ssc *, const char *name, pico4_ssc_suid *out, int) {
    if (!strcmp(name, "ble_mcu")) {
        ++lookups;
        if (!ble) return -ENOENT;
        *out = {3, 0};
    } else if (!strcmp(name, "gyro")) *out = {2, 0};
    else if (!strcmp(name, "accel")) *out = {1, 0};
    else return -ENOENT;
    return 0;
}
int pico4_ssc_enable(pico4_ssc *, const pico4_ssc_suid *, float) { return 0; }
int pico4_ssc_disable(pico4_ssc *, const pico4_ssc_suid *) { return 0; }
int pico4_ssc_read(pico4_ssc *, int, pico4_ssc_sample *, int) { usleep(10000); return 0; }
int pico4_station_open(pico4_station **out, const char *) {
    *out = reinterpret_cast<pico4_station *>(&connected);
    return 0;
}
void pico4_station_close(pico4_station *) {}
void pico4_station_set_camera_hz(pico4_station *, unsigned) {}
int pico4_station_reset(pico4_station *) { return 0; }
int pico4_station_sleep(pico4_station *) { return 0; }
int pico4_station_poll(pico4_station *, int) { usleep(10000); return 0; }
int pico4_station_keep_paired(pico4_station *, const char *) { return 0; }
struct pico4_station_ops pico4_station_ops(pico4_station *) { return {}; }
int pico4_station_control_open(pico4_station_control **, const char *, struct pico4_station_ops) {
    return -ENODEV;
}
void pico4_station_get_controller(pico4_station *, pico4_station_hand hand, pico4_station_controller *out) {
    *out = {};
    out->connected = __atomic_load_n(&connected, __ATOMIC_SEQ_CST) == hand;
}

// No ioctl is forwarded. Only synthetic FIFOs implement evdev capabilities.
int ioctl(int fd, unsigned long op, ...) noexcept {
    struct stat st;
    if (fstat(fd, &st) || !S_ISFIFO(st.st_mode)) return -1;
    int i = st.st_ino == nodes[0] ? 0 : st.st_ino == nodes[1] ? 1 : -1;
    if (i < 0) return -1;
    va_list args;
    va_start(args, op);
    if (op == EVIOCGID) {
        auto *id = va_arg(args, input_id *);
        *id = {};
        id->bustype = i ? BUS_HOST : 0;
    } else if (op == EVIOCGBIT(EV_KEY, _IOC_SIZE(op))) {
        auto *bits = va_arg(args, unsigned long *);
        int key = i ? KEY_VOLUMEDOWN : KEY_VOLUMEUP;
        bits[key / 64] |= 1ul << (key % 64);
    } else if (op == EVIOCGRAB) {
        if (va_arg(args, int)) __atomic_fetch_or(&grabs, 1u << i, __ATOMIC_SEQ_CST);
        else __atomic_fetch_and(&grabs, ~(1u << i), __ATOMIC_SEQ_CST);
    } else {
        va_end(args);
        return -1;
    }
    va_end(args);
    return 0;
}
}

static void key(int index, int value) {
    input_event event{};
    event.type = EV_KEY;
    event.code = index ? KEY_VOLUMEDOWN : KEY_VOLUMEUP;
    event.value = value;
    assert(write(pipes[index], &event, sizeof(event)) == sizeof(event));
}

static void expect(unsigned mask, unsigned held) {
    for (int n = 0; n < 250; ++n) {
        frico_lifecycle_frame(provider);
        usleep(10000);
        if (__atomic_load_n(&buttons, __ATOMIC_SEQ_CST) == mask &&
            __atomic_load_n(&grabs, __ATOMIC_SEQ_CST) == held) return;
    }
    fprintf(stderr, "expected buttons=%u grabs=%u\n", mask, held);
    abort();
}

static void exercise(const void *, void *context) {
    int init = frico_lifecycle_init(provider, context);
    printf("Init=%d hmd=%d hands=%d ble lookups=%d\n", init, !!hmd, hands, lookups);
    assert(init == 0);
    assert(lookups == 1 && hmd && hands == (ble ? 2 : 0));
    int activation = frico_lifecycle_activate(hmd, 0);
    printf("Activate=%d\n", activation);
    assert(activation == 0);
    check_display();
    assert(handles[0] && handles[1] && handles[2]);
    expect(4, ble ? 3 : 0);
    if (ble) {
        unsigned start = __atomic_load_n(&changes, __ATOMIC_SEQ_CST);
        key(0, 1); expect(5, 3);
        key(0, 2); key(0, 0); expect(4, 3);
        key(1, 1); expect(6, 3);
        key(1, 0); expect(4, 3);
        assert(__atomic_load_n(&changes, __ATOMIC_SEQ_CST) == start + 4);
        // A whole tap may arrive between frames. Count both callbacks even
        // if the observer misses the transient pressed state.
        key(0, 1); key(0, 0);
        for (int n = 0; n < 250 && __atomic_load_n(&changes, __ATOMIC_SEQ_CST) < start + 6; ++n) {
            frico_lifecycle_frame(provider);
            usleep(10000);
        }
        expect(4, 3);
        assert(__atomic_load_n(&changes, __ATOMIC_SEQ_CST) == start + 6);
        __atomic_store_n(&connected, 1, __ATOMIC_SEQ_CST);
        expect(0, 0);
    }
    unsigned before = __atomic_load_n(&changes, __ATOMIC_SEQ_CST);
    key(0, 1); key(0, 0);
    for (int n = 0; n < 25; ++n) {
        frico_lifecycle_frame(provider);
        usleep(10000);
    }
    assert(__atomic_load_n(&changes, __ATOMIC_SEQ_CST) == before);
    if (ble) {
        __atomic_store_n(&connected, 2, __ATOMIC_SEQ_CST);
        usleep(250000);
        expect(0, 0);
        __atomic_store_n(&connected, 0, __ATOMIC_SEQ_CST);
        expect(4, 3);
        key(0, 1); expect(5, 3); key(0, 0); expect(4, 3);
    }
    frico_lifecycle_deactivate(hmd);
    frico_lifecycle_cleanup(provider);
}

int main() {
    if (getpid() != 1 || access("/frico-key-guest", F_OK)) return 1;
    setbuf(stdout, nullptr);
    const char *paths[] = {"/dev/input/event2", "/dev/input/event7"};
    for (const char *path : paths) {
        assert(!mkfifo(path, 0600) && !chown(path, 0, 994) && !chmod(path, 0660));
    }
    for (int scenario = -1; scenario < 2; ++scenario) {
        pid_t pid = fork();
        if (!pid) {
            if (scenario < 0) {
                assert(!setgroups(0, nullptr) && !setgid(1000) && !setuid(1000));
                for (const char *path : paths)
                    assert(open(path, O_RDONLY | O_NONBLOCK) == -1 && errno == EACCES);
                _exit(0);
            }
            ble = scenario;
            printf("HEADKEY ble_mcu=%d\n", scenario);
            gid_t input = 994;
            assert(!setgroups(1, &input) && !setgid(1000) && !setuid(1000));
            printf("uid=%u\n", getuid());
            setenv("HOME", "/home", 1);
            setenv("PICO4_SLAM", "0", 1);
            for (int i = 0; i < 2; ++i) {
                struct stat st;
                assert(!stat(paths[i], &st) && S_ISFIFO(st.st_mode));
                nodes[i] = st.st_ino;
                pipes[i] = open(paths[i], O_RDWR | O_NONBLOCK);
                assert(pipes[i] >= 0);
            }
            void *plugin = dlopen("/driver_monado.so", RTLD_NOW | RTLD_LOCAL);
            if (!plugin) { puts(dlerror()); _exit(2); }
            puts("driver loaded");
            int error = 0;
            provider = frico_lifecycle_factory(dlsym(plugin, "HmdDriverFactory"), &error);
            assert(provider && !error && frico_lifecycle_abi_ok());
            frico_lifecycle_with_context(nullptr, false, exercise, nullptr);
            _exit(0);
        }
        int status = -1;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) {
            printf("HEADKEY FAILED status=%d\n", status);
            reboot(RB_POWER_OFF);
            return 1;
        }
    }
    puts("HEADKEY PASS");
    reboot(RB_POWER_OFF);
}
