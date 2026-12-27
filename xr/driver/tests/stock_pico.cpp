// SPDX-License-Identifier: MIT
// Diskless guest only. Reuse the lifecycle host and the SSC/station transport.
#undef NDEBUG
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <grp.h>
#include <pthread.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../src/frico_openvr_lifecycle.cpp"

static void *provider, *devices[3];
static bool missing, eye, input, in_frame;
static unsigned registrations, polls, handles, properties[3], poses[3], valid;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static double first[4], change;

extern "C" {
bool frico_lifecycle_registered(const void *, const char *name, int kind, void *device) {
    // Stock -41 registers the HMD's str and the controllers' serials.
    // Only these implementations install battery callbacks (pico4_hmd.c
    // and pico4_controller.c). Never activate or clean up a partial set.
    static const char *names[] = {"PICO 4", "PICO 4 left controller", "PICO 4 right controller"};
    printf("registration %d %s\n", kind, name ? name : "(null)");
    assert(!missing && device && name && registrations < 3);
    for (unsigned i = 0; i < 3; ++i) {
        if (strcmp(name, names[i])) continue;
        assert(kind == (i ? 2 : 1) && !devices[i]);
        for (auto *other : devices) assert(device != other);
        devices[i] = device;
        ++registrations;
        return true;
    }
    abort();
}
void frico_lifecycle_pose(const void *, uint32_t i, const LifecyclePose *p) {
    assert(i < 3 && p);
    pthread_mutex_lock(&lock);
    ++poses[i];
    if (!i && p->connected && p->valid && p->running) {
        assert(std::isfinite(p->offset));
        for (double x : p->position) assert(std::isfinite(x));
        if (!valid) memcpy(first, p->rotation, sizeof(first));
        double norm = 0, dot = 0;
        for (int j = 0; j < 4; ++j) {
            norm += p->rotation[j] * p->rotation[j];
            dot += first[j] * p->rotation[j];
        }
        assert(fabs(norm - 1) < 0.002);
        if (!valid++) {
            for (double &v : first) v /= sqrt(norm);
        } else {
            change = fmax(change, 1 - fabs(dot) / sqrt(norm));
        }
    }
    pthread_mutex_unlock(&lock);
}
void frico_lifecycle_eye_transform(const void *, uint32_t i) { assert(i == 0); eye = true; }
void frico_lifecycle_poll(const void *, bool ok) { assert(ok && in_frame); ++polls; }
void frico_lifecycle_log(const void *, const char *s) { puts(s); }
void frico_lifecycle_input_requested(const void *) { input = true; }
uint64_t frico_lifecycle_container(const void *, uint32_t i) { return i + 1; }
bool frico_lifecycle_property(const void *, uint64_t c) {
    if (!c || c > 3) return false;
    __atomic_fetch_add(&properties[c - 1], 1, __ATOMIC_RELAXED);
    return true;
}
uint64_t frico_lifecycle_input_create(const void *, uint64_t c) {
    assert(c && c <= 3);
    return ++handles;
}
bool frico_lifecycle_input_update(const void *, uint64_t h) { return h && h <= handles; }
}

static void exercise(const void *, void *context) {
    int rc = frico_lifecycle_init(provider, context);
    printf("Init=%d registrations=%u\n", rc, registrations);
    if (missing) {
        assert(rc == vr::VRInitError_Init_InterfaceNotFound && !registrations);
        return;
    }
    assert(!rc && registrations == 3 && devices[0] && devices[1] && devices[2]);
    for (unsigned i = 0; i < 3; ++i) assert(!frico_lifecycle_activate(devices[i], i));
    for (unsigned i = 0; i < 150; ++i) {
        in_frame = true;
        frico_lifecycle_frame(provider);
        in_frame = false;
        usleep(10000);
    }
    for (int i = 2; i >= 0; --i) frico_lifecycle_deactivate(devices[i]);
    frico_lifecycle_cleanup(provider);
    printf("Cleanup poses=%u/%u/%u valid=%u rotation-change=%g polls=%u\n",
           poses[0], poses[1], poses[2], valid, change, polls);
    for (unsigned i = 0; i < 3; ++i) assert(properties[i] && poses[i]);
    assert(valid >= 3 && change > 0.0001 && polls == 150 && eye && input && handles);
}

int main() {
    if (getpid() != 1 || access("/run/pico-test", F_OK)) return 1;
    setbuf(stdout, nullptr);
    assert(!mount("proc", "/proc", "proc", 0, nullptr));
    for (int i = 0; i < 2; ++i) {
        missing = i == 0;
        pid_t child = fork();
        if (!child) {
            alarm(20);
            assert(!setgroups(0, nullptr) && !setgid(1000) && !setuid(1000));
            assert(!clearenv() && !setenv("HOME", "/home", 1));
            assert(!setenv("PICO4_SLAM", "0", 1));
            void *plugin = dlopen("/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                                  RTLD_NOW | RTLD_LOCAL);
            if (!plugin) { puts(dlerror()); return 2; }
            int error = 0;
            provider = frico_lifecycle_factory(dlsym(plugin, "HmdDriverFactory"), &error);
            assert(provider && !error && frico_lifecycle_abi_ok());
            frico_lifecycle_with_context(nullptr, missing, exercise, nullptr);
            assert(!dlclose(plugin));
            return 0;
        }
        int status;
        assert(child > 0 && waitpid(child, &status, 0) == child);
        printf("END %s status=%d\n", missing ? "missing-settings" : "stock-pico", status);
        if (status) break;
        if (!missing) puts("STOCK PICO PASS");
    }
    reboot(RB_POWER_OFF);
}
