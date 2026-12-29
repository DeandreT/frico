// SPDX-License-Identifier: MIT
// PID 1 in a diskless VM. Only the #482 sensor and station callbacks are synthetic.
#undef NDEBUG
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <grp.h>
#include <initializer_list>
#include <pthread.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../src/frico_openvr_lifecycle.cpp"

static void *provider, *hmd;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static bool motion;
extern "C" bool capture_done() __attribute__((weak));
extern "C" void capture_timing() __attribute__((weak));
static unsigned valid;
static double first[4], change;

extern "C" {
bool frico_lifecycle_registered(const void *, const char *serial, int kind, void *device) {
    if (kind == 1) {
        // OpenVR registers xdev->str, not the SLAM-specific xdev->serial.
        assert(!hmd && (motion ? !strcmp(serial, "PICO 4") : !strstr(serial, "(SLAM)")));
        hmd = device;
    }
    return true;
}
void frico_lifecycle_pose(const void *, uint32_t index, const LifecyclePose *p) {
    if (index || !p || !p->connected || !p->valid || !p->running) return;
    pthread_mutex_lock(&lock);
    if (!valid++) memcpy(first, p->rotation, sizeof(first));
    double dot = 0;
    for (int i = 0; i < 4; ++i) dot += first[i] * p->rotation[i];
    change = fmax(change, 1 - fabs(dot)); // q and -q describe the same rotation.
    if (motion && valid % 8 == 1) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        printf("OPENVR %lld %.6f %.6f %.6f\n", (long long)now.tv_sec * 1000000000 + now.tv_nsec,
               p->position[0], p->position[1], p->position[2]);
    }
    pthread_mutex_unlock(&lock);
}
void frico_lifecycle_eye_transform(const void *, uint32_t) {}
void frico_lifecycle_poll(const void *, bool) {}
void frico_lifecycle_log(const void *, const char *msg) { puts(msg); }
void frico_lifecycle_input_requested(const void *) {}
uint64_t frico_lifecycle_container(const void *, uint32_t i) { return i + 1; }
bool frico_lifecycle_property(const void *, uint64_t) { return true; }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) {
    static uint64_t next;
    return ++next;
}
bool frico_lifecycle_input_update(const void *, uint64_t) { return true; }
}

static void exercise(const void *, void *context) {
    assert(frico_lifecycle_init(provider, context) == 0 && hmd);
    assert(frico_lifecycle_activate(hmd, 0) == 0);
    for (int i = 0; motion ? !capture_done() : i < 150; ++i) {
        frico_lifecycle_frame(provider);
        usleep(10000);
    }
    if (motion) usleep(capture_timing ? 1000000 : 150000);
    frico_lifecycle_deactivate(hmd);
    if (motion) {
        // The built-in diagnostic preserves the XRT position-tracked bit that
        // OpenVR running/valid alone cannot distinguish from orientation.
        for (const char *file : {"/home/fusion_slam.csv", "/home/fusion_pose.csv"}) {
            FILE *f = fopen(file, "r");
            assert(f);
            char line[512];
            unsigned n = 0;
            while (fgets(line, sizeof(line), f)) {
                if (*line == '#') continue;
                if (strstr(file, "slam")) printf("SLAMCSV %s", line);
                else if (n++ % 16 == 0) printf("POSECSV %s", line);
            }
            fclose(f);
        }
    }
    frico_lifecycle_cleanup(provider);
    if (capture_timing) capture_timing();
    printf("CLEANUP valid=%u rotation-change=%g\n", valid, change);
    assert(valid >= 3 && (motion || change > 0.0001));
}

static void run() {
    gid_t input = 994;
    assert(!setgroups(1, &input) && !setgid(1000) && !setuid(1000));
    FILE *env = fopen("/session.conf", "r");
    assert(env);
    char line[512];
    while (fgets(line, sizeof(line), env)) {
        line[strcspn(line, "\n")] = 0;
        if (!strncmp(line, "Environment=", 12)) assert(!putenv(strdup(line + 12)));
    }
    fclose(env);
    assert(!setenv("HOME", "/home", 1));
    if (motion) assert(!setenv("PICO4_FUSION_CSV", "/home", 1));
    void *plugin = dlopen("/driver_monado.so", RTLD_NOW | RTLD_LOCAL);
    if (!plugin) { puts(dlerror()); exit(2); }
    int error = 0;
    provider = frico_lifecycle_factory(dlsym(plugin, "HmdDriverFactory"), &error);
    assert(provider && !error && frico_lifecycle_abi_ok());
    frico_lifecycle_with_context(nullptr, false, exercise, nullptr);
}

int main() {
    if (getpid() != 1 || access("/run/pico-test", F_OK)) return 1;
    setbuf(stdout, nullptr);
    assert(!mount("proc", "/proc", "proc", 0, nullptr));
    const char *config = "/usr/share/pico4-basalt/pico4-vio.json";
    bool ok = true;
    motion = !access("/views", F_OK);
    if (motion) {
        assert(!rename("/invented", "/var/mnt/vendor/persist/pvr"));
        assert(!chown("/home", 1000, 1000));
    }
    for (const char *name : {"no-calibration", "no-tuning", "no-camera", "stationary", "moving"}) {
        if (motion != (!strcmp(name, "stationary") || !strcmp(name, "moving"))) continue;
        if (motion) {
            unlink("/home/fusion_pose.csv");
            unlink("/home/fusion_slam.csv");
            if (!strcmp(name, "moving")) assert(!mkdir("/moving", 0755));
        }
        if (!strcmp(name, "no-tuning")) {
            assert(!rename("/invented", "/var/mnt/vendor/persist/pvr"));
            assert(!rename(config, "/tuning"));
        }
        if (!strcmp(name, "no-camera")) assert(!rename("/tuning", config));
        printf("CASE %s\n", name);
        pid_t child = fork();
        if (!child) {
            alarm(25);
            run();
            return 0;
        }
        int status = -1;
        assert(child > 0 && waitpid(child, &status, 0) == child);
        printf("END %s status=%d\n", name, status);
        ok &= status == 0;
    }
    if (ok) puts("BASALT HOST PASS");
    reboot(RB_POWER_OFF);
}
