// SPDX-License-Identifier: MIT
// Diskless Frame test host. The pose producer is the unmodified PICO plugin.
#undef NDEBUG
#include <cassert>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <grp.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openvr/openvr_driver.h>

#define FRICO_CALLBACK_TEST
static void record_callback(uint32_t, const vr::DriverPose_t &, uint32_t);
static void record_role(uint64_t, const vr::PropertyWrite_t &);
#include "../src/frico_openvr_lifecycle.cpp"

static constexpr unsigned capacity = 32768;
struct Sample {
    int64_t ns;
    vr::DriverPose_t pose;
};
static_assert(sizeof(Sample) == 288 && offsetof(vr::DriverPose_t, result) == 272);
static_assert(offsetof(vr::DriverPose_t, qRotation) == 192);
static_assert(offsetof(vr::DriverPose_t, vecAngularVelocity) == 224);
static_assert(__atomic_always_lock_free(sizeof(unsigned), nullptr));
struct Stream {
    unsigned count, completed, closed, late, role;
    Sample data[capacity];
};
struct Trace {
    Stream streams[3];
    unsigned error, ready, active, deactivated, frames, polls, cleanup, closed, unmapped;
    int64_t before, tick, after, finish;
};
static Trace *trace;
static void *provider, *devices[3];
static unsigned expected_role[3];
static unsigned controllers;

static int64_t now() {
    timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

// Prefaulted, per-index storage. No I/O, allocation or mutex in the callback.
static void record_callback(uint32_t index, const vr::DriverPose_t &pose, uint32_t size) {
    int64_t time = now();
    if (index >= 3 || size != sizeof(pose)) {
        __atomic_store_n(&trace->error, 1u, __ATOMIC_RELAXED);
        return;
    }
    Stream &s = trace->streams[index];
    if (__atomic_load_n(&s.closed, __ATOMIC_ACQUIRE))
        __atomic_fetch_add(&s.late, 1u, __ATOMIC_RELAXED);
    unsigned n = __atomic_fetch_add(&s.count, 1u, __ATOMIC_RELAXED);
    if (n >= capacity) return;
    s.data[n] = {time, pose};
    __atomic_fetch_add(&s.completed, 1u, __ATOMIC_RELEASE);
    if (!index && pose.poseIsValid && pose.deviceIsConnected && pose.result == vr::TrackingResult_Running_OK)
        __atomic_store_n(&trace->ready, 1u, __ATOMIC_RELEASE);
}

static void record_role(uint64_t container, const vr::PropertyWrite_t &p) {
    if (p.prop != vr::Prop_ControllerRoleHint_Int32) return;
    assert(container == 2 || container == 3);
    assert(p.writeType == vr::PropertyWrite_Set && p.unTag == vr::k_unInt32PropertyTag);
    int32_t role;
    assert(p.pvBuffer && p.unBufferSize == sizeof(role));
    memcpy(&role, p.pvBuffer, sizeof(role));
    assert(role == 1 || role == 2);
    assert(expected_role[container-1] == static_cast<unsigned>(role));
    unsigned &hint = trace->streams[container-1].role;
    assert(!hint || hint == static_cast<unsigned>(role));
    hint = role;
}

extern "C" {
bool frico_lifecycle_registered(const void *, const char *name, int kind, void *device) {
    assert(name && device);
    if (kind == 1) {
        assert(!devices[0] && !strcmp(name, "PICO 4"));
        devices[0] = device;
    } else {
        assert(kind == 2 && controllers < 2);
        devices[++controllers] = device;
        if (!strcmp(name, "PICO 4 left controller")) expected_role[controllers] = 1;
        else if (!strcmp(name, "PICO 4 right controller")) expected_role[controllers] = 2;
        else abort();
    }
    return true;
}
void frico_lifecycle_pose(const void *, uint32_t, const LifecyclePose *) {}
void frico_lifecycle_eye_transform(const void *, uint32_t) {}
void frico_lifecycle_poll(const void *, bool sized) { assert(sized); ++trace->polls; }
void frico_lifecycle_log(const void *, const char *) {}
void frico_lifecycle_input_requested(const void *) {}
uint64_t frico_lifecycle_container(const void *, uint32_t i) { return i + 1; }
bool frico_lifecycle_property(const void *, uint64_t) { return true; }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) {
    static uint64_t next;
    return ++next;
}
bool frico_lifecycle_input_update(const void *, uint64_t) { return true; }
}

static void activate(void *context) {
    assert(frico_lifecycle_init(provider, context) == 0);
    assert(devices[0] && controllers == 2 && devices[1] != devices[2]);
    for (unsigned i = 0; i < 3; i++) {
        assert(devices[i] && !frico_lifecycle_activate(devices[i], i));
        ++trace->active;
    }
    for (int i = 0; i < 500 && !__atomic_load_n(&trace->ready, __ATOMIC_ACQUIRE); i++) {
        frico_lifecycle_frame(provider);
        usleep(10000);
    }
    assert(__atomic_load_n(&trace->ready, __ATOMIC_ACQUIRE));
}

static void deactivate() {
    for (int i = 2; i >= 0; i--) {
        frico_lifecycle_deactivate(devices[i]);
        __atomic_store_n(&trace->streams[i].closed, 1u, __ATOMIC_RELEASE);
        ++trace->deactivated;
    }
    usleep(100000);
    frico_lifecycle_cleanup(provider);
    trace->cleanup = 1;
}

static void prepare() {
    assert(!setenv("HOME", "/home", 1) && !setenv("PICO4_SLAM", "0", 1));
    void *sensors = dlopen("sensors.so", RTLD_NOLOAD | RTLD_NOW);
    assert(sensors);
    const char *exports[] = {"pico4_station_motor", "pico4_station_get_controller",
                             "pico4_ssc_read", "pico4_station_close"};
    for (auto name : exports) {
        void *symbol = dlsym(sensors, name);
        assert(symbol && symbol == dlsym(RTLD_DEFAULT, name));
    }
    assert(!dlsym(sensors, "hand_base_close") && !dlclose(sensors));
    puts("CALLBACK sensor exports resolved");
}

#ifndef FRICO_UNLOAD_CONTROL
static void exercise(const void *, void *context) {
    activate(context);
    FILE *f = fopen("start.tmp", "wx");
    assert(f);
    trace->before = now();
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(trace->tick));
    trace->after = now();
    int64_t start = (trace->before + trace->after) / 2 + 250000000;
    fprintf(f, "%ld\n", trace->tick + 4800000);
    assert(!fclose(f) && !rename("start.tmp", "start.tick"));
    trace->polls = 0;
    while (now() < start + 18000000000L) {
        frico_lifecycle_frame(provider);
        ++trace->frames;
        usleep(10000);
    }
    trace->finish = now();
    deactivate();
}

static void run() {
    prepare();
    void *plugin = dlopen("/driver_monado.so", RTLD_NOW | RTLD_LOCAL);
    assert(plugin && frico_lifecycle_abi_ok());
    int error = 0;
    provider = frico_lifecycle_factory(dlsym(plugin, "HmdDriverFactory"), &error);
    assert(provider && !error);
    frico_lifecycle_with_context(nullptr, false, exercise, nullptr);
    trace->closed = dlclose(plugin) == 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    assert(maps);
    bool mapped = false;
    char line[1024];
    while (fgets(line, sizeof(line), maps)) mapped |= strstr(line, "/driver_monado.so") != nullptr;
    trace->unmapped = !mapped && !ferror(maps);
    fclose(maps);
}

static int child(bool score) {
    pid_t pid = fork();
    if (!pid) {
        alarm(45);
        gid_t input = 994;
        assert(!setgroups(1, &input) && !setgid(1000) && !setuid(1000));
        if (score) {
            execl("/usr/bin/python3.12", "python3.12", "-IBu", "/score.py", nullptr);
            _exit(127);
        }
        run();
        exit(0);
    }
    int status;
    assert(pid > 0 && waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
}

int main() {
    if (getpid() != 1 || access("/run/pico-test", F_OK)) return 1;
    setbuf(stdout, nullptr);
    assert(!mount("proc", "/proc", "proc", 0, nullptr));
    assert(!chdir("/run/user/1000") && !chown(".", 1000, 1000));
    trace = static_cast<Trace *>(mmap(nullptr, sizeof(Trace), PROT_READ | PROT_WRITE,
                                     MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    assert(trace != MAP_FAILED);
    memset(trace, 0, sizeof(Trace));
    int status = child(false);
    printf("CALLBACK child=%d active=%u frames=%u polls=%u deactivated=%u cleanup=%u close=%u unmapped=%u error=%u\n",
           status, trace->active, trace->frames, trace->polls, trace->deactivated, trace->cleanup,
           trace->closed, trace->unmapped, trace->error);
    bool ok = !status && trace->active == 3 && trace->frames && trace->polls >= trace->frames &&
              trace->deactivated == 3 && trace->cleanup && trace->closed && trace->unmapped && !trace->error;
    FILE *out = fopen("callbacks", "wb");
    assert(out);
    int64_t epoch[] = {trace->before, trace->tick, trace->after, trace->finish};
    assert(fwrite(epoch, sizeof(epoch), 1, out) == 1);
    for (auto &s : trace->streams) {
        printf("CALLBACK role=%u received=%u saved=%u late=%u\n", s.role, s.count, s.completed, s.late);
        unsigned header[] = {s.role, s.count, s.completed, s.late};
        assert(fwrite(header, sizeof(header), 1, out) == 1);
        assert(s.completed <= capacity && fwrite(s.data, sizeof(Sample), s.completed, out) == s.completed);
        ok &= s.completed == s.count && !s.late;
    }
    assert(!fclose(out) && !chmod("callbacks", 0644));
    int score = child(true);
    printf("CALLBACK scorer=%d lifecycle=%d\n", score, ok);
    if (ok && !score) puts("CALLBACK PASS");
    reboot(RB_POWER_OFF);
}
#endif
