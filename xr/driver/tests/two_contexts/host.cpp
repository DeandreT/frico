// SPDX-License-Identifier: MIT
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "../../src/frico_openvr_lifecycle.cpp"

namespace {
struct Sink final : vr::IVRDriverContext {
    Context interfaces{this, false};
    void *devices[3]{};
    unsigned registrations = 0, logs = 0;
    std::atomic<unsigned> poses[3]{}, wrong{0}, retired_logs{0};
    std::atomic<bool> live{false}, active[3]{};

    void *GetGenericInterface(const char *name, vr::EVRInitError *error) override {
        if (!live) ++wrong;
        return interfaces.GetGenericInterface(name, error);
    }
    vr::DriverHandle_t GetDriverHandle() override {
        if (!live) ++wrong;
        return interfaces.GetDriverHandle();
    }
};

Sink &owner(const void *state) {
    auto &sink = *static_cast<Sink *>(const_cast<void *>(state));
    if (!sink.live) ++sink.wrong;
    return sink;
}

unsigned count(const char *path) {
    DIR *dir = opendir(path);
    assert(dir);
    unsigned n = 0;
    while (auto *entry = readdir(dir))
        if (entry->d_name[0] != '.') ++n;
    assert(!closedir(dir));
    return n;
}

struct Inventory {
    struct stat file{};
    unsigned maps = 0, identity = 0, objects = 0;
    bool matches(dev_t dev, ino_t ino) const {
        return file.st_dev == dev && file.st_ino == ino;
    }
};

bool present(const char *path, const struct stat &pin, const char *phase) {
    Inventory seen;
    assert(!stat(path, &seen.file));
    assert(seen.matches(pin.st_dev, pin.st_ino));
    FILE *maps = fopen("/proc/self/maps", "r");
    assert(maps);
    char *line = nullptr;
    size_t capacity = 0;
    while (getline(&line, &capacity, maps) >= 0) {
        unsigned major_id, minor_id;
        unsigned long ino;
        int offset = 0;
        assert(sscanf(line, "%*s %*s %*s %x:%x %lu %n", &major_id, &minor_id, &ino, &offset) == 3);
        assert(offset && strchr(line, '\n'));
        line[strcspn(line, "\n")] = 0;
        // Btrfs can expose a different device number in maps than stat.
        // Count either witness against disappearance, even on disagreement.
        if (!strcmp(line + offset, path)) {
            assert(ino == pin.st_ino);
            ++seen.maps;
        }
        seen.identity += seen.matches(makedev(major_id, minor_id), ino);
    }
    free(line);
    assert(feof(maps) && !ferror(maps) && !fclose(maps));
    assert(!dl_iterate_phdr([](dl_phdr_info *info, size_t, void *data) {
        auto &s = *static_cast<Inventory *>(data);
        struct stat file{};
        if (*info->dlpi_name && !stat(info->dlpi_name, &file))
            s.objects += s.matches(file.st_dev, file.st_ino);
        return 0;
    }, &seen));
    printf("%s path_inode=%u device_inode=%u loader=%u\n",
           phase, seen.maps, seen.identity, seen.objects);
    if (!strcmp(phase, "loaded")) assert(seen.maps && seen.objects == 1);
    return seen.maps || seen.identity || seen.objects;
}
}

extern "C" {
void frico_lifecycle_log(const void *state, const char *text) {
    auto &s = owner(state);
    if (!s.live) {
        ++s.retired_logs;
        printf("retired log: %s", text);
        return;
    }
    const char *expected[] = {"init", "frame", "cleanup"};
    assert(s.logs < 3 && !strcmp(text, expected[s.logs]));
    ++s.logs;
}
bool frico_lifecycle_registered(const void *state, const char *name, int kind, void *device) {
    auto &s = owner(state);
    const char *names[] = {"head", "left", "right"};
    unsigned i = s.registrations++;
    assert(i < 3 && device && kind == (i ? 2 : 1) && !strcmp(name, names[i]));
    for (unsigned j = 0; j < i; ++j) assert(s.devices[j] != device);
    s.devices[i] = device;
    return true;
}
void frico_lifecycle_pose(const void *state, uint32_t i, const LifecyclePose *pose) {
    auto &s = owner(state);
    assert(i < 3 && pose);
    if (!s.active[i]) ++s.wrong;
    ++s.poses[i];
}
// No input, property, event or display requests in the generated provider.
void frico_lifecycle_eye_transform(const void *, uint32_t) { abort(); }
void frico_lifecycle_poll(const void *, bool) { abort(); }
void frico_lifecycle_input_requested(const void *) { abort(); }
uint64_t frico_lifecycle_container(const void *, uint32_t) { abort(); }
bool frico_lifecycle_property(const void *, uint64_t) { abort(); }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) { abort(); }
bool frico_lifecycle_input_update(const void *, uint64_t) { abort(); }
}

int main(int argc, char **argv) {
    assert(argc == 2 && frico_lifecycle_abi_ok());
    alarm(15);
    setbuf(stdout, nullptr);
    static Sink sinks[2];
    struct stat pin{};
    assert(!stat(argv[1], &pin) && !present(argv[1], pin, "before"));
    unsigned opens = 0, closes = 0;
    bool workers = true, transport = true, strict = true;
    for (auto &s : sinks) {
        void *lib = dlopen(argv[1], RTLD_LOCAL | RTLD_NOW);
        assert(lib && present(argv[1], pin, "loaded"));
        ++opens;
        using Factory = void *(*)(const char *, int *);
        auto factory = reinterpret_cast<Factory>(dlsym(lib, "HmdDriverFactory"));
        assert(factory);
        int error = 0;
        assert(!factory("IServerTrackedDeviceProvider_003", &error) && error == 105);
        printf("discovery retired_A=%u retired_B=%u\n",
               sinks[0].retired_logs.load(), sinks[1].retired_logs.load());
        error = 0;
        auto *provider = static_cast<vr::IServerTrackedDeviceProvider *>(
            factory(vr::IServerTrackedDeviceProvider_Version, &error));
        assert(provider && !error);
        unsigned fds = count("/proc/self/fd");
        s.live = true;
        assert(provider->Init(&s) == vr::VRInitError_None);
        assert(provider->GetInterfaceVersions() && s.registrations == 3);
        for (unsigned i = 0; i < 3; ++i) {
            s.active[i] = true;
            assert(!frico_lifecycle_activate(s.devices[i], i));
        }
        provider->RunFrame();
        for (auto &pose : s.poses)
            while (!pose.load()) usleep(1000);
        unsigned running = count("/proc/self/task");
        transport &= count("/proc/self/fd") == fds + 6;
        for (int i = 2; i >= 0; --i) {
            frico_lifecycle_deactivate(s.devices[i]);
            s.active[i] = false;
            s.devices[i] = nullptr;
            assert(s.poses[i] == 1);
        }
        provider->Cleanup();
        s.live = false;
        assert(s.logs == 3);
        unsigned cleaned = count("/proc/self/task");
        transport &= count("/proc/self/fd") == fds;
        closes += dlclose(lib) == 0;
        bool immediate = present(argv[1], pin, "immediate");
        unsigned closed = count("/proc/self/task");
        usleep(250000);
        bool settled = present(argv[1], pin, "settled");
        unsigned later = count("/proc/self/task");
        printf("tasks active=%u cleanup=%u close=%u settled=%u\n", running, cleaned, closed, later);
        workers &= running == 4 && cleaned == 1 && closed == 1 && later == 1;
        strict &= !immediate && !settled;
        printf("cycle=%u registered=%u logs=%u poses=%u/%u/%u\n", opens, s.registrations,
               s.logs, s.poses[0].load(), s.poses[1].load(), s.poses[2].load());
    }
    unsigned wrong = sinks[0].wrong + sinks[1].wrong;
    printf("opens=%u closes=%u workers=%d pipe_close=%d wrong=%u strict=%d\n",
           opens, closes, workers, transport, wrong, strict);
    return (wrong ? 1 : 0) | (strict ? 0 : 2) | (workers ? 0 : 4) |
           (transport ? 0 : 8) | (opens == closes ? 0 : 16);
}
