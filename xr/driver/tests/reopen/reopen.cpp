// SPDX-License-Identifier: MIT
// Only the generated control has a native entry point. The guest is PID 1.
#include <cstdint>
#include <cstring>
#include <initializer_list>

static int report = 1;
static void note(const void *);
static void log_event(const void *, const char *);
static void score_tasks(bool &workers, const char *stage, int threads) {
    workers &= !strcmp(stage, "active") ? threads > 1 : threads == 1;
}
#include "inventory.inc"

struct Counts {
    unsigned calls, logs, exact, outside, active_logs;
};
static Counts sinks[2];
static Context contexts[] = {{&sinks[0], false}, {&sinks[1], false}};
static bool live;

static unsigned read_count(const unsigned &value) {
    return __atomic_load_n(&value, __ATOMIC_ACQUIRE);
}

static void increment(unsigned &value) {
    __atomic_fetch_add(&value, 1u, __ATOMIC_RELAXED);
}

static void note(const void *object) {
    auto addr = reinterpret_cast<uintptr_t>(object);
    for (unsigned i = 0; i < 2; ++i) {
        auto base = reinterpret_cast<uintptr_t>(&contexts[i]);
        if (addr >= base && addr - base < sizeof(Context)) {
            increment(sinks[i].calls);
            if (i || !__atomic_load_n(&live, __ATOMIC_ACQUIRE)) increment(sinks[i].outside);
            return;
        }
    }
    abort();
}

static constexpr char known[] = "Unimplemented interface: IServerTrackedDeviceProvider_003\n";

static void log_event(const void *state, const char *text) {
    assert(state == &sinks[0] || state == &sinks[1]);
    auto &s = sinks[state == &sinks[1]];
    increment(s.logs);
    if (state == &sinks[0] && __atomic_load_n(&live, __ATOMIC_ACQUIRE))
        increment(s.active_logs);
    if (text && !strcmp(text, known)) increment(s.exact);
}

static Counts sample(unsigned i) {
    auto &s = sinks[i];
    return {read_count(s.calls), read_count(s.logs), read_count(s.exact), read_count(s.outside),
            read_count(s.active_logs)};
}

using Factory = void *(*)(const char *, int *);
struct Lookup {
    void *value;
    int code;
    Counts before[2], after[2];
};

static Lookup lookup(Factory factory, unsigned cycle, unsigned version) {
    Lookup r{};
    const char *name = version == 3 ? "IServerTrackedDeviceProvider_003"
                                    : vr::IServerTrackedDeviceProvider_Version;
    for (unsigned i : {0u, 1u}) r.before[i] = sample(i);
    r.value = factory(name, &r.code);
    for (unsigned i : {0u, 1u}) r.after[i] = sample(i);
    for (unsigned i : {0u, 1u}) {
        auto a = r.before[i], b = r.after[i];
        dprintf(report, "REOPEN cycle=%u version=%03u pointer=%d code=%d sink=%c "
                "calls=%u:%u logs=%u:%u exact=%u:%u outside=%u:%u\n",
                cycle, version, !!r.value, r.code, 'A' + i, a.calls, b.calls,
                a.logs, b.logs, a.exact, b.exact, a.outside, b.outside);
    }
    return r;
}

static bool discovery(const Lookup &old, const Lookup &current) {
    return !old.value && old.code == 105 && current.value && !current.code;
}

struct Notifications {
    Counts a, b;
    bool owned() const { return !a.outside && !b.calls; }
    bool witnessed() const { return a.active_logs > 0; }
    bool passed() const { return owned() && witnessed(); }
};

static Notifications notifications() {
    Notifications result{sample(0), sample(1)};
    for (unsigned i : {0u, 1u}) {
        const auto &s = i ? result.b : result.a;
        dprintf(report, "REOPEN final sink=%c calls=%u logs=%u exact=%u outside=%u active_logs=%u\n",
                'A' + i, s.calls, s.logs, s.exact, s.outside, s.active_logs);
    }
    return result;
}

#ifdef GENERATED
static vr::IVRDriverLog *test_logs[2];
static int emit = -1;
static const char *message = known;
static void *probe(const char *name, int *code) {
    if (!strcmp(name, "IServerTrackedDeviceProvider_003")) {
        if (emit >= 0) test_logs[emit]->Log(message);
        *code = 105;
        return nullptr;
    }
    assert(!strcmp(name, vr::IServerTrackedDeviceProvider_Version));
    return &emit; // Presence only. Never used as a provider.
}

int main() {
    assert(frico_lifecycle_abi_ok());
    bool workers = true;
    score_tasks(workers, "active", 8);
    assert(workers);
    score_tasks(workers, "preclose", 2);
    score_tasks(workers, "settled", 1);
    assert(!workers);
    for (unsigned i : {0u, 1u}) {
        test_logs[i] = static_cast<vr::IVRDriverLog *>(
            contexts[i].GetGenericInterface(vr::IVRDriverLog_Version, nullptr));
        assert(test_logs[i]);
        sinks[i] = {};
    }
    assert(test_logs[0] != test_logs[1]);
    auto old = lookup(probe, 1, 3), current = lookup(probe, 1, 4);
    assert(discovery(old, current));
    old.code = 0;
    assert(!discovery(old, current));
    old.code = 105;
    current.value = nullptr;
    assert(!discovery(old, current));
    // An active host with callbacks but no log cannot establish a live logger.
    live = true;
    contexts[0].GetDriverHandle();
    live = false;
    auto quiet = notifications();
    assert(quiet.a.calls == 1 && quiet.owned() && !quiet.witnessed() && !quiet.passed());
    test_logs[0]->Log(known);
    auto retired = notifications();
    assert(retired.a.logs == 1 && !retired.owned() && !retired.witnessed() && !retired.passed());
    sinks[0] = {};
    live = true;
    test_logs[0]->Log("active");
    live = false;
    assert(notifications().passed());
    emit = 0;
    old = lookup(probe, 2, 3);
    current = lookup(probe, 2, 4);
    assert(discovery(old, current) && !notifications().owned());
    assert(old.before[0].calls == 1 && old.after[0].calls == 2 &&
           old.after[0].exact == 1 && old.after[0].outside == 1 && !old.after[1].calls);
    assert(current.before[0].calls == 2 && current.after[0].calls == 2);
    sinks[0] = {};
    emit = 1;
    message = "Unimplemented interface: IServerTrackedDeviceProvider_003";
    old = lookup(probe, 2, 3);
    assert(!notifications().owned() && !old.after[0].calls && old.after[1].calls == 1 &&
           old.after[1].logs == 1 && !old.after[1].exact);
    // Neither lookup reports a call. It arrives after the last 004 bracket.
    sinks[1] = {};
    live = true;
    test_logs[0]->Log("active");
    live = false;
    emit = -1;
    old = lookup(probe, 2, 3);
    current = lookup(probe, 2, 4);
    assert(discovery(old, current) && current.after[0].calls == 1 && !current.after[1].calls);
    test_logs[0]->Log(known);
    auto late = notifications();
    assert(late.a.calls == 2 && late.a.outside == 1 && late.a.exact == 1 &&
           !late.owned() && late.witnessed() && !late.passed());
    sinks[0] = {};
    live = true;
    test_logs[0]->Log("active");
    live = false;
    current = lookup(probe, 2, 4);
    contexts[1].GetDriverHandle();
    auto other = notifications();
    assert(!current.after[1].calls && other.b.calls == 1 && other.b.outside == 1 &&
           !other.owned() && other.witnessed() && !other.passed());
    puts("REOPEN generated controls passed");
}
#else
static int observe() {
    static Trace data;
    trace = &data;
    prepare();
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(fd >= 0 && !fstat(fd, &pinned) && S_ISREG(pinned.st_mode));
    bool workers = true, strict = true, interfaces = true, registered = false;
    bool loaded = snapshot("before", false, workers);
    unsigned closes = 0;
    for (unsigned cycle : {1u, 2u}) {
        void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        assert(handle && frico_lifecycle_abi_ok());
        loaded &= snapshot("loaded", true, workers);
        auto factory = reinterpret_cast<Factory>(dlsym(handle, "HmdDriverFactory"));
        assert(factory);
        auto old = lookup(factory, cycle, 3);
        auto current = lookup(factory, cycle, 4);
        interfaces &= discovery(old, current);
        if (cycle == 1 && current.value && !current.code) {
            provider = current.value;
            __atomic_store_n(&live, true, __ATOMIC_RELEASE);
            activate(&contexts[0]);
            for (unsigned i = 0; i < 60; ++i) {
                frico_lifecycle_frame(provider);
                ++trace->frames;
                usleep(10000);
            }
            loaded &= snapshot("active", true, workers);
            deactivate();
            __atomic_store_n(&live, false, __ATOMIC_RELEASE);
            provider = nullptr;
            for (auto &device : devices) device = nullptr;
            registered = trace->active == 3 && trace->deactivated == 3 && trace->cleanup &&
                         trace->polls >= trace->frames && !trace->error &&
                         trace->streams[1].role && trace->streams[2].role &&
                         trace->streams[1].role != trace->streams[2].role;
        }
        loaded &= snapshot("preclose", true, workers);
        closes += dlclose(handle) == 0;
        strict &= snapshot("immediate", false, workers);
        usleep(250000);
        strict &= snapshot("settled", false, workers);
    }
    assert(!close(fd));
    bool delivered = true;
    for (auto &s : trace->streams) {
        delivered &= s.count && s.count == s.completed && !s.late;
        dprintf(report, "REOPEN role=%u received=%u saved=%u late=%u\n",
                s.role, s.count, s.completed, s.late);
    }
    const auto final = notifications();
    dprintf(report, "REOPEN discovery=%d registration=%d delivery=%d workers=%d ownership=%d "
            "active_log=%d loaded=%d strict=%d closes=%u\n", interfaces, registered, delivered,
            workers, final.owned(), final.witnessed(), loaded, strict, closes);
    return interfaces && registered && delivered && workers && final.passed() &&
           loaded && strict && closes == 2 ? 0 : 1;
}

int main() {
    if (getpid() != 1 || access("/run/pico-test", F_OK)) return 2;
    assert(!mount("proc", "/proc", "proc", 0, nullptr));
    assert(!chdir("/run/user/1000") && !chown(".", 1000, 1000));
    int channel[2];
    assert(!pipe(channel));
    auto child = fork();
    assert(child >= 0);
    if (!child) {
        alarm(30);
        gid_t input = 994;
        assert(!setgroups(1, &input) && !setgid(1000) && !setuid(1000));
        report = dup(1);
        assert(report >= 0 && !close(channel[0]));
        assert(dup2(channel[1], 1) == 1 && dup2(channel[1], 2) == 2 && !close(channel[1]));
        return observe();
    }
    close(channel[1]);
    FILE *stream = fdopen(channel[0], "r");
    assert(stream);
    char line[256];
    unsigned station = 0, ssc = 0;
    bool continuation = false;
    while (fgets(line, sizeof(line), stream)) {
        if (!continuation) {
            station += !strcmp(line, "FIXTURE station close\n");
            ssc += !strcmp(line, "FIXTURE SSC close\n");
        }
        continuation = !strchr(line, '\n');
    }
    assert(feof(stream) && !ferror(stream) && !fclose(stream));
    int status;
    assert(waitpid(child, &status, 0) == child);
    bool ok = WIFEXITED(status) && !WEXITSTATUS(status) && station == 1 && ssc == 1;
    dprintf(1, "REOPEN station=%u ssc=%u child=%d pass=%d\n", station, ssc,
            WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status), ok);
    reboot(RB_POWER_OFF);
}
#endif
