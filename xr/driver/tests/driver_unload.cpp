// SPDX-License-Identifier: MIT
// Separate diskless entry point. No second handle to the plugin, even for probing.
#define FRICO_UNLOAD_CONTROL
#include "driver_callbacks.cpp"
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <link.h>
#include <sys/sysmacros.h>

static constexpr char path[] = "/driver_monado.so";
static struct stat pinned;

static bool same_file(const struct stat &s) {
    return s.st_dev == pinned.st_dev && s.st_ino == pinned.st_ino;
}

struct Inventory {
    unsigned matches, names;
};

static int visit(dl_phdr_info *entry, size_t, void *arg) {
    auto &list = *static_cast<Inventory *>(arg);
    if (!entry->dlpi_name || !*entry->dlpi_name) return 0;
    list.names += !strcmp(entry->dlpi_name, path);
    struct stat s;
    if (!stat(entry->dlpi_name, &s) && same_file(s)) ++list.matches;
    return 0;
}

static int tasks() {
    DIR *dir = opendir("/proc/self/task");
    if (!dir) return -1;
    int n = 0;
    errno = 0;
    while (dirent *e = readdir(dir))
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9') ++n;
    bool ok = !errno;
    return !closedir(dir) && ok ? n : -1;
}

static bool snapshot(const char *stage, bool loaded) {
    FILE *f = fopen("/proc/self/maps", "r");
    char *line = nullptr;
    size_t space = 0;
    unsigned rows = 0, names = 0, files = 0, executable = 0, hits = 0;
    bool complete = f != nullptr;
    while (f && getline(&line, &space, f) >= 0) {
        ++rows;
        char perm[5];
        unsigned maj, min;
        unsigned long ino;
        int off = 0;
        hits += strstr(line, path) != nullptr;
        if (!strchr(line, '\n') ||
            sscanf(line, "%*s %4s %*s %x:%x %lu %n", perm, &maj, &min, &ino, &off) != 4 ||
            !off) {
            complete = false;
            continue;
        }
        line[strcspn(line, "\n")] = 0;
        names += !strcmp(line + off, path);
        if (makedev(maj, min) == pinned.st_dev && ino == pinned.st_ino) {
            ++files;
            executable += perm[2] == 'x';
        }
    }
    free(line);
    if (f) {
        complete &= rows && feof(f) && !ferror(f);
        complete &= !fclose(f);
    }
    struct stat current;
    bool stable = !stat(path, &current) && same_file(current);
    Inventory list{};
    int rc = dl_iterate_phdr(visit, &list);
    int threads = tasks();
    printf("UNLOAD %s complete=%d stable=%d substring=%u path=%u identity=%u exec=%u "
           "loader_name=%u loader_identity=%u tasks=%d\n",
           stage, complete, stable, hits, names, files, executable, list.names, list.matches, threads);
    if (!complete || !stable || rc || threads < 1) return false;
    if (loaded) return executable && names == files && list.names == 1 && list.matches == 1;
    return !files && !names && !hits && !list.matches && !list.names && threads == 1;
}

static void briefly(const void *, void *context) {
    activate(context);
    for (int i = 0; i < 60; ++i) {
        frico_lifecycle_frame(provider);
        ++trace->frames;
        usleep(10000);
    }
    printf("UNLOAD active tasks=%d frames=%u polls=%u\n", tasks(), trace->frames, trace->polls);
    deactivate();
}

static int observe(bool active) {
    static Trace data;
    trace = &data;
    prepare();
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(fd >= 0 && !fstat(fd, &pinned) && S_ISREG(pinned.st_mode));
    bool ok = snapshot("before", false);
    void *plugin = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    assert(plugin && frico_lifecycle_abi_ok());
    ok &= snapshot("loaded", true);
    if (active) {
        int error = 0;
        provider = frico_lifecycle_factory(dlsym(plugin, "HmdDriverFactory"), &error);
        assert(provider && !error);
        frico_lifecycle_with_context(nullptr, false, briefly, nullptr);
        ok &= trace->active == 3 && trace->deactivated == 3 && trace->cleanup &&
              trace->polls >= trace->frames && !trace->error;
    }
    ok &= snapshot("preclose", true);
    int rc = dlclose(plugin);
    bool immediate = snapshot("immediate", false);
    usleep(250000);
    bool later = snapshot("settled", false);
    for (auto &s : trace->streams) {
        printf("UNLOAD role=%u received=%u saved=%u late=%u\n", s.role, s.count, s.completed, s.late);
        ok &= (s.count > 0) == active && s.count == s.completed && !s.late;
    }
    printf("UNLOAD activated=%u deactivated=%u cleanup=%u dlclose=%d checks=%d immediate=%d settled=%d\n",
           trace->active, trace->deactivated, trace->cleanup, rc, ok, immediate, later);
    close(fd);
    // Keep normal process exit distinct from a failed observation.
    if (ok && !rc && immediate && later) puts("UNLOAD absent");
    return 0;
}

// Only aggregate loader decisions. Debug output stays in the guest.
static void decisions(const char *file) {
    FILE *f = fopen(file, "r");
    assert(f);
    char *line = nullptr;
    size_t space = 0;
    unsigned unique = 0, reference = 0, reloc = 0, nodelete = 0, opens = 0, bindings = 0;
    unsigned station = 0, ssc = 0;
    char sources[64][256] = {}, retained[64][256] = {};
    unsigned marked = 0;
    while (getline(&line, &space, f) >= 0) {
        unique += strstr(line, "marking /driver_monado.so [0] as NODELETE due to unique") != nullptr;
        reference += strstr(line, "marking /driver_monado.so [0] as NODELETE due to reference") != nullptr;
        if (strstr(line, "file=/driver_monado.so [0];") && strstr(line, "(relocation dependency)")) {
            const char *from = strstr(line, "needed by ");
            if (from && reloc < 64 && sscanf(from, "needed by %255s", sources[reloc]) == 1) ++reloc;
        }
        const char *mark = strstr(line, "activating NODELETE for ");
        if (mark && marked < 64 && sscanf(mark, "activating NODELETE for %255s", retained[marked]) == 1)
            ++marked;
        nodelete += strstr(line, "activating NODELETE for /driver_monado.so") != nullptr;
        opens += strstr(line, "opening file=/driver_monado.so") != nullptr;
        bindings += strstr(line, "binding file /lib/") && strstr(line, " to /driver_monado.so ");
        station += strstr(line, "FIXTURE station close") != nullptr;
        ssc += strstr(line, "FIXTURE SSC close") != nullptr;
    }
    assert(feof(f) && !ferror(f) && !fclose(f));
    free(line);
    unsigned pinned_sources = 0;
    for (unsigned i = 0; i < reloc; ++i)
        for (unsigned j = 0; j < marked; ++j)
            if (!strcmp(sources[i], retained[j])) { ++pinned_sources; break; }
    printf("UNLOAD opens=%u nodelete=%u unique=%u reference=%u reverse_reloc=%u "
           "reverse_bindings=%u pinned_sources=%u station_close=%u ssc_close=%u\n",
           opens, nodelete, unique, reference, reloc, bindings, pinned_sources, station, ssc);
}

int main(int argc, char **argv) {
    if (access("/run/pico-test", F_OK)) return 1;
    setbuf(stdout, nullptr);
    if (getpid() != 1) {
        assert(getuid() == 1000 && argc == 2);
        return observe(!strcmp(argv[1], "activate"));
    }
    assert(!mount("proc", "/proc", "proc", 0, nullptr));
    assert(!chdir("/run/user/1000") && !chown(".", 1000, 1000));
    const char *cases[] = {"load", "activate"};
    for (auto name : cases) {
        printf("UNLOAD case=%s\n", name);
        pid_t pid = fork();
        if (!pid) {
            alarm(30);
            gid_t input = 994;
            assert(!setgroups(1, &input) && !setgid(1000) && !setuid(1000));
            assert(freopen(name, "wx", stderr));
            assert(!setenv("LD_DEBUG", "files,bindings", 1));
            execl("/init", "/init", name, nullptr);
            _exit(127);
        }
        int status;
        assert(pid > 0 && waitpid(pid, &status, 0) == pid);
        printf("UNLOAD child=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status));
        decisions(name);
    }
    puts("UNLOAD complete");
    reboot(RB_POWER_OFF);
}
