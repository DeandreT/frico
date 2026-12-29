// SPDX-License-Identifier: MIT
// Included only by the split-button variant of the first-use guest.
#include <errno.h>
#include <glob.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define RUN "/run/user/1000/"
static const char *const names_by_key[] = {"pm8941_resin", "gpio-keys"};
static const int buses[] = {0, BUS_HOST};
static const int codes[] = {KEY_VOLUMEUP, KEY_VOLUMEDOWN};
static int writer[2], reader[2];

static bool attributed(int i, const char *name, int bus, int code) {
    return !strcmp(name, names_by_key[i]) && bus == buses[i] && code == codes[i];
}

// Require a complete EV_KEY + SYN_REPORT pair, or complete silence.
static bool delivery(int i, const struct input_event *ev, int n, int expected) {
    if (expected < 0) return n == 0;
    return n == 2 && ev[0].type == EV_KEY && ev[0].code == codes[i] &&
           ev[0].value == expected && ev[1].type == EV_SYN &&
           ev[1].code == SYN_REPORT && !ev[1].value;
}

static bool action_edge(unsigned ids, int i, int value, unsigned changed, unsigned seen) {
    unsigned bit = ids == 1 ? (i ? 8 : 1) : 0;
    // Release may still read down during the first half of the window.
    return changed == bit && !(seen & ~bit) && (!value || seen == bit);
}

#ifdef SPLIT_CONTROLS
int main(void) {
    for (int i = 0; i < 2; ++i) {
        assert(attributed(i, names_by_key[i], buses[i], codes[i]));
        assert(!attributed(i, names_by_key[!i], buses[i], codes[i]));
        assert(!attributed(i, names_by_key[i], BUS_USB, codes[i]));
        assert(!attributed(i, names_by_key[i], BUS_VIRTUAL, codes[i]));
        assert(!attributed(i, names_by_key[i], buses[i], codes[!i]));
        for (int v = 0; v < 2; ++v) {
            struct input_event ev[4] = {{.type=EV_KEY, .code=codes[i], .value=v}};
            assert(delivery(i, ev, 2, v) && delivery(i, ev, 0, -1));
            assert(!delivery(!i, ev, 2, v) && !delivery(i, ev, 2, !v));
            assert(!delivery(i, ev, 2, -1) && !delivery(i, ev, 0, v));
            assert(!delivery(i, ev, 1, v) && !delivery(i, ev, 4, v));
            ev[1].code = SYN_DROPPED;
            assert(!delivery(i, ev, 2, v));
            unsigned bit = i ? 8 : 1;
            assert(action_edge(1, i, v, bit, v ? bit : 0));
            assert(!action_edge(1, i, v, 0, bit));
            assert(!action_edge(1, i, v, bit, 2));
            for (unsigned h = 3; h <= 7; h += 2) {
                assert(action_edge(h, i, v, 0, 0));
                assert(!action_edge(h, i, v, bit, 0));
                assert(!action_edge(h, i, v, 0, bit));
            }
        }
    }
    puts("SPLIT generated controls passed");
}
#else
static void await_file(const char *path, int attempts) {
    while (access(path, F_OK) && --attempts) usleep(50000);
    assert(!access(path, F_OK));
}

static void create_pair(void) {
    for (int i = 0; i < 2; ++i) {
        struct uinput_setup u = {.id.bustype = buses[i]};
        strcpy(u.name, names_by_key[i]);
        int fd = writer[i] = open("/dev/uinput", O_WRONLY | O_CLOEXEC);
        assert(fd >= 0 && !ioctl(fd, UI_SET_EVBIT, EV_KEY));
        assert(!ioctl(fd, UI_SET_KEYBIT, codes[i]));
        assert(!ioctl(fd, UI_DEV_SETUP, &u) && !ioctl(fd, UI_DEV_CREATE));
    }
    flag(RUN "ready", true);
    await_file("/run/split-ready", 150);
    dev_t nodes[2];
    for (int i = 0; i < 2; ++i) {
        char sys[64] = {0}, path[160], name[128] = {0};
        assert(ioctl(writer[i], UI_GET_SYSNAME(sizeof(sys)), sys) > 0);
        snprintf(path, sizeof(path), "/sys/devices/virtual/input/%s/event*", sys);
        glob_t g = {0};
        assert(!glob(path, 0, NULL, &g) && g.gl_pathc == 1);
        const char *event = strrchr(g.gl_pathv[0], '/') + 1;
        unsigned n;
        assert(sscanf(event, "event%u", &n) == 1 && n < 32);
        snprintf(path, sizeof(path), "/dev/input/event%u", n);
        globfree(&g);
        int fd = reader[i] = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        struct stat st;
        struct input_id id;
        unsigned char bits[KEY_MAX/8+1] = {0};
        assert(fd >= 0 && !fstat(fd, &st) && S_ISCHR(st.st_mode));
        assert(!st.st_uid && st.st_gid == 994 && (st.st_mode & 0777) == 0660);
        nodes[i] = st.st_rdev;
        assert(ioctl(fd, EVIOCGNAME(sizeof(name)), name) > 0 && !ioctl(fd, EVIOCGID, &id));
        assert(ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) > 0);
        int code = -1;
        for (int k = 0; k <= KEY_MAX; ++k)
            if (bits[k/8] & (1u << (k%8))) { assert(code == -1); code = k; }
        assert(attributed(i, name, id.bustype, code));
    }
    assert(nodes[0] != nodes[1]);
    puts("SPLIT identities=1 permissions=1");
}

static void send_edge(int i, int value) {
    struct input_event ev[] = {{.type=EV_KEY, .code=codes[i], .value=value},
                               {.type=EV_SYN, .code=SYN_REPORT}};
    assert(write(writer[i], ev, sizeof(ev)) == sizeof(ev));
}

static bool check_readers(int target, int value) {
    bool ok = true;
    int count[2] = {0};
    for (int i = 0; i < 2; ++i) {
        struct input_event ev[8];
        ssize_t bytes = read(reader[i], ev, sizeof(ev));
        if (bytes < 0 && errno == EAGAIN) count[i] = 0;
        else if (bytes <= 0 || bytes % sizeof(*ev)) count[i] = -1;
        else count[i] = bytes / sizeof(*ev);
        ok &= delivery(i, ev, count[i], target == i ? value : -1);
    }
    printf("SPLIT reader_counts=%d/%d ok=%d\n", count[0], count[1], ok);
    return ok;
}

static bool outside(void) {
    bool ok = check_readers(-1, -1);
    for (int i = 0; i < 2; ++i)
        for (int v = 1; v >= 0; --v) {
            send_edge(i, v);
            usleep(40000);
            ok &= check_readers(i, v);
        }
    return ok;
}

static void edge(unsigned ids, int i, int v) {
    send_edge(i, v);
    phase(i ? (v ? "down" : "down-off") : (v ? "up" : "up-off"),
          ids, false, ids == 1 && !i && v, ids == 1 && i && v, 8);
    bool actions_ok = action_edge(ids, i, v, edges, observed);
    bool readers_ok = check_readers(ids == 1 ? -1 : i, v);
    printf("SPLIT edge=%d actions=%d readers=%d\n", 2*i + 1-v, actions_ok, readers_ok);
    digital_ok &= actions_ok && readers_ok;
}

static void split_sequence(void) {
    const unsigned states[] = {1, 3, 7, 5, 1, 3, 1};
    const char *const files[] = {NULL, RUN "left", RUN "right"};
    for (int j = 0; j < 7; ++j) {
        unsigned ids = states[j];
        printf("SPLIT phase=%d ids=%u\n", j, ids);
        if (j == 5) edge(1, 0, 1);
        for (int h = LEFT; j && h <= RIGHT; ++h)
            if ((ids ^ states[j-1]) & (1u << h)) flag(files[h], ids & (1u << h));
        phase("settle", ids, false, 0, false, j ? 16 : 40);
        printf("SPLIT transition_changes=%u observed=%u\n", edges, observed);
        digital_ok &= check_readers(-1, -1);
        if (j == 5) {
            // The press was exclusive; only the release reaches the reader.
            send_edge(0, 0);
            phase("held-release", ids, false, 0, false, 8);
            digital_ok &= !observed && !edges;
            digital_ok &= check_readers(0, 0);
        }
        for (int i = 0; i < 2; ++i) {
            edge(ids, i, 1);
            edge(ids, i, 0);
        }
        printf("SPLIT completed=%d cumulative=%d\n", j+1, digital_ok);
    }
}

static int observe(void);
int main(void) {
    setbuf(stdout, NULL);
    assert(getuid() == 1000 && !access("/run/pico-test", F_OK) &&
           !access("/run/split-buttons", F_OK) && access("/run/first-use-pose", F_OK));
    FILE *dt = fopen("/sys/firmware/devicetree/base/compatible", "r");
    char compatible[64] = {0};
    assert(dt && fread(compatible, 1, sizeof(compatible)-1, dt) > 0 &&
           !strcmp(compatible, "linux,dummy-virt"));
    fclose(dt);
    create_pair();
    bool pre = outside();
    printf("SPLIT pre=%d\n", pre);
    if (!pre) return 10;
    flag(RUN "checked", true);
    // Keep the same open file descriptions across the VR client's exit.
    pid_t child = fork();
    assert(child >= 0);
    if (!child) _exit(observe());
    int status;
    assert(waitpid(child, &status, 0) == child);
    printf("SPLIT observer_status=%d\n", status);
    await_file(RUN "server-ended", 1200);
    bool post = outside();
    printf("SPLIT post=%d\n", post);
    for (int i = 0; i < 2; ++i) {
        close(reader[i]);
        assert(!ioctl(writer[i], UI_DEV_DESTROY));
        close(writer[i]);
    }
    return !status && post ? 0 : 11;
}
#endif
