// SPDX-License-Identifier: MIT
// One disposable ARM64 virt boot. No path or event supplied by the caller.
#define _GNU_SOURCE
#include "control.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <grp.h>
#include <libinput.h>
#include <libseat.h>
#include <libudev.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-login.h>
#include <time.h>
#include <unistd.h>

#ifndef __aarch64__
#error Guest executable requires ARM64
#endif

static const char *stage = "guest";
#define REQUIRE(ok) do { if (!(ok)) { \
    printf("KEYS incomplete stage=%s line=%d\n", stage, __LINE__); exit(1); \
} } while (0)

static uint64_t now(void)
{
    struct timespec t;
    REQUIRE(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static void guest_only(void)
{
    char buf[4096] = {0};
    int fd = open("/sys/firmware/devicetree/base/compatible", O_RDONLY);
    REQUIRE(fd >= 0 && read(fd, buf, sizeof buf) >= 17 && !strcmp(buf, "linux,dummy-virt"));
    close(fd);
    FILE *cmd = fopen("/proc/cmdline", "r");
    REQUIRE(cmd);
    bool enabled = false;
    while (fscanf(cmd, "%4095s", buf) == 1)
        enabled |= !strcmp(buf, "frico.seat-keys=once");
    fclose(cmd);
    glob_t net = {0};
    REQUIRE(enabled && !glob("/sys/class/net/*", GLOB_ERR, NULL, &net) &&
            net.gl_pathc == 1 && !strcmp(net.gl_pathv[0], "/sys/class/net/lo"));
    globfree(&net);
}

static const struct sockaddr_un address = {
    .sun_family = AF_UNIX, .sun_path = "/run/seat-keys.sock"
};
static char sysnames[NODES][32];

static pid_t peer(int fd, uid_t uid)
{
    struct ucred cred;
    socklen_t size = sizeof cred;
    REQUIRE(!getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &size) && cred.uid == uid);
    return cred.pid;
}

static void inventory(const char *path, size_t expected)
{
    DIR *dir = opendir(path);
    if (!dir) {
        REQUIRE(!expected && errno == ENOENT);
        return;
    }
    size_t count = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)))
        count += !strncmp(entry->d_name, "event", 5);
    REQUIRE(!errno && count == expected);
    closedir(dir);
}

static dev_t devices[NODES];

// Arm before the census. Even a short-lived new open or a queue overflow
// invalidates the observation; no further consumer opens are needed.
static int arm(void)
{
    int watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(watch >= 0 && inotify_add_watch(watch, "/dev/input",
            IN_CREATE | IN_DELETE | IN_MOVE | IN_DELETE_SELF | IN_MOVE_SELF) >= 0);
    for (int i = 0; i < NODES; i++) {
        char pattern[128], path[128];
        snprintf(pattern, sizeof pattern, "/sys/devices/virtual/input/%s/event*", sysnames[i]);
        glob_t g = {0};
        REQUIRE(!glob(pattern, GLOB_ERR, NULL, &g) && g.gl_pathc == 1);
        REQUIRE(snprintf(path, sizeof path, "/dev/input%s", strrchr(g.gl_pathv[0], '/')) <
                (int)sizeof path);
        globfree(&g);
        struct stat st;
        REQUIRE(!lstat(path, &st) && S_ISCHR(st.st_mode));
        devices[i] = st.st_rdev;
        REQUIRE(inotify_add_watch(watch, path, IN_OPEN | IN_DELETE_SELF | IN_MOVE_SELF) >= 0);
    }
    return watch;
}

static void census(pid_t reader, int watch, bool initial)
{
    inventory("/sys/class/input", NODES);
    inventory("/dev/input", NODES);
    struct holders h[NODES] = {0};
    glob_t procs = {0};
    REQUIRE(!glob("/proc/[0-9]*", GLOB_ERR, NULL, &procs));
    for (size_t j = 0; j < procs.gl_pathc; j++) {
        const char *proc = procs.gl_pathv[j];
        pid_t pid = atoi(proc + 6);
        char path[128];
        snprintf(path, sizeof path, "%s/fd", proc);
        DIR *dir = opendir(path);
        if (!dir) {
            REQUIRE(errno == ENOENT);
            continue;
        }
        for (;;) {
            errno = 0;
            struct dirent *entry = readdir(dir);
            if (!entry) {
                REQUIRE(!errno);
                break;
            }
            if (entry->d_name[0] == '.')
                continue;
            struct stat st;
            if (fstatat(dirfd(dir), entry->d_name, &st, 0)) {
                REQUIRE(errno == ENOENT);
                continue;
            }
            if (!S_ISCHR(st.st_mode))
                continue;
            for (int i = 0; i < NODES; i++) {
                if (st.st_rdev != devices[i])
                    continue;
                if (pid == reader)
                    h[i].reader++;
                else if (pid == 1)
                    h[i].manager++; // logind's fd store
                else {
                    snprintf(path, sizeof path, "%s/exe", proc);
                    char exe[256] = {0};
                    REQUIRE(readlink(path, exe, sizeof exe - 1) > 0 &&
                            !strcmp(exe, "/usr/lib/systemd/systemd-logind"));
                    h[i].logind++;
                }
            }
        }
        closedir(dir);
    }
    globfree(&procs);
    for (int i = 0; i < NODES; i++) {
        printf("KEYS holders node=%d reader=%u manager=%u logind=%u\n",
               i, h[i].reader, h[i].manager, h[i].logind);
        REQUIRE(isolated(h[i], initial && i == UP));
    }
    struct pollfd p = {watch, POLLIN, 0};
    REQUIRE(poll(&p, 1, 0) == 0);
}

static void produce(int sock)
{
    stage = "creation";
    inventory("/sys/class/input", 0);
    inventory("/dev/input", 0);
    puts("KEYS existing=0");
    int writer[NODES];
    for (int i = 0; i < NODES; i++) {
        struct uinput_setup setup = {.id = spec[i].id};
        strcpy(setup.name, spec[i].name);
        int fd = writer[i] = open("/dev/uinput", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        REQUIRE(fd >= 0 && !ioctl(fd, UI_SET_EVBIT, EV_KEY) &&
                !ioctl(fd, UI_SET_KEYBIT, spec[i].code) &&
                !ioctl(fd, UI_DEV_SETUP, &setup) && !ioctl(fd, UI_DEV_CREATE));
        REQUIRE(ioctl(fd, UI_GET_SYSNAME(sizeof sysnames[i]), sysnames[i]) > 0);
    }
    REQUIRE(!bind(sock, (const struct sockaddr *)&address, sizeof address) &&
            !chmod(address.sun_path, 0666) && !listen(sock, 1) &&
            sd_notify(0, "READY=1") > 0);
    int client = accept(sock, NULL, NULL);
    REQUIRE(client >= 0);
    pid_t reader = peer(client, 1000);
    REQUIRE(!unlink(address.sun_path));
    close(sock);
    REQUIRE(send(client, sysnames, sizeof sysnames, MSG_NOSIGNAL) == sizeof sysnames);
    // A request advances exactly one fixed edge. No event data crosses the socket.
    stage = "producer";
    unsigned char token;
    REQUIRE(recv(client, &token, 1, MSG_TRUNC) == 1 && token == 'A');
    int watch = arm();
    census(reader, watch, true);
    REQUIRE(send(client, "A", 1, MSG_NOSIGNAL) == 1);
    for (unsigned i = 0; i <= STEPS; i++) {
        unsigned char step;
        REQUIRE(recv(client, &step, 1, MSG_TRUNC) == 1 && step == i);
        struct pollfd p = {watch, POLLIN, 0};
        REQUIRE(poll(&p, 1, 0) == 0);
        if (i == STEPS)
            break;
        int n = script[i].node;
        struct input_event pair[] = {
            {.type = EV_KEY, .code = spec[n].code, .value = script[i].value},
            {.type = EV_SYN, .code = SYN_REPORT},
        };
        REQUIRE(write(writer[n], pair, sizeof pair) == sizeof pair);
    }
    census(reader, watch, false);
    close(watch);
    REQUIRE(send(client, "Z", 1, MSG_NOSIGNAL) == 1 &&
            recv(client, &token, 1, MSG_TRUNC) == 1 && token == 'D');
    for (int i = 0; i < NODES; i++) {
        REQUIRE(!ioctl(writer[i], UI_DEV_DESTROY));
        close(writer[i]);
    }
    REQUIRE(send(client, "D", 1, MSG_NOSIGNAL) == 1);
    close(client);
    puts("KEYS removed");
}

static struct node {
    char path[64];
    dev_t dev;
    int raw, fd, handle;
    struct libinput_device *device;
} nodes[NODES];
static struct libseat *seat;
static struct libinput *li;
static bool active, closing;
static int grab = -1;

static void session(void)
{
    FILE *current = fopen("/sys/class/tty/tty0/active", "r");
    char tty[32];
    REQUIRE(current && fgets(tty, sizeof tty, current) && !strcmp(tty, "tty1\n"));
    fclose(current);
    char *id = NULL, *name = NULL, *class = NULL;
    uid_t uid;
    unsigned vt;
    REQUIRE(!sd_pid_get_session(0, &id) && sd_session_is_active(id) == 1 &&
            sd_session_is_remote(id) == 0 && !sd_session_get_uid(id, &uid) && uid == 1000 &&
            !sd_session_get_vt(id, &vt) && vt == 1 &&
            !sd_session_get_class(id, &class) && !strcmp(class, "user") &&
            !sd_session_get_seat(id, &name) && !strcmp(name, "seat0") &&
            !setenv("XDG_SESSION_ID", id, 1));
    free(class);
    free(name);
    free(id);
}

static void verify_fd(int fd, int i)
{
    struct stat st;
    struct input_id id;
    char name[128] = {0};
    unsigned char bits[KEY_MAX / 8 + 1] = {0};
    REQUIRE(fd >= 0 && !fstat(fd, &st) && S_ISCHR(st.st_mode) && st.st_rdev == nodes[i].dev);
    REQUIRE(ioctl(fd, EVIOCGNAME(sizeof name), name) > 0 && !ioctl(fd, EVIOCGID, &id) &&
            ioctl(fd, EVIOCGBIT(EV_KEY, sizeof bits), bits) > 0 && identity(i, name, id, bits));
}

static int direct(int i)
{
    int fd = open(nodes[i].path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    verify_fd(fd, i);
    int clock = CLOCK_MONOTONIC;
    REQUIRE(!ioctl(fd, EVIOCSCLOCKID, &clock));
    return fd;
}

static void resolve(struct udev *udev, int i, gid_t group)
{
    char pattern[128];
    const char *s = sysnames[i];
    REQUIRE(!strncmp(s, "input", 5) && s[5] && !s[5 + strspn(s+5, "0123456789")]);
    snprintf(pattern, sizeof pattern, "/sys/devices/virtual/input/%s/event*", s);
    glob_t matches = {0};
    REQUIRE(!glob(pattern, GLOB_ERR, NULL, &matches) && matches.gl_pathc == 1);
    struct udev_device *dev = udev_device_new_from_syspath(udev, matches.gl_pathv[0]);
    globfree(&matches);
    REQUIRE(dev && udev_device_get_is_initialized(dev) == 1);
    struct node *n = &nodes[i];
    n->fd = -1;
    n->dev = udev_device_get_devnum(dev);
    const char *node = udev_device_get_devnode(dev);
    REQUIRE(node && !strncmp(node, "/dev/input/event", 16) && node[16] &&
            !node[16 + strspn(node+16, "0123456789")] && strlen(node) < sizeof n->path);
    strcpy(n->path, node);
    struct stat st;
    REQUIRE(!lstat(node, &st) && S_ISCHR(st.st_mode) && st.st_rdev == n->dev &&
            !st.st_uid && st.st_gid == group && (st.st_mode & 0777) == 0660);
    struct udev_device *parent = udev_device_get_parent(dev);
    REQUIRE(parent && udev_device_has_tag(parent, "seat") == 1);
    const char *input = udev_device_get_property_value(dev, "ID_INPUT");
    const char *key = udev_device_get_property_value(dev, "ID_INPUT_KEY");
    const char *full = udev_device_get_property_value(dev, "ID_INPUT_KEYBOARD");
    const char *physical = udev_device_get_property_value(dev, "ID_SEAT");
    const char *ignore = udev_device_get_property_value(dev, "LIBINPUT_IGNORE_DEVICE");
    printf("KEYS node=%d input=%d key=%d full-present=%d seat0=%d ignored=%d\n", i,
           input && !strcmp(input, "1"), key && !strcmp(key, "1"), !!full,
           !physical || !strcmp(physical, "seat0"), ignore && strcmp(ignore, "0") != 0);
    REQUIRE(tags(input, key, full, physical, ignore));
    udev_device_unref(dev);
    n->raw = direct(i);
    printf("KEYS node=%d group-open=ok gid=%u\n", i, (unsigned)group);
}

static void enable(struct libseat *unused, void *data)
{
    (void)unused; (void)data;
    active = true;
}

static void disable(struct libseat *s, void *data)
{
    (void)data;
    active = false;
    libseat_disable_seat(s);
    REQUIRE(false);
}

static int restricted(const char *path, int flags, void *data)
{
    (void)flags; (void)data;
    for (int i = 0; i < NODES; i++) {
        struct node *n = &nodes[i];
        if (strcmp(path, n->path))
            continue;
        struct stat st;
        REQUIRE(!lstat(path, &st) && allowed(path, n->path, &st, n->dev, active, n->fd));
        n->handle = libseat_open_device(seat, path, &n->fd);
        REQUIRE(n->handle >= 0);
        verify_fd(n->fd, i);
        printf("KEYS node=%d logind-open=ok\n", i);
        return n->fd;
    }
    // Never open an unrelated node or fall back to group permissions.
    REQUIRE(false);
}

static void release(int fd, void *data)
{
    (void)data;
    for (int i = 0; i < NODES; i++) {
        if (nodes[i].fd != fd)
            continue;
        REQUIRE(closing && !libseat_close_device(seat, nodes[i].handle));
        close(fd);
        nodes[i].fd = -1;
        return;
    }
    REQUIRE(false);
}

static void library_log(struct libinput *ctx, enum libinput_log_priority priority,
                        const char *format, va_list args)
{
    (void)ctx; (void)format; (void)args;
    // SYN_DROPPED is logged at INFO. Do not score silence after a loss report.
    REQUIRE(priority < LIBINPUT_LOG_PRIORITY_ERROR && strcmp(stage, "edges"));
}

static void library(struct sample *sample)
{
    REQUIRE(!libinput_dispatch(li));
    struct libinput_event *e;
    while ((e = libinput_get_event(li))) {
        struct libinput_device *dev = libinput_event_get_device(e);
        const char *name = libinput_device_get_sysname(dev);
        int i;
        for (i = 0; i < NODES; i++)
            if (!strcmp(name, strrchr(nodes[i].path, '/') + 1))
                break;
        REQUIRE(i < NODES && nodes[i].fd >= 0);
        if (!sample) {
            REQUIRE(libinput_event_get_type(e) == LIBINPUT_EVENT_DEVICE_ADDED &&
                    !nodes[i].device && libinput_device_has_capability(dev, LIBINPUT_DEVICE_CAP_KEYBOARD) &&
                    libinput_device_keyboard_has_key(dev, spec[i].code) == 1 &&
                    libinput_device_keyboard_has_key(dev, spec[!i].code) == 0 &&
                    !strcmp(libinput_seat_get_physical_name(libinput_device_get_seat(dev)), "seat0"));
            nodes[i].device = dev;
            printf("KEYS node=%d keyboard=ok\n", i);
        } else {
            REQUIRE(dev == nodes[i].device && libinput_event_get_type(e) == LIBINPUT_EVENT_KEYBOARD_KEY);
            struct libinput_event_keyboard *k = libinput_event_get_keyboard_event(e);
            int value = libinput_event_keyboard_get_key_state(k);
            printf("KEYS library node=%d state=%d\n", i, value);
            REQUIRE(receipt(sample, LIB, i, libinput_event_keyboard_get_key(k), value,
                            libinput_event_keyboard_get_time_usec(k), now()));
            REQUIRE(libinput_event_keyboard_get_seat_key_count(k) == (unsigned)value);
        }
        libinput_event_destroy(e);
    }
}

static void raw(struct sample *s, int fd, int i, unsigned source)
{
    struct input_event e[3];
    ssize_t size = read(fd, e, sizeof e);
    if (size < 0 && errno == EAGAIN)
        return;
    REQUIRE(size == 2 * (ssize_t)sizeof *e && e[0].type == EV_KEY &&
            e[1].type == EV_SYN && e[1].code == SYN_REPORT && e[1].value == 0);
    uint64_t stamp = (uint64_t)e[0].input_event_sec * 1000000 + e[0].input_event_usec;
    REQUIRE(receipt(s, source, i, e[0].code, e[0].value, stamp, now()));
}

static void observe(int sock, unsigned char step)
{
    bool baseline = step == STEPS;
    struct sample s = {0};
    s.start = s.last = now();
    struct sample shadow = s;
    if (!baseline) {
        s.edge = script[step];
        if (step < 2) {
            shadow.edge = s.edge;
            shadow.edge.want = GRAB;
        }
        REQUIRE(send(sock, &step, 1, MSG_NOSIGNAL) == 1);
    }
    for (;;) {
        struct pollfd p[] = {
            {libseat_get_fd(seat), POLLIN, 0}, {libinput_get_fd(li), POLLIN, 0},
            {nodes[UP].raw, POLLIN, 0}, {nodes[DOWN].raw, POLLIN, 0}, {grab, POLLIN, 0},
        };
        REQUIRE(poll(p, 5, 20) >= 0);
        for (int j = 0; j < 5; j++)
            REQUIRE(!(p[j].revents & ~POLLIN));
        REQUIRE(libseat_dispatch(seat, 0) >= 0 && active);
        library(&s);
        raw(&s, nodes[UP].raw, UP, RAW);
        raw(&s, nodes[DOWN].raw, DOWN, RAW);
        if (grab >= 0)
            raw(step == 4 ? &s : &shadow, grab, UP, GRAB);
        uint64_t end = now();
        if (outcome(&s, end) == MISSING || outcome(&shadow, end) == MISSING) {
            printf("KEYS missing/late step=%u seen=%u\n", step, s.seen);
            REQUIRE(false);
        }
        if (outcome(&s, end) == QUIET && outcome(&shadow, end) == QUIET && poll(p, 5, 0) == 0) {
            REQUIRE(outcome(&s, now()) == QUIET);
            printf("KEYS step=%u seen=%u quiet-us=%llu\n", step, s.seen,
                   (unsigned long long)(end - s.last));
            return;
        }
    }
}

static void consume(int sock)
{
    stage = "local-session";
    REQUIRE(getuid() == 1000 && geteuid() == 1000);
    session();
    REQUIRE(!connect(sock, (const struct sockaddr *)&address, sizeof address));
    peer(sock, 0);
    REQUIRE(recv(sock, sysnames, sizeof sysnames, MSG_TRUNC) == sizeof sysnames);
    glob_t events = {0};
    REQUIRE(!glob("/sys/class/input/event*", GLOB_ERR, NULL, &events) && events.gl_pathc == NODES);
    globfree(&events);
    stage = "udev-group";
    struct group *group = getgrnam("input");
    gid_t groups[128];
    int count = getgroups(128, groups);
    REQUIRE(group && group->gr_gid == 994 && count > 0);
    bool member = false;
    for (int i = 0; i < count; i++)
        member |= groups[i] == group->gr_gid;
    REQUIRE(member);
    gid_t gid = group->gr_gid;
    struct udev *udev = udev_new();
    REQUIRE(udev);
    for (int i = 0; i < NODES; i++)
        resolve(udev, i, gid);
    REQUIRE(nodes[UP].dev != nodes[DOWN].dev);

    stage = "logind";
    REQUIRE(!setenv("LIBSEAT_BACKEND", "logind", 1));
    libseat_set_log_level(LIBSEAT_LOG_LEVEL_SILENT);
    static const struct libseat_seat_listener listener = {enable, disable};
    seat = libseat_open_seat(&listener, NULL);
    REQUIRE(seat && !strcmp(libseat_seat_name(seat), "seat0"));
    uint64_t limit = now() + 5000000;
    while (!active && now() < limit)
        REQUIRE(libseat_dispatch(seat, 50) >= 0);
    REQUIRE(active && now() < limit);
    stage = "libinput";
    static const struct libinput_interface interface = {restricted, release};
    li = libinput_udev_create_context(&interface, NULL, udev);
    REQUIRE(li);
    libinput_log_set_handler(li, library_log);
    REQUIRE(!libinput_udev_assign_seat(li, "seat0"));
    library(NULL);
    REQUIRE(nodes[UP].device && nodes[DOWN].device);
    stage = "edges";
    libinput_log_set_priority(li, LIBINPUT_LOG_PRIORITY_INFO);
    grab = direct(UP);
    unsigned char done;
    REQUIRE(send(sock, "A", 1, MSG_NOSIGNAL) == 1 &&
            recv(sock, &done, 1, MSG_TRUNC) == 1 && done == 'A');
    puts("KEYS local uid=1000 seat=seat0 vt=1 backend=logind");
    observe(sock, STEPS);
    for (unsigned i = 0; i < STEPS; i++) {
        session();
        if (i == 4) {
            REQUIRE(!ioctl(grab, EVIOCGRAB, 1));
        }
        if (i == 5) {
            REQUIRE(!ioctl(grab, EVIOCGRAB, 0));
            close(grab);
            grab = -1;
        }
        observe(sock, i);
    }
    stage = "handback";
    done = STEPS;
    REQUIRE(send(sock, &done, 1, MSG_NOSIGNAL) == 1 &&
            recv(sock, &done, 1, MSG_TRUNC) == 1 && done == 'Z');
    session();
    REQUIRE(libseat_dispatch(seat, 0) >= 0 && active);
    closing = true;
    libinput_unref(li);
    REQUIRE(nodes[UP].fd < 0 && nodes[DOWN].fd < 0);
    REQUIRE(!libseat_close_seat(seat));
    udev_unref(udev);
    for (int i = 0; i < NODES; i++)
        close(nodes[i].raw);
    REQUIRE(send(sock, "D", 1, MSG_NOSIGNAL) == 1 &&
            recv(sock, &done, 1, MSG_TRUNC) == 1 && done == 'D');
    close(sock);
    puts("KEYS complete release-only raw=yes libinput=no recovery=both");
}

int main(void)
{
    setbuf(stdout, NULL);
    alarm(60);
    guest_only();
    int sock = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    REQUIRE(sock >= 0);
    if (getuid() == 0)
        produce(sock);
    else
        consume(sock);
    return 0;
}
