// SPDX-License-Identifier: MIT
// Guest-only init for one virtio GPU. No real display, session or takeover.
#define _GNU_SOURCE
#include <drm.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define REQUIRE(x)                                                                                 \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            dprintf(1, "FAIL line=%d errno=%d %s\n", __LINE__, errno, #x);                         \
            _exit(1);                                                                              \
        }                                                                                          \
    } while (0)
#define CARD "/dev/dri/card0"
#define PTR(x) ((uintptr_t)(x))
struct output {
    uint32_t connector, crtc, plane, fb;
    struct drm_mode_modeinfo mode;
};

static long ms(void) {
    struct timespec t;
    REQUIRE(!clock_gettime(CLOCK_MONOTONIC, &t));
    return 1000 * t.tv_sec + t.tv_nsec / 1000000;
}

// Same distinction as drmIsMaster: invalid magic vs permission denied.
static void master(int fd, int expected) {
    struct drm_auth auth = {0};
    REQUIRE(ioctl(fd, DRM_IOCTL_AUTH_MAGIC, &auth) == -1);
    REQUIRE(errno == (expected ? EINVAL : EACCES));
}

static int card(void) {
    int fd = open(CARD, O_RDWR | O_CLOEXEC);
    REQUIRE(fd >= 0);
    char name[32] = {0};
    struct drm_version v = {.name_len = sizeof(name) - 1, .name = name};
    REQUIRE(!ioctl(fd, DRM_IOCTL_VERSION, &v) && !strcmp(name, "virtio_gpu"));
    struct drm_set_client_cap cap = {DRM_CLIENT_CAP_ATOMIC, 1};
    REQUIRE(!ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap));
    master(fd, 1);
    return fd;
}

static uint32_t prop(int fd, uint32_t obj, uint32_t type, const char *name, uint64_t *value) {
    uint32_t ids[64];
    uint64_t values[64];
    struct drm_mode_obj_get_properties p = {.obj_id = obj,
                                            .obj_type = type,
                                            .count_props = 64,
                                            .props_ptr = PTR(ids),
                                            .prop_values_ptr = PTR(values)};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &p) && p.count_props <= 64);
    for (unsigned i = 0; i < p.count_props; i++) {
        struct drm_mode_get_property item = {.prop_id = ids[i]};
        REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &item));
        if (!strcmp(item.name, name)) {
            if (value)
                *value = values[i];
            return ids[i];
        }
    }
    REQUIRE(0);
}

static struct output select_output(int fd) {
    struct output o = {0};
    struct drm_mode_card_res res = {.count_connectors = 1,
                                    .count_crtcs = 1,
                                    .connector_id_ptr = PTR(&o.connector),
                                    .crtc_id_ptr = PTR(&o.crtc)};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) && res.count_connectors == 1 &&
            res.count_crtcs == 1);
    struct drm_mode_get_connector c = {.connector_id = o.connector};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c) && c.connection == 1);
    struct drm_mode_modeinfo modes[128];
    c.modes_ptr = PTR(modes);
    c.count_modes = 128;
    c.count_props = c.count_encoders = 0;
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &c) && c.count_modes <= 128);
    for (unsigned i = 0; i < c.count_modes; i++)
        if (modes[i].hdisplay == 1280 && modes[i].vdisplay == 720) {
            o.mode = modes[i];
            break;
        }
    uint32_t ids[16];
    struct drm_mode_get_plane_res planes = {.plane_id_ptr = PTR(ids), .count_planes = 16};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &planes) && planes.count_planes <= 16);
    for (unsigned i = 0; i < planes.count_planes; i++) {
        uint64_t kind;
        prop(fd, ids[i], DRM_MODE_OBJECT_PLANE, "type", &kind);
        if (kind == 1)
            o.plane = ids[i]; // DRM_PLANE_TYPE_PRIMARY
    }
    REQUIRE(o.plane && o.mode.clock && o.mode.htotal && o.mode.vtotal);
    return o;
}

static uint32_t buffer(int fd, uint32_t pixel) {
    struct drm_mode_create_dumb b = {.width = 1280, .height = 720, .bpp = 32};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &b));
    struct drm_mode_map_dumb map = {.handle = b.handle};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map));
    void *mem = mmap(NULL, b.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, map.offset);
    REQUIRE(mem != MAP_FAILED);
    for (unsigned y = 0; y < b.height; y++) {
        uint32_t *row = (uint32_t *)((char *)mem + y * b.pitch);
        for (unsigned x = 0; x < b.width; x++)
            row[x] = pixel;
    }
    REQUIRE(!munmap(mem, b.size));
    struct drm_mode_fb_cmd fb = {.width = b.width,
                                 .height = b.height,
                                 .pitch = b.pitch,
                                 .bpp = 32,
                                 .depth = 24,
                                 .handle = b.handle};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_ADDFB, &fb) && fb.fb_id);
    return fb.fb_id;
}

// A activates the output. B changes only FB_ID without ALLOW_MODESET.
static void commit(int fd, struct output o, int replace) {
    uint32_t objects[] = {o.plane, o.connector, o.crtc}, counts[] = {10, 1, 2};
    const char *names[] = {"FB_ID",  "CRTC_ID", "CRTC_X", "CRTC_Y", "CRTC_W",
                           "CRTC_H", "SRC_X",   "SRC_Y",  "SRC_W",  "SRC_H"};
    uint32_t ids[13];
    uint64_t values[] = {o.fb, o.crtc, 0, 0, 1280, 720, 0, 0, 1280 << 16, 720 << 16, o.crtc, 1, 0};
    if (replace)
        counts[0] = 1;
    for (unsigned i = 0; i < counts[0]; i++)
        ids[i] = prop(fd, o.plane, DRM_MODE_OBJECT_PLANE, names[i], NULL);
    if (!replace) {
        struct drm_mode_create_blob blob = {.data = PTR(&o.mode), .length = sizeof(o.mode)};
        REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob));
        ids[10] = prop(fd, o.connector, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", NULL);
        ids[11] = prop(fd, o.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", NULL);
        ids[12] = prop(fd, o.crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", NULL);
        values[12] = blob.blob_id;
    }
    struct drm_mode_atomic a = {.flags = replace ? 0 : DRM_MODE_ATOMIC_ALLOW_MODESET,
                                .count_objs = replace ? 1 : 3,
                                .objs_ptr = PTR(objects),
                                .count_props_ptr = PTR(counts),
                                .props_ptr = PTR(ids),
                                .prop_values_ptr = PTR(values)};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_ATOMIC, &a));
}

// Every scored boundary is held until the host finishes its independent dump.
static void observe(int fd, struct output o, const char *phase, int check) {
    struct drm_mode_crtc c = {.crtc_id = o.crtc};
    struct drm_mode_get_plane p = {.plane_id = o.plane};
    uint64_t active, route;
    prop(fd, o.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &active);
    prop(fd, o.connector, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &route);
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &c) && !ioctl(fd, DRM_IOCTL_MODE_GETPLANE, &p));
    printf("STATE %s pid=%d connector=%u route=%lu crtc=%u active=%lu valid=%u mode=%ux%u clock=%u "
           "totals=%ux%u plane=%u attached=%u fb=%u/%u\n",
           phase, getpid(), o.connector, (unsigned long)route, o.crtc, (unsigned long)active,
           c.mode_valid, c.mode.hdisplay, c.mode.vdisplay, c.mode.clock, c.mode.htotal,
           c.mode.vtotal, p.plane_id, p.crtc_id, c.fb_id, p.fb_id);
    if (check) {
        REQUIRE(active == 1 && route == o.crtc && c.mode_valid && p.crtc_id == o.crtc &&
                c.fb_id == o.fb && p.fb_id == o.fb);
        REQUIRE(!memcmp(&c.mode, &o.mode, offsetof(struct drm_mode_modeinfo, vrefresh)) &&
                c.mode.flags == o.mode.flags);
    }
    printf("CAPTURE %s\n", phase);
    char ack;
    REQUIRE(read(0, &ack, 1) == 1 && ack == '!');
}

static void reap(pid_t pid) {
    int status;
    REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
}

static void trial(int early) {
    int ready[2], stop[2];
    REQUIRE(!pipe(ready) && !pipe(stop));
    pid_t a = fork(); // Neither process has opened DRM yet.
    REQUIRE(a >= 0);
    if (!a) {
        close(ready[0]);
        close(stop[1]);
        int fd = card();
        struct output o = select_output(fd);
        o.fb = buffer(fd, 0x224466);
        commit(fd, o, 0);
        observe(fd, o, "initial", 1);
        REQUIRE(!ioctl(fd, DRM_IOCTL_DROP_MASTER, 0));
        master(fd, 0);
        long start = ms();
        REQUIRE(!usleep(1000000));
        long elapsed = ms() - start;
        REQUIRE(elapsed >= 870);
        printf("DROP held_ms=%ld\n", elapsed);
        observe(fd, o, "retained", 1);
        REQUIRE(write(ready[1], &o, sizeof(o)) == sizeof(o));
        char byte;
        REQUIRE(read(stop[0], &byte, 1) == 1);
        master(fd, 0);
        REQUIRE(!close(fd));
        _exit(0);
    }
    close(ready[1]);
    close(stop[0]);
    struct output o;
    REQUIRE(read(ready[0], &o, sizeof(o)) == sizeof(o));
    int fd = card();
    observe(fd, o, "acquired", 1);
    if (!early) {
        uint32_t old = o.fb;
        o.fb = buffer(fd, 0xcc8844);
        REQUIRE(o.fb != old);
        commit(fd, o, 1);
        observe(fd, o, "replaced", 1);
    }
    REQUIRE(write(stop[1], "x", 1) == 1);
    reap(a);
    close(ready[0]);
    close(stop[1]);
    master(fd, 1);
    observe(fd, o, early ? "early" : "exited", !early);
    struct drm_mode_crtc off = {.crtc_id = o.crtc};
    REQUIRE(!ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &off));
    REQUIRE(!close(fd));
    fd = card();
    struct drm_mode_get_plane p = {.plane_id = o.plane};
    uint64_t active;
    prop(fd, o.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &active);
    REQUIRE(!active && !ioctl(fd, DRM_IOCTL_MODE_GETPLANE, &p) && !p.fb_id && !p.crtc_id);
    REQUIRE(!close(fd));
    puts("CLEAN fresh-master");
}

int main(void) {
    if (getpid() != 1)
        return 2;
    setbuf(stdout, NULL);
    REQUIRE(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL));
    int tty = open("/dev/ttyAMA0", O_RDWR | O_NOCTTY);
    REQUIRE(tty >= 0 && dup2(tty, 0) == 0 && dup2(tty, 1) == 1);
    struct termios t;
    REQUIRE(!tcgetattr(0, &t));
    cfmakeraw(&t);
    REQUIRE(!tcsetattr(0, TCSANOW, &t));
    const char *modules[] = {
        "drm", "drm_kms_helper", "drm_shmem_helper", "virtio_dma_buf", "virtio-gpu", NULL};
    for (int i = 0; modules[i]; i++) {
        int fd = open(modules[i], O_RDONLY);
        REQUIRE(fd >= 0);
        const char *params = !strcmp(modules[i], "drm_kms_helper") ? "fbdev_emulation=0" : "";
        REQUIRE(!syscall(SYS_finit_module, fd, params, 0));
        close(fd);
    }
    for (int i = 0; i < 100 && access(CARD, F_OK); i++)
        usleep(50000);
    REQUIRE(!chown(CARD, 1000, 1000));
    pid_t b = fork();
    REQUIRE(b >= 0);
    if (!b) {
        REQUIRE(!setgroups(0, NULL) && !setgid(1000) && !setuid(1000));
        trial(0);
        trial(1);
        _exit(0);
    }
    reap(b);
    puts("DONE");
    reboot(RB_POWER_OFF);
    return 1;
}
