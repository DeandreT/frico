// SPDX-License-Identifier: MIT
// Tiny ARM64 initramfs only. All mapped data is inert.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            printf("FAIL line=%d errno=%d\n", __LINE__, errno);                                    \
            _exit(1);                                                                              \
        }                                                                                          \
    } while (0)
#define NAME "libvulkan.so.1.4.309"
#define FILEPATH "/usr/lib/" NAME
#define HOST "/run/host" FILEPATH
#define ALIAS "/run/host/usr/lib/libvulkan.so.1"
#define MERGED "/sysroot" FILEPATH
#define UPPER "/ram/upper" FILEPATH
#define LOWER "/system" FILEPATH
static const char options[] = "lowerdir=/private:/board/overlay:/system,upperdir=/ram/"
                              "upper,workdir=/ram/work,index=off,metacopy=off";

struct id {
    dev_t dev;
    ino_t ino;
};

static int open_read(const char *path) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    return fd;
}

static struct id identity(int fd, char byte) {
    struct stat st;
    char data;
    CHECK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 1);
    CHECK(pread(fd, &data, 1, 0) == 1 && data == byte);
    return (struct id){st.st_dev, st.st_ino};
}

static struct id named(const char *path) {
    int fd = open_read(path);
    struct id id = identity(fd, 'A');
    close(fd);
    return id;
}

static int equal(struct id a, struct id b) { return a.dev == b.dev && a.ino == b.ino; }

static struct id mapped(const char *p, const char *mode) {
    FILE *maps = fopen("/proc/self/maps", "r");
    CHECK(maps);
    char line[1024], perms[5], path[512];
    struct id id = {0};
    int hits = 0;
    while (fgets(line, sizeof line, maps)) {
        uintptr_t lo, hi;
        CHECK(sscanf(line, "%" SCNxPTR "-%" SCNxPTR, &lo, &hi) == 2);
        if ((uintptr_t)p < lo || (uintptr_t)p >= hi)
            continue;
        unsigned major_num, minor_num;
        uintmax_t ino, offset;
        CHECK(sscanf(line, "%*s %4s %jx %x:%x %ju %511[^\n]", perms, &offset, &major_num,
                     &minor_num, &ino, path) == 6);
        CHECK(lo == (uintptr_t)p && hi - lo == 4096 && !offset && ino);
        CHECK(!strcmp(perms, mode) && !strcmp(path, HOST));
        id = (struct id){makedev(major_num, minor_num), ino};
        hits++;
    }
    CHECK(hits == 1 && feof(maps));
    fclose(maps);
    return id;
}

static void sample(const char *phase, const char *held, struct id initial, char expected) {
    int fd = open_read(HOST);
    struct id now = identity(fd, expected);
    char *ref = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(ref != MAP_FAILED && *ref == expected && *held == 'A');
    struct id a = mapped(held, "r-xp"), b = mapped(ref, "r--p");
    printf("VIEW %s legacy=%d%d pair=%d%d stat=%d bytes=%c%c\n", phase, a.dev == now.dev,
           a.ino == now.ino, a.dev == b.dev, a.ino == b.ino, equal(initial, now), *held, *ref);
    CHECK(munmap(ref, 4096) == 0);
    close(fd);
}

static void observe(int shadow, struct id initial) {
    CHECK(setgroups(0, NULL) == 0 && setgid(1000) == 0 && setuid(1000) == 0);
    int fd = open_read(ALIAS);
    CHECK(equal(initial, identity(fd, 'A')) && equal(initial, named(HOST)));
    const char *held = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(held != MAP_FAILED);
    close(fd);
    sample(shadow ? "shadow" : "lower", held, initial, 'A');
    if (!shadow) {
        // Only the generated leaf is writable. Use the original merged mount,
        // never the read-only host bind. Opening for write triggers copy-up.
        int writer = open(MERGED, O_WRONLY);
        CHECK(writer >= 0);
        sample("copy", held, initial, 'A');
        CHECK(pwrite(writer, "B", 1, 0) == 1 && fsync(writer) == 0);
        close(writer);
        sample("changed", held, initial, 'B');
    }
    CHECK(munmap((void *)held, 4096) == 0);
}

static void trial(int shadow) {
    int dynamic = access("/probe", X_OK) == 0;
    CHECK(mkdir("/ram/upper", 0755) == 0 && mkdir("/ram/work", 0755) == 0);
    CHECK(mkdir("/ram/upper/usr", 0755) == 0 && mkdir("/ram/upper/usr/lib", 0755) == 0);
    if (shadow) {
        int fd = open(UPPER, O_CREAT | O_EXCL | O_WRONLY, 0644);
        CHECK(fd >= 0 && write(fd, "A", 1) == 1);
        close(fd);
    }
    if (dynamic) {
        CHECK(chown("/ram/upper/usr/lib", 1000, 1000) == 0);
        if (shadow)
            CHECK(rename("/ram/shadow", "/ram/upper/usr/lib/demo.so.1") == 0);
        else
            CHECK(rename("/ram/next", "/ram/upper/usr/lib/next") == 0);
    }
    CHECK(mount("overlay", "/sysroot", "overlay", 0, options) == 0);
    FILE *mounts = fopen("/proc/self/mounts", "r");
    CHECK(mounts);
    char line[1024];
    while (fgets(line, sizeof line, mounts))
        if (strstr(line, " /sysroot overlay "))
            printf("OVERLAY %s", line);
    fclose(mounts);
    CHECK(mount("/sysroot/usr", "/run/host/usr", NULL, MS_BIND, NULL) == 0);
    CHECK(mount(NULL, "/run/host/usr", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) == 0);
    struct id lower = named(LOWER), merged = named(MERGED);
    CHECK(equal(lower, named("/system/usr/lib/libvulkan.so.1")));
    CHECK(equal(merged, named(ALIAS)));
    CHECK(access(UPPER, F_OK) == 0 ? shadow : (!shadow && errno == ENOENT));
    printf("BEFORE shadow=%d lower-merged=%d%d\n", shadow, lower.dev == merged.dev,
           lower.ino == merged.ino);
    if (!shadow) {
        CHECK(umount2("/system", MNT_DETACH) == 0 && umount2("/ram", MNT_DETACH) == 0);
        CHECK(access(LOWER, F_OK) < 0 && errno == ENOENT);
    }
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (dynamic) {
            CHECK(setgroups(0, NULL) == 0 && setgid(1000) == 0 && setuid(1000) == 0);
            execl("/probe", "probe", shadow ? "shadow" : "lower", (char *)NULL);
            CHECK(0);
        }
        observe(shadow, merged);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(umount("/run/host/usr") == 0 && umount("/sysroot") == 0);
    if (shadow) {
        CHECK(rename("/ram/upper", "/ram/old-upper") == 0);
        CHECK(rename("/ram/work", "/ram/old-work") == 0);
    }
}

static void attach(const char *image, const char *loop, int verify) {
    int fd = open_read(image);
    if (verify) {
        // Same fs-verity v1 SHA-256 / 4 KiB profile as full/src/storage.rs.
        uint32_t arg[32] = {1, 1, 4096};
        struct {
            uint16_t algorithm, size;
            unsigned char hash[32];
        } digest = {0, 32, {0}};
        unsigned char expected[32];
        int pin = open_read("/pin");
        CHECK(read(pin, expected, 32) == 32);
        close(pin);
        CHECK(ioctl(fd, 0x40806685UL, arg) == 0 && ioctl(fd, 0xc0046686UL, &digest) == 0);
        CHECK(digest.algorithm == 1 && digest.size == 32 && !memcmp(digest.hash, expected, 32));
    }
    int dev = open_read(loop);
    CHECK(ioctl(dev, 0x4c00, fd) == 0);
    close(dev);
    close(fd);
}

int main(void) {
    if (getpid() != 1 || access("/generated-origin-init", F_OK))
        return 1;
    setbuf(stdout, NULL);
    CHECK(mount("proc", "/proc", "proc", 0, NULL) == 0);
    CHECK(mount("sysfs", "/sys", "sysfs", 0, NULL) == 0);
    CHECK(mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) == 0);
    for (int i = 0;; i++) {
        char path[32];
        snprintf(path, sizeof path, "/%d.ko", i);
        if (access(path, F_OK))
            break;
        int fd = open_read(path);
        CHECK(syscall(SYS_finit_module, fd, "", 0) == 0);
        close(fd);
    }
    for (int i = 0; i < 100 && access("/dev/vda", F_OK); i++)
        usleep(50000);
    CHECK(mount("/dev/vda", "/ram", "ext4", MS_NODEV | MS_NOSUID, "errors=remount-ro") == 0);
    attach("/ram/frame.btrfs", "/dev/loop0", 1);
    attach("/board.ext4", "/dev/loop1", 0);
    CHECK(mount("/dev/loop0", "/system", "btrfs", MS_RDONLY | MS_NODEV,
                "rescue=nologreplay,subvolid=5") == 0);
    CHECK(mount("/dev/loop1", "/board", "ext4", MS_RDONLY | MS_NODEV, "noload") == 0);
    FILE *info = fopen("/sys/module/overlay/parameters/xino_auto", "r");
    printf("VERIFIED xino_auto=%c\n", info ? fgetc(info) : '?');
    if (info)
        fclose(info);
    trial(1);
    trial(0);
    sync();
    puts("ORIGIN_OK");
    reboot(RB_POWER_OFF);
    return 1;
}
