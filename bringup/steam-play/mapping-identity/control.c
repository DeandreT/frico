// SPDX-License-Identifier: MIT
// Self-only Linux file identity control. No mapped bytes are executed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "failed: %s\n", #expr);                                                \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static const char original[] = "generated file A";
static const char changed[] = "generated file B";

struct id {
    dev_t dev;
    ino_t ino;
};

struct row {
    struct id id;
    uintptr_t start, end;
    bool name;
};

static struct id identity(struct stat st) { return (struct id){st.st_dev, st.st_ino}; }

static bool same(struct id a, struct id b) { return a.dev == b.dev && a.ino == b.ino; }

static int create(const char *name, const char *data) {
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, data, sizeof original) == sizeof original);
    CHECK(close(fd) == 0);
    fd = open(name, O_RDONLY | O_NOFOLLOW);
    CHECK(fd >= 0);
    return fd;
}

static struct row mapping(void *base, size_t page, const char *path, const char *mode) {
    FILE *maps = fopen("/proc/self/maps", "r");
    CHECK(maps);
    char *line = NULL;
    size_t capacity = 0;
    struct row result = {0};
    unsigned hits = 0;
    while (getline(&line, &capacity, maps) >= 0) {
        uintptr_t start, end;
        CHECK(sscanf(line, "%" SCNxPTR "-%" SCNxPTR, &start, &end) == 2);
        if ((uintptr_t)base < start || (uintptr_t)base >= end)
            continue;
        char perms[5];
        unsigned maj, min;
        uintmax_t offset, ino;
        int pos = 0;
        CHECK(sscanf(line, "%*s %4s %jx %x:%x %ju %n", perms, &offset, &maj, &min, &ino, &pos) ==
              5);
        CHECK(pos > 0 && start == (uintptr_t)base && end - start == page);
        CHECK(!strcmp(perms, mode) && !offset && ino);
        line[strcspn(line, "\n")] = 0;
        result = (struct row){{makedev(maj, min), ino}, start, end, !strcmp(line + pos, path)};
        hits++;
    }
    CHECK(feof(maps) && !ferror(maps) && hits == 1);
    free(line);
    CHECK(fclose(maps) == 0);
    return result;
}

// Do not let a single matching span mask another mapping or an ambiguous hit.
static bool spans(const struct row *rows, size_t n, struct id reference, uintptr_t address) {
    size_t hits = 0;
    for (size_t i = 0; i < n; i++) {
        if (!rows[i].name || !same(rows[i].id, reference))
            return false;
        hits += rows[i].start <= address && address < rows[i].end;
    }
    return hits == 1;
}

static void records(void) {
    struct id ref = {makedev(0, 0x1234), 42};
    struct row rows[] = {{ref, 100, 200, true}, {ref, 300, 400, true}};
    CHECK(spans(rows, 2, ref, 100));
    CHECK(!spans(rows, 2, ref, 200));
    rows[1].id.dev = makedev(0, 0x1235);
    CHECK(!spans(rows, 2, ref, 100)); // Equal inode, different device.
    rows[1] = rows[0];
    CHECK(!spans(rows, 2, ref, 100)); // Two hits.
    // Different stat origins with the same visible VMA tuple: even one
    // address hit cannot select the backing layer.
    struct id origins[] = {{makedev(0, 61), 42}, {makedev(0, 62), 42}};
    size_t matches = 0;
    for (size_t i = 0; i < 2; i++)
        matches += spans(rows, 1, rows[i].id, 100);
    CHECK(!same(origins[0], origins[1]) && matches == 2);
    puts("generated: mixed-device rejected, missing/duplicate address rejected, identical tuples "
         "indistinguishable");
}

static void sample(const char *label, const char *path, void *held, size_t page, struct id owner,
                   bool expect_same, bool expect_bytes, bool expect_name) {
    struct row live = mapping(held, page, path, "r-xp");
    CHECK(live.name == expect_name);
    int fd = open("candidate", O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        CHECK(errno == ENOENT && !strcmp(label, "lost") && !live.name);
        puts("lost: name absent, no reference");
        return;
    }
    struct stat opened, named, origin;
    CHECK(fstat(fd, &opened) == 0 && S_ISREG(opened.st_mode));
    CHECK(stat("candidate", &named) == 0 && stat("origin", &origin) == 0);
    struct id file = identity(opened);
    bool stable = same(file, identity(named));
    bool fixed = same(file, identity(origin));
    bool owned = same(file, owner);
    char data[sizeof original];
    CHECK(opened.st_size == sizeof data && pread(fd, data, sizeof data, 0) == sizeof data);
    bool bytes = !memcmp(data, original, sizeof data);
    // Map even negative controls to expose exactly which comparisons disagree.
    void *ref = mmap(NULL, page, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(ref != MAP_FAILED && ref != held);
    struct row witness = mapping(ref, page, path, "r--p");
    CHECK(witness.name && stable && !memcmp(ref, data, sizeof data));
    bool pair = same(live.id, witness.id);
    uintptr_t address = (uintptr_t)held + 1;
    bool hit = live.start <= address && address < live.end;
    printf("%s: legacy(dev,ino)=%d%d maps(dev,ino)=%d%d stat=%d origin=%d owner=%d "
           "path=%d bytes=%d address=%d\n",
           label, live.id.dev == file.dev, live.id.ino == file.ino, live.id.dev == witness.id.dev,
           live.id.ino == witness.id.ino, stable, fixed, owned, live.name, bytes, hit);
    CHECK(pair == expect_same && fixed == expect_same && owned == expect_same);
    CHECK(bytes == expect_bytes && hit && spans(&live, 1, witness.id, address) == expect_same);
    CHECK(munmap(ref, page) == 0 && close(fd) == 0);
}

int main(void) {
    char dir[] = "identity-XXXXXX";
    CHECK(mkdtemp(dir) && chdir(dir) == 0);
    long size = sysconf(_SC_PAGESIZE);
    CHECK(size > 0);
    size_t page = (size_t)size;
    records();
    int fd = create("candidate", original);
    CHECK(link("candidate", "origin") == 0);
    char *path = realpath("candidate", NULL);
    struct stat st;
    CHECK(path && fstat(fd, &st) == 0);
    struct id owner = identity(st);
    void *held = mmap(NULL, page, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(held != MAP_FAILED && !memcmp(held, original, sizeof original));
    sample("exact", path, held, page, owner, true, true, true);
    int writer = open("candidate", O_WRONLY);
    CHECK(writer >= 0 && write(writer, changed, sizeof changed) == sizeof changed);
    sample("in-place", path, held, page, owner, true, false, true);
    CHECK(pwrite(writer, original, sizeof original, 0) == sizeof original && close(writer) == 0);
    CHECK(rename("candidate", "moved") == 0);
    sample("lost", path, held, page, owner, false, false, false);
    CHECK(close(create("candidate", changed)) == 0);
    sample("different", path, held, page, owner, false, false, false);
    CHECK(close(create("replacement", original)) == 0);
    CHECK(rename("replacement", "candidate") == 0);
    sample("identical-copy", path, held, page, owner, false, true, false);
    CHECK(unlink("moved") == 0);
    sample("unlinked", path, held, page, owner, false, true, false);
    CHECK(munmap(held, page) == 0 && close(fd) == 0);
    free(path);
    CHECK(unlink("candidate") == 0 && unlink("origin") == 0);
    CHECK(chdir("..") == 0 && rmdir(dir) == 0);
    return 0;
}
