// SPDX-License-Identifier: MIT
// Only the two fixture-built AArch64 DSOs, with no dynamic relocations.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            printf("FAIL probe line=%d\n", __LINE__);                                              \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)
#define HOST "/run/host/usr/lib/"
#define ROOT "/sysroot/usr/lib/"
#define ALIAS HOST "demo.so"
#define REAL HOST "demo.so.1"

struct file {
    size_t size;
    unsigned char *data;
};

static struct file load(const char *path) {
    int fd = open(path, O_RDONLY);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode));
    CHECK(st.st_size >= (off_t)sizeof(Elf64_Ehdr) && st.st_size <= 1024 * 1024);
    unsigned char *data = malloc(st.st_size);
    CHECK(data && read(fd, data, st.st_size) == st.st_size);
    close(fd);
    return (struct file){(size_t)st.st_size, data};
}

static int same(struct file a, struct file b) {
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

// Require the exact generated program header layout, one readable RX
// segment and symbol containment. Never infer bytes from the owner name.
static int code(struct link_map *map, const Elf64_Phdr *ph, int n, void *symbol, struct file ref) {
    const Elf64_Ehdr *eh = (const void *)ref.data;
    if (n <= 0 || n > 32 || n != eh->e_phnum || eh->e_phentsize != sizeof(*ph) ||
        eh->e_phoff > ref.size || n * sizeof(*ph) > ref.size - eh->e_phoff ||
        memcmp(ph, ref.data + eh->e_phoff, n * sizeof(*ph)))
        return -1;
    const Elf64_Phdr *rx = NULL;
    for (int i = 0; i < n; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X))
            continue;
        if (rx || ph[i].p_flags != (PF_R | PF_X))
            return -1;
        rx = &ph[i];
    }
    if (!rx || rx->p_offset > ref.size || rx->p_filesz > ref.size - rx->p_offset ||
        rx->p_memsz != rx->p_filesz)
        return -1;
    uintptr_t start = map->l_addr + rx->p_vaddr;
    if ((uintptr_t)symbol - start >= rx->p_filesz)
        return -1;
    return !memcmp((const void *)start, ref.data + rx->p_offset, rx->p_filesz);
}

static void sample(const char *phase, void *handle, const char *name) {
    struct link_map *map = NULL;
    const Elf64_Phdr *ph = NULL;
    Dl_info owner;
    void *symbol = dlsym(handle, "demo_value");
    CHECK(symbol && dladdr(symbol, &owner) && owner.dli_saddr == symbol);
    CHECK(owner.dli_sname && !strcmp(owner.dli_sname, "demo_value"));
    CHECK(!dlinfo(handle, RTLD_DI_LINKMAP, &map) && map &&
          map->l_addr == (uintptr_t)owner.dli_fbase);
    CHECK(!strcmp(map->l_name, name) && !strcmp(owner.dli_fname, name));
    int n = dlinfo(handle, RTLD_DI_PHDR, &ph);
    struct file a = load("/A"), b = load("/B"), visible = load(name);
    int x = code(map, ph, n, symbol, a), y = code(map, ph, n, symbol, b);
    if (x < 0 || y < 0) {
        puts("FAIL unsupported ELF layout");
        exit(1);
    }
    CHECK(x + y == 1 && same(visible, a) + same(visible, b) == 1);
    int value = ((int (*)(void))symbol)();
    printf("DSO %s owner=%s:demo_value visible=%c rx=%c return=%d\n", phase, owner.dli_fname,
           same(visible, a) ? 'A' : 'B', x ? 'A' : 'B', value);
    free(a.data);
    free(b.data);
    free(visible.data);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    CHECK(argc == 2 && getuid() == 1000 && geteuid() == 1000);
    void *held = dlopen(ALIAS, RTLD_NOW | RTLD_LOCAL);
    CHECK(held);
    sample(argv[1], held, ALIAS);
    if (!strcmp(argv[1], "lower")) {
        void *alias = dlopen(REAL, RTLD_NOW | RTLD_LOCAL);
        CHECK(alias && alias == held && dlsym(alias, "demo_value") == dlsym(held, "demo_value"));
        sample("alias", alias, ALIAS);
        CHECK(!dlclose(alias));
        void *other = dlopen(HOST "next", RTLD_NOW | RTLD_LOCAL);
        CHECK(other && other != held);
        sample("other", other, HOST "next");
        CHECK(!dlclose(other));
        int fd = open(ROOT "demo.so.1", O_WRONLY);
        CHECK(fd >= 0 && !close(fd));
        sample("copy", held, ALIAS);
        CHECK(!rename(ROOT "demo.so.1", ROOT "saved"));
        CHECK(!rename(ROOT "next", ROOT "demo.so.1"));
        sample("replaced", held, ALIAS);
        CHECK(!dlclose(held));
        execl("/probe", "probe", "fresh", (char *)NULL);
        CHECK(0);
    }
    CHECK(!dlclose(held));
    return 0;
}
