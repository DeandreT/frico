// SPDX-License-Identifier: MIT
// Private detached observation. Never change the discovery protocol or verdict.
#include "../../install/tests/frame_loader_origin/agreement.h"
#include "loader_refs.h"
#include <fcntl.h>

static const char *alias_target(const char *name) {
    const char *leaf = strrchr(name, '/');
    if (*name != '/' || !leaf || strcmp(leaf, "/libvulkan.so.1"))
        return "unknown";
    char *path = realpath(name, NULL);
    if (!path)
        return "unknown";
    const char *target = "other";
    if (!strcmp(path, "/run/host/usr/lib/libvulkan.so.1.4.309"))
        target = "host";
    else if (!strcmp(path, "/usr/lib/aarch64-linux-gnu/libvulkan.so.1.4.309"))
        target = "runtime";
    free(path);
    return target;
}

static void observe_loader(void *handle, void *create, void *enumerate) {
    struct link_map *map = NULL;
    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) || !map || !map->l_name)
        return;
    int owner = owned(map, create, "vkCreateInstance") &&
                owned(map, enumerate, "vkEnumerateInstanceLayerProperties");
    const char *alias = alias_target(map->l_name);
    const char *file = "unknown", *code = "unknown";
    FILE *stream = fopen(map->l_name, "rb");
    for (size_t i = 0; i < sizeof refs / sizeof refs[0]; ++i) {
        const Elf64_Phdr *rx;
        if (stream && visible(stream, refs[i].data, refs[i].size))
            file = refs[i].name;
        if (owner && !compare_rx(handle, map, create, enumerate, refs[i].data, refs[i].size, &rx))
            code = refs[i].name;
    }
    if (stream)
        fclose(stream);
    const char *home = getenv("HOME");
    if (!home || *home != '/')
        return;
    int dir = open(home, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_RDONLY);
    if (dir < 0)
        return;
    int fd = openat(dir, "loader.observation", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    close(dir);
    if (fd >= 0) {
        dprintf(fd, "LOADER alias=%s owner=%d file=%s rx=%s\n", alias, owner, file, code);
        close(fd);
    }
}
