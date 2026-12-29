// SPDX-License-Identifier: MIT
// Only compare against complete, pinned public ARM64 reference images.
#pragma once
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <vulkan/vulkan.h>

static int owned(struct link_map *map, void *address, const char *name) {
    Dl_info info;
    void *owner = NULL;
    return address && dladdr1(address, &info, &owner, RTLD_DL_LINKMAP) && owner == map &&
           info.dli_saddr == address && info.dli_sname && !strcmp(info.dli_sname, name);
}

static int visible(FILE *file, const unsigned char *ref, size_t size) {
    if (fseek(file, 0, SEEK_SET))
        return 0;
    unsigned char buf[8192];
    int ok = 1;
    while (size && ok) {
        size_t n = size < sizeof buf ? size : sizeof buf;
        ok = fread(buf, 1, n, file) == n && !memcmp(buf, ref, n);
        size -= n;
        ref += n;
    }
    ok = ok && fgetc(file) == EOF && !ferror(file);
    return ok;
}

// Match its headers before using the loaded object's executable extent.
static const Elf64_Phdr *layout(void *handle, const unsigned char *ref, size_t size) {
    const Elf64_Ehdr *eh = (const void *)ref;
    const Elf64_Phdr *ph = NULL, *rx = NULL;
    int n = dlinfo(handle, RTLD_DI_PHDR, &ph);
    if (n <= 0 || n > 32 || !ph || eh->e_machine != EM_AARCH64 || eh->e_type != ET_DYN ||
        n != eh->e_phnum || eh->e_phentsize != sizeof(*ph) || eh->e_phoff > size ||
        n * sizeof(*ph) > size - eh->e_phoff || memcmp(ph, ref + eh->e_phoff, n * sizeof(*ph)))
        return NULL;
    for (int i = 0; i < n; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X))
            continue;
        if (rx || ph[i].p_flags != (PF_R | PF_X))
            return NULL;
        rx = &ph[i];
    }
    if (!rx || rx->p_filesz != rx->p_memsz || rx->p_offset > size ||
        rx->p_filesz > size - rx->p_offset)
        return NULL;
    return rx;
}

static const char *compare_rx(void *handle, struct link_map *map, void *create, void *enumerate,
                              const unsigned char *ref, size_t size, const Elf64_Phdr **out) {
    const Elf64_Phdr *rx = layout(handle, ref, size);
    if (!rx)
        return "layout";
    uintptr_t start = map->l_addr + rx->p_vaddr;
    if ((uintptr_t)create - start >= rx->p_filesz || (uintptr_t)enumerate - start >= rx->p_filesz)
        return "containment";
    if (memcmp((const void *)start, ref + rx->p_offset, rx->p_filesz))
        return "executable";
    *out = rx;
    return NULL;
}
