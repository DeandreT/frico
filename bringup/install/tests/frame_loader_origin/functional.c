// SPDX-License-Identifier: MIT
// Public ARM64 discovery control only. No instance, device or display.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <vulkan/vulkan.h>

static int refused(const char *phase) {
    printf("REFUSED %s\n", phase);
    return 1;
}

static int owned(struct link_map *map, void *address, const char *name) {
    Dl_info info;
    void *owner = NULL;
    return address && dladdr1(address, &info, &owner, RTLD_DL_LINKMAP) && owner == map &&
           info.dli_saddr == address && info.dli_sname && !strcmp(info.dli_sname, name);
}

static int visible(const char *path, const unsigned char *ref, size_t size) {
    FILE *file = fopen(path, "rb");
    if (!file)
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
    fclose(file);
    return ok;
}

// The parent supplies only a complete SHA-256-pinned public image.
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

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    uint32_t size;
    if (argc != 2 || fread(&size, sizeof size, 1, stdin) != 1 || size < sizeof(Elf64_Ehdr) ||
        size > 1024 * 1024)
        return refused("reference");
    unsigned char *ref = malloc(size);
    if (!ref || fread(ref, 1, size, stdin) != size)
        return refused("reference");

    void *handle = dlopen("libvulkan.so.1", RTLD_NOW);
    struct link_map *map = NULL;
    if (!handle || dlinfo(handle, RTLD_DI_LINKMAP, &map) || !map || strcmp(map->l_name, argv[1]))
        return refused("selection");
    puts("SELECTED libvulkan.so.1");
    void *create = dlsym(handle, "vkCreateInstance");
    void *enumerate = dlsym(handle, "vkEnumerateInstanceLayerProperties");
    if (!owned(map, create, "vkCreateInstance") ||
        !owned(map, enumerate, "vkEnumerateInstanceLayerProperties"))
        return refused("owner");
    puts("OWNER vkCreateInstance vkEnumerateInstanceLayerProperties");

    VkLayerProperties layers[256];
    PFN_vkEnumerateInstanceLayerProperties list = (PFN_vkEnumerateInstanceLayerProperties)enumerate;
    uint32_t count = 0;
    if (list(&count, NULL) != VK_SUCCESS || count > 256)
        return refused("count");
    uint32_t filled = count;
    if (list(&filled, layers) != VK_SUCCESS || filled != count)
        return refused("enumeration");
    unsigned matches = 0;
    for (uint32_t i = 0; i < filled; i++)
        matches += !strcmp(layers[i].layerName, "VK_LAYER_FROG_gamescope_wsi_aarch64");
    printf("LISTED %u\n", matches);

    if (!visible(map->l_name, ref, size))
        return refused("visible");
    puts("VISIBLE pinned");
    const Elf64_Phdr *rx = layout(handle, ref, size);
    if (!rx)
        return refused("layout");
    uintptr_t start = map->l_addr + rx->p_vaddr;
    if ((uintptr_t)create - start >= rx->p_filesz || (uintptr_t)enumerate - start >= rx->p_filesz)
        return refused("containment");
    if (memcmp((const void *)start, ref + rx->p_offset, rx->p_filesz))
        return refused("executable");
    printf("RX %lx %lx %lx\n", (unsigned long)rx->p_offset, (unsigned long)rx->p_vaddr,
           (unsigned long)rx->p_filesz);
    free(ref);
    if (getchar() != 'A' || dlclose(handle))
        return refused("close");
    puts("CLOSED");
    return 0;
}
