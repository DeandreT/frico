// SPDX-License-Identifier: MIT
// Public ARM64 discovery control only. No instance, device or display.
#define _GNU_SOURCE
#include "agreement.h"

static int refused(const char *phase) {
    printf("REFUSED %s\n", phase);
    return 1;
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

    FILE *file = fopen(map->l_name, "rb");
    if (!file)
        return refused("visible");
    int match = visible(file, ref, size);
    fclose(file);
    if (!match)
        return refused("visible");
    puts("VISIBLE pinned");
    const Elf64_Phdr *rx;
    const char *error = compare_rx(handle, map, create, enumerate, ref, size, &rx);
    if (error)
        return refused(error);
    printf("RX %lx %lx %lx\n", (unsigned long)rx->p_offset, (unsigned long)rx->p_vaddr,
           (unsigned long)rx->p_filesz);
    free(ref);
    if (getchar() != 'A' || dlclose(handle))
        return refused("close");
    puts("CLOSED");
    return 0;
}
