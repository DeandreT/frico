// SPDX-License-Identifier: MIT
// Private child pipe only. Never create an instance, device or display.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#ifdef OBSERVE_LOADER
#include "observe_loader.h"
#endif

static int stop(int status) {
    printf("EARLY %d\n", status);
    return status;
}

int main(void) {
    void *loader = dlopen("libvulkan.so.1", RTLD_NOW);
    if (!loader)
        return stop(1);
    void *create = dlsym(loader, "vkCreateInstance");
    PFN_vkEnumerateInstanceLayerProperties enumerate =
        dlsym(loader, "vkEnumerateInstanceLayerProperties");
    Dl_info origin, other;
    struct stat st;
    if (!create || !enumerate || !dladdr(create, &origin) || !origin.dli_fname ||
        !dladdr((void *)enumerate, &other) || other.dli_fbase != origin.dli_fbase ||
        stat(origin.dli_fname, &st) != 0)
        return stop(2);
    printf("OWNER %llu:%llu %llx\n", (unsigned long long)st.st_dev,
           (unsigned long long)st.st_ino, (unsigned long long)(uintptr_t)create);
    fflush(stdout);
    VkLayerProperties layers[256];
    uint32_t count = 0;
    if (enumerate(&count, NULL) != VK_SUCCESS || count > 256)
        return stop(3);
    uint32_t filled = count;
    if (enumerate(&filled, layers) != VK_SUCCESS || filled != count)
        return stop(4);
    unsigned matches = 0;
    for (uint32_t i = 0; i < filled; ++i)
        matches += !strcmp(layers[i].layerName, "VK_LAYER_FROG_gamescope_wsi_aarch64");
#ifdef OBSERVE_LOADER
    observe_loader(loader, create, (void *)enumerate);
#endif
    printf("HELD %u\n", matches);
    fflush(stdout);
    char ack;
    return read(STDIN_FILENO, &ack, 1) != 1 || ack != 'A' || dlclose(loader) != 0;
}
