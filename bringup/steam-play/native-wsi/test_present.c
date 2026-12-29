// SPDX-License-Identifier: MIT
// Exercise the actual helpers without opening a display or creating a Vulkan instance.
#define main unused_graphics_client
#include "present.c"
#undef main

static int scenario, calls;
static VkSemaphore pending;
static unsigned phase;

static VkResult enumerate(VkPhysicalDevice gpu, const char *layer, uint32_t *count,
                          VkExtensionProperties *out) {
    REQUIRE(!gpu && !layer);
    if (!out) {
        REQUIRE(calls++ == 0);
        *count = scenario == 2 ? 513 : scenario == 3 ? 0 : 2;
        return VK_SUCCESS;
    }
    REQUIRE(calls++ == 1 && *count == 2);
    strcpy(out[0].extensionName, VK_KHR_SWAPCHAIN_EXTENSION_NAME);
    if (scenario == 4)
        *count = 1;
    else if (scenario == 5)
        return VK_INCOMPLETE;
    else if (scenario != 6)
        strcpy(out[1].extensionName, scenario ? VK_GOOGLE_DISPLAY_TIMING_EXTENSION_NAME : "VK_other");
    // Like vkroots, leave the caller's capacity untouched on success.
    return VK_SUCCESS;
}

static VkResult submit(VkQueue queue, uint32_t n, const VkSubmitInfo *s, VkFence fence) {
    REQUIRE(queue && n == 1 && fence && s->commandBufferCount == 1 && *s->pCommandBuffers);
    REQUIRE(!pending && s->signalSemaphoreCount == 1);
    pending = *s->pSignalSemaphores;
    REQUIRE(pending == (VkSemaphore)(uintptr_t)(phase + 1));
    return VK_SUCCESS;
}

static VkResult present(VkQueue queue, const VkPresentInfoKHR *p) {
    REQUIRE(queue && pending && p->waitSemaphoreCount == 1 && *p->pWaitSemaphores == pending);
    REQUIRE(p->swapchainCount == 1 && *p->pSwapchains && *p->pImageIndices == phase);
    REQUIRE((p->pNext != NULL) == (phase == 1));
    pending = VK_NULL_HANDLE;
    return VK_SUCCESS;
}

int main(int argc, char **argv) {
    REQUIRE(argc == 2);
    if (!strcmp(argv[1], "loader")) {
        void *loader = dlopen("libvulkan.so.1", RTLD_NOW);
        REQUIRE(loader);
        V(vkCreateInstance);
        report_loader(vkCreateInstance);
        REQUIRE(dlclose(loader) == 0);
        return 0;
    }
    scenario = atoi(argv[1]);
    int timing = has_timing(enumerate, VK_NULL_HANDLE);
    if (scenario >= 2)
        return 2; // The rejection controls must exit via REQUIRE, never reach here.
    REQUIRE(calls == 2 && timing == scenario);
    for (phase = 0; phase < 2; phase++) {
        VkPresentTimesInfoGOOGLE times = {.sType = VK_STRUCTURE_TYPE_PRESENT_TIMES_INFO_GOOGLE};
        REQUIRE(submit_present(submit, present, (VkQueue)1, (VkCommandBuffer)2, (VkFence)3,
                               (VkSemaphore)(uintptr_t)(phase + 1), (VkSwapchainKHR)4, phase,
                               phase ? &times : NULL));
        REQUIRE(!pending);
    }
    return 0;
}
