// SPDX-License-Identifier: MIT
// Test client. Resolve the runtime's native libraries; never link host drivers.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define VK_USE_PLATFORM_XCB_KHR
#include <dlfcn.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

enum { W = 800, H = 600, BYTES = W * H * 4 };
#define REQUIRE(x)                                                                                 \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "PROBE error %d\n", __LINE__);                                         \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)
#define VK(x) REQUIRE((x) == VK_SUCCESS)
#define LOAD(lib, fn)                                                                              \
    __typeof__(&fn) fn = dlsym(lib, #fn);                                                          \
    REQUIRE(fn)
#define V(fn) LOAD(loader, fn)
#define X(fn) LOAD(xcb, fn)

static uint64_t now(void) {
    struct timespec ts;
    REQUIRE(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void report_loader(PFN_vkCreateInstance create) {
    Dl_info origin;
    struct stat provider;
    REQUIRE(dladdr((void *)create, &origin) && origin.dli_fname &&
            stat(origin.dli_fname, &provider) == 0);
    printf("PROBE loader %llu:%llu\n", (unsigned long long)provider.st_dev,
           (unsigned long long)provider.st_ino);
}

static int has_timing(PFN_vkEnumerateDeviceExtensionProperties enumerate, VkPhysicalDevice gpu) {
    // vkroots append can leave the input capacity unchanged even on success.
    VkExtensionProperties ext[512] = {0};
    uint32_t count = 0;
    VK(enumerate(gpu, NULL, &count, NULL));
    REQUIRE(count > 0 && count <= sizeof(ext) / sizeof(ext[0]));
    uint32_t filled = count;
    VK(enumerate(gpu, NULL, &filled, ext));
    REQUIRE(filled == count);
    int timing = 0;
    for (uint32_t i = 0; i < count; i++) {
        REQUIRE(ext[i].extensionName[0] &&
                memchr(ext[i].extensionName, 0, sizeof(ext[i].extensionName)));
        timing |= !strcmp(ext[i].extensionName, VK_GOOGLE_DISPLAY_TIMING_EXTENSION_NAME);
    }
    return timing;
}

static uint64_t submit_present(PFN_vkQueueSubmit submit, PFN_vkQueuePresentKHR present,
                               VkQueue queue, VkCommandBuffer cmd, VkFence fence, VkSemaphore ready,
                               VkSwapchainKHR chain, uint32_t index,
                               const VkPresentTimesInfoGOOGLE *times) {
    VK(submit(queue, 1,
              &(VkSubmitInfo){.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
                              .commandBufferCount = 1,
                              .pCommandBuffers = &cmd,
                              .signalSemaphoreCount = 1,
                              .pSignalSemaphores = &ready},
              fence));
    uint64_t before = now();
    VK(present(queue, &(VkPresentInfoKHR){.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR,
                                          .pNext = times,
                                          .waitSemaphoreCount = 1,
                                          .pWaitSemaphores = &ready,
                                          .swapchainCount = 1,
                                          .pSwapchains = &chain,
                                          .pImageIndices = &index}));
    return before;
}

static void feedback(PFN_vkGetPastPresentationTimingGOOGLE get, VkDevice device,
                     VkSwapchainKHR chain, uint32_t id, uint64_t before) {
    if (!get)
        return;
    uint64_t end = now() + 1000000000;
    do {
        // This layer consumes the input count. Ask with zero, then fetch
        // exactly one pending record for our one outstanding presentation.
        uint32_t count = 0;
        VK(get(device, chain, &count, NULL));
        if (count) {
            VkPastPresentationTimingGOOGLE t;
            REQUIRE(count == 1);
            VK(get(device, chain, &count, &t));
            REQUIRE(count == 1);
            printf("PROBE timing %u %u %d\n", id, t.presentID,
                   t.actualPresentTime >= before && t.actualPresentTime <= now());
            return;
        }
        usleep(20000);
    } while (now() < end);
}

int main(int argc, char **argv) {
    // The seat guard lives outside pressure-vessel's private /run.
    REQUIRE(argc == 2 && getuid() == 1000 && !access("/run/host/usr/lib/os-release", R_OK));
    REQUIRE(getenv("DISPLAY") && !strcmp(getenv("DISPLAY"), ":1"));
    unsigned long tag = strtoul(argv[1], NULL, 10);
    REQUIRE(tag && tag < UINT32_MAX);
    setbuf(stdout, NULL);
    void *xcb = dlopen("libxcb.so.1", RTLD_NOW);
    void *loader = dlopen("libvulkan.so.1", RTLD_NOW);
    REQUIRE(xcb && loader);
    X(xcb_connect);
    X(xcb_connection_has_error);
    X(xcb_get_setup);
    X(xcb_setup_roots_iterator);
    X(xcb_generate_id);
    X(xcb_create_window);
    X(xcb_change_property);
    X(xcb_map_window);
    X(xcb_get_geometry);
    X(xcb_get_geometry_reply);
    X(xcb_disconnect);
    xcb_connection_t *c = xcb_connect(":1", NULL);
    REQUIRE(c && !xcb_connection_has_error(c));
    xcb_screen_t *screen = xcb_setup_roots_iterator(xcb_get_setup(c)).data;
    REQUIRE(screen && screen->width_in_pixels == W && screen->height_in_pixels == H);
    xcb_window_t window = xcb_generate_id(c);
    xcb_create_window(c, XCB_COPY_FROM_PARENT, window, screen->root, 0, 0, W, H, 0,
                      XCB_WINDOW_CLASS_INPUT_OUTPUT, screen->root_visual, 0, NULL);
    const char title[] = "FricoSwap";
    xcb_change_property(c, XCB_PROP_MODE_REPLACE, window, XCB_ATOM_WM_NAME, XCB_ATOM_STRING, 8,
                        sizeof(title) - 1, title);
    xcb_map_window(c, window);
    xcb_get_geometry_reply_t *geo = xcb_get_geometry_reply(c, xcb_get_geometry(c, window), NULL);
    REQUIRE(geo && geo->width == W && geo->height == H);
    free(geo);
    printf("PROBE xid %u\n", window);

    V(vkCreateInstance);
    report_loader(vkCreateInstance);
    V(vkCreateXcbSurfaceKHR);
    V(vkEnumeratePhysicalDevices);
    V(vkGetPhysicalDeviceProperties);
    V(vkGetPhysicalDeviceQueueFamilyProperties);
    V(vkGetPhysicalDeviceSurfaceSupportKHR);
    V(vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    V(vkGetPhysicalDeviceSurfaceFormatsKHR);
    V(vkEnumerateDeviceExtensionProperties);
    V(vkCreateDevice);
    V(vkGetDeviceProcAddr);
    V(vkGetDeviceQueue);
    V(vkCreateSwapchainKHR);
    V(vkGetSwapchainImagesKHR);
    V(vkCreateBuffer);
    V(vkGetBufferMemoryRequirements);
    V(vkGetPhysicalDeviceMemoryProperties);
    V(vkAllocateMemory);
    V(vkBindBufferMemory);
    V(vkMapMemory);
    V(vkCreateCommandPool);
    V(vkAllocateCommandBuffers);
    V(vkCreateFence);
    V(vkCreateSemaphore);
    V(vkDestroySemaphore);
    V(vkAcquireNextImageKHR);
    V(vkWaitForFences);
    V(vkResetFences);
    V(vkBeginCommandBuffer);
    V(vkCmdPipelineBarrier);
    V(vkCmdCopyBufferToImage);
    V(vkCmdCopyImageToBuffer);
    V(vkEndCommandBuffer);
    V(vkQueueSubmit);
    V(vkQueuePresentKHR);
    V(vkDeviceWaitIdle);
    V(vkDestroyFence);
    V(vkDestroyCommandPool);
    V(vkUnmapMemory);
    V(vkDestroyBuffer);
    V(vkFreeMemory);
    V(vkDestroySwapchainKHR);
    V(vkDestroyDevice);
    V(vkDestroySurfaceKHR);
    V(vkDestroyInstance);
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                             .pApplicationName = title,
                             .pEngineName = title,
                             .apiVersion = VK_API_VERSION_1_1};
    const char *ie[] = {VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_XCB_SURFACE_EXTENSION_NAME};
    VkInstance instance;
    VK(vkCreateInstance(&(VkInstanceCreateInfo){.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                                .pApplicationInfo = &app,
                                                .enabledExtensionCount = 2,
                                                .ppEnabledExtensionNames = ie},
                        NULL, &instance));
    VkSurfaceKHR surface;
    VK(vkCreateXcbSurfaceKHR(
        instance,
        &(VkXcbSurfaceCreateInfoKHR){.sType = VK_STRUCTURE_TYPE_XCB_SURFACE_CREATE_INFO_KHR,
                                     .connection = c,
                                     .window = window},
        NULL, &surface));
    uint32_t n = 1;
    VkPhysicalDevice gpu;
    VK(vkEnumeratePhysicalDevices(instance, &n, &gpu));
    REQUIRE(n == 1);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(gpu, &props);
    REQUIRE(props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU &&
            !strncmp(props.deviceName, "llvmpipe", 8));
    VkQueueFamilyProperties families[32];
    n = 32;
    vkGetPhysicalDeviceQueueFamilyProperties(gpu, &n, families);
    uint32_t family = 0;
    for (; family < n; family++) {
        VkBool32 supported;
        VK(vkGetPhysicalDeviceSurfaceSupportKHR(gpu, family, surface, &supported));
        if (supported && (families[family].queueFlags & VK_QUEUE_GRAPHICS_BIT))
            break;
    }
    REQUIRE(family < n);
    VkSurfaceCapabilitiesKHR caps;
    VK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(gpu, surface, &caps));
    VkImageUsageFlags usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    REQUIRE((caps.supportedUsageFlags & usage) == usage &&
            (caps.supportedCompositeAlpha & VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR));
    VkSurfaceFormatKHR formats[128];
    n = 128;
    VK(vkGetPhysicalDeviceSurfaceFormatsKHR(gpu, surface, &n, formats));
    uint32_t f = 0;
    for (; f < n; f++)
        if (formats[f].format == VK_FORMAT_B8G8R8A8_UNORM &&
            formats[f].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR)
            break;
    REQUIRE(f < n);
    int timing = has_timing(vkEnumerateDeviceExtensionProperties, gpu);
    const char *de[] = {VK_KHR_SWAPCHAIN_EXTENSION_NAME, VK_GOOGLE_DISPLAY_TIMING_EXTENSION_NAME};
    float priority = 1;
    VkDeviceQueueCreateInfo qi = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                  .queueFamilyIndex = family,
                                  .queueCount = 1,
                                  .pQueuePriorities = &priority};
    VkDevice device;
    VK(vkCreateDevice(gpu,
                      &(VkDeviceCreateInfo){.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                                            .queueCreateInfoCount = 1,
                                            .pQueueCreateInfos = &qi,
                                            .enabledExtensionCount = 1 + timing,
                                            .ppEnabledExtensionNames = de},
                      NULL, &device));
    PFN_vkGetPastPresentationTimingGOOGLE get =
        timing ? (PFN_vkGetPastPresentationTimingGOOGLE)vkGetDeviceProcAddr(
                     device, "vkGetPastPresentationTimingGOOGLE")
               : NULL;
    REQUIRE(!timing || get);
    VkQueue queue;
    vkGetDeviceQueue(device, family, 0, &queue);
    VkSwapchainKHR chain;
    VK(vkCreateSwapchainKHR(
        device,
        &(VkSwapchainCreateInfoKHR){.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR,
                                    .surface = surface,
                                    .minImageCount = caps.minImageCount,
                                    .imageFormat = formats[f].format,
                                    .imageColorSpace = formats[f].colorSpace,
                                    .imageExtent = {W, H},
                                    .imageArrayLayers = 1,
                                    .imageUsage = usage,
                                    .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE,
                                    .preTransform = caps.currentTransform,
                                    .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
                                    .presentMode = VK_PRESENT_MODE_FIFO_KHR,
                                    .clipped = VK_TRUE},
        NULL, &chain));
    VkImage images[16];
    n = 16;
    VK(vkGetSwapchainImagesKHR(device, chain, &n, images));
    printf("PROBE chain %u llvmpipe %d\n", window, timing);
    VkBuffer buf;
    VK(vkCreateBuffer(device,
                      &(VkBufferCreateInfo){.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                            .size = 2 * BYTES,
                                            .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                                     VK_BUFFER_USAGE_TRANSFER_DST_BIT},
                      NULL, &buf));
    VkMemoryRequirements req;
    VkPhysicalDeviceMemoryProperties mem;
    vkGetBufferMemoryRequirements(device, buf, &req);
    vkGetPhysicalDeviceMemoryProperties(gpu, &mem);
    uint32_t type = 0;
    VkMemoryPropertyFlags flags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (; type < mem.memoryTypeCount; type++)
        if ((req.memoryTypeBits & (1u << type)) &&
            (mem.memoryTypes[type].propertyFlags & flags) == flags)
            break;
    REQUIRE(type < mem.memoryTypeCount);
    VkDeviceMemory memory;
    VK(vkAllocateMemory(device,
                        &(VkMemoryAllocateInfo){.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                                .allocationSize = req.size,
                                                .memoryTypeIndex = type},
                        NULL, &memory));
    VK(vkBindBufferMemory(device, buf, memory, 0));
    uint32_t *pixels;
    VK(vkMapMemory(device, memory, 0, 2 * BYTES, 0, (void **)&pixels));
    VkCommandPool pool;
    VK(vkCreateCommandPool(
        device,
        &(VkCommandPoolCreateInfo){.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                                   .queueFamilyIndex = family},
        NULL, &pool));
    VkCommandBuffer commands[2];
    VK(vkAllocateCommandBuffers(
        device,
        &(VkCommandBufferAllocateInfo){.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                                       .commandPool = pool,
                                       .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
                                       .commandBufferCount = 2},
        commands));
    VkFence fence;
    VK(vkCreateFence(device, &(VkFenceCreateInfo){.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO},
                     NULL, &fence));
    // Each binary semaphore is signalled and consumed exactly once. The host
    // readback fence does not establish that presentation consumed its wait.
    VkSemaphore ready[2];
    for (unsigned i = 0; i < 2; i++)
        VK(vkCreateSemaphore(
            device, &(VkSemaphoreCreateInfo){.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO},
            NULL, &ready[i]));
    unsigned failed = 0;
    for (unsigned phase = 0; phase < 2; phase++) {
        uint32_t index;
        VK(vkAcquireNextImageKHR(device, chain, 60000000000ULL, VK_NULL_HANDLE, fence, &index));
        VK(vkWaitForFences(device, 1, &fence, VK_TRUE, 60000000000ULL));
        VK(vkResetFences(device, 1, &fence));
        for (unsigned y = 0; y < H; y++)
            for (unsigned x = 0; x < W; x++) {
                unsigned left = 100 + 400 * phase;
                pixels[y * W + x] =
                    (x >= left && x < left + 200 && y >= 150 && y < 450) ? 0xff00ffff : 0xffff0000;
            }
        memset(pixels + W * H, 0, BYTES);
        VkCommandBuffer cmd = commands[phase];
        VK(vkBeginCommandBuffer(cmd, &(VkCommandBufferBeginInfo){
                                         .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO}));
        VkImageMemoryBarrier b = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                                  .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                  .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                  .image = images[index],
                                  .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
                                  .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                  .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                  .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT};
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             0, 0, NULL, 0, NULL, 1, &b);
        VkBufferImageCopy copy = {.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1},
                                  .imageExtent = {W, H, 1}};
        vkCmdCopyBufferToImage(cmd, buf, b.image, b.newLayout, 1, &copy);
        b.oldLayout = b.newLayout;
        b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        b.srcAccessMask = b.dstAccessMask;
        b.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
                             0, NULL, 0, NULL, 1, &b);
        copy.bufferOffset = BYTES;
        vkCmdCopyImageToBuffer(cmd, b.image, b.newLayout, buf, 1, &copy);
        b.oldLayout = b.newLayout;
        b.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        b.srcAccessMask = b.dstAccessMask;
        b.dstAccessMask = 0;
        VkMemoryBarrier host = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
                                .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                                .dstAccessMask = VK_ACCESS_HOST_READ_BIT};
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0,
                             1, &host, 0, NULL, 1, &b);
        VK(vkEndCommandBuffer(cmd));
        VkPresentTimeGOOGLE stamp = {tag + phase, 0};
        VkPresentTimesInfoGOOGLE times = {.sType = VK_STRUCTURE_TYPE_PRESENT_TIMES_INFO_GOOGLE,
                                          .swapchainCount = 1,
                                          .pTimes = &stamp};
        uint64_t before = submit_present(vkQueueSubmit, vkQueuePresentKHR, queue, cmd, fence,
                                         ready[phase], chain, index, timing ? &times : NULL);
        VK(vkWaitForFences(device, 1, &fence, VK_TRUE, 60000000000ULL));
        VK(vkResetFences(device, 1, &fence));
        unsigned wrong = 0;
        for (unsigned i = 0; i < W * H; i++)
            wrong += pixels[i] != pixels[i + W * H];
        failed |= wrong;
        printf("PROBE frame %u %u %u %u\n", window, phase + 1, stamp.presentID, wrong);
        struct pollfd input = {STDIN_FILENO, POLLIN, 0};
        REQUIRE(poll(&input, 1, 150000) > 0 && getchar() == 'A' + (int)phase);
        feedback(get, device, chain, stamp.presentID, before);
    }
    VK(vkDeviceWaitIdle(device));
    for (unsigned i = 0; i < 2; i++)
        vkDestroySemaphore(device, ready[i], NULL);
    vkDestroyFence(device, fence, NULL);
    vkDestroyCommandPool(device, pool, NULL);
    vkUnmapMemory(device, memory);
    vkDestroyBuffer(device, buf, NULL);
    vkFreeMemory(device, memory, NULL);
    vkDestroySwapchainKHR(device, chain, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroySurfaceKHR(instance, surface, NULL);
    vkDestroyInstance(instance, NULL);
    xcb_disconnect(c);
    return failed ? 2 : 0;
}
