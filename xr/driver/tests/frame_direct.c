// SPDX-License-Identifier: MIT
// Standalone guest-only KHR_display test. The host verifies the actual scanout.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include <xf86drm.h>
#include <xf86drmMode.h>

#define REQUIRE(x)                                                                                         \
    do {                                                                                                   \
        if (!(x)) {                                                                                        \
            fprintf(stderr, "DIRECT failed: %s\n", #x);                                                    \
            exit(1);                                                                                       \
        }                                                                                                  \
    } while (0)
#define CHECK(x)                                                                                           \
    do {                                                                                                   \
        VkResult r = (x);                                                                                  \
        if (r) {                                                                                           \
            fprintf(stderr, "DIRECT %s: %d\n", #x, r);                                                     \
            exit(1);                                                                                       \
        }                                                                                                  \
    } while (0)
#define PROC(name)                                                                                         \
    PFN_vk##name name = (PFN_vk##name)vkGetInstanceProcAddr(instance, "vk" #name);                         \
    REQUIRE(name)

enum { W = 1280, H = 720, BYTES = W * H * 4 };

static void coexist(void) {
    const char *extensions[] = {"VK_KHR_surface", "VK_KHR_wayland_surface", "VK_KHR_xcb_surface",
                                "VK_KHR_xlib_surface"};
    VkInstance instance;
    CHECK(vkCreateInstance(
        &(VkInstanceCreateInfo){.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                .pApplicationInfo =
                                    &(VkApplicationInfo){.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                                                         .apiVersion = VK_API_VERSION_1_3},
                                .enabledExtensionCount = 4,
                                .ppEnabledExtensionNames = extensions},
        NULL, &instance));
    VkPhysicalDevice gpu;
    uint32_t count = 1;
    CHECK(vkEnumeratePhysicalDevices(instance, &count, &gpu));
    REQUIRE(count == 1);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(gpu, &props);
    printf("NESTED pid=%d Wayland XCB Xlib device=%s\n", getpid(), props.deviceName);
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        execl("/run/direct", "direct", "--acquire", (char *)NULL);
        _exit(127);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    REQUIRE(fd >= 0 && drmIsMaster(fd));
    close(fd);
    vkDestroyInstance(instance, NULL);
    puts("NESTED master available after release");
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    REQUIRE(getuid() == 1000 && !access("/run/frico-display-guest", F_OK));
    if (argc == 2 && !strcmp(argv[1], "--multi-client")) {
        coexist();
        return 0;
    }
    REQUIRE(argc == 1 || (argc == 2 && !strcmp(argv[1], "--acquire")));
    // Check automatic master assignment before the display-enabled instance opens its own FD.
    int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    REQUIRE(fd >= 0 && drmIsMaster(fd));
    printf("DIRECT master pid=%d\n", getpid());
    const char *extensions[] = {"VK_KHR_surface", "VK_KHR_display", "VK_EXT_direct_mode_display",
                                "VK_EXT_acquire_drm_display"};
    VkInstance instance;
    CHECK(vkCreateInstance(
        &(VkInstanceCreateInfo){.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                .pApplicationInfo =
                                    &(VkApplicationInfo){.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                                                         .apiVersion = VK_API_VERSION_1_1},
                                .enabledExtensionCount = 4,
                                .ppEnabledExtensionNames = extensions},
        NULL, &instance));
    PROC(GetDrmDisplayEXT);
    PROC(AcquireDrmDisplayEXT);
    PROC(ReleaseDisplayEXT);
    VkPhysicalDevice gpu;
    uint32_t n = 1;
    CHECK(vkEnumeratePhysicalDevices(instance, &n, &gpu));
    REQUIRE(n == 1);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(gpu, &props);
    printf("DIRECT device %s\n", props.deviceName);
    drmModeRes *res = drmModeGetResources(fd);
    REQUIRE(res && res->count_connectors == 1);
    drmModeConnector *conn = drmModeGetConnector(fd, res->connectors[0]);
    REQUIRE(conn && conn->connection == DRM_MODE_CONNECTED &&
            conn->connector_type == DRM_MODE_CONNECTOR_VIRTUAL);
    VkDisplayKHR display;
    CHECK(GetDrmDisplayEXT(gpu, fd, conn->connector_id, &display));
    REQUIRE(display);
    int other = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    REQUIRE(other >= 0 && !drmIsMaster(other));
    VkResult rejected = AcquireDrmDisplayEXT(gpu, other, display);
    printf("DIRECT non-master %d\n", rejected);
    REQUIRE(rejected == VK_ERROR_INITIALIZATION_FAILED);
    close(other);
    int acquired = dup(fd);
    REQUIRE(acquired >= 0);
    CHECK(AcquireDrmDisplayEXT(gpu, acquired, display));
    VkDisplayPropertiesKHR displays[8];
    n = 8;
    CHECK(vkGetPhysicalDeviceDisplayPropertiesKHR(gpu, &n, displays));
    REQUIRE(n == 1 && displays[0].display == display);
    printf("DIRECT native=%ux%u\n", displays[0].physicalResolution.width,
           displays[0].physicalResolution.height);
    REQUIRE(displays[0].physicalResolution.width == W && displays[0].physicalResolution.height == H);
    VkDisplayModePropertiesKHR modes[128];
    n = 128;
    CHECK(vkGetDisplayModePropertiesKHR(gpu, display, &n, modes));
    VkDisplayModeKHR mode = VK_NULL_HANDLE;
    uint32_t hz = 0;
    for (uint32_t i = 0; i < n; ++i) {
        VkDisplayModeParametersKHR p = modes[i].parameters;
        if (p.visibleRegion.width == W && p.visibleRegion.height == H) {
            mode = modes[i].displayMode;
            hz = p.refreshRate;
            break;
        }
    }
    REQUIRE(mode && hz);
    VkDisplayPlanePropertiesKHR planes[8];
    n = 8;
    CHECK(vkGetPhysicalDeviceDisplayPlanePropertiesKHR(gpu, &n, planes));
    REQUIRE(n == 1);
    VkDisplayKHR supported[8];
    n = 8;
    CHECK(vkGetDisplayPlaneSupportedDisplaysKHR(gpu, 0, &n, supported));
    REQUIRE(n == 1 && supported[0] == display);
    VkDisplayPlaneCapabilitiesKHR plane;
    CHECK(vkGetDisplayPlaneCapabilitiesKHR(gpu, mode, 0, &plane));
    REQUIRE(plane.supportedAlpha & VK_DISPLAY_PLANE_ALPHA_OPAQUE_BIT_KHR);
    printf("DIRECT acquired connector=%u mode=%dx%d@%u mHz plane=0\n", conn->connector_id, W, H, hz);
    VkSurfaceKHR surface;
    CHECK(vkCreateDisplayPlaneSurfaceKHR(
        instance,
        &(VkDisplaySurfaceCreateInfoKHR){.sType = VK_STRUCTURE_TYPE_DISPLAY_SURFACE_CREATE_INFO_KHR,
                                         .displayMode = mode,
                                         .planeStackIndex = planes[0].currentStackIndex,
                                         .transform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR,
                                         .alphaMode = VK_DISPLAY_PLANE_ALPHA_OPAQUE_BIT_KHR,
                                         .imageExtent = {W, H}},
        NULL, &surface));
    VkBool32 present;
    CHECK(vkGetPhysicalDeviceSurfaceSupportKHR(gpu, 0, surface, &present));
    REQUIRE(present);
    VkSurfaceCapabilitiesKHR caps;
    CHECK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(gpu, surface, &caps));
    REQUIRE(caps.supportedUsageFlags & VK_IMAGE_USAGE_TRANSFER_DST_BIT);
    VkSurfaceFormatKHR formats[32];
    n = 32;
    CHECK(vkGetPhysicalDeviceSurfaceFormatsKHR(gpu, surface, &n, formats));
    unsigned f = 0;
    while (f < n && (formats[f].format != VK_FORMAT_B8G8R8A8_UNORM ||
                     formats[f].colorSpace != VK_COLOR_SPACE_SRGB_NONLINEAR_KHR))
        ++f;
    REQUIRE(f < n);
    VkDevice device;
    CHECK(vkCreateDevice(
        gpu,
        &(VkDeviceCreateInfo){
            .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            .pNext =
                &(VkPhysicalDevicePresentIdFeaturesKHR){
                    .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR,
                    .presentId = VK_TRUE,
                    .pNext =
                        &(VkPhysicalDevicePresentWaitFeaturesKHR){
                            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR,
                            .presentWait = VK_TRUE}},
            .queueCreateInfoCount = 1,
            .pQueueCreateInfos =
                &(VkDeviceQueueCreateInfo){.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                           .queueCount = 1,
                                           .pQueuePriorities = (float[]){1}},
            .enabledExtensionCount = 3,
            .ppEnabledExtensionNames =
                (const char *[]){"VK_KHR_swapchain", "VK_KHR_present_id", "VK_KHR_present_wait"}},
        NULL, &device));
    PFN_vkWaitForPresentKHR wait =
        (PFN_vkWaitForPresentKHR)vkGetDeviceProcAddr(device, "vkWaitForPresentKHR");
    REQUIRE(wait);
    VkQueue queue;
    vkGetDeviceQueue(device, 0, 0, &queue);
    VkSwapchainKHR swap;
    CHECK(vkCreateSwapchainKHR(
        device,
        &(VkSwapchainCreateInfoKHR){.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR,
                                    .surface = surface,
                                    .minImageCount = caps.minImageCount,
                                    .imageFormat = formats[f].format,
                                    .imageColorSpace = formats[f].colorSpace,
                                    .imageExtent = {W, H},
                                    .imageArrayLayers = 1,
                                    .imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT,
                                    .preTransform = caps.currentTransform,
                                    .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
                                    .presentMode = VK_PRESENT_MODE_FIFO_KHR},
        NULL, &swap));
    VkImage images[16];
    n = 16;
    CHECK(vkGetSwapchainImagesKHR(device, swap, &n, images));
    REQUIRE(n >= 2);
    VkBuffer buffer;
    CHECK(vkCreateBuffer(device,
                         &(VkBufferCreateInfo){.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                               .size = BYTES,
                                               .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT},
                         NULL, &buffer));
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(device, buffer, &req);
    VkPhysicalDeviceMemoryProperties mem;
    vkGetPhysicalDeviceMemoryProperties(gpu, &mem);
    unsigned t = 0, flags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    while (t < mem.memoryTypeCount &&
           (!(req.memoryTypeBits & (1u << t)) || (mem.memoryTypes[t].propertyFlags & flags) != flags))
        ++t;
    REQUIRE(t < mem.memoryTypeCount);
    VkDeviceMemory memory;
    CHECK(vkAllocateMemory(device,
                           &(VkMemoryAllocateInfo){.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                                   .allocationSize = req.size,
                                                   .memoryTypeIndex = t},
                           NULL, &memory));
    CHECK(vkBindBufferMemory(device, buffer, memory, 0));
    void *ptr;
    CHECK(vkMapMemory(device, memory, 0, BYTES, 0, &ptr));
    VkCommandPool pool;
    CHECK(vkCreateCommandPool(
        device, &(VkCommandPoolCreateInfo){.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO}, NULL,
        &pool));
    VkFence fence;
    CHECK(vkCreateFence(device, &(VkFenceCreateInfo){.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO}, NULL,
                        &fence));
    for (unsigned frame = 0; frame < 3; ++frame) {
        uint32_t index;
        CHECK(vkAcquireNextImageKHR(device, swap, 5000000000ull, VK_NULL_HANDLE, fence, &index));
        CHECK(vkWaitForFences(device, 1, &fence, VK_TRUE, 5000000000ull));
        CHECK(vkResetFences(device, 1, &fence));
        REQUIRE(index < n);
        for (unsigned y = 0; y < H; ++y)
            for (unsigned x = 0; x < W; ++x)
                ((uint32_t *)ptr)[y * W + x] =
                    0xff000000u | (0xffu << (8 * ((x / 80 + y / 45 + frame) % 3)));
        VkCommandBuffer cmd;
        CHECK(vkAllocateCommandBuffers(
            device,
            &(VkCommandBufferAllocateInfo){.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                                           .commandPool = pool,
                                           .commandBufferCount = 1},
            &cmd));
        CHECK(vkBeginCommandBuffer(
            cmd, &(VkCommandBufferBeginInfo){.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO}));
        VkImageMemoryBarrier barrier = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                                        .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                                        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                        .image = images[index],
                                        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0,
                             NULL, 0, NULL, 1, &barrier);
        vkCmdCopyBufferToImage(
            cmd, buffer, images[index], barrier.newLayout, 1,
            &(VkBufferImageCopy){.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1},
                                 .imageExtent = {W, H, 1}});
        barrier.srcAccessMask = barrier.dstAccessMask;
        barrier.dstAccessMask = 0;
        barrier.oldLayout = barrier.newLayout;
        barrier.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0,
                             0, NULL, 0, NULL, 1, &barrier);
        CHECK(vkEndCommandBuffer(cmd));
        CHECK(vkQueueSubmit(queue, 1,
                            &(VkSubmitInfo){.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
                                            .commandBufferCount = 1,
                                            .pCommandBuffers = &cmd},
                            VK_NULL_HANDLE));
        CHECK(vkQueueWaitIdle(queue));
        uint64_t id = frame + 1;
        VkPresentIdKHR ids = {
            .sType = VK_STRUCTURE_TYPE_PRESENT_ID_KHR, .swapchainCount = 1, .pPresentIds = &id};
        CHECK(vkQueuePresentKHR(queue, &(VkPresentInfoKHR){.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR,
                                                           .pNext = &ids,
                                                           .swapchainCount = 1,
                                                           .pSwapchains = &swap,
                                                           .pImageIndices = &index}));
        CHECK(vkQueueWaitIdle(queue));
        CHECK(wait(device, swap, id, 5000000000ull));
        printf("DIRECT completed present=%llu\n", (unsigned long long)id);
        drmModeConnector *active = drmModeGetConnectorCurrent(fd, conn->connector_id);
        REQUIRE(active && active->encoder_id);
        drmModeEncoder *encoder = drmModeGetEncoder(fd, active->encoder_id);
        REQUIRE(encoder && encoder->crtc_id);
        drmModeCrtc *crtc = drmModeGetCrtc(fd, encoder->crtc_id);
        REQUIRE(crtc && crtc->mode_valid && crtc->buffer_id && crtc->width == W && crtc->height == H);
        printf("DIRECT image=%u crtc=%u fb=%u\n", index, crtc->crtc_id, crtc->buffer_id);
        drmModeFreeCrtc(crtc);
        drmModeFreeEncoder(encoder);
        drmModeFreeConnector(active);
        printf("FRAME-SCANOUT tiles%u\n", frame);
        sleep(3);
    }
    vkUnmapMemory(device, memory);
    vkDestroyBuffer(device, buffer, NULL);
    vkFreeMemory(device, memory, NULL);
    vkDestroyFence(device, fence, NULL);
    vkDestroyCommandPool(device, pool, NULL);
    vkDestroySwapchainKHR(device, swap, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroySurfaceKHR(instance, surface, NULL);
    CHECK(ReleaseDisplayEXT(gpu, display));
    drmModeFreeConnector(conn);
    drmModeFreeResources(res);
    close(fd);
    vkDestroyInstance(instance, NULL);
    puts("DIRECT released");
}
