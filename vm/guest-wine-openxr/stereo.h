// SPDX-License-Identifier: MIT
// Windows Vulkan rendering into the runtime's two real swapchains.
#define VK(call)                                                                                   \
    do {                                                                                           \
        VkResult vr = (call);                                                                      \
        if (vr != VK_SUCCESS) {                                                                    \
            fprintf(stderr, "WinXR %s: %d\n", #call, vr);                                          \
            exit(4);                                                                               \
        }                                                                                          \
    } while (0)
#define PROC(name)                                                                                 \
    PFN_##name name = NULL;                                                                        \
    XR(xrGetInstanceProcAddr(instance, #name, (PFN_xrVoidFunction *)&name));                       \
    REQUIRE(name)

#ifdef WINXR_VISIBLE
#include "charts.h"
#else
enum { WIDTH = 64, HEIGHT = 64, BYTES = WIDTH * HEIGHT * 4 };
#endif
static struct {
    XrGraphicsBindingVulkanKHR binding;
    VkQueue queue;
    VkCommandPool pool;
    VkCommandBuffer cmd;
    VkDeviceMemory memory;
    VkBuffer buffer;
    XrSwapchain chain[2];
    uint32_t count[2];
    XrSwapchainImageVulkanKHR images[2][16];
} gpu;

static uint32_t split(char *text, const char **names) {
    uint32_t n = 0;
    for (char *p = strtok(text, " "); p; p = strtok(NULL, " ")) {
        REQUIRE(n < 64);
        names[n++] = p;
    }
    return n;
}

static void graphics(XrInstance instance, XrSystemId system) {
    PROC(xrGetVulkanGraphicsRequirementsKHR);
    PROC(xrGetVulkanInstanceExtensionsKHR);
    PROC(xrGetVulkanDeviceExtensionsKHR);
    PROC(xrGetVulkanGraphicsDeviceKHR);
    XrGraphicsRequirementsVulkanKHR req = {XR_TYPE_GRAPHICS_REQUIREMENTS_VULKAN_KHR};
    XR(xrGetVulkanGraphicsRequirementsKHR(instance, system, &req));
    REQUIRE(req.minApiVersionSupported <= XR_MAKE_VERSION(1, 2, 0) &&
            req.maxApiVersionSupported >= XR_MAKE_VERSION(1, 2, 0));
    XrGraphicsBindingVulkanKHR *b = &gpu.binding;
    b->type = XR_TYPE_GRAPHICS_BINDING_VULKAN_KHR;
    static char text[4096];
    const char *names[64];
    uint32_t n;
    XR(xrGetVulkanInstanceExtensionsKHR(instance, system, sizeof text, &n, text));
    VkApplicationInfo app = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.apiVersion = VK_API_VERSION_1_2;
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = split(text, names);
    ici.ppEnabledExtensionNames = names;
    VK(vkCreateInstance(&ici, NULL, &b->instance));
    XR(xrGetVulkanGraphicsDeviceKHR(instance, system, b->instance, &b->physicalDevice));
    VkQueueFamilyProperties queues[32];
    n = 32;
    vkGetPhysicalDeviceQueueFamilyProperties(b->physicalDevice, &n, queues);
    while (b->queueFamilyIndex < n &&
           !(queues[b->queueFamilyIndex].queueFlags & VK_QUEUE_GRAPHICS_BIT))
        ++b->queueFamilyIndex;
    REQUIRE(b->queueFamilyIndex < n);
    float priority = 1;
    VkDeviceQueueCreateInfo q = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
    q.queueFamilyIndex = b->queueFamilyIndex;
    q.queueCount = 1;
    q.pQueuePriorities = &priority;
    VkDeviceCreateInfo d = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO};
    d.queueCreateInfoCount = 1;
    d.pQueueCreateInfos = &q;
    XR(xrGetVulkanDeviceExtensionsKHR(instance, system, sizeof text, &n, text));
    fprintf(stderr, "WinXR Vulkan device requirements: %s\n", text);
    d.enabledExtensionCount = split(text, names);
    d.ppEnabledExtensionNames = names;
    VK(vkCreateDevice(b->physicalDevice, &d, NULL, &b->device));
    vkGetDeviceQueue(b->device, b->queueFamilyIndex, 0, &gpu.queue);
    VkCommandPoolCreateInfo pool = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
    pool.queueFamilyIndex = b->queueFamilyIndex;
    pool.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    VK(vkCreateCommandPool(b->device, &pool, NULL, &gpu.pool));
    VkCommandBufferAllocateInfo alloc = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
    alloc.commandPool = gpu.pool;
    alloc.commandBufferCount = 1;
    VK(vkAllocateCommandBuffers(b->device, &alloc, &gpu.cmd));
    VkBufferCreateInfo buffer = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
    buffer.size = BYTES;
    buffer.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
#ifdef WINXR_VISIBLE
    buffer.size += BYTES;
    buffer.usage |= VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
#endif
    VK(vkCreateBuffer(b->device, &buffer, NULL, &gpu.buffer));
    VkMemoryRequirements mem;
    vkGetBufferMemoryRequirements(b->device, gpu.buffer, &mem);
    VkPhysicalDeviceMemoryProperties props;
    vkGetPhysicalDeviceMemoryProperties(b->physicalDevice, &props);
    VkMemoryAllocateInfo ma = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    ma.allocationSize = mem.size;
    uint32_t flags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (; ma.memoryTypeIndex < props.memoryTypeCount; ++ma.memoryTypeIndex) {
        uint32_t index = ma.memoryTypeIndex;
        if ((mem.memoryTypeBits & (1u << index)) &&
            (props.memoryTypes[index].propertyFlags & flags) == flags)
            break;
    }
    REQUIRE(ma.memoryTypeIndex < props.memoryTypeCount);
    VK(vkAllocateMemory(b->device, &ma, NULL, &gpu.memory));
    VK(vkBindBufferMemory(b->device, gpu.buffer, gpu.memory, 0));
}

static void swapchains(XrSession session) {
    int64_t formats[128];
    uint32_t n;
    XR(xrEnumerateSwapchainFormats(session, 128, &n, formats));
    unsigned i = 0;
#ifdef WINXR_VISIBLE
    while (i < n && formats[i] != VK_FORMAT_R8G8B8A8_SRGB)
#else
    while (i < n && formats[i] != VK_FORMAT_R8G8B8A8_UNORM)
#endif
        ++i;
    REQUIRE(i < n);
    XrSwapchainCreateInfo ci = {XR_TYPE_SWAPCHAIN_CREATE_INFO};
    ci.usageFlags = XR_SWAPCHAIN_USAGE_COLOR_ATTACHMENT_BIT | XR_SWAPCHAIN_USAGE_TRANSFER_DST_BIT |
                    XR_SWAPCHAIN_USAGE_TRANSFER_SRC_BIT;
    ci.format = formats[i];
    ci.width = WIDTH;
    ci.height = HEIGHT;
    ci.sampleCount = ci.faceCount = ci.arraySize = ci.mipCount = 1;
    for (unsigned eye = 0; eye < 2; ++eye) {
        XR(xrCreateSwapchain(session, &ci, &gpu.chain[eye]));
        for (unsigned j = 0; j < 16; ++j)
            gpu.images[eye][j].type = XR_TYPE_SWAPCHAIN_IMAGE_VULKAN_KHR;
        XR(xrEnumerateSwapchainImages(gpu.chain[eye], 16, &gpu.count[eye],
                                      (XrSwapchainImageBaseHeader *)gpu.images[eye]));
        REQUIRE(gpu.count[eye] > 0 && gpu.count[eye] <= 16);
    }
}

static void draw(unsigned eye, unsigned frame) {
    uint32_t index;
    XrSwapchainImageAcquireInfo acquire = {XR_TYPE_SWAPCHAIN_IMAGE_ACQUIRE_INFO};
    XR(xrAcquireSwapchainImage(gpu.chain[eye], &acquire, &index));
    REQUIRE(index < gpu.count[eye]);
    XrSwapchainImageWaitInfo wait = {XR_TYPE_SWAPCHAIN_IMAGE_WAIT_INFO, NULL, 5000000000LL};
    XR(xrWaitSwapchainImage(gpu.chain[eye], &wait));
    VkImage image = gpu.images[eye][index].image;
    VkCommandBuffer cmd = gpu.cmd;
    VK(vkResetCommandBuffer(cmd, 0));
    VkCommandBufferBeginInfo begin = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    VK(vkBeginCommandBuffer(cmd, &begin));
    VkImageMemoryBarrier bar = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
    bar.image = image;
    bar.srcQueueFamilyIndex = bar.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    bar.subresourceRange = (VkImageSubresourceRange){VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
    bar.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    bar.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
                         0, NULL, 0, NULL, 1, &bar);
#ifdef WINXR_VISIBLE
    // Upload and read back disjoint halves so a missing copy cannot pass.
    void *upload;
    VK(vkMapMemory(gpu.binding.device, gpu.memory, 0, 2 * BYTES, 0, &upload));
    memcpy(upload, chart[frame][eye], BYTES);
    memset((char *)upload + BYTES, 0, BYTES);
    vkUnmapMemory(gpu.binding.device, gpu.memory);
    VkBufferImageCopy src = {0};
    src.imageSubresource = (VkImageSubresourceLayers){VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
    src.imageExtent = (VkExtent3D){WIDTH, HEIGHT, 1};
    vkCmdCopyBufferToImage(cmd, gpu.buffer, image, bar.newLayout, 1, &src);
#else
    VkClearColorValue color = {.float32 = {eye == 0, frame == 1, eye == 1, 1}};
    vkCmdClearColorImage(cmd, image, bar.newLayout, &color, 1, &bar.subresourceRange);
#endif
    bar.oldLayout = bar.newLayout;
    bar.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    bar.srcAccessMask = bar.dstAccessMask;
    bar.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0,
                         NULL, 0, NULL, 1, &bar);
    VkBufferImageCopy copy = {0};
#ifdef WINXR_VISIBLE
    copy.bufferOffset = BYTES;
#endif
    copy.imageSubresource = (VkImageSubresourceLayers){VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
    copy.imageExtent = (VkExtent3D){WIDTH, HEIGHT, 1};
    vkCmdCopyImageToBuffer(cmd, image, bar.newLayout, gpu.buffer, 1, &copy);
    bar.oldLayout = bar.newLayout;
    bar.newLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
    bar.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
    bar.dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    VkMemoryBarrier host = {VK_STRUCTURE_TYPE_MEMORY_BARRIER, NULL, VK_ACCESS_TRANSFER_WRITE_BIT,
                            VK_ACCESS_HOST_READ_BIT};
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT | VK_PIPELINE_STAGE_HOST_BIT,
                         0, 1, &host, 0, NULL, 1, &bar);
    VK(vkEndCommandBuffer(cmd));
    VkSubmitInfo submit = {VK_STRUCTURE_TYPE_SUBMIT_INFO};
    submit.commandBufferCount = 1;
    submit.pCommandBuffers = &cmd;
    VK(vkQueueSubmit(gpu.queue, 1, &submit, VK_NULL_HANDLE));
    VK(vkQueueWaitIdle(gpu.queue));
    void *pixels;
#ifdef WINXR_VISIBLE
    VK(vkMapMemory(gpu.binding.device, gpu.memory, BYTES, BYTES, 0, &pixels));
    REQUIRE(!memcmp(pixels, chart[frame][eye], BYTES));
#else
    VK(vkMapMemory(gpu.binding.device, gpu.memory, 0, BYTES, 0, &pixels));
    unsigned char rgba[] = {eye ? 0 : 255, frame ? 255 : 0, eye ? 255 : 0, 255};
    for (unsigned j = 0; j < BYTES; j += 4)
        REQUIRE(!memcmp((char *)pixels + j, rgba, 4));
#endif
    vkUnmapMemory(gpu.binding.device, gpu.memory);
    XrSwapchainImageReleaseInfo release = {XR_TYPE_SWAPCHAIN_IMAGE_RELEASE_INFO};
    XR(xrReleaseSwapchainImage(gpu.chain[eye], &release));
}

static void close_graphics(void) {
    VkDevice device = gpu.binding.device;
    VK(vkDeviceWaitIdle(device));
    vkDestroyCommandPool(device, gpu.pool, NULL);
    vkDestroyBuffer(device, gpu.buffer, NULL);
    vkFreeMemory(device, gpu.memory, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroyInstance(gpu.binding.instance, NULL);
}
