// SPDX-License-Identifier: MIT
// XR_KHR_vulkan_enable on the pinned x64 Wine 11.23 Vulkan driver.
// Only the client-side dispatchable handles need translation; VkImage is
// non-dispatchable. Keep Wine's objects and the caller's input immutable.
#ifdef _WIN32
static XrResult WINAPI graphics_device(XrInstance instance, XrSystemId system, VkInstance vk,
                                       VkPhysicalDevice *out) {
    if (!vk || !out)
        return XR_ERROR_VALIDATION_FAILURE;
    VkPhysicalDevice native;
    XrResult result = pe_xrGetVulkanGraphicsDeviceKHR(instance, system, vk, &native);
    if (result != XR_SUCCESS)
        return result;
    VkPhysicalDevice devices[32];
    uint32_t count = 32;
    if (vkEnumeratePhysicalDevices(vk, &count, devices) != VK_SUCCESS)
        return XR_ERROR_GRAPHICS_DEVICE_INVALID;
    for (uint32_t i = 0; i < count; ++i) {
        if (native_handle(devices[i]) == native) {
            *out = devices[i];
            return XR_SUCCESS;
        }
    }
    return XR_ERROR_GRAPHICS_DEVICE_INVALID;
}
#else
static XrResult binding_session(XrInstance instance, const XrSessionCreateInfo *info,
                                XrSession *session) {
    if (!info)
        return XR_ERROR_VALIDATION_FAILURE;
    if (!info->next)
        return xrCreateSession(instance, info, session);
    const XrGraphicsBindingVulkanKHR *input = info->next;
    if (input->type != XR_TYPE_GRAPHICS_BINDING_VULKAN_KHR || input->next)
        return XR_ERROR_GRAPHICS_DEVICE_INVALID;
    XrGraphicsBindingVulkanKHR vk = *input;
    vk.instance = native_handle(input->instance);
    vk.physicalDevice = native_handle(input->physicalDevice);
    vk.device = native_handle(input->device);
    if (!vk.instance || !vk.physicalDevice || !vk.device)
        return XR_ERROR_GRAPHICS_DEVICE_INVALID;
    XrSessionCreateInfo copy = *info;
    copy.next = &vk;
    return xrCreateSession(instance, &copy, session);
}

#define LOAD_XR(name)                                                                              \
    PFN_##name call = NULL;                                                                        \
    XrResult status = xrGetInstanceProcAddr(instance, #name, (PFN_xrVoidFunction *)&call);         \
    if (status != XR_SUCCESS)                                                                      \
    return status

static XrResult requirements(XrInstance instance, XrSystemId system,
                             XrGraphicsRequirementsVulkanKHR *out) {
    LOAD_XR(xrGetVulkanGraphicsRequirementsKHR);
    return call(instance, system, out);
}
static XrResult select_gpu(XrInstance instance, XrSystemId system, VkInstance vk,
                           VkPhysicalDevice *out) {
    LOAD_XR(xrGetVulkanGraphicsDeviceKHR);
    VkInstance host = native_handle(vk);
    if (!host)
        return XR_ERROR_GRAPHICS_DEVICE_INVALID;
    return call(instance, system, host, out);
}
static XrResult instance_extensions(XrInstance instance, XrSystemId system, uint32_t cap,
                                    uint32_t *count, char *out) {
    LOAD_XR(xrGetVulkanInstanceExtensionsKHR);
    return call(instance, system, cap, count, out);
}
static XrResult device_extensions(XrInstance instance, XrSystemId system, uint32_t cap,
                                  uint32_t *count, char *out) {
    LOAD_XR(xrGetVulkanDeviceExtensionsKHR);
    if (!count || (cap && !out))
        return XR_ERROR_VALIDATION_FAILURE;
    char linux_names[4096], client_names[8192] = {0};
    uint32_t n = 0;
    status = call(instance, system, sizeof linux_names, &n, linux_names);
    if (status != XR_SUCCESS)
        return status;
    if (!n || n > sizeof linux_names || linux_names[n - 1])
        return XR_ERROR_RUNTIME_FAILURE;
    // Wine's win32u maps these three Win32 extensions back to native FDs.
    char *save;
    for (char *p = strtok_r(linux_names, " ", &save); p; p = strtok_r(NULL, " ", &save)) {
        if (!strcmp(p, "VK_KHR_external_memory_fd"))
            p = "VK_KHR_external_memory_win32";
        else if (!strcmp(p, "VK_KHR_external_fence_fd"))
            p = "VK_KHR_external_fence_win32";
        else if (!strcmp(p, "VK_KHR_external_semaphore_fd"))
            p = "VK_KHR_external_semaphore_win32";
        if (strlen(client_names) + strlen(p) + 2 > sizeof client_names)
            return XR_ERROR_RUNTIME_FAILURE;
        if (*client_names)
            strcat(client_names, " ");
        strcat(client_names, p);
    }
    *count = strlen(client_names) + 1;
    if (cap && cap < *count)
        return XR_ERROR_SIZE_INSUFFICIENT;
    if (cap)
        memcpy(out, client_names, *count);
    return status;
}
#define xrCreateSession binding_session
#define xrGetVulkanGraphicsRequirementsKHR requirements
#define xrGetVulkanGraphicsDeviceKHR select_gpu
#define xrGetVulkanInstanceExtensionsKHR instance_extensions
#define xrGetVulkanDeviceExtensionsKHR device_extensions
#endif
