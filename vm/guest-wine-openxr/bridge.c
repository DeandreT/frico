// SPDX-License-Identifier: MIT
// LP64 OpenXR uses fixed-width fields. Only the calling convention differs
// for core x64 entry points. Never return a SysV code pointer to a PE caller.
#include <stdint.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <winternl.h>
#include <wine/unixlib.h>
#else
#include <stdlib.h>
#endif
#include <openxr/openxr.h>
#include <openxr/openxr_loader_negotiation.h>
#include <vulkan/vulkan.h>
#define XR_USE_GRAPHICS_API_VULKAN
#include <openxr/openxr_platform.h>

// Wine 11.23 include/wine/vulkan_driver.h: vulkan_client_object and
// VULKAN_OBJECT_HEADER. Check the reverse association before using the host.
static void *native_handle(const void *client) {
    uintptr_t object[2], host[2];
    if (!client)
        return NULL;
    memcpy(object, client, sizeof object);
    if (!object[1])
        return NULL;
    memcpy(host, (void *)object[1], sizeof host);
    return host[1] == (uintptr_t)client ? (void *)host[0] : NULL;
}

_Static_assert(sizeof(void *) == 8, "x64 only");
struct lookup {
    XrInstance instance;
    const char *name;
    XrResult result;
};

#ifdef _WIN32
static unixlib_handle_t calls;
static unixlib_module_t module;
#define FORWARD(n, index, signature, args, values)                                                 \
    static XrResult WINAPI pe_##n signature {                                                      \
        struct params_##n p = values;                                                              \
        if (__wine_unix_call(calls, index, &p))                                                    \
            return XR_ERROR_RUNTIME_FAILURE;                                                       \
        return p.result;                                                                           \
    }
#else
#define FORWARD(n, index, signature, args, values)                                                 \
    static int host_##n(void *data) {                                                              \
        struct params_##n *p = data;                                                               \
        p->result = n args;                                                                        \
        return 0;                                                                                  \
    }

static int lookup_host(void *data) {
    struct lookup *q = data;
    PFN_xrVoidFunction fn = NULL;
    q->result = xrGetInstanceProcAddr(q->instance, q->name, &fn);
    if (q->result == XR_SUCCESS && !fn)
        q->result = XR_ERROR_FUNCTION_UNSUPPORTED;
    return 0;
}

static XrResult extensions(const char *layer, uint32_t capacity, uint32_t *count,
                           XrExtensionProperties *out) {
    if (layer)
        return XR_ERROR_API_LAYER_NOT_PRESENT;
    if (!count || (capacity && !out))
        return XR_ERROR_VALIDATION_FAILURE;
    uint32_t total = 0;
    XrResult result = xrEnumerateInstanceExtensionProperties(NULL, 0, &total, NULL);
    if (result != XR_SUCCESS)
        return result;
    XrExtensionProperties *all = calloc(total, sizeof(*all));
    if (!all)
        return XR_ERROR_OUT_OF_MEMORY;
    for (uint32_t i = 0; i < total; ++i)
        all[i].type = XR_TYPE_EXTENSION_PROPERTIES;
    result = xrEnumerateInstanceExtensionProperties(NULL, total, &total, all);
    *count = 0;
    if (result == XR_SUCCESS) {
        for (uint32_t i = 0; i < total; ++i) {
            if (strcmp(all[i].extensionName, "XR_MND_headless") &&
                strcmp(all[i].extensionName, "XR_KHR_vulkan_enable"))
                continue;
            if (*count < capacity)
                out[*count] = all[i];
            ++*count;
        }
        if (capacity && capacity < *count)
            result = XR_ERROR_SIZE_INSUFFICIENT;
    }
    free(all);
    return result;
}

static XrResult create_instance(const XrInstanceCreateInfo *info, XrInstance *instance) {
    if (!info || info->next)
        return XR_ERROR_VALIDATION_FAILURE;
    for (uint32_t i = 0; i < info->enabledExtensionCount; ++i)
        if (strcmp(info->enabledExtensionNames[i], "XR_MND_headless") &&
            strcmp(info->enabledExtensionNames[i], "XR_KHR_vulkan_enable"))
            return XR_ERROR_EXTENSION_NOT_PRESENT;
    XrInstanceCreateInfo copy = *info;
    copy.enabledApiLayerCount = 0;
    copy.enabledApiLayerNames = NULL;
    return xrCreateInstance(&copy, instance);
}
#define xrEnumerateInstanceExtensionProperties extensions
#define xrCreateInstance create_instance
#include "vulkan_bridge.h"
#endif

#include "dispatch.h"

#ifdef _WIN32
#include "vulkan_bridge.h"
static XrResult WINAPI resolve(XrInstance instance, const char *name, PFN_xrVoidFunction *out) {
    if (!out || !name)
        return XR_ERROR_VALIDATION_FAILURE;
    *out = NULL;
    if (!strcmp(name, "xrGetInstanceProcAddr")) {
        *out = (PFN_xrVoidFunction)resolve;
        return XR_SUCCESS;
    }
    struct lookup q = {instance, name, XR_ERROR_FUNCTION_UNSUPPORTED};
    if (__wine_unix_call(calls, 0, &q))
        return XR_ERROR_RUNTIME_FAILURE;
    if (q.result != XR_SUCCESS)
        return q.result;
    if (!strcmp(name, "xrGetVulkanGraphicsDeviceKHR")) {
        *out = (PFN_xrVoidFunction)graphics_device;
        return XR_SUCCESS;
    }
    for (size_t i = 0; i < sizeof(table) / sizeof(*table); ++i) {
        if (!strcmp(name, table[i].name)) {
            *out = table[i].fn;
            return XR_SUCCESS;
        }
    }
    return XR_ERROR_FUNCTION_UNSUPPORTED;
}

__declspec(dllexport) XrResult WINAPI xrNegotiateLoaderRuntimeInterface(
    const XrNegotiateLoaderInfo *info, XrNegotiateRuntimeRequest *request) {
    if (!info || !request || info->structType != XR_LOADER_INTERFACE_STRUCT_LOADER_INFO ||
        request->structType != XR_LOADER_INTERFACE_STRUCT_RUNTIME_REQUEST ||
        info->structSize != sizeof(*info) || request->structSize != sizeof(*request) ||
        info->structVersion != XR_LOADER_INFO_STRUCT_VERSION ||
        request->structVersion != XR_RUNTIME_INFO_STRUCT_VERSION || info->minInterfaceVersion > 1 ||
        info->maxInterfaceVersion < 1 || info->minApiVersion > XR_MAKE_VERSION(1, 0, 0) ||
        info->maxApiVersion < XR_MAKE_VERSION(1, 0, 0))
        return XR_ERROR_INITIALIZATION_FAILED;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"fricoxr.dll");
    if (!calls && __wine_load_unix_lib(&name, &module, &calls))
        return XR_ERROR_INITIALIZATION_FAILED;
    request->runtimeInterfaceVersion = 1;
    request->runtimeApiVersion = XR_MAKE_VERSION(1, 0, 0);
    request->getInstanceProcAddr = resolve;
    return XR_SUCCESS;
}
#endif
