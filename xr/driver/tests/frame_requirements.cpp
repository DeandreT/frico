// SPDX-License-Identifier: MIT
// One native Background client. No system accessor, overlay or frame submission.
#define OPENVR_NO_STL
#define VK_NO_PROTOTYPES
#include <openvr.h>
#include <vulkan/vulkan_core.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static FILE *record = stdout;
static unsigned sequence;

static void mark(const char *step, long result = 0, unsigned index = 0)
{
    timespec t{};
    clock_gettime(CLOCK_MONOTONIC, &t);
    if (fprintf(record, "REQ %lld %s %ld %u %u\n", t.tv_sec * 1000000000LL + t.tv_nsec,
                step, result, index, ++sequence) < 0 || fflush(record)) _exit(8);
}

struct Requirements {
    char text[65536];
    const char *names[256];
    uint32_t count = 0;

    template<class Query>
    bool read(Query query, unsigned index)
    {
        mark("size-enter", 0, index);
        uint32_t n = query(nullptr, 0);
        mark("size-return", n, index);
        if (!n || n > sizeof(text)) return false;
        memset(text, 0xff, n);
        mark("fill-enter", n, index);
        uint32_t filled = query(text, n);
        mark("fill-return", filled, index);
        if (filled != n || memchr(text, 0, n) != text + n - 1) return false;
        // UMU 3240600a parse_extensions: each literal space starts another
        // instance field, even at the end. Only an empty string has zero fields.
        char *next = *text ? text : nullptr;
        while (next) {
            char *s = strsep(&next, " ");
            if (index && !*s) continue;
            if (count == 256) return false;
            if (*s && (strncmp(s, "VK_", 3) || !s[3] ||
                strlen(s) >= VK_MAX_EXTENSION_NAME_SIZE ||
                s[strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")]))
                return false;
            if (index) {
                for (unsigned i = 0; i < count; ++i)
                    if (!strcmp(names[i], s)) return false;
            }
            names[count++] = s;
        }
        if (!count && n != 1) return false;
        mark("required", count, index);
        for (unsigned i = 0; i < count; ++i)
            mark(*names[i] ? names[i] : "empty-field", i, index);
        return true;
    }
};

struct Vulkan {
    PFN_vkCreateInstance create;
    PFN_vkDestroyInstance destroy;
    PFN_vkEnumeratePhysicalDevices enumerate;
    PFN_vkGetPhysicalDeviceProperties properties;
    PFN_vkEnumerateDeviceExtensionProperties extensions;
    bool (*icd)();
};

template<class Compositor>
static bool devices(Compositor &compositor, Vulkan vk, VkInstance instance)
{
    VkPhysicalDevice list[64];
    uint32_t n = 0;
    mark("count-enter");
    VkResult rc = vk.enumerate(instance, &n, nullptr);
    mark("count-return", rc, n);
    if (rc != VK_SUCCESS || !n || n > 64) return false;
    uint32_t total = n;
    mark("enumerate-enter");
    rc = vk.enumerate(instance, &n, list);
    mark("enumerate-return", rc, n);
    if (rc != VK_SUCCESS || n != total) return false;
    bool complete = true;
    unsigned eligible = 0;
    for (unsigned i = 0; i < n; ++i) {
        auto device = list[i];
        if (!device) return false;
        unsigned index = i + 1; // zero is reserved for the instance
        VkPhysicalDeviceProperties props{};
        mark("properties-enter", 0, index);
        vk.properties(device, &props);
        mark("api", props.apiVersion, index);
        if (props.apiVersion < VK_API_VERSION_1_1) continue;
        ++eligible;
        Requirements required;
        if (!required.read([&](char *p, uint32_t size) {
                return compositor.GetVulkanDeviceExtensionsRequired(device, p, size);
            }, index)) {
            mark("invalid-device-list", 0, index);
            complete = false;
            continue;
        }
        // Advertisement is separate from returning a list or enabling a device.
        VkExtensionProperties available[1024];
        uint32_t capacity = 1024;
        mark("advertised-enter", 0, index);
        rc = vk.extensions(device, nullptr, &capacity, available);
        mark("advertised-return", rc, index);
        if (rc != VK_SUCCESS) {
            complete = false;
            continue;
        }
        unsigned missing = 0;
        for (unsigned j = 0; j < required.count; ++j) {
            unsigned k = 0;
            while (k < capacity && strcmp(available[k].extensionName, required.names[j])) ++k;
            if (k == capacity) {
                mark("unadvertised-index", j, index);
                ++missing;
            }
        }
        mark("unadvertised-count", missing, index);
    }
    mark("eligible", eligible);
    return eligible && complete;
}

template<class Compositor>
static bool inspect(Compositor &compositor, Vulkan vk)
{
    Requirements required;
    if (!required.read([&](char *p, uint32_t size) {
            return compositor.GetVulkanInstanceExtensionsRequired(p, size);
        }, 0)) {
        mark("invalid-instance-list");
        return false;
    }
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "frame_requirements";
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo info{};
    info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    info.pApplicationInfo = &app;
    info.enabledExtensionCount = required.count;
    info.ppEnabledExtensionNames = required.names;
    VkInstance instance = nullptr;
    mark("create-enter");
    VkResult rc = vk.create(&info, nullptr, &instance);
    mark("create-return", rc);
    if (rc != VK_SUCCESS || !instance) return false;
    bool ok = devices(compositor, vk, instance);
    bool icd = vk.icd();
    mark("lavapipe-mapped", icd);
    mark("destroy-enter");
    vk.destroy(instance, nullptr);
    mark("destroy-return");
    return ok && icd;
}

template<class Init, class Get, class Stop, class Mapped>
static int background(Init init, Get get, Stop stop, Mapped mapped, Vulkan vk)
{
    vr::EVRInitError error = vr::VRInitError_None;
    mark("init-enter");
    auto token = init(&error, vr::VRApplication_Background, nullptr);
    mark("init-return", error);
    if (error != vr::VRInitError_None) return 4;
    int status = 5;
    if (token && mapped("/opt/steamvr/bin/linuxarm64/libopenvr_api.so\n") &&
        mapped("/opt/steamvr/bin/linuxarm64/vrclient.so\n")) {
        mark("IVRCompositor_028-enter");
        auto *c = get("IVRCompositor_028", &error);
        mark("IVRCompositor_028-return", error, c != nullptr);
        status = 6;
        if (c && error == vr::VRInitError_None) {
            status = inspect(*c, vk) ? 0 : 7;
            mark("queries-return", status);
        }
    }
    mark("shutdown-enter");
    stop();
    mark("shutdown-return", status);
    return status;
}

#ifndef REQUIREMENTS_CONTROL
static bool mapped(const char *path)
{
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return false;
    char line[4096];
    bool found = false;
    while (fgets(line, sizeof line, maps)) {
        char *name = strchr(line, '/');
        if (name && strstr(line, " r-x") && !strcmp(name, path)) found = true;
    }
    fclose(maps);
    return found;
}

int main()
{
    if (getuid() != 1000 || access("/run/frico-display-guest", F_OK)) return 1;
    record = fdopen(fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3), "w");
    if (!record || !freopen("/dev/null", "w", stdout)) return 1;
    char path[256]{};
    if (readlink("/proc/self/exe", path, sizeof(path) - 1) < 0 ||
        strcmp(path, "/run/vrreq") || strcmp(vr::IVRCompositor_Version, "IVRCompositor_028"))
        return 1;
    mark("load-enter");
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW | RTLD_LOCAL);
    void *loader = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!api || !loader) return 2;
    auto init = (decltype(&vr::VR_InitInternal2))dlsym(api, "VR_InitInternal2");
    auto get = (decltype(&vr::VR_GetGenericInterface))dlsym(api, "VR_GetGenericInterface");
    auto stop = (decltype(&vr::VR_ShutdownInternal))dlsym(api, "VR_ShutdownInternal");
    Vulkan vk{
        (PFN_vkCreateInstance)dlsym(loader, "vkCreateInstance"),
        (PFN_vkDestroyInstance)dlsym(loader, "vkDestroyInstance"),
        (PFN_vkEnumeratePhysicalDevices)dlsym(loader, "vkEnumeratePhysicalDevices"),
        (PFN_vkGetPhysicalDeviceProperties)dlsym(loader, "vkGetPhysicalDeviceProperties"),
        (PFN_vkEnumerateDeviceExtensionProperties)dlsym(loader, "vkEnumerateDeviceExtensionProperties"),
        [] { return mapped("/usr/lib/libvulkan_lvp.so\n"); },
    };
    if (!init || !get || !stop || !vk.create || !vk.destroy || !vk.enumerate ||
        !vk.properties || !vk.extensions) return 3;
    auto lookup = [get](const char *name, vr::EVRInitError *error) {
        return static_cast<vr::IVRCompositor *>(get(name, error));
    };
    return background(init, lookup, stop, mapped, vk);
}
#endif
