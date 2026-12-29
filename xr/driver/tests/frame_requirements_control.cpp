// SPDX-License-Identifier: MIT
// In-memory call controls only. No loader, driver, display or IPC.
#define REQUIREMENTS_CONTROL
#include "frame_requirements.cpp"
#include <assert.h>
#include <initializer_list>

struct VkInstance_T {} instance;
struct VkPhysicalDevice_T {} adapters[3];
static int queries[3], destroyed, stopped;
static bool incomplete, old, bad, missing;
static const char *extensions = "VK_KHR_surface VK_KHR_display";
static const char *expected[] = {"VK_KHR_surface", "VK_KHR_display", ""};
static unsigned fields = 2;

static uint32_t reply(char *p, uint32_t n, const char *text)
{
    uint32_t size = strlen(text) + 1;
    if (p) {
        assert(n == size);
        memcpy(p, text, n);
    } else assert(!n);
    return size;
}

struct Generated {
    uint32_t GetVulkanInstanceExtensionsRequired(char *p, uint32_t n)
    {
        return reply(p, n, extensions);
    }
    uint32_t GetVulkanDeviceExtensionsRequired(VkPhysicalDevice d, char *p, uint32_t n)
    {
        assert(d == &adapters[1] || d == &adapters[2]);
        ++queries[d - adapters];
        if (d == &adapters[1] && bad) return 0;
        return reply(p, n, "VK_KHR_swapchain");
    }
};

static Vulkan generated{
    [](const VkInstanceCreateInfo *i, const VkAllocationCallbacks *, VkInstance *out) {
        assert(i->pApplicationInfo->apiVersion == VK_API_VERSION_1_1);
        assert(i->enabledExtensionCount == fields);
        for (unsigned j = 0; j < fields; ++j)
            assert(!strcmp(i->ppEnabledExtensionNames[j], expected[j]));
        if (fields == 3) return VK_ERROR_EXTENSION_NOT_PRESENT;
        *out = &instance;
        return VK_SUCCESS;
    },
    [](VkInstance i, const VkAllocationCallbacks *) {
        assert(i == &instance);
        ++destroyed;
    },
    [](VkInstance i, uint32_t *n, VkPhysicalDevice *out) {
        assert(i == &instance);
        if (out) {
            assert(*n == 3);
            if (incomplete) return VK_INCOMPLETE;
            for (unsigned j = 0; j < 3; ++j) out[j] = &adapters[j];
        }
        *n = 3;
        return VK_SUCCESS;
    },
    [](VkPhysicalDevice d, VkPhysicalDeviceProperties *p) {
        p->apiVersion = old || d == adapters ? VK_API_VERSION_1_0 : VK_API_VERSION_1_1;
    },
    [](VkPhysicalDevice, const char *, uint32_t *n, VkExtensionProperties *out) {
        *n = missing ? 0 : 1;
        strcpy(out[0].extensionName, "VK_KHR_swapchain");
        return VK_SUCCESS;
    },
    [] { return true; },
};

int main()
{
    assert(!strcmp(vr::IVRCompositor_Version, "IVRCompositor_028"));
    auto init = [](vr::EVRInitError *, vr::EVRApplicationType type, const char *info) {
        assert(type == vr::VRApplication_Background && !info);
        return 1;
    };
    Generated c;
    bool ipc = false;
    auto get = [&](const char *name, vr::EVRInitError *error) -> Generated * {
        assert(!strcmp(name, "IVRCompositor_028"));
        if (!ipc) return &c;
        *error = vr::VRInitError_IPC_CompositorInvalidConnectResponse;
        return nullptr;
    };
    auto stop = [] { ++stopped; };
    auto mapped = [](const char *) { return true; };
    assert(background(init, get, stop, mapped, generated) == 0);
    assert(queries[0] == 0 && queries[1] == 2 && queries[2] == 2);
    ipc = true;
    assert(background(init, get, stop, mapped, generated) == 6);
    assert(stopped == 2 && destroyed == 1);
    missing = true;
    assert(inspect(c, generated)); // A returned list need not be advertised.
    bad = true;
    assert(!inspect(c, generated));
    assert(queries[1] == 5 && queries[2] == 6);
    old = true;
    assert(!inspect(c, generated));
    incomplete = true;
    assert(!inspect(c, generated));
    assert(destroyed == 5);
    ipc = false;
    fields = 3;
    extensions = "VK_KHR_surface VK_KHR_display ";
    sequence = 0;
    assert(background(init, get, stop, mapped, generated) == 7);
    extensions = "VK_KHR_surface  VK_KHR_display";
    expected[1] = "";
    expected[2] = "VK_KHR_display";
    sequence = 0;
    assert(background(init, get, stop, mapped, generated) == 7);
    assert(stopped == 4 && destroyed == 5);
    Requirements empty;
    assert(empty.read([](char *p, uint32_t n) { return reply(p, n, ""); }, 0));
    assert(empty.count == 0);
    char spaces[257];
    memset(spaces, ' ', 256);
    spaces[256] = 0;
    Requirements overflow;
    assert(!overflow.read([&](char *p, uint32_t n) { return reply(p, n, spaces); }, 0));
    for (auto text : {"VK_A\nVK_B", "invalid"}) {
        Requirements r;
        assert(!r.read([&](char *p, uint32_t n) { return reply(p, n, text); }, 0));
    }
    Requirements r;
    assert(!r.read([](char *p, uint32_t n) { return reply(p, n, "VK_A VK_A"); }, 1));
    assert(!r.read([](char *, uint32_t n) { return n ? 4 : 5; }, 0));
    assert(!r.read([](char *, uint32_t) { return 5; }, 0));
}
