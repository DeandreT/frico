// SPDX-License-Identifier: MIT
// Use the existing SDK context. A physical-only provider must register nothing.
#include "../src/frico_openvr_lifecycle.cpp"
#include <cstdio>
#include <dlfcn.h>

static int devices, result = -1;
static void *provider;
extern "C" {
bool frico_lifecycle_registered(const void *, const char *, int, void *) {
    ++devices;
    return false;
}
void frico_lifecycle_pose(const void *, uint32_t, const LifecyclePose *) {}
void frico_lifecycle_eye_transform(const void *, uint32_t) {}
void frico_lifecycle_poll(const void *, bool) {}
void frico_lifecycle_log(const void *, const char *) {}
void frico_lifecycle_input_requested(const void *) {}
uint64_t frico_lifecycle_container(const void *, uint32_t) { return 0; }
bool frico_lifecycle_property(const void *, uint64_t) { return false; }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) { return 0; }
bool frico_lifecycle_input_update(const void *, uint64_t) { return false; }
}

int main(int argc, char **argv) {
    if (argc != 3 || !frico_lifecycle_abi_ok())
        return 1;
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        std::puts(dlerror());
        return 2;
    }
    auto factory = dlsym(lib, "HmdDriverFactory");
    if (!factory)
        return 3;
    int error = 0;
    provider = frico_lifecycle_factory(factory, &error);
    if (!provider || error)
        return 4;
    const bool missing = std::strcmp(argv[2], "missing-settings") == 0;
    frico_lifecycle_with_context(nullptr, missing, [](const void *, void *context) {
        result = frico_lifecycle_init(provider, context);
    }, nullptr);
    std::printf("%s Init=%d registrations=%d\n", argv[2], result, devices);
    if (devices || result != (missing ? 105 : 108))
        return 5;
    return dlclose(lib) == 0 ? 0 : 6;
}
