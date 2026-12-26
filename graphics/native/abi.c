/* SPDX-License-Identifier: MIT */
#include "abi.h"
#include "../src/frico_stereo_shaders.h"
#ifndef __ANDROID__
#include <dlfcn.h>
#include <drm/drm_fourcc.h>
#include <string.h>
#include <sys/ioctl.h>
#include <vulkan/vk_icd.h>

_Static_assert(DRM_MODE_CONNECTOR_DSI == FRICO_DRM_CONNECTOR_TYPE_DSI, "DRM DSI constant mismatch");
_Static_assert(DRM_FORMAT_MOD_QCOM_COMPRESSED == FRICO_DRM_FORMAT_MOD_QCOM_COMPRESSED, "DRM UBWC modifier mismatch");

int gfx_drm_version(int fd, struct drm_version *out) {
    return ioctl(fd, DRM_IOCTL_VERSION, out);
}

int gfx_drm_resources(int fd, struct drm_mode_card_res *out) {
    return ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, out);
}

int gfx_drm_connector(int fd, struct drm_mode_get_connector *inout) {
    return ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, inout);
}

uint64_t gfx_qcom_compressed_modifier(void) {
    return DRM_FORMAT_MOD_QCOM_COMPRESSED;
}

#endif

const uint32_t *gfx_shader_words(bool fragment, size_t *count) {
    if (fragment) {
        *count = sizeof(frico_stereo_eye_frag_spv) / sizeof(uint32_t);
        return frico_stereo_eye_frag_spv;
    }
    *count = sizeof(frico_stereo_eye_vert_spv) / sizeof(uint32_t);
    return frico_stereo_eye_vert_spv;
}

#ifndef __ANDROID__
/* The Khronos loader/ICD interface is separate from Vulkan's public dispatch API. */
void gfx_negotiate_icd(FricoIcdProbe *out) {
    void *handle = dlopen(out->library_path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        const char *detail = dlerror();
        snprintf(out->error, sizeof(out->error), "dlopen failed: %.220s", detail ? detail : "unknown error");
        return;
    }
    out->dlopen_ok = true;
    PFN_vk_icdGetInstanceProcAddr gipa = NULL;
    PFN_vk_icdNegotiateLoaderICDInterfaceVersion negotiate = NULL;
    void *sym = dlsym(handle, "vk_icdGetInstanceProcAddr");
    _Static_assert(sizeof(sym) == sizeof(gipa) && sizeof(sym) == sizeof(negotiate), "Linux ICD pointers");
    memcpy(&gipa, &sym, sizeof(gipa));
    sym = dlsym(handle, "vk_icdNegotiateLoaderICDInterfaceVersion");
    memcpy(&negotiate, &sym, sizeof(negotiate));
    if (!negotiate && gipa) {
        PFN_vkVoidFunction entry = gipa(VK_NULL_HANDLE, "vk_icdNegotiateLoaderICDInterfaceVersion");
        memcpy(&negotiate, &entry, sizeof(negotiate));
    }
    out->has_get_instance_proc_addr = gipa != NULL;
    if (negotiate) {
        uint32_t version = CURRENT_LOADER_ICD_INTERFACE_VERSION;
        VkResult result = negotiate(&version);
        if (result == VK_SUCCESS && version >= 1 && version <= CURRENT_LOADER_ICD_INTERFACE_VERSION) {
            out->negotiate_ok = true;
            out->negotiated_version = version;
        } else {
            snprintf(out->error, sizeof(out->error), "vk_icdNegotiateLoaderICDInterfaceVersion failed: VkResult=%d version=%u", result, version);
        }
    } else {
        snprintf(out->error, sizeof(out->error), "ICD does not export vk_icdNegotiateLoaderICDInterfaceVersion");
    }
    out->has_create_instance = gipa && gipa(VK_NULL_HANDLE, "vkCreateInstance") != NULL;
    dlclose(handle);
}
#endif
