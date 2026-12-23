/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Real Khronos Vulkan 1.2+ loader integration:
 *   - Enumerates physical devices via libvulkan.so.1 (dlopen or direct link)
 *   - Inspects Mesa Turnip / Adreno 650 vs lavapipe/software/incompatible GPU
 *   - Checks SteamVR direct-display Vulkan extensions and Adreno UBWC modifier
 *   - Optionally performs read-only VK_KHR_display enumeration (hardware opt-in)
 *   - Renders deterministic 4320x2160 side-by-side stereo per-eye frames
 *     offscreen with independent eye viewports/scissors and verifies every
 *     pixel on CPU readback in memory only.
 */

#define _POSIX_C_SOURCE 200809L
#define VK_NO_PROTOTYPES

#include "frico_pico4_gfx.h"
#include "frico_stereo_shaders.h"

#include <vulkan/vulkan.h>
#include <vulkan/vk_icd.h>

#ifdef __linux__
#include <drm/drm_fourcc.h>
_Static_assert(DRM_FORMAT_MOD_QCOM_COMPRESSED == FRICO_DRM_FORMAT_MOD_QCOM_COMPRESSED,
               "DRM_FORMAT_MOD_QCOM_COMPRESSED constant mismatch");
#endif

_Static_assert(VK_DRIVER_ID_MESA_TURNIP == FRICO_VK_DRIVER_ID_MESA_TURNIP, "VK_DRIVER_ID_MESA_TURNIP mismatch");
_Static_assert(VK_DRIVER_ID_MESA_LLVMPIPE == FRICO_VK_DRIVER_ID_MESA_LLVMPIPE, "VK_DRIVER_ID_MESA_LLVMPIPE mismatch");
_Static_assert(VK_DRIVER_ID_QUALCOMM_PROPRIETARY == FRICO_VK_DRIVER_ID_QUALCOMM_PROPRIETARY,
               "VK_DRIVER_ID_QUALCOMM_PROPRIETARY mismatch");
_Static_assert(VK_DRIVER_ID_GOOGLE_SWIFTSHADER == FRICO_VK_DRIVER_ID_GOOGLE_SWIFTSHADER,
               "VK_DRIVER_ID_GOOGLE_SWIFTSHADER mismatch");
_Static_assert(VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU == FRICO_VK_DEVICE_TYPE_INTEGRATED_GPU,
               "VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU mismatch");
_Static_assert(VK_PHYSICAL_DEVICE_TYPE_CPU == FRICO_VK_DEVICE_TYPE_CPU, "VK_PHYSICAL_DEVICE_TYPE_CPU mismatch");

#include <dlfcn.h>
#ifndef FRICO_GFX_DLOPEN_VULKAN
extern VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance instance, const char *pName);
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct FricoEyePushConstants {
    uint32_t eye_id;
    uint32_t eye_x;
    uint32_t eye_w;
    uint32_t eye_h;
} FricoEyePushConstants;

_Static_assert(sizeof(FricoEyePushConstants) == 16u, "Eye push constant struct must be 16 bytes");

typedef struct FricoVkLoader {
    void *dl_handle;
    PFN_vkGetInstanceProcAddr get_instance_proc_addr;
    PFN_vkEnumerateInstanceExtensionProperties enum_inst_exts;
    PFN_vkCreateInstance create_instance;
    PFN_vkDestroyInstance destroy_instance;
    PFN_vkEnumeratePhysicalDevices enum_phys_devs;
    PFN_vkGetPhysicalDeviceProperties2 get_phys_props2;
    PFN_vkGetPhysicalDeviceFeatures2 get_phys_feats2;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_queue_props;
    PFN_vkGetPhysicalDeviceMemoryProperties get_mem_props;
    PFN_vkEnumerateDeviceExtensionProperties enum_dev_exts;
    PFN_vkGetPhysicalDeviceFormatProperties2 get_fmt_props2;
    PFN_vkCreateDevice create_device;
    PFN_vkGetDeviceProcAddr get_device_proc_addr;
    PFN_vkGetPhysicalDeviceDisplayPropertiesKHR get_display_props;
    PFN_vkGetDisplayModePropertiesKHR get_display_modes;
} FricoVkLoader;

typedef struct FricoVkDevFns {
    PFN_vkDestroyDevice destroy_device;
    PFN_vkGetDeviceQueue get_queue;
    PFN_vkCreateImage create_image;
    PFN_vkDestroyImage destroy_image;
    PFN_vkGetImageMemoryRequirements get_image_mem_req;
    PFN_vkAllocateMemory alloc_mem;
    PFN_vkFreeMemory free_mem;
    PFN_vkBindImageMemory bind_image_mem;
    PFN_vkCreateImageView create_image_view;
    PFN_vkDestroyImageView destroy_image_view;
    PFN_vkCreateBuffer create_buffer;
    PFN_vkDestroyBuffer destroy_buffer;
    PFN_vkGetBufferMemoryRequirements get_buf_mem_req;
    PFN_vkBindBufferMemory bind_buf_mem;
    PFN_vkMapMemory map_mem;
    PFN_vkUnmapMemory unmap_mem;
    PFN_vkInvalidateMappedMemoryRanges invalidate_mem;
    PFN_vkCreateRenderPass create_render_pass;
    PFN_vkDestroyRenderPass destroy_render_pass;
    PFN_vkCreateFramebuffer create_framebuffer;
    PFN_vkDestroyFramebuffer destroy_framebuffer;
    PFN_vkCreateShaderModule create_shader_module;
    PFN_vkDestroyShaderModule destroy_shader_module;
    PFN_vkCreatePipelineLayout create_pipeline_layout;
    PFN_vkDestroyPipelineLayout destroy_pipeline_layout;
    PFN_vkCreateGraphicsPipelines create_graphics_pipelines;
    PFN_vkDestroyPipeline destroy_pipeline;
    PFN_vkCreateCommandPool create_cmd_pool;
    PFN_vkDestroyCommandPool destroy_cmd_pool;
    PFN_vkAllocateCommandBuffers alloc_cmd_bufs;
    PFN_vkBeginCommandBuffer begin_cmd_buf;
    PFN_vkEndCommandBuffer end_cmd_buf;
    PFN_vkCmdBeginRenderPass cmd_begin_render_pass;
    PFN_vkCmdEndRenderPass cmd_end_render_pass;
    PFN_vkCmdBindPipeline cmd_bind_pipeline;
    PFN_vkCmdSetViewport cmd_set_viewport;
    PFN_vkCmdSetScissor cmd_set_scissor;
    PFN_vkCmdPushConstants cmd_push_constants;
    PFN_vkCmdDraw cmd_draw;
    PFN_vkCmdCopyImageToBuffer cmd_copy_img_to_buf;
    PFN_vkCmdPipelineBarrier cmd_pipeline_barrier;
    PFN_vkCreateFence create_fence;
    PFN_vkDestroyFence destroy_fence;
    PFN_vkQueueSubmit queue_submit;
    PFN_vkWaitForFences wait_for_fences;
} FricoVkDevFns;

static void copy_cstr(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool load_vk_entry(FricoVkLoader *vk, char *err, size_t err_cap) {
    memset(vk, 0, sizeof(*vk));
#ifdef FRICO_GFX_DLOPEN_VULKAN
    vk->dl_handle = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!vk->dl_handle) {
        vk->dl_handle = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (!vk->dl_handle) {
        snprintf(err, err_cap, "cannot dlopen libvulkan.so.1: %s", dlerror());
        return false;
    }
    void *sym = dlsym(vk->dl_handle, "vkGetInstanceProcAddr");
    if (!sym) {
        snprintf(err, err_cap, "libvulkan missing vkGetInstanceProcAddr: %s", dlerror());
        dlclose(vk->dl_handle);
        vk->dl_handle = NULL;
        return false;
    }
    memcpy(&vk->get_instance_proc_addr, &sym, sizeof(vk->get_instance_proc_addr));
#else
    vk->get_instance_proc_addr = vkGetInstanceProcAddr;
#endif

#define LOAD_GLOBAL(field, symname) do { \
    PFN_vkVoidFunction f_ = vk->get_instance_proc_addr(VK_NULL_HANDLE, symname); \
    if (!f_) { \
        snprintf(err, err_cap, "Vulkan loader missing global symbol %s", symname); \
        return false; \
    } \
    memcpy(&vk->field, &f_, sizeof(vk->field)); \
} while (0)

    LOAD_GLOBAL(enum_inst_exts, "vkEnumerateInstanceExtensionProperties");
    LOAD_GLOBAL(create_instance, "vkCreateInstance");
#undef LOAD_GLOBAL
    return true;
}

static void unload_vk_entry(FricoVkLoader *vk) {
#ifdef FRICO_GFX_DLOPEN_VULKAN
    if (vk && vk->dl_handle) {
        dlclose(vk->dl_handle);
        vk->dl_handle = NULL;
    }
#else
    (void)vk;
#endif
}

static bool load_instance_fns(FricoVkLoader *vk, VkInstance inst, bool with_display, char *err, size_t err_cap) {
#define LOAD_INST(field, symname) do { \
    PFN_vkVoidFunction f_ = vk->get_instance_proc_addr(inst, symname); \
    if (!f_) { \
        snprintf(err, err_cap, "Vulkan instance missing %s", symname); \
        return false; \
    } \
    memcpy(&vk->field, &f_, sizeof(vk->field)); \
} while (0)

    LOAD_INST(destroy_instance, "vkDestroyInstance");
    LOAD_INST(enum_phys_devs, "vkEnumeratePhysicalDevices");
    LOAD_INST(get_phys_props2, "vkGetPhysicalDeviceProperties2");
    LOAD_INST(get_phys_feats2, "vkGetPhysicalDeviceFeatures2");
    LOAD_INST(get_queue_props, "vkGetPhysicalDeviceQueueFamilyProperties");
    LOAD_INST(get_mem_props, "vkGetPhysicalDeviceMemoryProperties");
    LOAD_INST(enum_dev_exts, "vkEnumerateDeviceExtensionProperties");
    LOAD_INST(get_fmt_props2, "vkGetPhysicalDeviceFormatProperties2");
    LOAD_INST(create_device, "vkCreateDevice");
    LOAD_INST(get_device_proc_addr, "vkGetDeviceProcAddr");
#undef LOAD_INST

    if (with_display) {
        PFN_vkVoidFunction f1 = vk->get_instance_proc_addr(inst, "vkGetPhysicalDeviceDisplayPropertiesKHR");
        PFN_vkVoidFunction f2 = vk->get_instance_proc_addr(inst, "vkGetDisplayModePropertiesKHR");
        if (f1 && f2) {
            memcpy(&vk->get_display_props, &f1, sizeof(vk->get_display_props));
            memcpy(&vk->get_display_modes, &f2, sizeof(vk->get_display_modes));
        }
    }
    return true;
}

static bool load_device_fns(const FricoVkLoader *vk, VkDevice dev, FricoVkDevFns *fn, char *err, size_t err_cap) {
    memset(fn, 0, sizeof(*fn));
#define LOAD_DEV(field, symname) do { \
    PFN_vkVoidFunction f_ = vk->get_device_proc_addr(dev, symname); \
    if (!f_) { \
        snprintf(err, err_cap, "Vulkan device missing %s", symname); \
        return false; \
    } \
    memcpy(&fn->field, &f_, sizeof(fn->field)); \
} while (0)

    LOAD_DEV(destroy_device, "vkDestroyDevice");
    LOAD_DEV(get_queue, "vkGetDeviceQueue");
    LOAD_DEV(create_image, "vkCreateImage");
    LOAD_DEV(destroy_image, "vkDestroyImage");
    LOAD_DEV(get_image_mem_req, "vkGetImageMemoryRequirements");
    LOAD_DEV(alloc_mem, "vkAllocateMemory");
    LOAD_DEV(free_mem, "vkFreeMemory");
    LOAD_DEV(bind_image_mem, "vkBindImageMemory");
    LOAD_DEV(create_image_view, "vkCreateImageView");
    LOAD_DEV(destroy_image_view, "vkDestroyImageView");
    LOAD_DEV(create_buffer, "vkCreateBuffer");
    LOAD_DEV(destroy_buffer, "vkDestroyBuffer");
    LOAD_DEV(get_buf_mem_req, "vkGetBufferMemoryRequirements");
    LOAD_DEV(bind_buf_mem, "vkBindBufferMemory");
    LOAD_DEV(map_mem, "vkMapMemory");
    LOAD_DEV(unmap_mem, "vkUnmapMemory");
    LOAD_DEV(invalidate_mem, "vkInvalidateMappedMemoryRanges");
    LOAD_DEV(create_render_pass, "vkCreateRenderPass");
    LOAD_DEV(destroy_render_pass, "vkDestroyRenderPass");
    LOAD_DEV(create_framebuffer, "vkCreateFramebuffer");
    LOAD_DEV(destroy_framebuffer, "vkDestroyFramebuffer");
    LOAD_DEV(create_shader_module, "vkCreateShaderModule");
    LOAD_DEV(destroy_shader_module, "vkDestroyShaderModule");
    LOAD_DEV(create_pipeline_layout, "vkCreatePipelineLayout");
    LOAD_DEV(destroy_pipeline_layout, "vkDestroyPipelineLayout");
    LOAD_DEV(create_graphics_pipelines, "vkCreateGraphicsPipelines");
    LOAD_DEV(destroy_pipeline, "vkDestroyPipeline");
    LOAD_DEV(create_cmd_pool, "vkCreateCommandPool");
    LOAD_DEV(destroy_cmd_pool, "vkDestroyCommandPool");
    LOAD_DEV(alloc_cmd_bufs, "vkAllocateCommandBuffers");
    LOAD_DEV(begin_cmd_buf, "vkBeginCommandBuffer");
    LOAD_DEV(end_cmd_buf, "vkEndCommandBuffer");
    LOAD_DEV(cmd_begin_render_pass, "vkCmdBeginRenderPass");
    LOAD_DEV(cmd_end_render_pass, "vkCmdEndRenderPass");
    LOAD_DEV(cmd_bind_pipeline, "vkCmdBindPipeline");
    LOAD_DEV(cmd_set_viewport, "vkCmdSetViewport");
    LOAD_DEV(cmd_set_scissor, "vkCmdSetScissor");
    LOAD_DEV(cmd_push_constants, "vkCmdPushConstants");
    LOAD_DEV(cmd_draw, "vkCmdDraw");
    LOAD_DEV(cmd_copy_img_to_buf, "vkCmdCopyImageToBuffer");
    LOAD_DEV(cmd_pipeline_barrier, "vkCmdPipelineBarrier");
    LOAD_DEV(create_fence, "vkCreateFence");
    LOAD_DEV(destroy_fence, "vkDestroyFence");
    LOAD_DEV(queue_submit, "vkQueueSubmit");
    LOAD_DEV(wait_for_fences, "vkWaitForFences");
#undef LOAD_DEV
    return true;
}

static void inspect_instance_extensions(const FricoVkLoader *vk, FricoVkExtensionFlags *inst_flags) {
    memset(inst_flags, 0, sizeof(*inst_flags));
    uint32_t count = 0u;
    if (vk->enum_inst_exts(NULL, &count, NULL) != VK_SUCCESS || count == 0u) {
        return;
    }
    VkExtensionProperties *exts = (VkExtensionProperties *)calloc(count, sizeof(*exts));
    if (!exts) {
        return;
    }
    if (vk->enum_inst_exts(NULL, &count, exts) == VK_SUCCESS) {
        for (uint32_t i = 0u; i < count; ++i) {
            if (strcmp(exts[i].extensionName, VK_KHR_SURFACE_EXTENSION_NAME) == 0) {
                inst_flags->khr_surface = true;
            } else if (strcmp(exts[i].extensionName, VK_KHR_DISPLAY_EXTENSION_NAME) == 0) {
                inst_flags->khr_display = true;
            } else if (strcmp(exts[i].extensionName, VK_EXT_DIRECT_MODE_DISPLAY_EXTENSION_NAME) == 0) {
                inst_flags->ext_direct_mode_display = true;
            } else if (strcmp(exts[i].extensionName, VK_EXT_ACQUIRE_DRM_DISPLAY_EXTENSION_NAME) == 0) {
                inst_flags->ext_acquire_drm_display = true;
            }
        }
    }
    free(exts);
}

static void inspect_ubwc_modifiers(const FricoVkLoader *vk, VkPhysicalDevice gpu, FricoUbwcProbe *out) {
    memset(out, 0, sizeof(*out));
    VkDrmFormatModifierPropertiesListEXT mod_list;
    memset(&mod_list, 0, sizeof(mod_list));
    mod_list.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT;

    VkFormatProperties2 fmt_props;
    memset(&fmt_props, 0, sizeof(fmt_props));
    fmt_props.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2;
    fmt_props.pNext = &mod_list;

    vk->get_fmt_props2(gpu, VK_FORMAT_B8G8R8A8_UNORM, &fmt_props);
    out->queried = true;
    out->modifier_count = mod_list.drmFormatModifierCount;
    if (mod_list.drmFormatModifierCount == 0u) {
        return;
    }
    VkDrmFormatModifierPropertiesEXT *mods =
        (VkDrmFormatModifierPropertiesEXT *)calloc(mod_list.drmFormatModifierCount, sizeof(*mods));
    if (!mods) {
        return;
    }
    mod_list.pDrmFormatModifierProperties = mods;
    vk->get_fmt_props2(gpu, VK_FORMAT_B8G8R8A8_UNORM, &fmt_props);
    for (uint32_t i = 0u; i < mod_list.drmFormatModifierCount; ++i) {
        if (mods[i].drmFormatModifier == FRICO_DRM_FORMAT_MOD_QCOM_COMPRESSED) {
            out->qcom_compressed_present = true;
            out->qcom_compressed_color_attachment =
                ((mods[i].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) != 0u);
            out->qcom_compressed_storage_supported =
                ((mods[i].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) != 0u);
        }
    }
    free(mods);
}

static void inspect_physical_device(const FricoVkLoader *vk,
                                    VkPhysicalDevice gpu,
                                    uint32_t index,
                                    const FricoVkExtensionFlags *inst_flags,
                                    FricoVkDeviceInfo *info) {
    memset(info, 0, sizeof(*info));
    info->device_index = index;
    info->ext = *inst_flags;

    VkPhysicalDeviceDriverProperties drv_props;
    memset(&drv_props, 0, sizeof(drv_props));
    drv_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;

    VkPhysicalDeviceProperties2 props2;
    memset(&props2, 0, sizeof(props2));
    props2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
    props2.pNext = &drv_props;
    vk->get_phys_props2(gpu, &props2);

    info->api_version = props2.properties.apiVersion;
    info->driver_version = props2.properties.driverVersion;
    info->vendor_id = props2.properties.vendorID;
    info->device_id = props2.properties.deviceID;
    info->device_type = (uint32_t)props2.properties.deviceType;
    info->driver_id = (uint32_t)drv_props.driverID;
    info->max_image_dimension_2d = props2.properties.limits.maxImageDimension2D;
    copy_cstr(info->device_name, sizeof(info->device_name), props2.properties.deviceName);
    copy_cstr(info->driver_name, sizeof(info->driver_name), drv_props.driverName);
    copy_cstr(info->driver_info, sizeof(info->driver_info), drv_props.driverInfo);

    if (props2.properties.apiVersion >= VK_API_VERSION_1_2) {
        VkPhysicalDeviceVulkan12Features f12;
        memset(&f12, 0, sizeof(f12));
        f12.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES;
        VkPhysicalDeviceFeatures2 feats2;
        memset(&feats2, 0, sizeof(feats2));
        feats2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
        feats2.pNext = &f12;
        vk->get_phys_feats2(gpu, &feats2);
        info->has_timeline_semaphore = (f12.timelineSemaphore == VK_TRUE);
        info->has_storage_buffer_8bit_access = (f12.storageBuffer8BitAccess == VK_TRUE);
    }

    uint32_t qcount = 0u;
    vk->get_queue_props(gpu, &qcount, NULL);
    if (qcount > 0u) {
        VkQueueFamilyProperties *qprops =
            (VkQueueFamilyProperties *)calloc(qcount, sizeof(*qprops));
        if (qprops) {
            vk->get_queue_props(gpu, &qcount, qprops);
            for (uint32_t q = 0u; q < qcount; ++q) {
                if ((qprops[q].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0u) {
                    info->has_graphics_queue = true;
                    info->graphics_queue_family = q;
                    info->graphics_queue_count = qprops[q].queueCount;
                    info->graphics_queue_has_compute =
                        ((qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) != 0u);
                    break;
                }
            }
            free(qprops);
        }
    }

    info->ext.device_extensions_attempted = true;
    for (int attempt = 0; attempt < 2; ++attempt) {
        uint32_t dcount = 0u;
        VkResult ext_res = vk->enum_dev_exts(gpu, NULL, &dcount, NULL);
        info->ext.device_extensions_enum_result = (int32_t)ext_res;
        if (ext_res != VK_SUCCESS) {
            break;
        }
        if (dcount == 0u) {
            info->ext.device_extensions_queried = true;
            info->ext.device_extension_count = 0u;
            break;
        }
        VkExtensionProperties *dexts = (VkExtensionProperties *)calloc(dcount, sizeof(*dexts));
        if (!dexts) {
            info->ext.device_extensions_enum_result = (int32_t)VK_ERROR_OUT_OF_HOST_MEMORY;
            break;
        }
        ext_res = vk->enum_dev_exts(gpu, NULL, &dcount, dexts);
        info->ext.device_extensions_enum_result = (int32_t)ext_res;
        if (ext_res == VK_SUCCESS) {
            info->ext.device_extensions_queried = true;
            info->ext.device_extension_count = dcount;
            for (uint32_t i = 0u; i < dcount; ++i) {
                const char *name = dexts[i].extensionName;
                if (strcmp(name, VK_KHR_SWAPCHAIN_EXTENSION_NAME) == 0) {
                    info->ext.khr_swapchain = true;
                } else if (strcmp(name, VK_EXT_DISPLAY_CONTROL_EXTENSION_NAME) == 0) {
                    info->ext.ext_display_control = true;
                } else if (strcmp(name, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) == 0) {
                    info->ext.ext_image_drm_format_modifier = true;
                } else if (strcmp(name, VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME) == 0) {
                    info->ext.ext_physical_device_drm = true;
                } else if (strcmp(name, VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME) == 0) {
                    info->ext.khr_external_semaphore_fd = true;
                } else if (strcmp(name, VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) == 0) {
                    info->ext.khr_external_memory_fd = true;
                } else if (strcmp(name, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) == 0) {
                    info->ext.ext_external_memory_dma_buf = true;
                } else if (strcmp(name, VK_EXT_ROBUSTNESS_2_EXTENSION_NAME) == 0) {
                    info->ext.ext_robustness2 = true;
                } else if (strcmp(name, VK_KHR_PRESENT_WAIT_EXTENSION_NAME) == 0) {
                    info->ext.khr_present_wait = true;
                }
            }
            free(dexts);
            break;
        }
        free(dexts);
        if (ext_res != VK_INCOMPLETE) {
            break;
        }
    }

    if (info->ext.ext_image_drm_format_modifier) {
        inspect_ubwc_modifiers(vk, gpu, &info->ubwc_bgra8);
    }

    info->path_class = frico_gfx_classify_device(info);
    info->direct_display_extensions_ready = frico_gfx_direct_display_ext_ready(&info->ext);
    frico_gfx_evaluate_gamescope_extensions(&info->ext, (int32_t)index, &info->gamescope_ext);
}

static void probe_vk_display_readonly(const FricoVkLoader *vk,
                                      VkPhysicalDevice gpu,
                                      FricoDisplayModeList *out) {
    if (!vk->get_display_props || !vk->get_display_modes || !out) {
        return;
    }
    uint32_t disp_count = 0u;
    if (vk->get_display_props(gpu, &disp_count, NULL) != VK_SUCCESS || disp_count == 0u) {
        return;
    }
    VkDisplayPropertiesKHR *disps = (VkDisplayPropertiesKHR *)calloc(disp_count, sizeof(*disps));
    if (!disps) {
        return;
    }
    if (vk->get_display_props(gpu, &disp_count, disps) != VK_SUCCESS) {
        free(disps);
        return;
    }

    /* Prefer a display whose modes include 4320x2160 or whose name mentions DSI/LS026B3SA. */
    uint32_t chosen = 0u;
    for (uint32_t i = 0u; i < disp_count; ++i) {
        if (disps[i].physicalResolution.width == FRICO_PICO4_SURFACE_WIDTH &&
            disps[i].physicalResolution.height == FRICO_PICO4_SURFACE_HEIGHT) {
            chosen = i;
            break;
        }
    }

    memset(out, 0, sizeof(*out));
    copy_cstr(out->source, sizeof(out->source), "vk_khr_display");
    copy_cstr(out->connector_name, sizeof(out->connector_name),
              disps[chosen].displayName ? disps[chosen].displayName : "vk-display-0");
    copy_cstr(out->connection_status, sizeof(out->connection_status), "connected");
    out->mm_width = disps[chosen].physicalDimensions.width;
    out->mm_height = disps[chosen].physicalDimensions.height;

    uint32_t mcount = 0u;
    if (vk->get_display_modes(gpu, disps[chosen].display, &mcount, NULL) == VK_SUCCESS && mcount > 0u) {
        VkDisplayModePropertiesKHR *modes =
            (VkDisplayModePropertiesKHR *)calloc(mcount, sizeof(*modes));
        if (modes) {
            if (vk->get_display_modes(gpu, disps[chosen].display, &mcount, modes) == VK_SUCCESS) {
                for (uint32_t m = 0u; m < mcount && out->mode_count < FRICO_MAX_DISPLAY_MODES; ++m) {
                    FricoDisplayMode dm;
                    memset(&dm, 0, sizeof(dm));
                    dm.hdisplay = modes[m].parameters.visibleRegion.width;
                    dm.vdisplay = modes[m].parameters.visibleRegion.height;
                    dm.refresh_mhz = modes[m].parameters.refreshRate;
                    dm.preferred = (m == 0u);
                    snprintf(dm.name, sizeof(dm.name), "%ux%u@%.3f",
                             dm.hdisplay, dm.vdisplay, (double)dm.refresh_mhz / 1000.0);
                    out->modes[out->mode_count++] = dm;
                }
            }
            free(modes);
        }
    }
    free(disps);
    out->populated = true;
}

static bool find_memory_type(const FricoVkLoader *vk,
                             VkPhysicalDevice gpu,
                             uint32_t type_bits,
                             VkMemoryPropertyFlags required,
                             VkMemoryPropertyFlags preferred,
                             uint32_t *out_index,
                             bool *out_coherent) {
    VkPhysicalDeviceMemoryProperties mp;
    vk->get_mem_props(gpu, &mp);
    int32_t fallback = -1;
    for (uint32_t i = 0u; i < mp.memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) == 0u) {
            continue;
        }
        VkMemoryPropertyFlags flags = mp.memoryTypes[i].propertyFlags;
        if ((flags & (required | preferred)) == (required | preferred)) {
            *out_index = i;
            if (out_coherent) {
                *out_coherent = ((flags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0u);
            }
            return true;
        }
        if (fallback < 0 && (flags & required) == required) {
            fallback = (int32_t)i;
        }
    }
    if (fallback >= 0) {
        *out_index = (uint32_t)fallback;
        if (out_coherent) {
            *out_coherent = ((mp.memoryTypes[fallback].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0u);
        }
        return true;
    }
    return false;
}

static bool run_offscreen_stereo_render(const FricoVkLoader *vk,
                                        VkPhysicalDevice gpu,
                                        const FricoVkDeviceInfo *dev_info,
                                        const FricoGfxConfig *cfg,
                                        FricoRenderResult *out) {
    memset(out, 0, sizeof(*out));
    out->injected_fault = cfg->inject_fault;

    FricoStereoLayout layout;
    if (!frico_gfx_compute_stereo_layout(cfg->width, cfg->height, &layout)) {
        snprintf(out->error, sizeof(out->error),
                 "invalid stereo dimensions %ux%u (must be even width >= 64, height >= 64)",
                 cfg->width, cfg->height);
        return false;
    }
    if (!dev_info->has_graphics_queue) {
        snprintf(out->error, sizeof(out->error), "selected Vulkan device has no graphics queue");
        return false;
    }
    if (dev_info->max_image_dimension_2d < layout.surface_width ||
        dev_info->max_image_dimension_2d < layout.surface_height) {
        snprintf(out->error, sizeof(out->error),
                 "maxImageDimension2D=%u smaller than stereo surface %ux%u",
                 dev_info->max_image_dimension_2d, layout.surface_width, layout.surface_height);
        return false;
    }

    float priority = 1.0f;
    VkDeviceQueueCreateInfo qci;
    memset(&qci, 0, sizeof(qci));
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = dev_info->graphics_queue_family;
    qci.queueCount = 1u;
    qci.pQueuePriorities = &priority;

    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1u;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = VK_NULL_HANDLE;
    VkResult vr = vk->create_device(gpu, &dci, NULL, &dev);
    if (vr != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateDevice failed: VkResult=%d", (int)vr);
        return false;
    }

    FricoVkDevFns fn;
    if (!load_device_fns(vk, dev, &fn, out->error, sizeof(out->error))) {
        PFN_vkDestroyDevice destroy_dev = NULL;
        PFN_vkVoidFunction f = vk->get_device_proc_addr(dev, "vkDestroyDevice");
        if (f) {
            memcpy(&destroy_dev, &f, sizeof(destroy_dev));
            destroy_dev(dev, NULL);
        }
        return false;
    }

    VkQueue queue = VK_NULL_HANDLE;
    fn.get_queue(dev, dev_info->graphics_queue_family, 0u, &queue);

    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory image_mem = VK_NULL_HANDLE;
    VkImageView image_view = VK_NULL_HANDLE;
    VkBuffer staging_buf = VK_NULL_HANDLE;
    VkDeviceMemory staging_mem = VK_NULL_HANDLE;
    VkRenderPass render_pass = VK_NULL_HANDLE;
    VkFramebuffer framebuffer = VK_NULL_HANDLE;
    VkShaderModule vs = VK_NULL_HANDLE;
    VkShaderModule fs = VK_NULL_HANDLE;
    VkPipelineLayout pipeline_layout = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkCommandPool cmd_pool = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    bool ok = false;

    /* Color attachment: deliberate NO VK_IMAGE_USAGE_STORAGE_BIT (matches Turnip UBWC constraint). */
    VkImageCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = VK_FORMAT_R8G8B8A8_UNORM;
    ici.extent.width = layout.surface_width;
    ici.extent.height = layout.surface_height;
    ici.extent.depth = 1u;
    ici.mipLevels = 1u;
    ici.arrayLayers = 1u;
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

    if ((vr = fn.create_image(dev, &ici, NULL, &image)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateImage failed: %d", (int)vr);
        goto cleanup;
    }

    VkMemoryRequirements img_req;
    fn.get_image_mem_req(dev, image, &img_req);
    uint32_t img_mem_type = 0u;
    if (!find_memory_type(vk, gpu, img_req.memoryTypeBits,
                          VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0u, &img_mem_type, NULL)) {
        snprintf(out->error, sizeof(out->error), "no DEVICE_LOCAL memory type for stereo image");
        goto cleanup;
    }
    VkMemoryAllocateInfo img_ai;
    memset(&img_ai, 0, sizeof(img_ai));
    img_ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    img_ai.allocationSize = img_req.size;
    img_ai.memoryTypeIndex = img_mem_type;
    if ((vr = fn.alloc_mem(dev, &img_ai, NULL, &image_mem)) != VK_SUCCESS ||
        (vr = fn.bind_image_mem(dev, image, image_mem, 0u)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "image memory alloc/bind failed: %d", (int)vr);
        goto cleanup;
    }

    VkImageViewCreateInfo ivci;
    memset(&ivci, 0, sizeof(ivci));
    ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
    ivci.image = image;
    ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
    ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
    ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    ivci.subresourceRange.levelCount = 1u;
    ivci.subresourceRange.layerCount = 1u;
    if ((vr = fn.create_image_view(dev, &ivci, NULL, &image_view)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateImageView failed: %d", (int)vr);
        goto cleanup;
    }

    VkDeviceSize buf_bytes = (VkDeviceSize)layout.surface_width * (VkDeviceSize)layout.surface_height * 4u;
    VkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = buf_bytes;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    if ((vr = fn.create_buffer(dev, &bci, NULL, &staging_buf)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateBuffer failed: %d", (int)vr);
        goto cleanup;
    }

    VkMemoryRequirements buf_req;
    fn.get_buf_mem_req(dev, staging_buf, &buf_req);
    uint32_t buf_mem_type = 0u;
    bool buf_coherent = false;
    if (!find_memory_type(vk, gpu, buf_req.memoryTypeBits,
                          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
                          VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                          &buf_mem_type, &buf_coherent)) {
        snprintf(out->error, sizeof(out->error), "no HOST_VISIBLE memory type for readback buffer");
        goto cleanup;
    }
    VkMemoryAllocateInfo buf_ai;
    memset(&buf_ai, 0, sizeof(buf_ai));
    buf_ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    buf_ai.allocationSize = buf_req.size;
    buf_ai.memoryTypeIndex = buf_mem_type;
    if ((vr = fn.alloc_mem(dev, &buf_ai, NULL, &staging_mem)) != VK_SUCCESS ||
        (vr = fn.bind_buf_mem(dev, staging_buf, staging_mem, 0u)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "staging buffer memory alloc/bind failed: %d", (int)vr);
        goto cleanup;
    }

    VkAttachmentDescription att;
    memset(&att, 0, sizeof(att));
    att.format = VK_FORMAT_R8G8B8A8_UNORM;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

    VkAttachmentReference att_ref = { 0u, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
    VkSubpassDescription subpass;
    memset(&subpass, 0, sizeof(subpass));
    subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    subpass.colorAttachmentCount = 1u;
    subpass.pColorAttachments = &att_ref;

    VkSubpassDependency deps[2];
    memset(deps, 0, sizeof(deps));
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0u;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].srcAccessMask = 0u;
    deps[0].dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0u;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;

    VkRenderPassCreateInfo rpci;
    memset(&rpci, 0, sizeof(rpci));
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rpci.attachmentCount = 1u;
    rpci.pAttachments = &att;
    rpci.subpassCount = 1u;
    rpci.pSubpasses = &subpass;
    rpci.dependencyCount = 2u;
    rpci.pDependencies = deps;
    if ((vr = fn.create_render_pass(dev, &rpci, NULL, &render_pass)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateRenderPass failed: %d", (int)vr);
        goto cleanup;
    }

    VkFramebufferCreateInfo fbci;
    memset(&fbci, 0, sizeof(fbci));
    fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
    fbci.renderPass = render_pass;
    fbci.attachmentCount = 1u;
    fbci.pAttachments = &image_view;
    fbci.width = layout.surface_width;
    fbci.height = layout.surface_height;
    fbci.layers = 1u;
    if ((vr = fn.create_framebuffer(dev, &fbci, NULL, &framebuffer)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateFramebuffer failed: %d", (int)vr);
        goto cleanup;
    }

    VkShaderModuleCreateInfo vsci;
    memset(&vsci, 0, sizeof(vsci));
    vsci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    vsci.codeSize = sizeof(frico_stereo_eye_vert_spv);
    vsci.pCode = frico_stereo_eye_vert_spv;

    VkShaderModuleCreateInfo fsci;
    memset(&fsci, 0, sizeof(fsci));
    fsci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    fsci.codeSize = sizeof(frico_stereo_eye_frag_spv);
    fsci.pCode = frico_stereo_eye_frag_spv;

    if ((vr = fn.create_shader_module(dev, &vsci, NULL, &vs)) != VK_SUCCESS ||
        (vr = fn.create_shader_module(dev, &fsci, NULL, &fs)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateShaderModule failed: %d", (int)vr);
        goto cleanup;
    }

    VkPushConstantRange pc_range;
    pc_range.stageFlags = VK_SHADER_STAGE_FRAGMENT_BIT;
    pc_range.offset = 0u;
    pc_range.size = (uint32_t)sizeof(FricoEyePushConstants);

    VkPipelineLayoutCreateInfo plci;
    memset(&plci, 0, sizeof(plci));
    plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.pushConstantRangeCount = 1u;
    plci.pPushConstantRanges = &pc_range;
    if ((vr = fn.create_pipeline_layout(dev, &plci, NULL, &pipeline_layout)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreatePipelineLayout failed: %d", (int)vr);
        goto cleanup;
    }

    VkPipelineShaderStageCreateInfo stages[2];
    memset(stages, 0, sizeof(stages));
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = vs;
    stages[0].pName = "main";
    stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = fs;
    stages[1].pName = "main";

    VkPipelineVertexInputStateCreateInfo vi;
    memset(&vi, 0, sizeof(vi));
    vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;

    VkPipelineInputAssemblyStateCreateInfo ia;
    memset(&ia, 0, sizeof(ia));
    ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    VkPipelineViewportStateCreateInfo vp;
    memset(&vp, 0, sizeof(vp));
    vp.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    vp.viewportCount = 1u;
    vp.scissorCount = 1u;

    VkDynamicState dyn_states[2] = { VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR };
    VkPipelineDynamicStateCreateInfo dyn;
    memset(&dyn, 0, sizeof(dyn));
    dyn.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dyn.dynamicStateCount = 2u;
    dyn.pDynamicStates = dyn_states;

    VkPipelineRasterizationStateCreateInfo rast;
    memset(&rast, 0, sizeof(rast));
    rast.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    rast.polygonMode = VK_POLYGON_MODE_FILL;
    rast.cullMode = VK_CULL_MODE_NONE;
    rast.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    rast.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo ms;
    memset(&ms, 0, sizeof(ms));
    ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineColorBlendAttachmentState blend_att;
    memset(&blend_att, 0, sizeof(blend_att));
    blend_att.colorWriteMask =
        VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
        VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;

    VkPipelineColorBlendStateCreateInfo blend;
    memset(&blend, 0, sizeof(blend));
    blend.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    blend.attachmentCount = 1u;
    blend.pAttachments = &blend_att;

    VkGraphicsPipelineCreateInfo gpci;
    memset(&gpci, 0, sizeof(gpci));
    gpci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    gpci.stageCount = 2u;
    gpci.pStages = stages;
    gpci.pVertexInputState = &vi;
    gpci.pInputAssemblyState = &ia;
    gpci.pViewportState = &vp;
    gpci.pRasterizationState = &rast;
    gpci.pMultisampleState = &ms;
    gpci.pColorBlendState = &blend;
    gpci.pDynamicState = &dyn;
    gpci.layout = pipeline_layout;
    gpci.renderPass = render_pass;
    gpci.subpass = 0u;
    if ((vr = fn.create_graphics_pipelines(dev, VK_NULL_HANDLE, 1u, &gpci, NULL, &pipeline)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateGraphicsPipelines failed: %d", (int)vr);
        goto cleanup;
    }

    VkCommandPoolCreateInfo cpci;
    memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.queueFamilyIndex = dev_info->graphics_queue_family;
    if ((vr = fn.create_cmd_pool(dev, &cpci, NULL, &cmd_pool)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateCommandPool failed: %d", (int)vr);
        goto cleanup;
    }

    VkCommandBufferAllocateInfo cbai;
    memset(&cbai, 0, sizeof(cbai));
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = cmd_pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1u;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    if ((vr = fn.alloc_cmd_bufs(dev, &cbai, &cmd)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkAllocateCommandBuffers failed: %d", (int)vr);
        goto cleanup;
    }

    VkCommandBufferBeginInfo cbbi;
    memset(&cbbi, 0, sizeof(cbbi));
    cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if ((vr = fn.begin_cmd_buf(cmd, &cbbi)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkBeginCommandBuffer failed: %d", (int)vr);
        goto cleanup;
    }

    VkClearValue clear_val;
    memset(&clear_val, 0, sizeof(clear_val));
    VkRenderPassBeginInfo rpbi;
    memset(&rpbi, 0, sizeof(rpbi));
    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.renderPass = render_pass;
    rpbi.framebuffer = framebuffer;
    rpbi.renderArea.extent.width = layout.surface_width;
    rpbi.renderArea.extent.height = layout.surface_height;
    rpbi.clearValueCount = 1u;
    rpbi.pClearValues = &clear_val;

    fn.cmd_begin_render_pass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
    fn.cmd_bind_pipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);

    VkViewport left_vp = {
        (float)layout.left.x, (float)layout.left.y,
        (float)layout.left.width, (float)layout.left.height, 0.0f, 1.0f
    };
    VkRect2D left_sc = {
        { (int32_t)layout.left.x, (int32_t)layout.left.y },
        { layout.left.width, layout.left.height }
    };
    FricoEyePushConstants left_pc = {
        (cfg->inject_fault == FRICO_FAULT_SWAP_EYES) ? 1u : 0u,
        layout.left.x, layout.left.width, layout.left.height
    };

    VkViewport right_vp = {
        (float)layout.right.x, (float)layout.right.y,
        (float)layout.right.width, (float)layout.right.height, 0.0f, 1.0f
    };
    VkRect2D right_sc = {
        { (int32_t)layout.right.x, (int32_t)layout.right.y },
        { layout.right.width, layout.right.height }
    };
    FricoEyePushConstants right_pc = {
        (cfg->inject_fault == FRICO_FAULT_SWAP_EYES) ? 0u : 1u,
        layout.right.x, layout.right.width, layout.right.height
    };

    if (cfg->inject_fault == FRICO_FAULT_BLEED_SEAM) {
        /* Negative test: render right eye, then widen left eye by 64 px across the center seam. */
        fn.cmd_set_viewport(cmd, 0u, 1u, &right_vp);
        fn.cmd_set_scissor(cmd, 0u, 1u, &right_sc);
        fn.cmd_push_constants(cmd, pipeline_layout, VK_SHADER_STAGE_FRAGMENT_BIT, 0u,
                              (uint32_t)sizeof(right_pc), &right_pc);
        fn.cmd_draw(cmd, 3u, 1u, 0u, 0u);

        uint32_t bleed = (layout.right.width >= 64u) ? 64u : (layout.right.width / 2u);
        VkViewport bleed_vp = left_vp;
        bleed_vp.width = (float)(layout.left.width + bleed);
        VkRect2D bleed_sc = left_sc;
        bleed_sc.extent.width = layout.left.width + bleed;
        fn.cmd_set_viewport(cmd, 0u, 1u, &bleed_vp);
        fn.cmd_set_scissor(cmd, 0u, 1u, &bleed_sc);
        fn.cmd_push_constants(cmd, pipeline_layout, VK_SHADER_STAGE_FRAGMENT_BIT, 0u,
                              (uint32_t)sizeof(left_pc), &left_pc);
        fn.cmd_draw(cmd, 3u, 1u, 0u, 0u);
    } else {
        /* Standard side-by-side stereo render: left eye [0, eye_w), right eye [eye_w, 2*eye_w). */
        fn.cmd_set_viewport(cmd, 0u, 1u, &left_vp);
        fn.cmd_set_scissor(cmd, 0u, 1u, &left_sc);
        fn.cmd_push_constants(cmd, pipeline_layout, VK_SHADER_STAGE_FRAGMENT_BIT, 0u,
                              (uint32_t)sizeof(left_pc), &left_pc);
        fn.cmd_draw(cmd, 3u, 1u, 0u, 0u);

        if (cfg->inject_fault != FRICO_FAULT_ZERO_RIGHT) {
            fn.cmd_set_viewport(cmd, 0u, 1u, &right_vp);
            fn.cmd_set_scissor(cmd, 0u, 1u, &right_sc);
            fn.cmd_push_constants(cmd, pipeline_layout, VK_SHADER_STAGE_FRAGMENT_BIT, 0u,
                                  (uint32_t)sizeof(right_pc), &right_pc);
            fn.cmd_draw(cmd, 3u, 1u, 0u, 0u);
        }
    }

    fn.cmd_end_render_pass(cmd);

    VkBufferImageCopy region;
    memset(&region, 0, sizeof(region));
    region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    region.imageSubresource.layerCount = 1u;
    region.imageExtent.width = layout.surface_width;
    region.imageExtent.height = layout.surface_height;
    region.imageExtent.depth = 1u;
    fn.cmd_copy_img_to_buf(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, staging_buf, 1u, &region);

    VkMemoryBarrier host_barrier;
    memset(&host_barrier, 0, sizeof(host_barrier));
    host_barrier.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
    host_barrier.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    host_barrier.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    fn.cmd_pipeline_barrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                            0u, 1u, &host_barrier, 0u, NULL, 0u, NULL);

    if ((vr = fn.end_cmd_buf(cmd)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkEndCommandBuffer failed: %d", (int)vr);
        goto cleanup;
    }

    VkFenceCreateInfo fci;
    memset(&fci, 0, sizeof(fci));
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if ((vr = fn.create_fence(dev, &fci, NULL, &fence)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkCreateFence failed: %d", (int)vr);
        goto cleanup;
    }

    VkSubmitInfo submit;
    memset(&submit, 0, sizeof(submit));
    submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submit.commandBufferCount = 1u;
    submit.pCommandBuffers = &cmd;
    if ((vr = fn.queue_submit(queue, 1u, &submit, fence)) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkQueueSubmit failed: %d", (int)vr);
        goto cleanup;
    }

    if ((vr = fn.wait_for_fences(dev, 1u, &fence, VK_TRUE, UINT64_C(30000000000))) != VK_SUCCESS) {
        snprintf(out->error, sizeof(out->error), "vkWaitForFences failed/timed out: %d", (int)vr);
        goto cleanup;
    }

    void *mapped = NULL;
    if ((vr = fn.map_mem(dev, staging_mem, 0u, buf_bytes, 0u, &mapped)) != VK_SUCCESS || !mapped) {
        snprintf(out->error, sizeof(out->error), "vkMapMemory failed: %d", (int)vr);
        goto cleanup;
    }
    if (!buf_coherent) {
        VkMappedMemoryRange rng;
        memset(&rng, 0, sizeof(rng));
        rng.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        rng.memory = staging_mem;
        rng.offset = 0u;
        rng.size = VK_WHOLE_SIZE;
        (void)fn.invalidate_mem(dev, 1u, &rng);
    }

    ok = frico_gfx_verify_stereo_rgba8((const uint8_t *)mapped, &layout, out);
    fn.unmap_mem(dev, staging_mem);

cleanup:
    if (fence) fn.destroy_fence(dev, fence, NULL);
    if (cmd_pool) fn.destroy_cmd_pool(dev, cmd_pool, NULL);
    if (pipeline) fn.destroy_pipeline(dev, pipeline, NULL);
    if (pipeline_layout) fn.destroy_pipeline_layout(dev, pipeline_layout, NULL);
    if (fs) fn.destroy_shader_module(dev, fs, NULL);
    if (vs) fn.destroy_shader_module(dev, vs, NULL);
    if (framebuffer) fn.destroy_framebuffer(dev, framebuffer, NULL);
    if (render_pass) fn.destroy_render_pass(dev, render_pass, NULL);
    if (staging_buf) fn.destroy_buffer(dev, staging_buf, NULL);
    if (staging_mem) fn.free_mem(dev, staging_mem, NULL);
    if (image_view) fn.destroy_image_view(dev, image_view, NULL);
    if (image) fn.destroy_image(dev, image, NULL);
    if (image_mem) fn.free_mem(dev, image_mem, NULL);
    fn.destroy_device(dev, NULL);
    return ok;
}

static bool extract_json_string_field(const char *json, const char *key, char *out, size_t out_cap) {
    if (!json || !key || !out || out_cap == 0u) {
        return false;
    }
    char pattern[64];
    int plen = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (plen <= 0 || (size_t)plen >= sizeof(pattern)) {
        return false;
    }
    const char *p = json;
    while ((p = strstr(p, pattern)) != NULL) {
        p += (size_t)plen;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        if (*p != ':') {
            continue;
        }
        ++p;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        if (*p != '"') {
            continue;
        }
        ++p;
        size_t n = 0u;
        while (*p != '\0' && *p != '"') {
            if (*p == '\\' && p[1] != '\0') {
                ++p;
            }
            if (n + 1u < out_cap) {
                out[n++] = *p;
            }
            ++p;
        }
        if (*p == '"') {
            out[n] = '\0';
            return n > 0u;
        }
        return false;
    }
    return false;
}

/*
 * Read-only diagnostic for an explicit VK_DRIVER_FILES / VK_ICD_FILENAMES
 * manifest when vkCreateInstance fails or 0 physical devices are enumerated.
 * Distinguishes:
 *   - missing/malformed ICD manifest (manifest_ok=false)
 *   - missing shared library or unresolved symbol (dlopen_ok=false, exact dlerror)
 *   - loaded & Khronos-negotiated ICD with no GPU present (negotiate_ok=true)
 */
static void probe_explicit_icd(FricoIcdProbe *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));

    const char *env_drivers = getenv("VK_DRIVER_FILES");
    if (!env_drivers || env_drivers[0] == '\0') {
        env_drivers = getenv("VK_ICD_FILENAMES");
    }
    if (!env_drivers || env_drivers[0] == '\0') {
        return;
    }

    out->attempted = true;
    const char *colon = strchr(env_drivers, ':');
    if (colon != NULL) {
        snprintf(out->manifest_path, sizeof(out->manifest_path), "%.255s", env_drivers);
        snprintf(out->error, sizeof(out->error),
                 "multiple ICD paths in VK_DRIVER_FILES/VK_ICD_FILENAMES; single-manifest probe skipped");
        return;
    }
    snprintf(out->manifest_path, sizeof(out->manifest_path), "%.255s", env_drivers);

    FILE *fp = fopen(out->manifest_path, "rb");
    if (!fp) {
        snprintf(out->error, sizeof(out->error), "failed to open ICD manifest '%.180s'", out->manifest_path);
        return;
    }
    char buf[16384];
    size_t nread = fread(buf, 1u, sizeof(buf) - 1u, fp);
    fclose(fp);
    buf[nread] = '\0';

    char raw_lib[256];
    raw_lib[0] = '\0';
    if (!extract_json_string_field(buf, "library_path", raw_lib, sizeof(raw_lib))) {
        snprintf(out->error, sizeof(out->error), "ICD manifest missing library_path");
        return;
    }
    (void)extract_json_string_field(buf, "api_version", out->api_version, sizeof(out->api_version));

    if (raw_lib[0] == '/' || strchr(raw_lib, '/') == NULL) {
        snprintf(out->library_path, sizeof(out->library_path), "%.255s", raw_lib);
    } else {
        const char *slash = strrchr(out->manifest_path, '/');
        if (slash != NULL) {
            size_t dir_len = (size_t)(slash - out->manifest_path);
            if (dir_len > 120u) {
                dir_len = 120u;
            }
            snprintf(out->library_path, sizeof(out->library_path), "%.*s/%.120s",
                     (int)dir_len, out->manifest_path, raw_lib);
        } else {
            snprintf(out->library_path, sizeof(out->library_path), "%.255s", raw_lib);
        }
    }
    out->manifest_ok = true;

    (void)dlerror();
    void *h = dlopen(out->library_path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *de = dlerror();
        snprintf(out->error, sizeof(out->error), "dlopen failed: %.220s", de ? de : "unknown error");
        return;
    }
    out->dlopen_ok = true;

    PFN_vk_icdGetInstanceProcAddr icd_gipa = NULL;
    void *sym_gipa = dlsym(h, "vk_icdGetInstanceProcAddr");
    if (sym_gipa != NULL) {
        memcpy(&icd_gipa, &sym_gipa, sizeof(icd_gipa));
        out->has_get_instance_proc_addr = true;
    }

    PFN_vk_icdNegotiateLoaderICDInterfaceVersion icd_neg = NULL;
    void *sym_neg = dlsym(h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    if (sym_neg != NULL) {
        memcpy(&icd_neg, &sym_neg, sizeof(icd_neg));
    } else if (icd_gipa != NULL) {
        PFN_vkVoidFunction fn_neg = icd_gipa(VK_NULL_HANDLE, "vk_icdNegotiateLoaderICDInterfaceVersion");
        if (fn_neg != NULL) {
            memcpy(&icd_neg, &fn_neg, sizeof(icd_neg));
        }
    }

    if (icd_neg != NULL) {
        uint32_t ver = CURRENT_LOADER_ICD_INTERFACE_VERSION;
        VkResult nres = icd_neg(&ver);
        if (nres == VK_SUCCESS && ver >= 1u && ver <= CURRENT_LOADER_ICD_INTERFACE_VERSION) {
            out->negotiate_ok = true;
            out->negotiated_version = ver;
        } else {
            snprintf(out->error, sizeof(out->error),
                     "vk_icdNegotiateLoaderICDInterfaceVersion failed: VkResult=%d version=%u",
                     (int)nres, ver);
        }
    } else {
        snprintf(out->error, sizeof(out->error),
                 "ICD does not export vk_icdNegotiateLoaderICDInterfaceVersion");
    }

    if (icd_gipa != NULL) {
        PFN_vkVoidFunction fn_ci = icd_gipa(VK_NULL_HANDLE, "vkCreateInstance");
        out->has_create_instance = (fn_ci != NULL);
    }

    dlclose(h);
}

bool frico_gfx_run_vulkan(const FricoGfxConfig *cfg, FricoGfxReport *report) {
    if (!cfg || !report) {
        return false;
    }
    report->selected_device_index = -1;
    report->vulkan_loaded = false;
    report->vk_create_instance_result = 0;
    report->vk_enum_devices_result = 0;

    FricoVkLoader vk;
    if (!load_vk_entry(&vk, report->error, sizeof(report->error))) {
        probe_explicit_icd(&report->icd_probe);
        return false;
    }

    FricoVkExtensionFlags inst_flags;
    inspect_instance_extensions(&vk, &inst_flags);

    const char *enabled_exts[2];
    uint32_t enabled_ext_count = 0u;
    bool enable_vk_display =
        (cfg->probe_vk_display &&
         (cfg->mode == FRICO_RUN_MODE_HARDWARE || cfg->mode == FRICO_RUN_MODE_GPU_ONLY) &&
         inst_flags.khr_surface &&
         inst_flags.khr_display);
    if (enable_vk_display) {
        enabled_exts[enabled_ext_count++] = VK_KHR_SURFACE_EXTENSION_NAME;
        enabled_exts[enabled_ext_count++] = VK_KHR_DISPLAY_EXTENSION_NAME;
    }

    VkApplicationInfo app;
    memset(&app, 0, sizeof(app));
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "frico-gfx-check";
    app.applicationVersion = VK_MAKE_VERSION(0, 1, 0);
    app.apiVersion = VK_API_VERSION_1_2;

    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = enabled_ext_count;
    ici.ppEnabledExtensionNames = enabled_ext_count ? enabled_exts : NULL;

    VkInstance instance = VK_NULL_HANDLE;
    VkResult vr = vk.create_instance(&ici, NULL, &instance);
    report->vk_create_instance_result = (int32_t)vr;
    if (vr != VK_SUCCESS) {
        snprintf(report->error, sizeof(report->error), "vkCreateInstance failed: VkResult=%d", (int)vr);
        unload_vk_entry(&vk);
        probe_explicit_icd(&report->icd_probe);
        return false;
    }

    if (!load_instance_fns(&vk, instance, enable_vk_display, report->error, sizeof(report->error))) {
        PFN_vkDestroyInstance destroy_inst = NULL;
        PFN_vkVoidFunction f = vk.get_instance_proc_addr(instance, "vkDestroyInstance");
        if (f) {
            memcpy(&destroy_inst, &f, sizeof(destroy_inst));
            destroy_inst(instance, NULL);
        }
        unload_vk_entry(&vk);
        probe_explicit_icd(&report->icd_probe);
        return false;
    }
    report->vulkan_loaded = true;

    uint32_t count = 0u;
    vr = vk.enum_phys_devs(instance, &count, NULL);
    report->vk_enum_devices_result = (int32_t)vr;
    /*
     * Khronos Vulkan-Loader returns VK_ERROR_INITIALIZATION_FAILED (-3) or
     * VK_SUCCESS (0) with count == 0 when vkCreateInstance succeeded with a
     * valid ICD but no matching physical GPU hardware is present (e.g. Turnip
     * inside an isolated bwrap/qemu-aarch64 environment without /dev/dri).
     */
    if (count == 0u && (vr == VK_SUCCESS || vr == VK_ERROR_INITIALIZATION_FAILED)) {
        report->enumerated_device_count = 0u;
        vk.destroy_instance(instance, NULL);
        unload_vk_entry(&vk);
        probe_explicit_icd(&report->icd_probe);
        return true;
    }
    if (vr != VK_SUCCESS) {
        snprintf(report->error, sizeof(report->error),
                 "vkEnumeratePhysicalDevices failed: VkResult=%d (count=%u)", (int)vr, count);
        report->vulkan_loaded = false;
        vk.destroy_instance(instance, NULL);
        unload_vk_entry(&vk);
        probe_explicit_icd(&report->icd_probe);
        return false;
    }

    VkPhysicalDevice *gpus = (VkPhysicalDevice *)calloc(count, sizeof(*gpus));
    if (!gpus) {
        snprintf(report->error, sizeof(report->error), "out of memory enumerating physical devices");
        vk.destroy_instance(instance, NULL);
        unload_vk_entry(&vk);
        return false;
    }
    if ((vr = vk.enum_phys_devs(instance, &count, gpus)) != VK_SUCCESS) {
        report->vk_enum_devices_result = (int32_t)vr;
        snprintf(report->error, sizeof(report->error), "vkEnumeratePhysicalDevices failed: %d", (int)vr);
        report->vulkan_loaded = false;
        free(gpus);
        vk.destroy_instance(instance, NULL);
        unload_vk_entry(&vk);
        probe_explicit_icd(&report->icd_probe);
        return false;
    }

    uint32_t capped = (count > FRICO_MAX_DEVICES) ? FRICO_MAX_DEVICES : count;
    report->enumerated_device_count = capped;
    for (uint32_t i = 0u; i < capped; ++i) {
        inspect_physical_device(&vk, gpus[i], i, &inst_flags, &report->devices[i]);
    }

    /* Select ONLY a device allowed by the requested gate mode (never touch wrong devices). */
    int32_t chosen = -1;
    for (uint32_t i = 0u; i < capped; ++i) {
        FricoPathClass cls = report->devices[i].path_class;
        if ((cfg->mode == FRICO_RUN_MODE_HARDWARE || cfg->mode == FRICO_RUN_MODE_GPU_ONLY) &&
            cls == FRICO_PATH_HARDWARE_TURNIP_A650) {
            chosen = (int32_t)i;
            break;
        }
        if (cfg->mode == FRICO_RUN_MODE_LAVAPIPE_TEST && cls == FRICO_PATH_SOFTWARE_LAVAPIPE) {
            chosen = (int32_t)i;
            break;
        }
    }
    report->selected_device_index = chosen;

    if (chosen >= 0) {
        if (enable_vk_display && !report->display_input.populated) {
            probe_vk_display_readonly(&vk, gpus[chosen], &report->display_input);
        }
        (void)run_offscreen_stereo_render(&vk, gpus[chosen], &report->devices[chosen], cfg, &report->render);
    }

    free(gpus);
    vk.destroy_instance(instance, NULL);
    unload_vk_entry(&vk);
    return true;
}
