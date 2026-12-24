// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Isolated userspace OpenXR XR_KHR_vulkan_enable2 stereo frame rendering and
// submission verifier for ARM64 / native Linux testing against real Monado
// service + Mesa Lavapipe (software emulation, explicit opt-in only).
//
// Scope & boundaries:
//   - Dynamically loads libopenxr_loader.so.1 and libvulkan.so.1 via dlopen().
//   - Never silently accepts a CPU software Vulkan renderer (Lavapipe): requires
//     explicit --allow-software-gpu opt-in for emulation tests.
//   - Never falls back to XR_MND_headless: requires XR_KHR_vulkan_enable2.
//   - Renders distinct per-eye 2D patterns (background + center quadrant) via
//     Vulkan VkRenderPass + vkCmdClearAttachments into acquired OpenXR swapchain
//     VkImages, performs synchronized GPU->CPU vkCmdCopyImageToBuffer + fence
//     readback verifying 100% of pixels on both eyes, releases swapchain images,
//     and submits non-empty XrCompositionLayerProjection stereo frames.
//   - Supports explicit negative-control modes for runtime error enforcement:
//       --mode negative-missing-graphics-req
//       --mode negative-lifecycle-order

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <dlfcn.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

#define XR_NO_PROTOTYPES
#define XR_USE_GRAPHICS_API_VULKAN
#include <openxr/openxr.h>
#include <openxr/openxr_platform.h>

#ifdef FRICO_XR_VISIBLE_TEST
#define MAX_FRAMES_RECORD 96
#define MAX_WAIT_FRAMES 128
#else
#define MAX_FRAMES_RECORD 10
#define MAX_WAIT_FRAMES 64
#endif
#define MAX_SWAPCHAIN_IMAGES 16
#define MAX_STATE_HISTORY 32
#define MAX_VIEW_DIMENSION 8192u
#define MAX_SWAPCHAIN_WAIT_RETRIES 1u

typedef enum RunMode {
    MODE_RENDER = 0,
    MODE_NEG_MISSING_GRAPHICS_REQ = 1,
    MODE_NEG_LIFECYCLE_ORDER = 2,
} RunMode;

typedef struct EyeFrameReport {
    bool acquire_called;
    XrResult acquire_result;
    uint32_t image_index;
    bool wait_called;
    uint32_t wait_attempts;
    XrResult wait_result;
    bool render_submitted;
    bool readback_verified;
    uint32_t width;
    uint32_t height;
    uint64_t verified_pixel_count;
    uint64_t bg_pixels_verified;
    uint64_t center_pixels_verified;
    uint64_t mismatched_pixels;
    uint64_t pixel_fnv1a;
    bool release_called;
    XrResult release_result;
} EyeFrameReport;

typedef struct FrameReport {
    uint32_t frame_index;
    XrResult wait_frame_result;
    bool should_render;
    int64_t predicted_display_time;
    int64_t predicted_display_period;
    XrResult begin_frame_result;
    bool locate_views_called;
    XrResult locate_views_result;
    uint32_t located_view_count;
    bool views_orientation_valid;
    bool views_position_valid;
    bool views_math_valid;
    bool has_view_separation;
    double stereo_view_separation_m;
    bool locate_space_called;
    XrResult locate_space_result;
    bool space_orientation_valid;
    bool space_position_valid;
    bool space_math_valid;
    EyeFrameReport eyes[2];
    bool distinct_eye_renders;
    uint32_t submitted_layer_count;
    uint32_t submitted_projection_views;
    bool end_frame_called;
    XrResult end_frame_result;
} FrameReport;

typedef struct EyeSwapchain {
    XrSwapchain handle;
    uint32_t width;
    uint32_t height;
    uint32_t image_count;
    XrSwapchainImageVulkan2KHR images[MAX_SWAPCHAIN_IMAGES];
    VkImageView views[MAX_SWAPCHAIN_IMAGES];
    VkFramebuffer framebuffers[MAX_SWAPCHAIN_IMAGES];
} EyeSwapchain;

typedef struct VkFns {
    PFN_vkGetInstanceProcAddr gipa;
    PFN_vkDestroyInstance destroy_instance;
    PFN_vkGetPhysicalDeviceProperties get_phys_props;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfam_props;
    PFN_vkGetPhysicalDeviceMemoryProperties get_mem_props;
    PFN_vkGetDeviceProcAddr gdpa;
    PFN_vkDestroyDevice destroy_device;
    PFN_vkDeviceWaitIdle device_wait_idle;
    PFN_vkGetDeviceQueue get_device_queue;
    PFN_vkCreateRenderPass create_render_pass;
    PFN_vkDestroyRenderPass destroy_render_pass;
    PFN_vkCreateImageView create_image_view;
    PFN_vkDestroyImageView destroy_image_view;
    PFN_vkCreateFramebuffer create_framebuffer;
    PFN_vkDestroyFramebuffer destroy_framebuffer;
    PFN_vkCreateBuffer create_buffer;
    PFN_vkDestroyBuffer destroy_buffer;
    PFN_vkGetBufferMemoryRequirements get_buf_mem_req;
    PFN_vkAllocateMemory alloc_mem;
    PFN_vkFreeMemory free_mem;
    PFN_vkBindBufferMemory bind_buf_mem;
    PFN_vkMapMemory map_mem;
    PFN_vkUnmapMemory unmap_mem;
    PFN_vkInvalidateMappedMemoryRanges invalidate_mem;
    PFN_vkCreateCommandPool create_cmd_pool;
    PFN_vkDestroyCommandPool destroy_cmd_pool;
    PFN_vkAllocateCommandBuffers alloc_cmd_bufs;
    PFN_vkResetCommandBuffer reset_cmd_buf;
    PFN_vkBeginCommandBuffer begin_cmd_buf;
    PFN_vkEndCommandBuffer end_cmd_buf;
    PFN_vkCmdBeginRenderPass cmd_begin_render_pass;
    PFN_vkCmdClearAttachments cmd_clear_attachments;
    PFN_vkCmdEndRenderPass cmd_end_render_pass;
    PFN_vkCmdCopyImageToBuffer cmd_copy_img_to_buf;
    PFN_vkCmdPipelineBarrier cmd_pipeline_barrier;
    PFN_vkCreateFence create_fence;
    PFN_vkDestroyFence destroy_fence;
    PFN_vkResetFences reset_fences;
    PFN_vkWaitForFences wait_for_fences;
    PFN_vkQueueSubmit queue_submit;
} VkFns;

typedef struct StereoEyeOps {
    XrResult (*acquire)(void *ctx, int eye, uint32_t *image_index);
    XrResult (*wait_image)(void *ctx, int eye, XrDuration timeout_ns);
    bool (*render_verify)(void *ctx, int eye, uint32_t image_index, EyeFrameReport *er);
    XrResult (*release)(void *ctx, int eye);
} StereoEyeOps;

typedef XrResult (*EndFrameFn)(void *ctx, const XrFrameEndInfo *fei);

typedef enum FrameBeginAction {
    FRAME_ACTION_RENDER = 0,
    FRAME_ACTION_SKIP_ENDED = 1,
    FRAME_ACTION_FAIL = 2,
} FrameBeginAction;

static FrameBeginAction handle_begin_frame_result(
    XrResult bf_r,
    XrBool32 should_render,
    XrTime display_time,
    EndFrameFn end_frame_cb,
    void *ctx,
    XrResult *out_empty_end_res
) {
    if (bf_r != XR_SUCCESS && bf_r != XR_FRAME_DISCARDED) {
        return FRAME_ACTION_FAIL;
    }
    // Per Khronos OpenXR rendering spec, XR_FRAME_DISCARDED forfeits the prior frame
    // and begins the current frame; end the current frame via zero-layer xrEndFrame
    // (never counted) for either !shouldRender or XR_FRAME_DISCARDED, and fail on end error.
    if (bf_r == XR_FRAME_DISCARDED || should_render != XR_TRUE) {
        XrFrameEndInfo fei_empty;
        memset(&fei_empty, 0, sizeof(fei_empty));
        fei_empty.type = XR_TYPE_FRAME_END_INFO;
        fei_empty.displayTime = display_time;
        fei_empty.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
        fei_empty.layerCount = 0;
        fei_empty.layers = NULL;
        XrResult ef_r = end_frame_cb(ctx, &fei_empty);
        if (out_empty_end_res != NULL) {
            *out_empty_end_res = ef_r;
        }
        return (ef_r == XR_SUCCESS) ? FRAME_ACTION_SKIP_ENDED : FRAME_ACTION_FAIL;
    }
    return FRAME_ACTION_RENDER;
}

static bool execute_stereo_eye_step(
    const StereoEyeOps *ops,
    void *ctx,
    int eye,
    XrDuration wait_timeout_ns,
    uint32_t max_wait_retries,
    EyeFrameReport *er
) {
    er->acquire_result = ops->acquire(ctx, eye, &er->image_index);
    er->acquire_called = true;
    if (er->acquire_result != XR_SUCCESS) {
        return false;
    }

    // Per OpenXR spec, swapchain images are ready for GPU writes and eligible for
    // xrReleaseSwapchainImage ONLY when xrWaitSwapchainImage returns exact XR_SUCCESS.
    // XR_TIMEOUT_EXPIRED is positive (so XR_SUCCEEDED() is true); permit a bounded
    // re-wait on timeout, and never render or release an unready image on timeout/error.
    er->wait_called = true;
    er->wait_attempts = 0;
    for (uint32_t attempt = 0; attempt <= max_wait_retries; ++attempt) {
        er->wait_attempts = attempt + 1u;
        er->wait_result = ops->wait_image(ctx, eye, wait_timeout_ns);
        if (er->wait_result != XR_TIMEOUT_EXPIRED) {
            break;
        }
    }
    if (er->wait_result != XR_SUCCESS) {
        return false;
    }

    bool render_ok = ops->render_verify(ctx, eye, er->image_index, er);
    er->release_result = ops->release(ctx, eye);
    er->release_called = true;
    return render_ok && (er->release_result == XR_SUCCESS);
}

static bool can_queue_stereo_layer(const FrameReport *fr, bool both_eyes_ok) {
    return both_eyes_ok &&
           fr->wait_frame_result == XR_SUCCESS &&
           fr->should_render &&
           fr->begin_frame_result == XR_SUCCESS &&
           fr->locate_views_called &&
           fr->locate_views_result == XR_SUCCESS &&
           fr->located_view_count == 2u &&
           fr->views_orientation_valid &&
           fr->views_position_valid &&
           fr->views_math_valid &&
           fr->has_view_separation &&
           fr->stereo_view_separation_m > 0.0 &&
           fr->locate_space_called &&
           fr->locate_space_result == XR_SUCCESS &&
           fr->space_orientation_valid &&
           fr->space_position_valid &&
           fr->space_math_valid &&
           fr->eyes[0].acquire_called && fr->eyes[0].acquire_result == XR_SUCCESS &&
           fr->eyes[0].wait_called && fr->eyes[0].wait_result == XR_SUCCESS &&
           fr->eyes[0].render_submitted && fr->eyes[0].readback_verified &&
           fr->eyes[0].release_called && fr->eyes[0].release_result == XR_SUCCESS &&
           fr->eyes[1].acquire_called && fr->eyes[1].acquire_result == XR_SUCCESS &&
           fr->eyes[1].wait_called && fr->eyes[1].wait_result == XR_SUCCESS &&
           fr->eyes[1].render_submitted && fr->eyes[1].readback_verified &&
           fr->eyes[1].release_called && fr->eyes[1].release_result == XR_SUCCESS &&
           fr->distinct_eye_renders;
}

static bool execute_stereo_frame_submission(
    FrameReport *fr,
    bool both_eyes_ok,
    const XrView views[2],
    XrSpace local_space,
    const EyeSwapchain eye_sc[2],
    XrTime display_time,
    EndFrameFn end_frame_cb,
    void *ctx,
    uint32_t *rendered_frames_submitted
) {
    XrCompositionLayerProjectionView proj_views[2];
    memset(proj_views, 0, sizeof(proj_views));
    for (int e = 0; e < 2; ++e) {
        proj_views[e].type = XR_TYPE_COMPOSITION_LAYER_PROJECTION_VIEW;
        proj_views[e].pose = views[e].pose;
        proj_views[e].fov = views[e].fov;
        proj_views[e].subImage.swapchain = eye_sc[e].handle;
        proj_views[e].subImage.imageRect.offset.x = 0;
        proj_views[e].subImage.imageRect.offset.y = 0;
        proj_views[e].subImage.imageRect.extent.width = (int32_t)eye_sc[e].width;
        proj_views[e].subImage.imageRect.extent.height = (int32_t)eye_sc[e].height;
        proj_views[e].subImage.imageArrayIndex = 0;
    }

    XrCompositionLayerProjection proj_layer;
    memset(&proj_layer, 0, sizeof(proj_layer));
    proj_layer.type = XR_TYPE_COMPOSITION_LAYER_PROJECTION;
    proj_layer.space = local_space;
    proj_layer.viewCount = 2;
    proj_layer.views = proj_views;

    const XrCompositionLayerBaseHeader *layers[1] = {
        (const XrCompositionLayerBaseHeader *)&proj_layer
    };

    bool queue_layer = can_queue_stereo_layer(fr, both_eyes_ok);

    XrFrameEndInfo fei;
    memset(&fei, 0, sizeof(fei));
    fei.type = XR_TYPE_FRAME_END_INFO;
    fei.displayTime = display_time;
    fei.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
    if (queue_layer) {
        fei.layerCount = 1;
        fei.layers = layers;
        fr->submitted_layer_count = 1;
        fr->submitted_projection_views = 2;
    } else {
        fei.layerCount = 0;
        fei.layers = NULL;
        fr->submitted_layer_count = 0;
        fr->submitted_projection_views = 0;
    }

    fr->end_frame_result = end_frame_cb(ctx, &fei);
    fr->end_frame_called = true;

    bool submitted_ok = queue_layer && (fr->end_frame_result == XR_SUCCESS);
    if (submitted_ok && rendered_frames_submitted != NULL) {
        (*rendered_frames_submitted)++;
    }
    return submitted_ok;
}

static bool evaluate_native_frames_ok(
    const FrameReport *frame_reports,
    uint32_t frame_attempts_recorded,
    uint32_t rendered_frames_submitted,
    int target_frames
) {
    if (target_frames <= 0 ||
        rendered_frames_submitted != (uint32_t)target_frames ||
        frame_attempts_recorded != rendered_frames_submitted) {
        return false;
    }
    int64_t prev_time = 0;
    for (uint32_t i = 0; i < frame_attempts_recorded; ++i) {
        const FrameReport *fr = &frame_reports[i];
        bool ok_i =
            fr->wait_frame_result == XR_SUCCESS && fr->should_render &&
            fr->predicted_display_time > prev_time && fr->predicted_display_period > 0 &&
            fr->begin_frame_result == XR_SUCCESS &&
            fr->locate_views_called && fr->locate_views_result == XR_SUCCESS &&
            fr->located_view_count == 2u && fr->views_orientation_valid && fr->views_position_valid &&
            fr->views_math_valid && fr->has_view_separation && fr->stereo_view_separation_m > 0.0 &&
            fr->locate_space_called && fr->locate_space_result == XR_SUCCESS &&
            fr->space_orientation_valid && fr->space_position_valid && fr->space_math_valid &&
            fr->eyes[0].acquire_called && fr->eyes[0].acquire_result == XR_SUCCESS &&
            fr->eyes[0].wait_called && fr->eyes[0].wait_result == XR_SUCCESS &&
            fr->eyes[0].render_submitted && fr->eyes[0].readback_verified &&
            fr->eyes[0].release_called && fr->eyes[0].release_result == XR_SUCCESS &&
            fr->eyes[1].acquire_called && fr->eyes[1].acquire_result == XR_SUCCESS &&
            fr->eyes[1].wait_called && fr->eyes[1].wait_result == XR_SUCCESS &&
            fr->eyes[1].render_submitted && fr->eyes[1].readback_verified &&
            fr->eyes[1].release_called && fr->eyes[1].release_result == XR_SUCCESS &&
            fr->distinct_eye_renders &&
            fr->submitted_layer_count == 1u && fr->submitted_projection_views == 2u &&
            fr->end_frame_called && fr->end_frame_result == XR_SUCCESS;
        if (!ok_i) {
            return false;
        }
        prev_time = fr->predicted_display_time;
    }
    return true;
}

#ifndef FRICO_XR_STEREO_NO_MAIN

typedef struct LiveStereoCtx {
    PFN_xrAcquireSwapchainImage pfn_acq_sc;
    PFN_xrWaitSwapchainImage pfn_wait_sc;
    PFN_xrReleaseSwapchainImage pfn_rel_sc;
    PFN_xrEndFrame pfn_end_frame;
    XrSession session;
    EyeSwapchain *eye_sc;
    const VkFns *vk;
    VkDevice vk_device;
    VkQueue vk_queue;
    VkRenderPass vk_rp;
    VkCommandBuffer vk_cmd;
    VkFence vk_fence;
    VkBuffer staging_buf;
    VkDeviceMemory staging_mem;
    bool staging_coherent;
    VkFormat chosen_format;
} LiveStereoCtx;

static XrResult live_eye_acquire(void *ctx, int eye, uint32_t *image_index) {
    LiveStereoCtx *c = (LiveStereoCtx *)ctx;
    XrSwapchainImageAcquireInfo acq_i;
    memset(&acq_i, 0, sizeof(acq_i));
    acq_i.type = XR_TYPE_SWAPCHAIN_IMAGE_ACQUIRE_INFO;
    return c->pfn_acq_sc(c->eye_sc[eye].handle, &acq_i, image_index);
}

static XrResult live_eye_wait(void *ctx, int eye, XrDuration timeout_ns) {
    LiveStereoCtx *c = (LiveStereoCtx *)ctx;
    XrSwapchainImageWaitInfo wait_i;
    memset(&wait_i, 0, sizeof(wait_i));
    wait_i.type = XR_TYPE_SWAPCHAIN_IMAGE_WAIT_INFO;
    wait_i.timeout = timeout_ns;
    return c->pfn_wait_sc(c->eye_sc[eye].handle, &wait_i);
}

static bool render_and_verify_eye(
    const VkFns *vk,
    VkDevice dev,
    VkQueue queue,
    VkRenderPass rp,
    VkCommandBuffer cmd,
    VkFence fence,
    VkBuffer staging_buf,
    VkDeviceMemory staging_mem,
    bool staging_coherent,
    VkFormat fmt,
    const EyeSwapchain *sc,
    uint32_t img_idx,
    int eye,
    EyeFrameReport *rep
);

static bool live_eye_render_verify(void *ctx, int eye, uint32_t image_index, EyeFrameReport *er) {
    LiveStereoCtx *c = (LiveStereoCtx *)ctx;
    return render_and_verify_eye(
        c->vk, c->vk_device, c->vk_queue, c->vk_rp, c->vk_cmd, c->vk_fence,
        c->staging_buf, c->staging_mem, c->staging_coherent, c->chosen_format,
        &c->eye_sc[eye], image_index, eye, er
    );
}

static XrResult live_eye_release(void *ctx, int eye) {
    LiveStereoCtx *c = (LiveStereoCtx *)ctx;
    XrSwapchainImageReleaseInfo rel_i;
    memset(&rel_i, 0, sizeof(rel_i));
    rel_i.type = XR_TYPE_SWAPCHAIN_IMAGE_RELEASE_INFO;
    return c->pfn_rel_sc(c->eye_sc[eye].handle, &rel_i);
}

static XrResult live_end_frame(void *ctx, const XrFrameEndInfo *fei) {
    LiveStereoCtx *c = (LiveStereoCtx *)ctx;
    return c->pfn_end_frame(c->session, fei);
}

static void copy_cstr(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) {
        return;
    }
    size_t i = 0;
    if (src != NULL) {
        while (i + 1 < dst_size && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static const char *xr_result_known(XrResult r) {
    switch (r) {
        case XR_SUCCESS: return "XR_SUCCESS";
        case XR_TIMEOUT_EXPIRED: return "XR_TIMEOUT_EXPIRED";
        case XR_SESSION_LOSS_PENDING: return "XR_SESSION_LOSS_PENDING";
        case XR_EVENT_UNAVAILABLE: return "XR_EVENT_UNAVAILABLE";
        case XR_SESSION_NOT_FOCUSED: return "XR_SESSION_NOT_FOCUSED";
        case XR_FRAME_DISCARDED: return "XR_FRAME_DISCARDED";
        case XR_ERROR_VALIDATION_FAILURE: return "XR_ERROR_VALIDATION_FAILURE";
        case XR_ERROR_RUNTIME_FAILURE: return "XR_ERROR_RUNTIME_FAILURE";
        case XR_ERROR_OUT_OF_MEMORY: return "XR_ERROR_OUT_OF_MEMORY";
        case XR_ERROR_API_VERSION_UNSUPPORTED: return "XR_ERROR_API_VERSION_UNSUPPORTED";
        case XR_ERROR_INITIALIZATION_FAILED: return "XR_ERROR_INITIALIZATION_FAILED";
        case XR_ERROR_FUNCTION_UNSUPPORTED: return "XR_ERROR_FUNCTION_UNSUPPORTED";
        case XR_ERROR_FEATURE_UNSUPPORTED: return "XR_ERROR_FEATURE_UNSUPPORTED";
        case XR_ERROR_EXTENSION_NOT_PRESENT: return "XR_ERROR_EXTENSION_NOT_PRESENT";
        case XR_ERROR_LIMIT_REACHED: return "XR_ERROR_LIMIT_REACHED";
        case XR_ERROR_SIZE_INSUFFICIENT: return "XR_ERROR_SIZE_INSUFFICIENT";
        case XR_ERROR_HANDLE_INVALID: return "XR_ERROR_HANDLE_INVALID";
        case XR_ERROR_INSTANCE_LOST: return "XR_ERROR_INSTANCE_LOST";
        case XR_ERROR_SESSION_RUNNING: return "XR_ERROR_SESSION_RUNNING";
        case XR_ERROR_SESSION_NOT_RUNNING: return "XR_ERROR_SESSION_NOT_RUNNING";
        case XR_ERROR_SESSION_LOST: return "XR_ERROR_SESSION_LOST";
        case XR_ERROR_SYSTEM_INVALID: return "XR_ERROR_SYSTEM_INVALID";
        case XR_ERROR_PATH_INVALID: return "XR_ERROR_PATH_INVALID";
        case XR_ERROR_PATH_UNSUPPORTED: return "XR_ERROR_PATH_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNSUPPORTED: return "XR_ERROR_FORM_FACTOR_UNSUPPORTED";
        case XR_ERROR_FORM_FACTOR_UNAVAILABLE: return "XR_ERROR_FORM_FACTOR_UNAVAILABLE";
        case XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED: return "XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED";
        case XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED: return "XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED";
        case XR_ERROR_REFERENCE_SPACE_UNSUPPORTED: return "XR_ERROR_REFERENCE_SPACE_UNSUPPORTED";
        case XR_ERROR_GRAPHICS_DEVICE_INVALID: return "XR_ERROR_GRAPHICS_DEVICE_INVALID";
        case XR_ERROR_CALL_ORDER_INVALID: return "XR_ERROR_CALL_ORDER_INVALID";
        case XR_ERROR_LAYER_INVALID: return "XR_ERROR_LAYER_INVALID";
        case XR_ERROR_LAYER_LIMIT_EXCEEDED: return "XR_ERROR_LAYER_LIMIT_EXCEEDED";
        case XR_ERROR_SWAPCHAIN_RECT_INVALID: return "XR_ERROR_SWAPCHAIN_RECT_INVALID";
        case XR_ERROR_SWAPCHAIN_FORMAT_UNSUPPORTED: return "XR_ERROR_SWAPCHAIN_FORMAT_UNSUPPORTED";
        case XR_ERROR_POSE_INVALID: return "XR_ERROR_POSE_INVALID";
        case XR_ERROR_RUNTIME_UNAVAILABLE: return "XR_ERROR_RUNTIME_UNAVAILABLE";
        case XR_ERROR_SESSION_NOT_READY: return "XR_ERROR_SESSION_NOT_READY";
        case XR_ERROR_SESSION_NOT_STOPPING: return "XR_ERROR_SESSION_NOT_STOPPING";
        case XR_ERROR_TIME_INVALID: return "XR_ERROR_TIME_INVALID";
        case XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING: return "XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING";
        default: return NULL;
    }
}

static const char *vk_result_known(VkResult r) {
    switch (r) {
        case VK_SUCCESS: return "VK_SUCCESS";
        case VK_NOT_READY: return "VK_NOT_READY";
        case VK_TIMEOUT: return "VK_TIMEOUT";
        case VK_ERROR_OUT_OF_HOST_MEMORY: return "VK_ERROR_OUT_OF_HOST_MEMORY";
        case VK_ERROR_OUT_OF_DEVICE_MEMORY: return "VK_ERROR_OUT_OF_DEVICE_MEMORY";
        case VK_ERROR_INITIALIZATION_FAILED: return "VK_ERROR_INITIALIZATION_FAILED";
        case VK_ERROR_DEVICE_LOST: return "VK_ERROR_DEVICE_LOST";
        case VK_ERROR_LAYER_NOT_PRESENT: return "VK_ERROR_LAYER_NOT_PRESENT";
        case VK_ERROR_EXTENSION_NOT_PRESENT: return "VK_ERROR_EXTENSION_NOT_PRESENT";
        case VK_ERROR_FEATURE_NOT_PRESENT: return "VK_ERROR_FEATURE_NOT_PRESENT";
        case VK_ERROR_INCOMPATIBLE_DRIVER: return "VK_ERROR_INCOMPATIBLE_DRIVER";
        case VK_ERROR_FORMAT_NOT_SUPPORTED: return "VK_ERROR_FORMAT_NOT_SUPPORTED";
        default: return NULL;
    }
}

static const char *vk_device_type_str(VkPhysicalDeviceType t) {
    switch (t) {
        case VK_PHYSICAL_DEVICE_TYPE_OTHER: return "VK_PHYSICAL_DEVICE_TYPE_OTHER";
        case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: return "VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU";
        case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: return "VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU";
        case VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU: return "VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU";
        case VK_PHYSICAL_DEVICE_TYPE_CPU: return "VK_PHYSICAL_DEVICE_TYPE_CPU";
        default: return "VK_PHYSICAL_DEVICE_TYPE_UNKNOWN";
    }
}

static const char *vk_format_str(VkFormat f) {
    switch (f) {
        case VK_FORMAT_R8G8B8A8_UNORM: return "VK_FORMAT_R8G8B8A8_UNORM";
        case VK_FORMAT_B8G8R8A8_UNORM: return "VK_FORMAT_B8G8R8A8_UNORM";
        case VK_FORMAT_R8G8B8A8_SRGB: return "VK_FORMAT_R8G8B8A8_SRGB";
        case VK_FORMAT_B8G8R8A8_SRGB: return "VK_FORMAT_B8G8R8A8_SRGB";
        default: return "VK_FORMAT_UNSUPPORTED";
    }
}

static const char *session_state_str(XrSessionState s) {
    switch (s) {
        case XR_SESSION_STATE_UNKNOWN: return "UNKNOWN";
        case XR_SESSION_STATE_IDLE: return "IDLE";
        case XR_SESSION_STATE_READY: return "READY";
        case XR_SESSION_STATE_SYNCHRONIZED: return "SYNCHRONIZED";
        case XR_SESSION_STATE_VISIBLE: return "VISIBLE";
        case XR_SESSION_STATE_FOCUSED: return "FOCUSED";
        case XR_SESSION_STATE_STOPPING: return "STOPPING";
        case XR_SESSION_STATE_LOSS_PENDING: return "LOSS_PENDING";
        case XR_SESSION_STATE_EXITING: return "EXITING";
        default: return "OTHER";
    }
}

static void print_xr_result_json(bool present, XrResult r) {
    if (!present) {
        printf("null");
        return;
    }
    const char *s = xr_result_known(r);
    if (s != NULL) {
        printf("\"%s\"", s);
    } else {
        printf("\"XR_RESULT(%d)\"", (int)r);
    }
}

static void print_vk_result_json(bool present, VkResult r) {
    if (!present) {
        printf("null");
        return;
    }
    const char *s = vk_result_known(r);
    if (s != NULL) {
        printf("\"%s\"", s);
    } else {
        printf("\"VK_RESULT(%d)\"", (int)r);
    }
}

static void print_json_str(const char *s) {
    putchar('"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                putchar('\\');
                putchar((int)*p);
            } else if (*p >= 0x20u && *p != 0x7fu) {
                putchar((int)*p);
            } else {
                putchar(' ');
            }
        }
    }
    putchar('"');
}

static bool resolve_xr(PFN_xrGetInstanceProcAddr gipa, XrInstance inst, const char *name, PFN_xrVoidFunction *out) {
    *out = NULL;
    XrResult r = gipa(inst, name, out);
    return XR_SUCCEEDED(r) && (*out != NULL);
}

static bool resolve_vk_inst(PFN_vkGetInstanceProcAddr gipa, VkInstance inst, const char *name, PFN_vkVoidFunction *out) {
    *out = gipa(inst, name);
    return *out != NULL;
}

static bool resolve_vk_dev(PFN_vkGetDeviceProcAddr gdpa, VkDevice dev, const char *name, PFN_vkVoidFunction *out) {
    *out = gdpa(dev, name);
    return *out != NULL;
}

static bool quat_valid(XrQuaternionf q) {
    if (!isfinite(q.x) || !isfinite(q.y) || !isfinite(q.z) || !isfinite(q.w)) {
        return false;
    }
    double n = sqrt((double)q.x * q.x + (double)q.y * q.y + (double)q.z * q.z + (double)q.w * q.w);
    return fabs(n - 1.0) <= 1e-2;
}

static bool vec3_valid(XrVector3f v) {
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool fov_valid(XrFovf f) {
    return isfinite(f.angleLeft) && isfinite(f.angleRight) &&
           isfinite(f.angleDown) && isfinite(f.angleUp) &&
           f.angleLeft < f.angleRight && f.angleDown < f.angleUp;
}

static void record_state(XrSessionState *history, uint32_t *count, XrSessionState st) {
    if (*count < MAX_STATE_HISTORY) {
        if (*count == 0 || history[*count - 1] != st) {
            history[*count] = st;
            (*count)++;
        }
    }
}

static void poll_events(
    PFN_xrPollEvent pfn_pe,
    XrInstance instance,
    XrSessionState *cur_state,
    XrSessionState *history,
    uint32_t *history_count
) {
    for (int i = 0; i < 16; ++i) {
        XrEventDataBuffer ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = XR_TYPE_EVENT_DATA_BUFFER;
        XrResult r = pfn_pe(instance, &ev);
        if (r == XR_EVENT_UNAVAILABLE || XR_FAILED(r)) {
            break;
        }
        if (ev.type == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED) {
            const XrEventDataSessionStateChanged *sc = (const XrEventDataSessionStateChanged *)&ev;
            *cur_state = sc->state;
            record_state(history, history_count, sc->state);
        }
    }
}

static int32_t find_memory_type(
    const VkPhysicalDeviceMemoryProperties *mem_props,
    uint32_t type_bits,
    VkMemoryPropertyFlags req_flags
) {
    for (uint32_t i = 0; i < mem_props->memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) != 0 &&
            (mem_props->memoryTypes[i].propertyFlags & req_flags) == req_flags) {
            return (int32_t)i;
        }
    }
    return -1;
}

static bool is_bgra_format(VkFormat f) {
    return f == VK_FORMAT_B8G8R8A8_UNORM || f == VK_FORMAT_B8G8R8A8_SRGB;
}

static void eye_expected_colors(
    int eye,
    bool bgra,
    float bg_rgba[4],
    float center_rgba[4],
    uint8_t bg_bytes[4],
    uint8_t center_bytes[4]
) {
    // Saturated 0.0 / 1.0 channels are invariant between UNORM and SRGB encoding.
    if (eye == 0) {
        // Left eye: RED background, BLUE center quadrant
        bg_rgba[0] = 1.0f; bg_rgba[1] = 0.0f; bg_rgba[2] = 0.0f; bg_rgba[3] = 1.0f;
        center_rgba[0] = 0.0f; center_rgba[1] = 0.0f; center_rgba[2] = 1.0f; center_rgba[3] = 1.0f;
        if (!bgra) {
            bg_bytes[0] = 255; bg_bytes[1] = 0; bg_bytes[2] = 0; bg_bytes[3] = 255;
            center_bytes[0] = 0; center_bytes[1] = 0; center_bytes[2] = 255; center_bytes[3] = 255;
        } else {
            bg_bytes[0] = 0; bg_bytes[1] = 0; bg_bytes[2] = 255; bg_bytes[3] = 255;
            center_bytes[0] = 255; center_bytes[1] = 0; center_bytes[2] = 0; center_bytes[3] = 255;
        }
    } else {
        // Right eye: GREEN background, YELLOW center quadrant
        bg_rgba[0] = 0.0f; bg_rgba[1] = 1.0f; bg_rgba[2] = 0.0f; bg_rgba[3] = 1.0f;
        center_rgba[0] = 1.0f; center_rgba[1] = 1.0f; center_rgba[2] = 0.0f; center_rgba[3] = 1.0f;
        if (!bgra) {
            bg_bytes[0] = 0; bg_bytes[1] = 255; bg_bytes[2] = 0; bg_bytes[3] = 255;
            center_bytes[0] = 255; center_bytes[1] = 255; center_bytes[2] = 0; center_bytes[3] = 255;
        } else {
            bg_bytes[0] = 0; bg_bytes[1] = 255; bg_bytes[2] = 0; bg_bytes[3] = 255;
            center_bytes[0] = 0; center_bytes[1] = 255; center_bytes[2] = 255; center_bytes[3] = 255;
        }
    }
}

static bool render_and_verify_eye(
    const VkFns *vk,
    VkDevice dev,
    VkQueue queue,
    VkRenderPass rp,
    VkCommandBuffer cmd,
    VkFence fence,
    VkBuffer staging_buf,
    VkDeviceMemory staging_mem,
    bool staging_coherent,
    VkFormat fmt,
    const EyeSwapchain *sc,
    uint32_t img_idx,
    int eye,
    EyeFrameReport *rep
) {
    if (img_idx >= sc->image_count || sc->width == 0 || sc->height == 0) {
        return false;
    }
    uint32_t w = sc->width;
    uint32_t h = sc->height;
    uint32_t cx0 = w / 4u;
    uint32_t cy0 = h / 4u;
    uint32_t cw = w / 2u;
    uint32_t ch = h / 2u;
    if (cw == 0) cw = 1;
    if (ch == 0) ch = 1;

    float bg_rgba[4], center_rgba[4];
    uint8_t bg_bytes[4], center_bytes[4];
    eye_expected_colors(eye, is_bgra_format(fmt), bg_rgba, center_rgba, bg_bytes, center_bytes);

    if (vk->reset_fences(dev, 1, &fence) != VK_SUCCESS) {
        return false;
    }
    if (vk->reset_cmd_buf(cmd, 0) != VK_SUCCESS) {
        return false;
    }

    VkCommandBufferBeginInfo cbbi;
    memset(&cbbi, 0, sizeof(cbbi));
    cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vk->begin_cmd_buf(cmd, &cbbi) != VK_SUCCESS) {
        return false;
    }

    VkClearValue clear_bg;
    memset(&clear_bg, 0, sizeof(clear_bg));
    clear_bg.color.float32[0] = bg_rgba[0];
    clear_bg.color.float32[1] = bg_rgba[1];
    clear_bg.color.float32[2] = bg_rgba[2];
    clear_bg.color.float32[3] = bg_rgba[3];

    VkRenderPassBeginInfo rpbi;
    memset(&rpbi, 0, sizeof(rpbi));
    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.renderPass = rp;
    rpbi.framebuffer = sc->framebuffers[img_idx];
    rpbi.renderArea.offset.x = 0;
    rpbi.renderArea.offset.y = 0;
    rpbi.renderArea.extent.width = w;
    rpbi.renderArea.extent.height = h;
    rpbi.clearValueCount = 1;
    rpbi.pClearValues = &clear_bg;

    vk->cmd_begin_render_pass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);

    VkClearAttachment clear_att;
    memset(&clear_att, 0, sizeof(clear_att));
    clear_att.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    clear_att.colorAttachment = 0;
    clear_att.clearValue.color.float32[0] = center_rgba[0];
    clear_att.clearValue.color.float32[1] = center_rgba[1];
    clear_att.clearValue.color.float32[2] = center_rgba[2];
    clear_att.clearValue.color.float32[3] = center_rgba[3];

    VkClearRect clear_rect;
    memset(&clear_rect, 0, sizeof(clear_rect));
    clear_rect.rect.offset.x = (int32_t)cx0;
    clear_rect.rect.offset.y = (int32_t)cy0;
    clear_rect.rect.extent.width = cw;
    clear_rect.rect.extent.height = ch;
    clear_rect.baseArrayLayer = 0;
    clear_rect.layerCount = 1;

    vk->cmd_clear_attachments(cmd, 1, &clear_att, 1, &clear_rect);
    vk->cmd_end_render_pass(cmd);

    // Render pass finalLayout transitioned the swapchain image to TRANSFER_SRC_OPTIMAL.
    VkBufferImageCopy bic;
    memset(&bic, 0, sizeof(bic));
    bic.bufferOffset = 0;
    bic.bufferRowLength = 0;
    bic.bufferImageHeight = 0;
    bic.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    bic.imageSubresource.mipLevel = 0;
    bic.imageSubresource.baseArrayLayer = 0;
    bic.imageSubresource.layerCount = 1;
    bic.imageOffset.x = 0;
    bic.imageOffset.y = 0;
    bic.imageOffset.z = 0;
    bic.imageExtent.width = w;
    bic.imageExtent.height = h;
    bic.imageExtent.depth = 1;

    vk->cmd_copy_img_to_buf(cmd, sc->images[img_idx].image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, staging_buf, 1, &bic);

    // Transition swapchain image back to COLOR_ATTACHMENT_OPTIMAL before xrReleaseSwapchainImage.
    VkImageMemoryBarrier imb;
    memset(&imb, 0, sizeof(imb));
    imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    imb.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    imb.dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    imb.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    imb.newLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
    imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    imb.image = sc->images[img_idx].image;
    imb.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    imb.subresourceRange.baseMipLevel = 0;
    imb.subresourceRange.levelCount = 1;
    imb.subresourceRange.baseArrayLayer = 0;
    imb.subresourceRange.layerCount = 1;

    vk->cmd_pipeline_barrier(
        cmd,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        0,
        0, NULL,
        0, NULL,
        1, &imb
    );

    if (vk->end_cmd_buf(cmd) != VK_SUCCESS) {
        return false;
    }

    VkSubmitInfo si;
    memset(&si, 0, sizeof(si));
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;

    if (vk->queue_submit(queue, 1, &si, fence) != VK_SUCCESS) {
        return false;
    }
    rep->render_submitted = true;

    // 15 second bounded GPU/CPU fence wait
    if (vk->wait_for_fences(dev, 1, &fence, VK_TRUE, 15000000000ULL) != VK_SUCCESS) {
        return false;
    }

    VkDeviceSize byte_size = (VkDeviceSize)w * (VkDeviceSize)h * 4ULL;
    void *mapped = NULL;
    if (vk->map_mem(dev, staging_mem, 0, byte_size, 0, &mapped) != VK_SUCCESS || mapped == NULL) {
        return false;
    }
    if (!staging_coherent && vk->invalidate_mem != NULL) {
        VkMappedMemoryRange mr;
        memset(&mr, 0, sizeof(mr));
        mr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        mr.memory = staging_mem;
        mr.offset = 0;
        mr.size = VK_WHOLE_SIZE;
        (void)vk->invalidate_mem(dev, 1, &mr);
    }

    const uint8_t *px = (const uint8_t *)mapped;
    uint64_t fnv = 14695981039346656037ULL;
    uint64_t bg_ok = 0;
    uint64_t center_ok = 0;
    uint64_t mismatches = 0;

    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            const uint8_t *p = px + ((size_t)y * (size_t)w + (size_t)x) * 4u;
            for (int c = 0; c < 4; ++c) {
                fnv ^= (uint64_t)p[c];
                fnv *= 1099511628211ULL;
            }
            bool in_center = (x >= cx0 && x < cx0 + cw && y >= cy0 && y < cy0 + ch);
            const uint8_t *exp = in_center ? center_bytes : bg_bytes;
            if (p[0] == exp[0] && p[1] == exp[1] && p[2] == exp[2] && p[3] == exp[3]) {
                if (in_center) {
                    ++center_ok;
                } else {
                    ++bg_ok;
                }
            } else {
                ++mismatches;
            }
        }
    }

    vk->unmap_mem(dev, staging_mem);

    rep->width = w;
    rep->height = h;
    rep->verified_pixel_count = bg_ok + center_ok;
    rep->bg_pixels_verified = bg_ok;
    rep->center_pixels_verified = center_ok;
    rep->mismatched_pixels = mismatches;
    rep->pixel_fnv1a = fnv;
    rep->readback_verified = (mismatches == 0 && bg_ok > 0 && center_ok > 0 &&
                              (bg_ok + center_ok) == (uint64_t)w * (uint64_t)h);
    return rep->readback_verified;
}

static bool load_vk_device_fns(VkFns *vk, VkDevice dev) {
    PFN_vkVoidFunction fn = NULL;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyDevice", &fn)) return false;
    vk->destroy_device = (PFN_vkDestroyDevice)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDeviceWaitIdle", &fn)) return false;
    vk->device_wait_idle = (PFN_vkDeviceWaitIdle)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkGetDeviceQueue", &fn)) return false;
    vk->get_device_queue = (PFN_vkGetDeviceQueue)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateRenderPass", &fn)) return false;
    vk->create_render_pass = (PFN_vkCreateRenderPass)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyRenderPass", &fn)) return false;
    vk->destroy_render_pass = (PFN_vkDestroyRenderPass)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateImageView", &fn)) return false;
    vk->create_image_view = (PFN_vkCreateImageView)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyImageView", &fn)) return false;
    vk->destroy_image_view = (PFN_vkDestroyImageView)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateFramebuffer", &fn)) return false;
    vk->create_framebuffer = (PFN_vkCreateFramebuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyFramebuffer", &fn)) return false;
    vk->destroy_framebuffer = (PFN_vkDestroyFramebuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateBuffer", &fn)) return false;
    vk->create_buffer = (PFN_vkCreateBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyBuffer", &fn)) return false;
    vk->destroy_buffer = (PFN_vkDestroyBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkGetBufferMemoryRequirements", &fn)) return false;
    vk->get_buf_mem_req = (PFN_vkGetBufferMemoryRequirements)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkAllocateMemory", &fn)) return false;
    vk->alloc_mem = (PFN_vkAllocateMemory)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkFreeMemory", &fn)) return false;
    vk->free_mem = (PFN_vkFreeMemory)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkBindBufferMemory", &fn)) return false;
    vk->bind_buf_mem = (PFN_vkBindBufferMemory)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkMapMemory", &fn)) return false;
    vk->map_mem = (PFN_vkMapMemory)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkUnmapMemory", &fn)) return false;
    vk->unmap_mem = (PFN_vkUnmapMemory)fn;
    if (resolve_vk_dev(vk->gdpa, dev, "vkInvalidateMappedMemoryRanges", &fn)) {
        vk->invalidate_mem = (PFN_vkInvalidateMappedMemoryRanges)fn;
    }
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateCommandPool", &fn)) return false;
    vk->create_cmd_pool = (PFN_vkCreateCommandPool)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyCommandPool", &fn)) return false;
    vk->destroy_cmd_pool = (PFN_vkDestroyCommandPool)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkAllocateCommandBuffers", &fn)) return false;
    vk->alloc_cmd_bufs = (PFN_vkAllocateCommandBuffers)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkResetCommandBuffer", &fn)) return false;
    vk->reset_cmd_buf = (PFN_vkResetCommandBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkBeginCommandBuffer", &fn)) return false;
    vk->begin_cmd_buf = (PFN_vkBeginCommandBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkEndCommandBuffer", &fn)) return false;
    vk->end_cmd_buf = (PFN_vkEndCommandBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCmdBeginRenderPass", &fn)) return false;
    vk->cmd_begin_render_pass = (PFN_vkCmdBeginRenderPass)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCmdClearAttachments", &fn)) return false;
    vk->cmd_clear_attachments = (PFN_vkCmdClearAttachments)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCmdEndRenderPass", &fn)) return false;
    vk->cmd_end_render_pass = (PFN_vkCmdEndRenderPass)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCmdCopyImageToBuffer", &fn)) return false;
    vk->cmd_copy_img_to_buf = (PFN_vkCmdCopyImageToBuffer)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCmdPipelineBarrier", &fn)) return false;
    vk->cmd_pipeline_barrier = (PFN_vkCmdPipelineBarrier)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkCreateFence", &fn)) return false;
    vk->create_fence = (PFN_vkCreateFence)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkDestroyFence", &fn)) return false;
    vk->destroy_fence = (PFN_vkDestroyFence)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkResetFences", &fn)) return false;
    vk->reset_fences = (PFN_vkResetFences)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkWaitForFences", &fn)) return false;
    vk->wait_for_fences = (PFN_vkWaitForFences)fn;
    if (!resolve_vk_dev(vk->gdpa, dev, "vkQueueSubmit", &fn)) return false;
    vk->queue_submit = (PFN_vkQueueSubmit)fn;
    return true;
}

static void print_eye_json(const EyeFrameReport *e) {
    printf("{");
    printf("\"acquire_result\": "); print_xr_result_json(e->acquire_called, e->acquire_result);
    printf(", \"image_index\": %u", (unsigned)e->image_index);
    printf(", \"wait_result\": "); print_xr_result_json(e->wait_called, e->wait_result);
    printf(", \"wait_attempts\": %u", (unsigned)e->wait_attempts);
    printf(", \"render_submitted\": %s", e->render_submitted ? "true" : "false");
    printf(", \"readback_verified\": %s", e->readback_verified ? "true" : "false");
    printf(", \"width\": %u, \"height\": %u", (unsigned)e->width, (unsigned)e->height);
    printf(", \"verified_pixel_count\": %llu", (unsigned long long)e->verified_pixel_count);
    printf(", \"bg_pixels_verified\": %llu", (unsigned long long)e->bg_pixels_verified);
    printf(", \"center_pixels_verified\": %llu", (unsigned long long)e->center_pixels_verified);
    printf(", \"mismatched_pixels\": %llu", (unsigned long long)e->mismatched_pixels);
    printf(", \"pixel_fnv1a\": \"%016llx\"", (unsigned long long)e->pixel_fnv1a);
    printf(", \"release_result\": "); print_xr_result_json(e->release_called, e->release_result);
    printf("}");
}

static bool parse_args(int argc, char **argv, RunMode *mode, int *target_frames, int *max_wait_frames, bool *allow_sw) {
    *mode = MODE_RENDER;
    *target_frames = 2;
    *max_wait_frames = 16;
    *allow_sw = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "render") == 0) {
                *mode = MODE_RENDER;
            } else if (strcmp(m, "negative-missing-graphics-req") == 0) {
                *mode = MODE_NEG_MISSING_GRAPHICS_REQ;
            } else if (strcmp(m, "negative-lifecycle-order") == 0) {
                *mode = MODE_NEG_LIFECYCLE_ORDER;
            } else {
                fprintf(stderr, "unknown --mode: %s\n", m);
                return false;
            }
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v < 1 || v > MAX_FRAMES_RECORD) {
                fprintf(stderr, "--frames must be 1..%d\n", MAX_FRAMES_RECORD);
                return false;
            }
            *target_frames = (int)v;
        } else if (strcmp(argv[i], "--max-wait-frames") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v < 1 || v > MAX_WAIT_FRAMES) {
                fprintf(stderr, "--max-wait-frames must be 1..%d\n", MAX_WAIT_FRAMES);
                return false;
            }
            *max_wait_frames = (int)v;
        } else if (strcmp(argv[i], "--allow-software-gpu") == 0) {
            *allow_sw = true;
        } else if (strcmp(argv[i], "--require-hardware-gpu") == 0) {
            *allow_sw = false;
        } else {
            fprintf(stderr, "invalid argument: %s\n", argv[i]);
            return false;
        }
    }
    return true;
}

int main(int argc, char **argv) {
    RunMode mode = MODE_RENDER;
    int target_frames = 2;
    int max_wait_frames = 16;
    bool allow_software_gpu = false;

    if (!parse_args(argc, argv, &mode, &target_frames, &max_wait_frames, &allow_software_gpu)) {
        return 2;
    }

    const char *mode_name =
        (mode == MODE_RENDER) ? "render" :
        (mode == MODE_NEG_MISSING_GRAPHICS_REQ) ? "negative-missing-graphics-req" :
        "negative-lifecycle-order";

    bool loader_ok = false;
    bool vulkan_loader_ok = false;
    bool vulkan_enable2_adv = false;
    bool bd_controller_adv = false;
    uint32_t ext_count = 0;

    XrResult enum_res = XR_ERROR_RUNTIME_UNAVAILABLE;
    bool has_create_inst = false;
    XrResult create_inst_res = XR_ERROR_INITIALIZATION_FAILED;
    const char *negotiated_api = NULL;
    char runtime_name[XR_MAX_RUNTIME_NAME_SIZE] = "";
    char runtime_version[64] = "";

    bool has_get_sys = false;
    XrResult get_sys_res = XR_ERROR_SYSTEM_INVALID;
    bool has_sys_props = false;
    XrResult get_sys_props_res = XR_ERROR_SYSTEM_INVALID;
    char system_name[XR_MAX_SYSTEM_NAME_SIZE] = "";
    bool orient_tracking = false;
    bool pos_tracking = false;

    uint32_t stereo_view_count = 0;
    uint32_t rec_w[2] = {0, 0};
    uint32_t rec_h[2] = {0, 0};

    bool has_gfx_reqs = false;
    XrResult gfx_reqs_res = XR_ERROR_FUNCTION_UNSUPPORTED;
    bool has_vk_inst = false;
    XrResult xr_vk_inst_res = XR_ERROR_INITIALIZATION_FAILED;
    VkResult vk_inst_res = VK_ERROR_INITIALIZATION_FAILED;
    bool has_vk_phys = false;
    XrResult xr_vk_phys_res = XR_ERROR_INITIALIZATION_FAILED;
    char vk_device_name[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE] = "";
    VkPhysicalDeviceType vk_device_type = VK_PHYSICAL_DEVICE_TYPE_OTHER;
    bool has_vk_device_props = false;
    bool software_renderer = false;
    bool software_renderer_rejected = false;
    bool has_vk_dev = false;
    XrResult xr_vk_dev_res = XR_ERROR_INITIALIZATION_FAILED;
    VkResult vk_dev_res = VK_ERROR_INITIALIZATION_FAILED;
    uint32_t graphics_qfam = UINT32_MAX;

    bool has_create_session = false;
    XrResult create_session_res = XR_ERROR_INITIALIZATION_FAILED;
    uint32_t swapchain_format_count = 0;
    VkFormat chosen_format = VK_FORMAT_UNDEFINED;
    uint32_t swapchains_created = 0;
    bool has_create_swapchain = false;
    XrResult create_swapchain_res = XR_ERROR_INITIALIZATION_FAILED;

    XrSessionState cur_state = XR_SESSION_STATE_UNKNOWN;
    XrSessionState state_history[MAX_STATE_HISTORY];
    uint32_t state_history_count = 0;

    bool has_begin_session = false;
    XrResult begin_session_res = XR_ERROR_SESSION_NOT_READY;
    bool has_end_session = false;
    XrResult end_session_res = XR_ERROR_SESSION_NOT_STOPPING;

    // Negative lifecycle-order results
    bool has_neg_wait_before_begin = false;
    XrResult neg_wait_before_begin_res = XR_SUCCESS;
    bool has_neg_end_before_begin = false;
    XrResult neg_end_before_begin_res = XR_SUCCESS;
    bool has_neg_rel_without_acq = false;
    XrResult neg_rel_without_acq_res = XR_SUCCESS;
    bool has_neg_endframe_without_begin = false;
    XrResult neg_endframe_without_begin_res = XR_SUCCESS;

    FrameReport frame_reports[MAX_FRAMES_RECORD];
    memset(frame_reports, 0, sizeof(frame_reports));
    uint32_t frame_attempts_recorded = 0;
    uint32_t rendered_frames_submitted = 0;
    uint32_t total_wait_frames = 0;
    char error_detail[256] = "";

    void *oxr_dl = NULL;
    void *vk_dl = NULL;
    PFN_xrGetInstanceProcAddr oxr_gipa = NULL;
    VkFns vk;
    memset(&vk, 0, sizeof(vk));

    XrInstance instance = XR_NULL_HANDLE;
    XrSession session = XR_NULL_HANDLE;
    XrSpace local_space = XR_NULL_HANDLE;
    XrSpace view_space = XR_NULL_HANDLE;
    EyeSwapchain eye_sc[2];
    memset(eye_sc, 0, sizeof(eye_sc));

    VkInstance vk_instance = VK_NULL_HANDLE;
    VkPhysicalDevice vk_phys = VK_NULL_HANDLE;
    VkDevice vk_device = VK_NULL_HANDLE;
    VkQueue vk_queue = VK_NULL_HANDLE;
    VkRenderPass vk_rp = VK_NULL_HANDLE;
    VkCommandPool vk_cmd_pool = VK_NULL_HANDLE;
    VkCommandBuffer vk_cmd = VK_NULL_HANDLE;
    VkFence vk_fence = VK_NULL_HANDLE;
    VkBuffer staging_buf = VK_NULL_HANDLE;
    VkDeviceMemory staging_mem = VK_NULL_HANDLE;
    bool staging_coherent = false;

    PFN_xrDestroySwapchain pfn_destroy_sc = NULL;
    PFN_xrDestroySpace pfn_destroy_space = NULL;
    PFN_xrDestroySession pfn_destroy_session = NULL;
    PFN_xrDestroyInstance pfn_destroy_instance = NULL;

    oxr_dl = dlopen("libopenxr_loader.so.1", RTLD_NOW | RTLD_LOCAL);
    if (oxr_dl == NULL) {
        oxr_dl = dlopen("libopenxr_loader.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (oxr_dl != NULL) {
        void *sym = dlsym(oxr_dl, "xrGetInstanceProcAddr");
        if (sym != NULL) {
            memcpy(&oxr_gipa, &sym, sizeof(oxr_gipa));
            loader_ok = true;
        }
    }
    if (!loader_ok) {
        copy_cstr(error_detail, sizeof(error_detail), "failed loading libopenxr_loader.so.1");
        goto cleanup;
    }

    vk_dl = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (vk_dl == NULL) {
        vk_dl = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (vk_dl != NULL) {
        void *sym = dlsym(vk_dl, "vkGetInstanceProcAddr");
        if (sym != NULL) {
            memcpy(&vk.gipa, &sym, sizeof(vk.gipa));
            vulkan_loader_ok = true;
        }
    }
    if (!vulkan_loader_ok) {
        copy_cstr(error_detail, sizeof(error_detail), "failed loading libvulkan.so.1");
        goto cleanup;
    }

    PFN_xrVoidFunction fn = NULL;
    if (!resolve_xr(oxr_gipa, XR_NULL_HANDLE, "xrEnumerateInstanceExtensionProperties", &fn)) {
        loader_ok = false;
        copy_cstr(error_detail, sizeof(error_detail), "missing xrEnumerateInstanceExtensionProperties");
        goto cleanup;
    }
    PFN_xrEnumerateInstanceExtensionProperties pfn_enum_ext = (PFN_xrEnumerateInstanceExtensionProperties)fn;

    enum_res = pfn_enum_ext(NULL, 0, &ext_count, NULL);
    if (XR_FAILED(enum_res)) {
        copy_cstr(error_detail, sizeof(error_detail), "xrEnumerateInstanceExtensionProperties failed");
        goto cleanup;
    }
    if (ext_count > 0 && ext_count <= 2048u) {
        XrExtensionProperties *exts = calloc(ext_count, sizeof(XrExtensionProperties));
        if (exts != NULL) {
            for (uint32_t i = 0; i < ext_count; ++i) {
                exts[i].type = XR_TYPE_EXTENSION_PROPERTIES;
            }
            uint32_t out_n = 0;
            enum_res = pfn_enum_ext(NULL, ext_count, &out_n, exts);
            if (XR_SUCCEEDED(enum_res)) {
                for (uint32_t i = 0; i < out_n && i < ext_count; ++i) {
                    if (strcmp(exts[i].extensionName, XR_KHR_VULKAN_ENABLE2_EXTENSION_NAME) == 0) {
                        vulkan_enable2_adv = true;
                    } else if (strcmp(exts[i].extensionName, "XR_BD_controller_interaction") == 0) {
                        bd_controller_adv = true;
                    }
                }
            }
            free(exts);
        }
    }
    if (XR_FAILED(enum_res) || !vulkan_enable2_adv) {
        copy_cstr(error_detail, sizeof(error_detail), "XR_KHR_vulkan_enable2 not advertised (refusing headless fallback)");
        goto cleanup;
    }

    if (!resolve_xr(oxr_gipa, XR_NULL_HANDLE, "xrCreateInstance", &fn)) {
        goto cleanup;
    }
    PFN_xrCreateInstance pfn_create_inst = (PFN_xrCreateInstance)fn;

    // Never enable XR_MND_headless here: strictly require a graphics session.
    const char *enabled_exts[2];
    uint32_t enabled_ext_count = 0;
    enabled_exts[enabled_ext_count++] = XR_KHR_VULKAN_ENABLE2_EXTENSION_NAME;
    if (bd_controller_adv) {
        enabled_exts[enabled_ext_count++] = "XR_BD_controller_interaction";
    }

    XrInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.type = XR_TYPE_INSTANCE_CREATE_INFO;
    copy_cstr(ici.applicationInfo.applicationName, sizeof(ici.applicationInfo.applicationName), "frico-xr-stereo-frame");
    ici.applicationInfo.applicationVersion = 1;
    copy_cstr(ici.applicationInfo.engineName, sizeof(ici.applicationInfo.engineName), "frico");
    ici.applicationInfo.engineVersion = 1;
    ici.enabledExtensionCount = enabled_ext_count;
    ici.enabledExtensionNames = enabled_exts;

#ifdef XR_API_VERSION_1_1
    ici.applicationInfo.apiVersion = XR_API_VERSION_1_1;
    create_inst_res = pfn_create_inst(&ici, &instance);
    if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
        negotiated_api = "1.1";
    } else if (create_inst_res == XR_ERROR_API_VERSION_UNSUPPORTED) {
        ici.applicationInfo.apiVersion = XR_API_VERSION_1_0;
        create_inst_res = pfn_create_inst(&ici, &instance);
        if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
            negotiated_api = "1.0";
        }
    }
#else
    ici.applicationInfo.apiVersion = XR_API_VERSION_1_0;
    create_inst_res = pfn_create_inst(&ici, &instance);
    if (XR_SUCCEEDED(create_inst_res) && instance != XR_NULL_HANDLE) {
        negotiated_api = "1.0";
    }
#endif
    has_create_inst = true;
    if (XR_FAILED(create_inst_res) || instance == XR_NULL_HANDLE) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateInstance failed");
        goto cleanup;
    }

    if (resolve_xr(oxr_gipa, instance, "xrDestroyInstance", &fn)) pfn_destroy_instance = (PFN_xrDestroyInstance)fn;
    if (resolve_xr(oxr_gipa, instance, "xrDestroySession", &fn)) pfn_destroy_session = (PFN_xrDestroySession)fn;
    if (resolve_xr(oxr_gipa, instance, "xrDestroySpace", &fn)) pfn_destroy_space = (PFN_xrDestroySpace)fn;
    if (resolve_xr(oxr_gipa, instance, "xrDestroySwapchain", &fn)) pfn_destroy_sc = (PFN_xrDestroySwapchain)fn;

    if (resolve_xr(oxr_gipa, instance, "xrGetInstanceProperties", &fn)) {
        PFN_xrGetInstanceProperties pfn_ip = (PFN_xrGetInstanceProperties)fn;
        XrInstanceProperties ip;
        memset(&ip, 0, sizeof(ip));
        ip.type = XR_TYPE_INSTANCE_PROPERTIES;
        if (XR_SUCCEEDED(pfn_ip(instance, &ip))) {
            copy_cstr(runtime_name, sizeof(runtime_name), ip.runtimeName);
            snprintf(
                runtime_version,
                sizeof(runtime_version),
                "%u.%u.%u",
                (unsigned)XR_VERSION_MAJOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_MINOR(ip.runtimeVersion),
                (unsigned)XR_VERSION_PATCH(ip.runtimeVersion)
            );
        }
    }

    if (!resolve_xr(oxr_gipa, instance, "xrGetSystem", &fn)) {
        goto cleanup;
    }
    PFN_xrGetSystem pfn_get_sys = (PFN_xrGetSystem)fn;
    XrSystemGetInfo sgi;
    memset(&sgi, 0, sizeof(sgi));
    sgi.type = XR_TYPE_SYSTEM_GET_INFO;
    sgi.formFactor = XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY;
    XrSystemId sys_id = XR_NULL_SYSTEM_ID;
    get_sys_res = pfn_get_sys(instance, &sgi, &sys_id);
    has_get_sys = true;
    if (XR_FAILED(get_sys_res) || sys_id == XR_NULL_SYSTEM_ID) {
        copy_cstr(error_detail, sizeof(error_detail), "xrGetSystem failed");
        goto cleanup;
    }

    if (resolve_xr(oxr_gipa, instance, "xrGetSystemProperties", &fn)) {
        PFN_xrGetSystemProperties pfn_sp = (PFN_xrGetSystemProperties)fn;
        XrSystemProperties sp;
        memset(&sp, 0, sizeof(sp));
        sp.type = XR_TYPE_SYSTEM_PROPERTIES;
        get_sys_props_res = pfn_sp(instance, sys_id, &sp);
        has_sys_props = true;
        if (XR_SUCCEEDED(get_sys_props_res)) {
            copy_cstr(system_name, sizeof(system_name), sp.systemName);
            orient_tracking = (sp.trackingProperties.orientationTracking == XR_TRUE);
            pos_tracking = (sp.trackingProperties.positionTracking == XR_TRUE);
        }
    }

    if (resolve_xr(oxr_gipa, instance, "xrEnumerateViewConfigurationViews", &fn)) {
        PFN_xrEnumerateViewConfigurationViews pfn_evcv = (PFN_xrEnumerateViewConfigurationViews)fn;
        uint32_t vc = 0;
        if (XR_SUCCEEDED(pfn_evcv(instance, sys_id, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO, 0, &vc, NULL)) &&
            vc == 2u) {
            XrViewConfigurationView vcfg[2];
            memset(vcfg, 0, sizeof(vcfg));
            vcfg[0].type = XR_TYPE_VIEW_CONFIGURATION_VIEW;
            vcfg[1].type = XR_TYPE_VIEW_CONFIGURATION_VIEW;
            uint32_t out_vc = 0;
            if (XR_SUCCEEDED(pfn_evcv(instance, sys_id, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO, 2u, &out_vc, vcfg))) {
                stereo_view_count = out_vc;
                if (out_vc == 2u) {
                    rec_w[0] = vcfg[0].recommendedImageRectWidth;
                    rec_h[0] = vcfg[0].recommendedImageRectHeight;
                    rec_w[1] = vcfg[1].recommendedImageRectWidth;
                    rec_h[1] = vcfg[1].recommendedImageRectHeight;
                }
            }
        }
    }
    if (stereo_view_count != 2u || rec_w[0] == 0 || rec_h[0] == 0 || rec_w[1] == 0 || rec_h[1] == 0 ||
        rec_w[0] > MAX_VIEW_DIMENSION || rec_h[0] > MAX_VIEW_DIMENSION ||
        rec_w[1] > MAX_VIEW_DIMENSION || rec_h[1] > MAX_VIEW_DIMENSION) {
        copy_cstr(error_detail, sizeof(error_detail), "invalid runtime stereo view configuration");
        goto cleanup;
    }

    // Resolve XR_KHR_vulkan_enable2 entry points
    PFN_xrGetVulkanGraphicsRequirements2KHR pfn_vk_reqs2 = NULL;
    PFN_xrCreateVulkanInstanceKHR pfn_xr_create_vk_inst = NULL;
    PFN_xrGetVulkanGraphicsDevice2KHR pfn_xr_get_vk_dev2 = NULL;
    PFN_xrCreateVulkanDeviceKHR pfn_xr_create_vk_dev = NULL;
    PFN_xrCreateSession pfn_create_session = NULL;

    if (resolve_xr(oxr_gipa, instance, "xrGetVulkanGraphicsRequirements2KHR", &fn)) {
        pfn_vk_reqs2 = (PFN_xrGetVulkanGraphicsRequirements2KHR)fn;
    }
    if (resolve_xr(oxr_gipa, instance, "xrCreateVulkanInstanceKHR", &fn)) {
        pfn_xr_create_vk_inst = (PFN_xrCreateVulkanInstanceKHR)fn;
    }
    if (resolve_xr(oxr_gipa, instance, "xrGetVulkanGraphicsDevice2KHR", &fn)) {
        pfn_xr_get_vk_dev2 = (PFN_xrGetVulkanGraphicsDevice2KHR)fn;
    }
    if (resolve_xr(oxr_gipa, instance, "xrCreateVulkanDeviceKHR", &fn)) {
        pfn_xr_create_vk_dev = (PFN_xrCreateVulkanDeviceKHR)fn;
    }
    if (resolve_xr(oxr_gipa, instance, "xrCreateSession", &fn)) {
        pfn_create_session = (PFN_xrCreateSession)fn;
    }

    if (!pfn_vk_reqs2 || !pfn_xr_create_vk_inst || !pfn_xr_get_vk_dev2 || !pfn_xr_create_vk_dev || !pfn_create_session) {
        copy_cstr(error_detail, sizeof(error_detail), "failed resolving XR_KHR_vulkan_enable2 entry points");
        goto cleanup;
    }

    uint32_t vk_api_ver = VK_API_VERSION_1_1;
    if (mode != MODE_NEG_MISSING_GRAPHICS_REQ) {
        XrGraphicsRequirementsVulkan2KHR reqs;
        memset(&reqs, 0, sizeof(reqs));
        reqs.type = XR_TYPE_GRAPHICS_REQUIREMENTS_VULKAN2_KHR;
        gfx_reqs_res = pfn_vk_reqs2(instance, sys_id, &reqs);
        has_gfx_reqs = true;
        if (XR_FAILED(gfx_reqs_res)) {
            copy_cstr(error_detail, sizeof(error_detail), "xrGetVulkanGraphicsRequirements2KHR failed");
            goto cleanup;
        }
        uint32_t min_maj = (uint32_t)XR_VERSION_MAJOR(reqs.minApiVersionSupported);
        uint32_t min_min = (uint32_t)XR_VERSION_MINOR(reqs.minApiVersionSupported);
        if (min_maj > 1u || (min_maj == 1u && min_min >= 2u)) {
            vk_api_ver = VK_API_VERSION_1_2;
        }
    }

    VkApplicationInfo vk_app;
    memset(&vk_app, 0, sizeof(vk_app));
    vk_app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    vk_app.pApplicationName = "frico-xr-stereo-frame";
    vk_app.applicationVersion = 1;
    vk_app.pEngineName = "frico";
    vk_app.engineVersion = 1;
    vk_app.apiVersion = vk_api_ver;

    VkInstanceCreateInfo vk_ici;
    memset(&vk_ici, 0, sizeof(vk_ici));
    vk_ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    vk_ici.pApplicationInfo = &vk_app;

    XrVulkanInstanceCreateInfoKHR xr_vici;
    memset(&xr_vici, 0, sizeof(xr_vici));
    xr_vici.type = XR_TYPE_VULKAN_INSTANCE_CREATE_INFO_KHR;
    xr_vici.systemId = sys_id;
    xr_vici.pfnGetInstanceProcAddr = vk.gipa;
    xr_vici.vulkanCreateInfo = &vk_ici;

    xr_vk_inst_res = pfn_xr_create_vk_inst(instance, &xr_vici, &vk_instance, &vk_inst_res);
    has_vk_inst = true;
    if (XR_FAILED(xr_vk_inst_res) || vk_inst_res != VK_SUCCESS || vk_instance == VK_NULL_HANDLE) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateVulkanInstanceKHR failed");
        goto cleanup;
    }

    PFN_vkVoidFunction vkfn = NULL;
    if (!resolve_vk_inst(vk.gipa, vk_instance, "vkDestroyInstance", &vkfn)) goto cleanup;
    vk.destroy_instance = (PFN_vkDestroyInstance)vkfn;
    if (!resolve_vk_inst(vk.gipa, vk_instance, "vkGetPhysicalDeviceProperties", &vkfn)) goto cleanup;
    vk.get_phys_props = (PFN_vkGetPhysicalDeviceProperties)vkfn;
    if (!resolve_vk_inst(vk.gipa, vk_instance, "vkGetPhysicalDeviceQueueFamilyProperties", &vkfn)) goto cleanup;
    vk.get_qfam_props = (PFN_vkGetPhysicalDeviceQueueFamilyProperties)vkfn;
    if (!resolve_vk_inst(vk.gipa, vk_instance, "vkGetPhysicalDeviceMemoryProperties", &vkfn)) goto cleanup;
    vk.get_mem_props = (PFN_vkGetPhysicalDeviceMemoryProperties)vkfn;
    if (!resolve_vk_inst(vk.gipa, vk_instance, "vkGetDeviceProcAddr", &vkfn)) goto cleanup;
    vk.gdpa = (PFN_vkGetDeviceProcAddr)vkfn;

    XrVulkanGraphicsDeviceGetInfoKHR vgdgi;
    memset(&vgdgi, 0, sizeof(vgdgi));
    vgdgi.type = XR_TYPE_VULKAN_GRAPHICS_DEVICE_GET_INFO_KHR;
    vgdgi.systemId = sys_id;
    vgdgi.vulkanInstance = vk_instance;
    xr_vk_phys_res = pfn_xr_get_vk_dev2(instance, &vgdgi, &vk_phys);
    has_vk_phys = true;
    if (XR_FAILED(xr_vk_phys_res) || vk_phys == VK_NULL_HANDLE) {
        copy_cstr(error_detail, sizeof(error_detail), "xrGetVulkanGraphicsDevice2KHR failed");
        goto cleanup;
    }

    VkPhysicalDeviceProperties phys_props;
    memset(&phys_props, 0, sizeof(phys_props));
    vk.get_phys_props(vk_phys, &phys_props);
    has_vk_device_props = true;
    copy_cstr(vk_device_name, sizeof(vk_device_name), phys_props.deviceName);
    vk_device_type = phys_props.deviceType;
    software_renderer = (vk_device_type == VK_PHYSICAL_DEVICE_TYPE_CPU);

    // Explicit software-emulation gate: never silently accept CPU Lavapipe as physical GPU.
    if (software_renderer && !allow_software_gpu) {
        software_renderer_rejected = true;
        copy_cstr(error_detail, sizeof(error_detail), "software Vulkan CPU renderer rejected without --allow-software-gpu");
        goto cleanup;
    }

    uint32_t qfam_count = 0;
    vk.get_qfam_props(vk_phys, &qfam_count, NULL);
    if (qfam_count == 0 || qfam_count > 64u) {
        copy_cstr(error_detail, sizeof(error_detail), "no Vulkan queue families");
        goto cleanup;
    }
    VkQueueFamilyProperties qfams[64];
    vk.get_qfam_props(vk_phys, &qfam_count, qfams);
    for (uint32_t i = 0; i < qfam_count; ++i) {
        if ((qfams[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0 && qfams[i].queueCount > 0) {
            graphics_qfam = i;
            break;
        }
    }
    if (graphics_qfam == UINT32_MAX) {
        copy_cstr(error_detail, sizeof(error_detail), "no Vulkan graphics queue family");
        goto cleanup;
    }

    float qprio = 1.0f;
    VkDeviceQueueCreateInfo dqci;
    memset(&dqci, 0, sizeof(dqci));
    dqci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    dqci.queueFamilyIndex = graphics_qfam;
    dqci.queueCount = 1;
    dqci.pQueuePriorities = &qprio;

    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &dqci;

    XrVulkanDeviceCreateInfoKHR xr_vdci;
    memset(&xr_vdci, 0, sizeof(xr_vdci));
    xr_vdci.type = XR_TYPE_VULKAN_DEVICE_CREATE_INFO_KHR;
    xr_vdci.systemId = sys_id;
    xr_vdci.pfnGetInstanceProcAddr = vk.gipa;
    xr_vdci.vulkanPhysicalDevice = vk_phys;
    xr_vdci.vulkanCreateInfo = &dci;

    xr_vk_dev_res = pfn_xr_create_vk_dev(instance, &xr_vdci, &vk_device, &vk_dev_res);
    has_vk_dev = true;
    if (XR_FAILED(xr_vk_dev_res) || vk_dev_res != VK_SUCCESS || vk_device == VK_NULL_HANDLE) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateVulkanDeviceKHR failed");
        goto cleanup;
    }

    if (!load_vk_device_fns(&vk, vk_device)) {
        copy_cstr(error_detail, sizeof(error_detail), "failed resolving Vulkan device functions");
        goto cleanup;
    }
    vk.get_device_queue(vk_device, graphics_qfam, 0, &vk_queue);

    XrGraphicsBindingVulkan2KHR binding;
    memset(&binding, 0, sizeof(binding));
    binding.type = XR_TYPE_GRAPHICS_BINDING_VULKAN2_KHR;
    binding.instance = vk_instance;
    binding.physicalDevice = vk_phys;
    binding.device = vk_device;
    binding.queueFamilyIndex = graphics_qfam;
    binding.queueIndex = 0;

    XrSessionCreateInfo sci;
    memset(&sci, 0, sizeof(sci));
    sci.type = XR_TYPE_SESSION_CREATE_INFO;
    sci.next = &binding;
    sci.systemId = sys_id;

    create_session_res = pfn_create_session(instance, &sci, &session);
    has_create_session = true;
    if (mode == MODE_NEG_MISSING_GRAPHICS_REQ) {
        // Expected failure: XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING
        goto cleanup;
    }
    if (XR_FAILED(create_session_res) || session == XR_NULL_HANDLE) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateSession(Vulkan2) failed");
        goto cleanup;
    }

    // Resolve remaining OpenXR session/swapchain/frame functions
    PFN_xrEnumerateSwapchainFormats pfn_enum_sc_fmts = NULL;
    PFN_xrCreateSwapchain pfn_create_sc = NULL;
    PFN_xrEnumerateSwapchainImages pfn_enum_sc_imgs = NULL;
    PFN_xrAcquireSwapchainImage pfn_acq_sc = NULL;
    PFN_xrWaitSwapchainImage pfn_wait_sc = NULL;
    PFN_xrReleaseSwapchainImage pfn_rel_sc = NULL;
    PFN_xrCreateReferenceSpace pfn_create_space = NULL;
    PFN_xrPollEvent pfn_poll_event = NULL;
    PFN_xrBeginSession pfn_begin_session = NULL;
    PFN_xrEndSession pfn_end_session = NULL;
    PFN_xrRequestExitSession pfn_req_exit = NULL;
    PFN_xrWaitFrame pfn_wait_frame = NULL;
    PFN_xrBeginFrame pfn_begin_frame = NULL;
    PFN_xrEndFrame pfn_end_frame = NULL;
    PFN_xrLocateViews pfn_locate_views = NULL;
    PFN_xrLocateSpace pfn_locate_space = NULL;

    if (resolve_xr(oxr_gipa, instance, "xrEnumerateSwapchainFormats", &fn)) pfn_enum_sc_fmts = (PFN_xrEnumerateSwapchainFormats)fn;
    if (resolve_xr(oxr_gipa, instance, "xrCreateSwapchain", &fn)) pfn_create_sc = (PFN_xrCreateSwapchain)fn;
    if (resolve_xr(oxr_gipa, instance, "xrEnumerateSwapchainImages", &fn)) pfn_enum_sc_imgs = (PFN_xrEnumerateSwapchainImages)fn;
    if (resolve_xr(oxr_gipa, instance, "xrAcquireSwapchainImage", &fn)) pfn_acq_sc = (PFN_xrAcquireSwapchainImage)fn;
    if (resolve_xr(oxr_gipa, instance, "xrWaitSwapchainImage", &fn)) pfn_wait_sc = (PFN_xrWaitSwapchainImage)fn;
    if (resolve_xr(oxr_gipa, instance, "xrReleaseSwapchainImage", &fn)) pfn_rel_sc = (PFN_xrReleaseSwapchainImage)fn;
    if (resolve_xr(oxr_gipa, instance, "xrCreateReferenceSpace", &fn)) pfn_create_space = (PFN_xrCreateReferenceSpace)fn;
    if (resolve_xr(oxr_gipa, instance, "xrPollEvent", &fn)) pfn_poll_event = (PFN_xrPollEvent)fn;
    if (resolve_xr(oxr_gipa, instance, "xrBeginSession", &fn)) pfn_begin_session = (PFN_xrBeginSession)fn;
    if (resolve_xr(oxr_gipa, instance, "xrEndSession", &fn)) pfn_end_session = (PFN_xrEndSession)fn;
    if (resolve_xr(oxr_gipa, instance, "xrRequestExitSession", &fn)) pfn_req_exit = (PFN_xrRequestExitSession)fn;
    if (resolve_xr(oxr_gipa, instance, "xrWaitFrame", &fn)) pfn_wait_frame = (PFN_xrWaitFrame)fn;
    if (resolve_xr(oxr_gipa, instance, "xrBeginFrame", &fn)) pfn_begin_frame = (PFN_xrBeginFrame)fn;
    if (resolve_xr(oxr_gipa, instance, "xrEndFrame", &fn)) pfn_end_frame = (PFN_xrEndFrame)fn;
    if (resolve_xr(oxr_gipa, instance, "xrLocateViews", &fn)) pfn_locate_views = (PFN_xrLocateViews)fn;
    if (resolve_xr(oxr_gipa, instance, "xrLocateSpace", &fn)) pfn_locate_space = (PFN_xrLocateSpace)fn;

    if (!pfn_enum_sc_fmts || !pfn_create_sc || !pfn_enum_sc_imgs || !pfn_acq_sc || !pfn_wait_sc ||
        !pfn_rel_sc || !pfn_create_space || !pfn_poll_event || !pfn_begin_session || !pfn_end_session ||
        !pfn_wait_frame || !pfn_begin_frame || !pfn_end_frame || !pfn_locate_views || !pfn_locate_space) {
        copy_cstr(error_detail, sizeof(error_detail), "failed resolving OpenXR session/swapchain functions");
        goto cleanup;
    }

    // Enumerate runtime swapchain formats and choose preferred 8-bit RGBA/BGRA color format
    if (XR_SUCCEEDED(pfn_enum_sc_fmts(session, 0, &swapchain_format_count, NULL)) &&
        swapchain_format_count > 0 && swapchain_format_count <= 256u) {
        int64_t fmts[256];
        uint32_t out_n = 0;
        if (XR_SUCCEEDED(pfn_enum_sc_fmts(session, swapchain_format_count, &out_n, fmts))) {
            const VkFormat pref[4] = {
                VK_FORMAT_R8G8B8A8_UNORM,
                VK_FORMAT_B8G8R8A8_UNORM,
                VK_FORMAT_R8G8B8A8_SRGB,
                VK_FORMAT_B8G8R8A8_SRGB,
            };
            for (int pi = 0; pi < 4 && chosen_format == VK_FORMAT_UNDEFINED; ++pi) {
                for (uint32_t fi = 0; fi < out_n; ++fi) {
                    if (fmts[fi] == (int64_t)pref[pi]) {
                        chosen_format = pref[pi];
                        break;
                    }
                }
            }
        }
    }
    if (chosen_format == VK_FORMAT_UNDEFINED) {
        copy_cstr(error_detail, sizeof(error_detail), "no supported 8-bit RGBA/BGRA swapchain format advertised");
        goto cleanup;
    }

    if (mode == MODE_NEG_LIFECYCLE_ORDER) {
        // 1. xrWaitFrame before xrBeginSession must fail with XR_ERROR_SESSION_NOT_RUNNING
        XrFrameWaitInfo fwi;
        memset(&fwi, 0, sizeof(fwi));
        fwi.type = XR_TYPE_FRAME_WAIT_INFO;
        XrFrameState fs;
        memset(&fs, 0, sizeof(fs));
        fs.type = XR_TYPE_FRAME_STATE;
        neg_wait_before_begin_res = pfn_wait_frame(session, &fwi, &fs);
        has_neg_wait_before_begin = true;

        // 2. xrEndSession before xrBeginSession must fail
        neg_end_before_begin_res = pfn_end_session(session);
        has_neg_end_before_begin = true;

        // Create one swapchain to test release-without-acquire after xrBeginSession
        XrSwapchainCreateInfo scci;
        memset(&scci, 0, sizeof(scci));
        scci.type = XR_TYPE_SWAPCHAIN_CREATE_INFO;
        scci.usageFlags = XR_SWAPCHAIN_USAGE_COLOR_ATTACHMENT_BIT;
        scci.format = (int64_t)chosen_format;
        scci.sampleCount = 1;
        scci.width = rec_w[0];
        scci.height = rec_h[0];
        scci.faceCount = 1;
        scci.arraySize = 1;
        scci.mipCount = 1;
        create_swapchain_res = pfn_create_sc(session, &scci, &eye_sc[0].handle);
        has_create_swapchain = true;
        if (XR_FAILED(create_swapchain_res) || eye_sc[0].handle == XR_NULL_HANDLE) {
            copy_cstr(error_detail, sizeof(error_detail), "negative-lifecycle-order: xrCreateSwapchain failed");
            goto cleanup;
        }
        swapchains_created = 1;

        for (int iter = 0; iter < 60 && cur_state != XR_SESSION_STATE_READY; ++iter) {
            poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
            if (cur_state != XR_SESSION_STATE_READY) {
                sleep_ms(25);
            }
        }
        XrSessionBeginInfo sbi;
        memset(&sbi, 0, sizeof(sbi));
        sbi.type = XR_TYPE_SESSION_BEGIN_INFO;
        sbi.primaryViewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
        begin_session_res = pfn_begin_session(session, &sbi);
        has_begin_session = true;
        if (XR_FAILED(begin_session_res)) {
            copy_cstr(error_detail, sizeof(error_detail), "negative-lifecycle-order: xrBeginSession failed");
            goto cleanup;
        }

        // 3. xrReleaseSwapchainImage without prior acquire must fail with XR_ERROR_CALL_ORDER_INVALID
        XrSwapchainImageReleaseInfo siri;
        memset(&siri, 0, sizeof(siri));
        siri.type = XR_TYPE_SWAPCHAIN_IMAGE_RELEASE_INFO;
        neg_rel_without_acq_res = pfn_rel_sc(eye_sc[0].handle, &siri);
        has_neg_rel_without_acq = true;

        // 4. xrEndFrame without prior xrBeginFrame must fail with XR_ERROR_CALL_ORDER_INVALID
        XrFrameEndInfo fei;
        memset(&fei, 0, sizeof(fei));
        fei.type = XR_TYPE_FRAME_END_INFO;
        fei.displayTime = 1;
        fei.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
        fei.layerCount = 0;
        fei.layers = NULL;
        neg_endframe_without_begin_res = pfn_end_frame(session, &fei);
        has_neg_endframe_without_begin = true;

        // Clean session shutdown
        if (pfn_req_exit != NULL) {
            (void)pfn_req_exit(session);
        }
        for (int iter = 0; iter < 40 && cur_state != XR_SESSION_STATE_STOPPING; ++iter) {
            poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
            if (cur_state == XR_SESSION_STATE_STOPPING) {
                break;
            }
            if (iter % 4 == 0) {
                XrFrameState fs2;
                memset(&fs2, 0, sizeof(fs2));
                fs2.type = XR_TYPE_FRAME_STATE;
                if (XR_SUCCEEDED(pfn_wait_frame(session, &fwi, &fs2))) {
                    XrFrameBeginInfo fbi;
                    memset(&fbi, 0, sizeof(fbi));
                    fbi.type = XR_TYPE_FRAME_BEGIN_INFO;
                    if (XR_SUCCEEDED(pfn_begin_frame(session, &fbi))) {
                        XrFrameEndInfo fei2;
                        memset(&fei2, 0, sizeof(fei2));
                        fei2.type = XR_TYPE_FRAME_END_INFO;
                        fei2.displayTime = fs2.predictedDisplayTime;
                        fei2.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
                        (void)pfn_end_frame(session, &fei2);
                    }
                }
            }
            sleep_ms(25);
        }
        end_session_res = pfn_end_session(session);
        has_end_session = true;
        goto cleanup;
    }

    // MODE_RENDER: create stereo swapchains for both eyes (color attachment + transfer src for readback)
    for (int e = 0; e < 2; ++e) {
        XrSwapchainCreateInfo scci;
        memset(&scci, 0, sizeof(scci));
        scci.type = XR_TYPE_SWAPCHAIN_CREATE_INFO;
        scci.usageFlags = XR_SWAPCHAIN_USAGE_COLOR_ATTACHMENT_BIT | XR_SWAPCHAIN_USAGE_TRANSFER_SRC_BIT;
        scci.format = (int64_t)chosen_format;
        scci.sampleCount = 1;
        scci.width = rec_w[e];
        scci.height = rec_h[e];
        scci.faceCount = 1;
        scci.arraySize = 1;
        scci.mipCount = 1;

        create_swapchain_res = pfn_create_sc(session, &scci, &eye_sc[e].handle);
        has_create_swapchain = true;
        if (XR_FAILED(create_swapchain_res) || eye_sc[e].handle == XR_NULL_HANDLE) {
            copy_cstr(error_detail, sizeof(error_detail), "xrCreateSwapchain failed");
            goto cleanup;
        }
        eye_sc[e].width = rec_w[e];
        eye_sc[e].height = rec_h[e];
        swapchains_created++;

        uint32_t img_n = 0;
        if (XR_FAILED(pfn_enum_sc_imgs(eye_sc[e].handle, 0, &img_n, NULL)) ||
            img_n == 0 || img_n > MAX_SWAPCHAIN_IMAGES) {
            copy_cstr(error_detail, sizeof(error_detail), "xrEnumerateSwapchainImages count failed");
            goto cleanup;
        }
        for (uint32_t i = 0; i < img_n; ++i) {
            eye_sc[e].images[i].type = XR_TYPE_SWAPCHAIN_IMAGE_VULKAN2_KHR;
            eye_sc[e].images[i].next = NULL;
        }
        uint32_t out_imgs = 0;
        if (XR_FAILED(pfn_enum_sc_imgs(
                eye_sc[e].handle,
                img_n,
                &out_imgs,
                (XrSwapchainImageBaseHeader *)eye_sc[e].images)) ||
            out_imgs == 0) {
            copy_cstr(error_detail, sizeof(error_detail), "xrEnumerateSwapchainImages failed");
            goto cleanup;
        }
        eye_sc[e].image_count = out_imgs;
    }

    // Create Vulkan render pass (UNDEFINED -> COLOR_ATTACHMENT_OPTIMAL -> TRANSFER_SRC_OPTIMAL)
    VkAttachmentDescription att;
    memset(&att, 0, sizeof(att));
    att.format = chosen_format;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

    VkAttachmentReference color_ref;
    memset(&color_ref, 0, sizeof(color_ref));
    color_ref.attachment = 0;
    color_ref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

    VkSubpassDescription subpass;
    memset(&subpass, 0, sizeof(subpass));
    subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    subpass.colorAttachmentCount = 1;
    subpass.pColorAttachments = &color_ref;

    VkSubpassDependency dep;
    memset(&dep, 0, sizeof(dep));
    dep.srcSubpass = 0;
    dep.dstSubpass = VK_SUBPASS_EXTERNAL;
    dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    dep.dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;
    dep.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    dep.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;

    VkRenderPassCreateInfo rpci;
    memset(&rpci, 0, sizeof(rpci));
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rpci.attachmentCount = 1;
    rpci.pAttachments = &att;
    rpci.subpassCount = 1;
    rpci.pSubpasses = &subpass;
    rpci.dependencyCount = 1;
    rpci.pDependencies = &dep;

    if (vk.create_render_pass(vk_device, &rpci, NULL, &vk_rp) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "vkCreateRenderPass failed");
        goto cleanup;
    }

    // Create VkImageViews and VkFramebuffers for every swapchain image of both eyes
    VkDeviceSize max_eye_bytes = 0;
    for (int e = 0; e < 2; ++e) {
        VkDeviceSize bsz = (VkDeviceSize)eye_sc[e].width * (VkDeviceSize)eye_sc[e].height * 4ULL;
        if (bsz > max_eye_bytes) max_eye_bytes = bsz;
        for (uint32_t i = 0; i < eye_sc[e].image_count; ++i) {
            VkImageViewCreateInfo ivci;
            memset(&ivci, 0, sizeof(ivci));
            ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
            ivci.image = eye_sc[e].images[i].image;
            ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
            ivci.format = chosen_format;
            ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
            ivci.subresourceRange.levelCount = 1;
            ivci.subresourceRange.layerCount = 1;
            if (vk.create_image_view(vk_device, &ivci, NULL, &eye_sc[e].views[i]) != VK_SUCCESS) {
                copy_cstr(error_detail, sizeof(error_detail), "vkCreateImageView failed");
                goto cleanup;
            }

            VkFramebufferCreateInfo fbci;
            memset(&fbci, 0, sizeof(fbci));
            fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
            fbci.renderPass = vk_rp;
            fbci.attachmentCount = 1;
            fbci.pAttachments = &eye_sc[e].views[i];
            fbci.width = eye_sc[e].width;
            fbci.height = eye_sc[e].height;
            fbci.layers = 1;
            if (vk.create_framebuffer(vk_device, &fbci, NULL, &eye_sc[e].framebuffers[i]) != VK_SUCCESS) {
                copy_cstr(error_detail, sizeof(error_detail), "vkCreateFramebuffer failed");
                goto cleanup;
            }
        }
    }

    // Create host-visible readback staging buffer
    VkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = max_eye_bytes;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    if (vk.create_buffer(vk_device, &bci, NULL, &staging_buf) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "vkCreateBuffer(staging) failed");
        goto cleanup;
    }
    VkMemoryRequirements mreq;
    vk.get_buf_mem_req(vk_device, staging_buf, &mreq);
    VkPhysicalDeviceMemoryProperties mprops;
    vk.get_mem_props(vk_phys, &mprops);

    int32_t mtype = find_memory_type(
        &mprops, mreq.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT
    );
    if (mtype >= 0) {
        staging_coherent = true;
    } else {
        mtype = find_memory_type(&mprops, mreq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
        staging_coherent = false;
    }
    if (mtype < 0) {
        copy_cstr(error_detail, sizeof(error_detail), "no host-visible Vulkan memory type for readback");
        goto cleanup;
    }

    VkMemoryAllocateInfo mai;
    memset(&mai, 0, sizeof(mai));
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = mreq.size;
    mai.memoryTypeIndex = (uint32_t)mtype;
    if (vk.alloc_mem(vk_device, &mai, NULL, &staging_mem) != VK_SUCCESS ||
        vk.bind_buf_mem(vk_device, staging_buf, staging_mem, 0) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "staging buffer memory allocation/bind failed");
        goto cleanup;
    }

    VkCommandPoolCreateInfo cpci;
    memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cpci.queueFamilyIndex = graphics_qfam;
    if (vk.create_cmd_pool(vk_device, &cpci, NULL, &vk_cmd_pool) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "vkCreateCommandPool failed");
        goto cleanup;
    }

    VkCommandBufferAllocateInfo cbai;
    memset(&cbai, 0, sizeof(cbai));
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = vk_cmd_pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1;
    if (vk.alloc_cmd_bufs(vk_device, &cbai, &vk_cmd) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "vkAllocateCommandBuffers failed");
        goto cleanup;
    }

    VkFenceCreateInfo fci;
    memset(&fci, 0, sizeof(fci));
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vk.create_fence(vk_device, &fci, NULL, &vk_fence) != VK_SUCCESS) {
        copy_cstr(error_detail, sizeof(error_detail), "vkCreateFence failed");
        goto cleanup;
    }

    // Create LOCAL and VIEW reference spaces
    XrReferenceSpaceCreateInfo rsci;
    memset(&rsci, 0, sizeof(rsci));
    rsci.type = XR_TYPE_REFERENCE_SPACE_CREATE_INFO;
    rsci.poseInReferenceSpace.orientation.w = 1.0f;
    rsci.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_LOCAL;
    if (XR_FAILED(pfn_create_space(session, &rsci, &local_space))) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateReferenceSpace(LOCAL) failed");
        goto cleanup;
    }
    rsci.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_VIEW;
    if (XR_FAILED(pfn_create_space(session, &rsci, &view_space))) {
        copy_cstr(error_detail, sizeof(error_detail), "xrCreateReferenceSpace(VIEW) failed");
        goto cleanup;
    }

    // Wait for XR_SESSION_STATE_READY
    for (int iter = 0; iter < 80 && cur_state != XR_SESSION_STATE_READY; ++iter) {
        poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
        if (cur_state != XR_SESSION_STATE_READY) {
            sleep_ms(25);
        }
    }

    XrSessionBeginInfo sbi;
    memset(&sbi, 0, sizeof(sbi));
    sbi.type = XR_TYPE_SESSION_BEGIN_INFO;
    sbi.primaryViewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
    begin_session_res = pfn_begin_session(session, &sbi);
    has_begin_session = true;
    if (XR_FAILED(begin_session_res)) {
        copy_cstr(error_detail, sizeof(error_detail), "xrBeginSession failed");
        goto cleanup;
    }

    // Bounded stereo frame loop
    for (int iter = 0; iter < max_wait_frames && (int)rendered_frames_submitted < target_frames; ++iter) {
        poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
        if (cur_state == XR_SESSION_STATE_STOPPING ||
            cur_state == XR_SESSION_STATE_EXITING ||
            cur_state == XR_SESSION_STATE_LOSS_PENDING) {
            break;
        }

        XrFrameWaitInfo fwi;
        memset(&fwi, 0, sizeof(fwi));
        fwi.type = XR_TYPE_FRAME_WAIT_INFO;
        XrFrameState fs;
        memset(&fs, 0, sizeof(fs));
        fs.type = XR_TYPE_FRAME_STATE;

        XrResult wf_r = pfn_wait_frame(session, &fwi, &fs);
        total_wait_frames++;
        if (XR_FAILED(wf_r)) {
            copy_cstr(error_detail, sizeof(error_detail), "xrWaitFrame failed");
            break;
        }

        XrFrameBeginInfo fbi;
        memset(&fbi, 0, sizeof(fbi));
        fbi.type = XR_TYPE_FRAME_BEGIN_INFO;
        XrResult bf_r = pfn_begin_frame(session, &fbi);
        if (bf_r == XR_SUCCESS || bf_r == XR_FRAME_DISCARDED) {
            poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
        }
        LiveStereoCtx begin_end_ctx;
        memset(&begin_end_ctx, 0, sizeof(begin_end_ctx));
        begin_end_ctx.pfn_end_frame = pfn_end_frame;
        begin_end_ctx.session = session;
        XrResult empty_end_res = XR_SUCCESS;
        FrameBeginAction begin_act = handle_begin_frame_result(
            bf_r, fs.shouldRender, fs.predictedDisplayTime, live_end_frame, &begin_end_ctx, &empty_end_res
        );
        if (begin_act == FRAME_ACTION_FAIL) {
            copy_cstr(
                error_detail,
                sizeof(error_detail),
                (bf_r != XR_SUCCESS && bf_r != XR_FRAME_DISCARDED)
                    ? "xrBeginFrame failed"
                    : "zero-layer xrEndFrame failed"
            );
            break;
        }
        if (begin_act == FRAME_ACTION_SKIP_ENDED) {
            continue;
        }

        if (frame_attempts_recorded >= MAX_FRAMES_RECORD) {
            copy_cstr(error_detail, sizeof(error_detail), "frame report capacity exceeded");
            XrFrameEndInfo fei_empty;
            memset(&fei_empty, 0, sizeof(fei_empty));
            fei_empty.type = XR_TYPE_FRAME_END_INFO;
            fei_empty.displayTime = fs.predictedDisplayTime;
            fei_empty.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
            fei_empty.layerCount = 0;
            fei_empty.layers = NULL;
            (void)pfn_end_frame(session, &fei_empty);
            break;
        }

        FrameReport *fr = &frame_reports[frame_attempts_recorded];
        fr->frame_index = frame_attempts_recorded;
        frame_attempts_recorded++;
        fr->wait_frame_result = wf_r;
        fr->should_render = true;
        fr->predicted_display_time = fs.predictedDisplayTime;
        fr->predicted_display_period = fs.predictedDisplayPeriod;
        fr->begin_frame_result = bf_r;

        // Locate stereo views
        XrViewLocateInfo vli;
        memset(&vli, 0, sizeof(vli));
        vli.type = XR_TYPE_VIEW_LOCATE_INFO;
        vli.viewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
        vli.displayTime = fs.predictedDisplayTime;
        vli.space = local_space;

        XrViewState vs;
        memset(&vs, 0, sizeof(vs));
        vs.type = XR_TYPE_VIEW_STATE;
        XrView views[2];
        memset(views, 0, sizeof(views));
        views[0].type = XR_TYPE_VIEW;
        views[1].type = XR_TYPE_VIEW;

        fr->locate_views_result = pfn_locate_views(session, &vli, &vs, 2u, &fr->located_view_count, views);
        fr->locate_views_called = true;
        if (XR_SUCCEEDED(fr->locate_views_result)) {
            fr->views_orientation_valid = (vs.viewStateFlags & XR_VIEW_STATE_ORIENTATION_VALID_BIT) != 0;
            fr->views_position_valid = (vs.viewStateFlags & XR_VIEW_STATE_POSITION_VALID_BIT) != 0;
            if (fr->located_view_count == 2u) {
                fr->views_math_valid =
                    quat_valid(views[0].pose.orientation) && vec3_valid(views[0].pose.position) &&
                    fov_valid(views[0].fov) &&
                    quat_valid(views[1].pose.orientation) && vec3_valid(views[1].pose.position) &&
                    fov_valid(views[1].fov);
                if (fr->views_math_valid) {
                    double dx = (double)views[1].pose.position.x - (double)views[0].pose.position.x;
                    double dy = (double)views[1].pose.position.y - (double)views[0].pose.position.y;
                    double dz = (double)views[1].pose.position.z - (double)views[0].pose.position.z;
                    fr->stereo_view_separation_m = sqrt(dx * dx + dy * dy + dz * dz);
                    fr->has_view_separation = isfinite(fr->stereo_view_separation_m);
                }
            }
        }

        // Locate VIEW space in LOCAL space
        XrSpaceLocation loc;
        memset(&loc, 0, sizeof(loc));
        loc.type = XR_TYPE_SPACE_LOCATION;
        fr->locate_space_result = pfn_locate_space(view_space, local_space, fs.predictedDisplayTime, &loc);
        fr->locate_space_called = true;
        if (XR_SUCCEEDED(fr->locate_space_result)) {
            fr->space_orientation_valid = (loc.locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT) != 0;
            fr->space_position_valid = (loc.locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT) != 0;
            fr->space_math_valid = quat_valid(loc.pose.orientation) && vec3_valid(loc.pose.position);
        }

        // Acquire, wait (exact XR_SUCCESS), Vulkan render, synchronized readback verify, and release both eyes
        LiveStereoCtx live_ctx = {
            pfn_acq_sc,
            pfn_wait_sc,
            pfn_rel_sc,
            pfn_end_frame,
            session,
            eye_sc,
            &vk,
            vk_device,
            vk_queue,
            vk_rp,
            vk_cmd,
            vk_fence,
            staging_buf,
            staging_mem,
            staging_coherent,
            chosen_format,
        };
        const StereoEyeOps eye_ops = {
            live_eye_acquire,
            live_eye_wait,
            live_eye_render_verify,
            live_eye_release,
        };

        bool both_eyes_ok = true;
        for (int e = 0; e < 2; ++e) {
            if (!execute_stereo_eye_step(
                    &eye_ops, &live_ctx, e, 5000000000LL, MAX_SWAPCHAIN_WAIT_RETRIES, &fr->eyes[e])) {
                both_eyes_ok = false;
                break;
            }
        }

        fr->distinct_eye_renders =
            fr->eyes[0].readback_verified && fr->eyes[1].readback_verified &&
            (fr->eyes[0].pixel_fnv1a != fr->eyes[1].pixel_fnv1a);

        bool submitted_ok = execute_stereo_frame_submission(
            fr,
            both_eyes_ok,
            views,
            local_space,
            eye_sc,
            fs.predictedDisplayTime,
            live_end_frame,
            &live_ctx,
            &rendered_frames_submitted
        );

        if (!submitted_ok) {
            copy_cstr(error_detail, sizeof(error_detail), "stereo frame render/readback/submission failed");
            break;
        }
#ifdef FRICO_XR_VISIBLE_TEST
        // The guest supervisor acknowledges only after the stock capture
        // completes. Publish progress only for successful xrEndFrame calls.
        FILE *progress = fopen("/run/xr/count.tmp", "w");
        if (progress == NULL) {
            copy_cstr(error_detail, sizeof(error_detail), "capture progress unavailable");
            break;
        }
        int progress_written = fprintf(progress, "%u\n", rendered_frames_submitted);
        int progress_closed = fclose(progress);
        if (progress_written < 0 || progress_closed != 0 ||
            rename("/run/xr/count.tmp", "/run/xr/count") != 0) {
            copy_cstr(error_detail, sizeof(error_detail), "capture progress was not published");
            break;
        }
        FILE *captured = fopen("/run/xr/captured", "r");
        if (captured != NULL) {
            fclose(captured);
            if (rendered_frames_submitted >= 2) {
                target_frames = (int)rendered_frames_submitted;
                break;
            }
        }
#endif
    }

    // Request clean session exit -> pump events/frames until STOPPING -> xrEndSession
    if (pfn_req_exit != NULL) {
        (void)pfn_req_exit(session);
    }
    for (int iter = 0; iter < 40 && cur_state != XR_SESSION_STATE_STOPPING; ++iter) {
        poll_events(pfn_poll_event, instance, &cur_state, state_history, &state_history_count);
        if (cur_state == XR_SESSION_STATE_STOPPING) {
            break;
        }
        if (iter % 4 == 0) {
            XrFrameWaitInfo fwi;
            memset(&fwi, 0, sizeof(fwi));
            fwi.type = XR_TYPE_FRAME_WAIT_INFO;
            XrFrameState fs;
            memset(&fs, 0, sizeof(fs));
            fs.type = XR_TYPE_FRAME_STATE;
            if (XR_SUCCEEDED(pfn_wait_frame(session, &fwi, &fs))) {
                XrFrameBeginInfo fbi;
                memset(&fbi, 0, sizeof(fbi));
                fbi.type = XR_TYPE_FRAME_BEGIN_INFO;
                if (XR_SUCCEEDED(pfn_begin_frame(session, &fbi))) {
                    XrFrameEndInfo fei;
                    memset(&fei, 0, sizeof(fei));
                    fei.type = XR_TYPE_FRAME_END_INFO;
                    fei.displayTime = fs.predictedDisplayTime;
                    fei.environmentBlendMode = XR_ENVIRONMENT_BLEND_MODE_OPAQUE;
                    (void)pfn_end_frame(session, &fei);
                }
            }
        }
        sleep_ms(25);
    }
    end_session_res = pfn_end_session(session);
    has_end_session = true;

cleanup:
    if (vk_device != VK_NULL_HANDLE && vk.device_wait_idle != NULL) {
        (void)vk.device_wait_idle(vk_device);
    }
    if (vk_fence != VK_NULL_HANDLE && vk.destroy_fence != NULL) {
        vk.destroy_fence(vk_device, vk_fence, NULL);
    }
    if (vk_cmd_pool != VK_NULL_HANDLE && vk.destroy_cmd_pool != NULL) {
        vk.destroy_cmd_pool(vk_device, vk_cmd_pool, NULL);
    }
    if (staging_buf != VK_NULL_HANDLE && vk.destroy_buffer != NULL) {
        vk.destroy_buffer(vk_device, staging_buf, NULL);
    }
    if (staging_mem != VK_NULL_HANDLE && vk.free_mem != NULL) {
        vk.free_mem(vk_device, staging_mem, NULL);
    }
    for (int e = 0; e < 2; ++e) {
        for (uint32_t i = 0; i < eye_sc[e].image_count; ++i) {
            if (eye_sc[e].framebuffers[i] != VK_NULL_HANDLE && vk.destroy_framebuffer != NULL) {
                vk.destroy_framebuffer(vk_device, eye_sc[e].framebuffers[i], NULL);
            }
            if (eye_sc[e].views[i] != VK_NULL_HANDLE && vk.destroy_image_view != NULL) {
                vk.destroy_image_view(vk_device, eye_sc[e].views[i], NULL);
            }
        }
    }
    if (vk_rp != VK_NULL_HANDLE && vk.destroy_render_pass != NULL) {
        vk.destroy_render_pass(vk_device, vk_rp, NULL);
    }
    for (int e = 0; e < 2; ++e) {
        if (eye_sc[e].handle != XR_NULL_HANDLE && pfn_destroy_sc != NULL) {
            pfn_destroy_sc(eye_sc[e].handle);
        }
    }
    if (view_space != XR_NULL_HANDLE && pfn_destroy_space != NULL) {
        pfn_destroy_space(view_space);
    }
    if (local_space != XR_NULL_HANDLE && pfn_destroy_space != NULL) {
        pfn_destroy_space(local_space);
    }
    if (session != XR_NULL_HANDLE && pfn_destroy_session != NULL) {
        pfn_destroy_session(session);
    }
    if (vk_device != VK_NULL_HANDLE) {
        if (vk.device_wait_idle != NULL) {
            (void)vk.device_wait_idle(vk_device);
        }
        if (vk.destroy_device != NULL) {
            vk.destroy_device(vk_device, NULL);
        }
    }
    if (vk_instance != VK_NULL_HANDLE && vk.destroy_instance != NULL) {
        vk.destroy_instance(vk_instance, NULL);
    }
    if (instance != XR_NULL_HANDLE && pfn_destroy_instance != NULL) {
        pfn_destroy_instance(instance);
    }
    if (vk_dl != NULL) {
        dlclose(vk_dl);
    }
    if (oxr_dl != NULL) {
        dlclose(oxr_dl);
    }

    // Evaluate overall pass condition strictly per mode
    bool frames_ok = evaluate_native_frames_ok(
        frame_reports, frame_attempts_recorded, rendered_frames_submitted, target_frames
    );

    bool session_lifecycle_ok =
        (mode == MODE_RENDER) &&
        loader_ok && vulkan_loader_ok && vulkan_enable2_adv &&
        has_create_inst && XR_SUCCEEDED(create_inst_res) &&
        has_get_sys && XR_SUCCEEDED(get_sys_res) &&
        has_sys_props && XR_SUCCEEDED(get_sys_props_res) &&
        stereo_view_count == 2u &&
        has_gfx_reqs && XR_SUCCEEDED(gfx_reqs_res) &&
        has_vk_inst && XR_SUCCEEDED(xr_vk_inst_res) && vk_inst_res == VK_SUCCESS &&
        has_vk_phys && XR_SUCCEEDED(xr_vk_phys_res) &&
        !software_renderer_rejected &&
        has_vk_dev && XR_SUCCEEDED(xr_vk_dev_res) && vk_dev_res == VK_SUCCESS &&
        has_create_session && XR_SUCCEEDED(create_session_res) &&
        swapchains_created == 2u &&
        has_begin_session && XR_SUCCEEDED(begin_session_res) &&
        frames_ok &&
        has_end_session && XR_SUCCEEDED(end_session_res);

    bool negative_control_passed = false;
    if (mode == MODE_NEG_MISSING_GRAPHICS_REQ) {
        negative_control_passed =
            has_create_session &&
            create_session_res == XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING &&
            rendered_frames_submitted == 0;
    } else if (mode == MODE_NEG_LIFECYCLE_ORDER) {
        negative_control_passed =
            has_create_session && XR_SUCCEEDED(create_session_res) &&
            has_neg_wait_before_begin && neg_wait_before_begin_res == XR_ERROR_SESSION_NOT_RUNNING &&
            has_neg_end_before_begin &&
            (neg_end_before_begin_res == XR_ERROR_SESSION_NOT_RUNNING ||
             neg_end_before_begin_res == XR_ERROR_SESSION_NOT_STOPPING) &&
            has_begin_session && XR_SUCCEEDED(begin_session_res) &&
            has_neg_rel_without_acq && neg_rel_without_acq_res == XR_ERROR_CALL_ORDER_INVALID &&
            has_neg_endframe_without_begin && neg_endframe_without_begin_res == XR_ERROR_CALL_ORDER_INVALID &&
            has_end_session && XR_SUCCEEDED(end_session_res) &&
            rendered_frames_submitted == 0;
    }

    bool simulated_hmd = (strstr(system_name, "Simulated") != NULL);

    printf("{\n");
    printf("  \"tool\": \"frico-xr-stereo-frame\",\n");
    printf("  \"mode\": \"%s\",\n", mode_name);
    printf("  \"session_mode\": \"vulkan_graphics_stereo\",\n");
    printf("  \"emulation_boundaries\": {\n");
    printf("    \"simulated_hmd_system\": %s,\n", simulated_hmd ? "true" : "false");
    printf("    \"software_vulkan_renderer\": %s,\n", software_renderer ? "true" : "false");
    printf("    \"allow_software_gpu\": %s,\n", allow_software_gpu ? "true" : "false");
    printf("    \"not_physical_pico4_gpu_or_display\": true,\n");
    printf("    \"scope_note\": \"Isolated XR_KHR_vulkan_enable2 stereo swapchain/render/submission diagnostic only; emulation with Monado simulated HMD + null compositor + Mesa Lavapipe never proves physical PICO 4 Adreno GPU, tracking, or display panel output.\"\n");
    printf("  },\n");
    printf("  \"loader_ok\": %s,\n", loader_ok ? "true" : "false");
    printf("  \"vulkan_loader_ok\": %s,\n", vulkan_loader_ok ? "true" : "false");
    printf("  \"enumerate_extensions_result\": "); print_xr_result_json(true, enum_res); printf(",\n");
    printf("  \"extension_count\": %u,\n", (unsigned)ext_count);
    printf("  \"vulkan_enable2_advertised\": %s,\n", vulkan_enable2_adv ? "true" : "false");
    printf("  \"create_instance_result\": "); print_xr_result_json(has_create_inst, create_inst_res); printf(",\n");
    printf("  \"negotiated_api_version\": ");
    if (negotiated_api != NULL) print_json_str(negotiated_api); else printf("null");
    printf(",\n");
    printf("  \"runtime_name\": ");
    if (runtime_name[0] != '\0') print_json_str(runtime_name); else printf("null");
    printf(",\n");
    printf("  \"runtime_version\": ");
    if (runtime_version[0] != '\0') print_json_str(runtime_version); else printf("null");
    printf(",\n");
    printf("  \"get_system_result\": "); print_xr_result_json(has_get_sys, get_sys_res); printf(",\n");
    printf("  \"get_system_properties_result\": "); print_xr_result_json(has_sys_props, get_sys_props_res); printf(",\n");
    printf("  \"system_name\": ");
    if (system_name[0] != '\0') print_json_str(system_name); else printf("null");
    printf(",\n");
    printf("  \"orientation_tracking\": %s,\n", orient_tracking ? "true" : "false");
    printf("  \"position_tracking\": %s,\n", pos_tracking ? "true" : "false");
    printf("  \"stereo_view_count\": %u,\n", (unsigned)stereo_view_count);
    printf("  \"recommended_view_size\": [%u, %u],\n", (unsigned)rec_w[0], (unsigned)rec_h[0]);
    printf("  \"graphics_requirements_result\": "); print_xr_result_json(has_gfx_reqs, gfx_reqs_res); printf(",\n");
    printf("  \"xr_create_vulkan_instance_result\": "); print_xr_result_json(has_vk_inst, xr_vk_inst_res); printf(",\n");
    printf("  \"vk_create_instance_result\": "); print_vk_result_json(has_vk_inst, vk_inst_res); printf(",\n");
    printf("  \"xr_get_vulkan_device_result\": "); print_xr_result_json(has_vk_phys, xr_vk_phys_res); printf(",\n");
    printf("  \"vulkan_device_name\": ");
    if (has_vk_device_props) print_json_str(vk_device_name); else printf("null");
    printf(",\n");
    printf("  \"vulkan_device_type\": ");
    if (has_vk_device_props) print_json_str(vk_device_type_str(vk_device_type)); else printf("null");
    printf(",\n");
    printf("  \"software_renderer\": %s,\n", software_renderer ? "true" : "false");
    printf("  \"software_renderer_rejected\": %s,\n", software_renderer_rejected ? "true" : "false");
    printf("  \"xr_create_vulkan_device_result\": "); print_xr_result_json(has_vk_dev, xr_vk_dev_res); printf(",\n");
    printf("  \"vk_create_device_result\": "); print_vk_result_json(has_vk_dev, vk_dev_res); printf(",\n");
    printf("  \"create_session_result\": "); print_xr_result_json(has_create_session, create_session_res); printf(",\n");
    printf("  \"swapchain_format_count\": %u,\n", (unsigned)swapchain_format_count);
    printf("  \"swapchain_format_selected\": ");
    if (chosen_format != VK_FORMAT_UNDEFINED) print_json_str(vk_format_str(chosen_format)); else printf("null");
    printf(",\n");
    printf("  \"create_swapchain_result\": "); print_xr_result_json(has_create_swapchain, create_swapchain_res); printf(",\n");
    printf("  \"swapchains_created\": %u,\n", (unsigned)swapchains_created);
    printf("  \"session_states\": [");
    for (uint32_t i = 0; i < state_history_count; ++i) {
        if (i > 0) printf(", ");
        printf("\"%s\"", session_state_str(state_history[i]));
    }
    printf("],\n");
    printf("  \"begin_session_result\": "); print_xr_result_json(has_begin_session, begin_session_res); printf(",\n");
    printf("  \"total_wait_frames\": %u,\n", (unsigned)total_wait_frames);
    printf("  \"frame_attempts_recorded\": %u,\n", (unsigned)frame_attempts_recorded);
    printf("  \"rendered_frames_submitted\": %u,\n", (unsigned)rendered_frames_submitted);
    printf("  \"frames\": [\n");
    for (uint32_t i = 0; i < frame_attempts_recorded; ++i) {
        const FrameReport *fr = &frame_reports[i];
        printf("    {\n");
        printf("      \"frame_index\": %u,\n", (unsigned)fr->frame_index);
        printf("      \"wait_frame_result\": "); print_xr_result_json(true, fr->wait_frame_result); printf(",\n");
        printf("      \"should_render\": %s,\n", fr->should_render ? "true" : "false");
        printf("      \"predicted_display_time\": %lld,\n", (long long)fr->predicted_display_time);
        printf("      \"predicted_display_period\": %lld,\n", (long long)fr->predicted_display_period);
        printf("      \"begin_frame_result\": "); print_xr_result_json(true, fr->begin_frame_result); printf(",\n");
        printf("      \"locate_views_result\": "); print_xr_result_json(fr->locate_views_called, fr->locate_views_result); printf(",\n");
        printf("      \"located_view_count\": %u,\n", (unsigned)fr->located_view_count);
        printf("      \"views_orientation_valid\": %s,\n", fr->views_orientation_valid ? "true" : "false");
        printf("      \"views_position_valid\": %s,\n", fr->views_position_valid ? "true" : "false");
        printf("      \"views_math_valid\": %s,\n", fr->views_math_valid ? "true" : "false");
        if (fr->has_view_separation) {
            printf("      \"stereo_view_separation_m\": %.4f,\n", fr->stereo_view_separation_m);
        } else {
            printf("      \"stereo_view_separation_m\": null,\n");
        }
        printf("      \"locate_space_result\": "); print_xr_result_json(fr->locate_space_called, fr->locate_space_result); printf(",\n");
        printf("      \"space_orientation_valid\": %s,\n", fr->space_orientation_valid ? "true" : "false");
        printf("      \"space_position_valid\": %s,\n", fr->space_position_valid ? "true" : "false");
        printf("      \"space_math_valid\": %s,\n", fr->space_math_valid ? "true" : "false");
        printf("      \"left_eye\": "); print_eye_json(&fr->eyes[0]); printf(",\n");
        printf("      \"right_eye\": "); print_eye_json(&fr->eyes[1]); printf(",\n");
        printf("      \"distinct_eye_renders\": %s,\n", fr->distinct_eye_renders ? "true" : "false");
        printf("      \"submitted_layer_count\": %u,\n", (unsigned)fr->submitted_layer_count);
        printf("      \"submitted_projection_views\": %u,\n", (unsigned)fr->submitted_projection_views);
        printf("      \"end_frame_result\": "); print_xr_result_json(fr->end_frame_called, fr->end_frame_result); printf("\n");
        printf("    }%s\n", (i + 1 < frame_attempts_recorded) ? "," : "");
    }
    printf("  ],\n");
    printf("  \"end_session_result\": "); print_xr_result_json(has_end_session, end_session_res); printf(",\n");
    printf("  \"negative_controls\": {\n");
    printf("    \"wait_frame_before_begin_result\": "); print_xr_result_json(has_neg_wait_before_begin, neg_wait_before_begin_res); printf(",\n");
    printf("    \"end_session_before_begin_result\": "); print_xr_result_json(has_neg_end_before_begin, neg_end_before_begin_res); printf(",\n");
    printf("    \"release_without_acquire_result\": "); print_xr_result_json(has_neg_rel_without_acq, neg_rel_without_acq_res); printf(",\n");
    printf("    \"end_frame_without_begin_result\": "); print_xr_result_json(has_neg_endframe_without_begin, neg_endframe_without_begin_res); printf(",\n");
    printf("    \"negative_control_passed\": %s\n", negative_control_passed ? "true" : "false");
    printf("  },\n");
    printf("  \"error_detail\": ");
    if (error_detail[0] != '\0') print_json_str(error_detail); else printf("null");
    printf(",\n");
    printf("  \"session_lifecycle_ok\": %s\n", session_lifecycle_ok ? "true" : "false");
    printf("}\n");

    if (mode == MODE_RENDER) {
        return session_lifecycle_ok ? 0 : 1;
    }
    return negative_control_passed ? 0 : 1;
}

#endif /* FRICO_XR_STEREO_NO_MAIN */
