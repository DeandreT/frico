/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Dependency-free JSON and concise text formatters for frico-gfx-check.
 */

#include "frico_pico4_gfx.h"

#include <inttypes.h>
#include <stdio.h>

static void json_str(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20u) {
                    fprintf(fp, "\\u%04x", (unsigned int)*p);
                } else {
                    fputc((int)*p, fp);
                }
                break;
            }
        }
    }
    fputc('"', fp);
}

static const char *jb(bool v) {
    return v ? "true" : "false";
}

static const char *jb_or_null(bool queried, bool v) {
    if (!queried) {
        return "null";
    }
    return v ? "true" : "false";
}

static void print_gamescope_ext_json(FILE *fp,
                                     const FricoGamescopeExtReport *g,
                                     const char *ind,
                                     bool include_device_index) {
    fprintf(fp, "{\n");
    fprintf(fp, "%s  \"scope\": \"required_extensions_only\",\n", ind);
    fprintf(fp, "%s  \"upstream_ref\": \"ValveSoftware/gamescope@ea3579ed src/rendervulkan.cpp:575-607\",\n", ind);
    fprintf(fp, "%s  \"status\": ", ind); json_str(fp, frico_gfx_gamescope_ext_status_name(g->status)); fputs(",\n", fp);
    fprintf(fp, "%s  \"reason\": ", ind); json_str(fp, g->reason); fputs(",\n", fp);
    fprintf(fp, "%s  \"queried\": %s,\n", ind, jb(g->queried));
    fprintf(fp, "%s  \"all_required_present\": %s,\n", ind, jb(g->all_required_present));
    if (include_device_index) {
        fprintf(fp, "%s  \"device_index\": %" PRId32 ",\n", ind, g->device_index);
    }
    fprintf(fp, "%s  \"device_extensions_enum_result\": %" PRId32 ",\n", ind, g->enum_result);
    fprintf(fp, "%s  \"device_extension_count\": %u,\n", ind, g->device_extension_count);
    fprintf(fp, "%s  \"required\": {\n", ind);
    fprintf(fp, "%s    \"VK_KHR_external_memory_fd\": %s,\n", ind, jb_or_null(g->queried, g->khr_external_memory_fd));
    fprintf(fp, "%s    \"VK_EXT_external_memory_dma_buf\": %s,\n", ind, jb_or_null(g->queried, g->ext_external_memory_dma_buf));
    fprintf(fp, "%s    \"VK_KHR_external_semaphore_fd\": %s,\n", ind, jb_or_null(g->queried, g->khr_external_semaphore_fd));
    fprintf(fp, "%s    \"VK_EXT_robustness2\": %s\n", ind, jb_or_null(g->queried, g->ext_robustness2));
    fprintf(fp, "%s  },\n", ind);
    fprintf(fp, "%s  \"missing\": [", ind);
    if (g->queried) {
        for (uint32_t i = 0u; i < g->missing_count && i < FRICO_GAMESCOPE_REQUIRED_EXT_COUNT; ++i) {
            if (i > 0u) {
                fputs(", ", fp);
            }
            json_str(fp, g->missing_names[i]);
        }
    }
    fprintf(fp, "]\n");
    fprintf(fp, "%s}", ind);
}

static void print_sample_pixel(FILE *fp, const FricoSamplePixel *sp) {
    fprintf(fp, "{\"x\":%u,\"y\":%u,\"rgba\":[%u,%u,%u,%u]}",
            sp->x, sp->y,
            (unsigned int)sp->rgba[0], (unsigned int)sp->rgba[1],
            (unsigned int)sp->rgba[2], (unsigned int)sp->rgba[3]);
}

static void print_api_version(FILE *fp, uint32_t ver) {
    unsigned int major = (ver >> 22) & 0x7fu;
    unsigned int minor = (ver >> 12) & 0x3ffu;
    unsigned int patch = ver & 0xfffu;
    fprintf(fp, "\"%u.%u.%u\"", major, minor, patch);
}

static void print_device_json(FILE *fp, const FricoVkDeviceInfo *d) {
    fprintf(fp, "    {\n");
    fprintf(fp, "      \"index\": %u,\n", d->device_index);
    fprintf(fp, "      \"path_class\": "); json_str(fp, frico_gfx_path_class_name(d->path_class)); fputs(",\n", fp);
    fprintf(fp, "      \"device_name\": "); json_str(fp, d->device_name); fputs(",\n", fp);
    fprintf(fp, "      \"device_type\": "); json_str(fp, frico_gfx_device_type_name(d->device_type)); fputs(",\n", fp);
    fprintf(fp, "      \"driver_id\": %u,\n", d->driver_id);
    fprintf(fp, "      \"driver_id_name\": "); json_str(fp, frico_gfx_driver_id_name(d->driver_id)); fputs(",\n", fp);
    fprintf(fp, "      \"driver_name\": "); json_str(fp, d->driver_name); fputs(",\n", fp);
    fprintf(fp, "      \"driver_info\": "); json_str(fp, d->driver_info); fputs(",\n", fp);
    fprintf(fp, "      \"vendor_id\": \"0x%04x\",\n", d->vendor_id);
    fprintf(fp, "      \"device_id\": \"0x%08x\",\n", d->device_id);
    fprintf(fp, "      \"api_version\": "); print_api_version(fp, d->api_version); fputs(",\n", fp);
    fprintf(fp, "      \"max_image_dimension_2d\": %u,\n", d->max_image_dimension_2d);
    fprintf(fp, "      \"has_graphics_queue\": %s,\n", jb(d->has_graphics_queue));
    fprintf(fp, "      \"graphics_queue_family\": %u,\n", d->graphics_queue_family);
    fprintf(fp, "      \"graphics_queue_count\": %u,\n", d->graphics_queue_count);
    fprintf(fp, "      \"graphics_queue_has_compute\": %s,\n", jb(d->graphics_queue_has_compute));
    fprintf(fp, "      \"timeline_semaphore\": %s,\n", jb(d->has_timeline_semaphore));
    fprintf(fp, "      \"storage_buffer_8bit_access\": %s,\n", jb(d->has_storage_buffer_8bit_access));
    fprintf(fp, "      \"direct_display_extensions_ready\": %s,\n", jb(d->direct_display_extensions_ready));
    fprintf(fp, "      \"extensions\": {\n");
    fprintf(fp, "        \"VK_KHR_surface\": %s,\n", jb(d->ext.khr_surface));
    fprintf(fp, "        \"VK_KHR_display\": %s,\n", jb(d->ext.khr_display));
    fprintf(fp, "        \"VK_EXT_direct_mode_display\": %s,\n", jb(d->ext.ext_direct_mode_display));
    fprintf(fp, "        \"VK_EXT_acquire_drm_display\": %s,\n", jb(d->ext.ext_acquire_drm_display));
    fprintf(fp, "        \"VK_KHR_swapchain\": %s,\n", jb(d->ext.khr_swapchain));
    fprintf(fp, "        \"VK_EXT_display_control\": %s,\n", jb(d->ext.ext_display_control));
    fprintf(fp, "        \"VK_EXT_image_drm_format_modifier\": %s,\n", jb(d->ext.ext_image_drm_format_modifier));
    fprintf(fp, "        \"VK_EXT_physical_device_drm\": %s,\n", jb(d->ext.ext_physical_device_drm));
    fprintf(fp, "        \"VK_KHR_external_semaphore_fd\": %s,\n", jb(d->ext.khr_external_semaphore_fd));
    fprintf(fp, "        \"VK_KHR_external_memory_fd\": %s,\n", jb(d->ext.khr_external_memory_fd));
    fprintf(fp, "        \"VK_EXT_external_memory_dma_buf\": %s,\n", jb(d->ext.ext_external_memory_dma_buf));
    fprintf(fp, "        \"VK_EXT_robustness2\": %s,\n", jb(d->ext.ext_robustness2));
    fprintf(fp, "        \"VK_KHR_present_wait\": %s\n", jb(d->ext.khr_present_wait));
    fprintf(fp, "      },\n");
    fprintf(fp, "      \"gamescope_required_extensions\": ");
    print_gamescope_ext_json(fp, &d->gamescope_ext, "      ", false);
    fputs(",\n", fp);
    fprintf(fp, "      \"ubwc_bgra8\": {\n");
    fprintf(fp, "        \"queried\": %s,\n", jb(d->ubwc_bgra8.queried));
    fprintf(fp, "        \"modifier_count\": %u,\n", d->ubwc_bgra8.modifier_count);
    fprintf(fp, "        \"qcom_compressed_present\": %s,\n", jb(d->ubwc_bgra8.qcom_compressed_present));
    fprintf(fp, "        \"qcom_compressed_color_attachment\": %s,\n", jb(d->ubwc_bgra8.qcom_compressed_color_attachment));
    fprintf(fp, "        \"qcom_compressed_storage_supported\": %s\n", jb(d->ubwc_bgra8.qcom_compressed_storage_supported));
    fprintf(fp, "      }\n");
    fprintf(fp, "    }");
}

static const char *fault_name(FricoFaultInject f) {
    switch (f) {
    case FRICO_FAULT_SWAP_EYES:  return "swap";
    case FRICO_FAULT_BLEED_SEAM: return "bleed";
    case FRICO_FAULT_ZERO_RIGHT: return "zero";
    case FRICO_FAULT_NONE:
    default:                     return "none";
    }
}

void frico_gfx_print_json(FILE *fp, const FricoGfxReport *r) {
    fprintf(fp, "{\n");
    fprintf(fp, "  \"schema_version\": %u,\n", FRICO_GFX_SCHEMA_VERSION);
    fprintf(fp, "  \"mode\": "); json_str(fp, frico_gfx_mode_name(r->mode)); fputs(",\n", fp);
    fprintf(fp, "  \"verdict\": "); json_str(fp, frico_gfx_verdict_name(r->verdict)); fputs(",\n", fp);
    fprintf(fp, "  \"gpu_offscreen_ready\": %s,\n", jb(r->gpu_offscreen_ready));
    fprintf(fp, "  \"live_display_mode_advertised\": %s,\n", jb(r->live_display_mode_advertised));
    fprintf(fp, "  \"hardware_ready\": %s,\n", jb(r->hardware_ready));
    fprintf(fp, "  \"scanout_verified\": %s,\n", jb(r->scanout_verified));
    fprintf(fp, "  \"software_test_passed\": %s,\n", jb(r->software_test_passed));
    fprintf(fp, "  \"vulkan_loaded\": %s,\n", jb(r->vulkan_loaded));
    fprintf(fp, "  \"vk_create_instance_result\": %" PRId32 ",\n", r->vk_create_instance_result);
    fprintf(fp, "  \"vk_enum_devices_result\": %" PRId32 ",\n", r->vk_enum_devices_result);
    fprintf(fp, "  \"enumerated_device_count\": %u,\n", r->enumerated_device_count);
    fprintf(fp, "  \"selected_device_index\": %d,\n", (int)r->selected_device_index);

    fprintf(fp, "  \"gamescope_required_extensions\": ");
    print_gamescope_ext_json(fp, &r->gamescope_ext, "  ", true);
    fputs(",\n", fp);

    const FricoIcdProbe *ip = &r->icd_probe;
    fprintf(fp, "  \"icd_probe\": {\n");
    fprintf(fp, "    \"attempted\": %s,\n", jb(ip->attempted));
    fprintf(fp, "    \"manifest_ok\": %s,\n", jb(ip->manifest_ok));
    fprintf(fp, "    \"dlopen_ok\": %s,\n", jb(ip->dlopen_ok));
    fprintf(fp, "    \"negotiate_ok\": %s,\n", jb(ip->negotiate_ok));
    fprintf(fp, "    \"has_get_instance_proc_addr\": %s,\n", jb(ip->has_get_instance_proc_addr));
    fprintf(fp, "    \"has_create_instance\": %s,\n", jb(ip->has_create_instance));
    fprintf(fp, "    \"negotiated_version\": %u,\n", ip->negotiated_version);
    fprintf(fp, "    \"manifest_path\": "); json_str(fp, ip->manifest_path); fputs(",\n", fp);
    fprintf(fp, "    \"library_path\": "); json_str(fp, ip->library_path); fputs(",\n", fp);
    fprintf(fp, "    \"api_version\": "); json_str(fp, ip->api_version); fputs(",\n", fp);
    fprintf(fp, "    \"error\": "); json_str(fp, ip->error); fputs("\n", fp);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"pico4_contract\": {\n");
    fprintf(fp, "    \"surface_width\": %u,\n", FRICO_PICO4_SURFACE_WIDTH);
    fprintf(fp, "    \"surface_height\": %u,\n", FRICO_PICO4_SURFACE_HEIGHT);
    fprintf(fp, "    \"eye_width\": %u,\n", FRICO_PICO4_EYE_WIDTH);
    fprintf(fp, "    \"eye_height\": %u,\n", FRICO_PICO4_EYE_HEIGHT);
    fprintf(fp, "    \"left_eye_origin\": [0, 0],\n");
    fprintf(fp, "    \"right_eye_origin\": [%u, 0],\n", FRICO_PICO4_EYE_WIDTH);
    fprintf(fp, "    \"bonded_physical_mm\": [%u, %u],\n", FRICO_PICO4_BONDED_WIDTH_MM, FRICO_PICO4_BONDED_HEIGHT_MM);
    fprintf(fp, "    \"published_refresh_hz\": [90, 72],\n");
    fprintf(fp, "    \"expected_drm_driver\": \"msm\",\n");
    fprintf(fp, "    \"expected_vk_driver\": \"VK_DRIVER_ID_MESA_TURNIP\"\n");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"devices\": [\n");
    for (uint32_t i = 0u; i < r->enumerated_device_count && i < FRICO_MAX_DEVICES; ++i) {
        print_device_json(fp, &r->devices[i]);
        if (i + 1u < r->enumerated_device_count && i + 1u < FRICO_MAX_DEVICES) {
            fputs(",\n", fp);
        } else {
            fputs("\n", fp);
        }
    }
    fprintf(fp, "  ],\n");

    const FricoRenderResult *rr = &r->render;
    fprintf(fp, "  \"render\": {\n");
    fprintf(fp, "    \"attempted\": %s,\n", jb(rr->attempted));
    fprintf(fp, "    \"passed\": %s,\n", jb(rr->passed));
    fprintf(fp, "    \"native_pico4_geometry\": %s,\n", jb(rr->native_pico4_geometry));
    fprintf(fp, "    \"injected_fault\": "); json_str(fp, fault_name(rr->injected_fault)); fputs(",\n", fp);
    fprintf(fp, "    \"surface_width\": %u,\n", rr->width);
    fprintf(fp, "    \"surface_height\": %u,\n", rr->height);
    fprintf(fp, "    \"eye_width\": %u,\n", rr->eye_width);
    fprintf(fp, "    \"eye_height\": %u,\n", rr->eye_height);
    fprintf(fp, "    \"total_pixels\": %" PRIu64 ",\n", rr->total_pixels);
    fprintf(fp, "    \"verified_pixels\": %" PRIu64 ",\n", rr->verified_pixels);
    fprintf(fp, "    \"bad_pixels\": %" PRIu64 ",\n", rr->bad_pixels);
    fprintf(fp, "    \"left_eye_verified\": %" PRIu64 ",\n", rr->left_verified);
    fprintf(fp, "    \"left_eye_bad\": %" PRIu64 ",\n", rr->left_bad);
    fprintf(fp, "    \"right_eye_verified\": %" PRIu64 ",\n", rr->right_verified);
    fprintf(fp, "    \"right_eye_bad\": %" PRIu64 ",\n", rr->right_bad);
    fprintf(fp, "    \"seam_verified\": %" PRIu64 ",\n", rr->seam_verified);
    fprintf(fp, "    \"seam_bad\": %" PRIu64 ",\n", rr->seam_bad);
    if (rr->attempted) {
        fprintf(fp, "    \"sample_pixels\": {\n");
        fprintf(fp, "      \"left_outer\": "); print_sample_pixel(fp, &rr->sample_left_outer); fputs(",\n", fp);
        fprintf(fp, "      \"left_seam\": "); print_sample_pixel(fp, &rr->sample_left_seam); fputs(",\n", fp);
        fprintf(fp, "      \"right_seam\": "); print_sample_pixel(fp, &rr->sample_right_seam); fputs(",\n", fp);
        fprintf(fp, "      \"right_outer\": "); print_sample_pixel(fp, &rr->sample_right_outer); fputs("\n", fp);
        fprintf(fp, "    },\n");
    }
    if (rr->has_first_mismatch) {
        fprintf(fp, "    \"first_mismatch\": {\"x\":%u,\"y\":%u,\"expected\":[%u,%u,%u,%u],\"actual\":[%u,%u,%u,%u]},\n",
                rr->first_mismatch_x, rr->first_mismatch_y,
                (unsigned int)rr->first_expected[0], (unsigned int)rr->first_expected[1],
                (unsigned int)rr->first_expected[2], (unsigned int)rr->first_expected[3],
                (unsigned int)rr->first_actual[0], (unsigned int)rr->first_actual[1],
                (unsigned int)rr->first_actual[2], (unsigned int)rr->first_actual[3]);
    }
    fprintf(fp, "    \"error\": "); json_str(fp, rr->error); fputs("\n", fp);
    fprintf(fp, "  },\n");

    const FricoDisplayModeList *dl = &r->display_input;
    const FricoDisplaySelection *ds = &r->display;
    fprintf(fp, "  \"display\": {\n");
    fprintf(fp, "    \"evaluated\": %s,\n", jb(ds->evaluated));
    fprintf(fp, "    \"ready\": %s,\n", jb(ds->ready));
    fprintf(fp, "    \"is_live_source\": %s,\n", jb(ds->is_live_source));
    fprintf(fp, "    \"mode_advertised\": %s,\n", jb(ds->mode_advertised));
    fprintf(fp, "    \"source\": "); json_str(fp, dl->source); fputs(",\n", fp);
    fprintf(fp, "    \"driver\": "); json_str(fp, dl->driver_name); fputs(",\n", fp);
    fprintf(fp, "    \"connector\": "); json_str(fp, dl->connector_name); fputs(",\n", fp);
    fprintf(fp, "    \"connection_status\": "); json_str(fp, dl->connection_status); fputs(",\n", fp);
    fprintf(fp, "    \"driver_is_msm\": %s,\n", jb(ds->driver_is_msm));
    fprintf(fp, "    \"connector_is_dsi\": %s,\n", jb(ds->connector_is_dsi));
    fprintf(fp, "    \"unprobed_1024x768_hazard\": %s,\n", jb(ds->unprobed_1024x768_hazard));
    fprintf(fp, "    \"physical_size_mm\": [%u, %u],\n", dl->mm_width, dl->mm_height);
    fprintf(fp, "    \"physical_size_matches\": %s,\n", jb(ds->physical_size_matches));
    fprintf(fp, "    \"target_hz\": %u,\n", ds->target_hz);
    fprintf(fp, "    \"has_mode_90hz\": %s,\n", jb(ds->has_mode_90hz));
    fprintf(fp, "    \"has_mode_72hz\": %s,\n", jb(ds->has_mode_72hz));
    fprintf(fp, "    \"refresh_verified\": %s,\n", jb(ds->refresh_verified));
    fprintf(fp, "    \"timing_exact_match\": %s,\n", jb(ds->timing_exact_match));
    if (ds->selected_index >= 0) {
        const FricoDisplayMode *sm = &ds->selected_mode;
        fprintf(fp, "    \"selected_mode\": {\"name\":"); json_str(fp, sm->name);
        fprintf(fp, ",\"hdisplay\":%u,\"vdisplay\":%u,\"clock_khz\":%u,\"htotal\":%u,\"vtotal\":%u,\"refresh_mhz\":%u,\"preferred\":%s},\n",
                sm->hdisplay, sm->vdisplay, sm->clock_khz, sm->htotal, sm->vtotal, sm->refresh_mhz, jb(sm->preferred));
    } else {
        fprintf(fp, "    \"selected_mode\": null,\n");
    }
    fprintf(fp, "    \"diagnostic\": "); json_str(fp, ds->diagnostic); fputs("\n", fp);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"summary\": "); json_str(fp, r->summary); fputs(",\n", fp);
    fprintf(fp, "  \"error\": "); json_str(fp, r->error); fputs("\n", fp);
    fprintf(fp, "}\n");
}

void frico_gfx_print_text(FILE *fp, const FricoGfxReport *r) {
    fprintf(fp, "verdict=%s gpu_offscreen_ready=%s live_mode_advertised=%s hardware_ready=%s scanout_verified=%s software_test_passed=%s\n",
            frico_gfx_verdict_name(r->verdict),
            jb(r->gpu_offscreen_ready),
            jb(r->live_display_mode_advertised),
            jb(r->hardware_ready),
            jb(r->scanout_verified),
            jb(r->software_test_passed));
    fprintf(fp, "summary: %s\n", r->summary);
    if (r->icd_probe.attempted) {
        fprintf(fp, "icd_probe: manifest_ok=%s dlopen_ok=%s negotiate_ok=%s(v%u) gipa=%s create_instance=%s lib=%s err=%s\n",
                jb(r->icd_probe.manifest_ok),
                jb(r->icd_probe.dlopen_ok),
                jb(r->icd_probe.negotiate_ok),
                r->icd_probe.negotiated_version,
                jb(r->icd_probe.has_get_instance_proc_addr),
                jb(r->icd_probe.has_create_instance),
                r->icd_probe.library_path,
                r->icd_probe.error);
    }
    if (r->selected_device_index >= 0 &&
        (uint32_t)r->selected_device_index < r->enumerated_device_count) {
        const FricoVkDeviceInfo *d = &r->devices[r->selected_device_index];
        fprintf(fp, "device[%d]: %s (%s / %s, path=%s, direct_ext=%s, gamescope_ext=%s)\n",
                (int)r->selected_device_index,
                d->device_name,
                d->driver_name,
                frico_gfx_device_type_name(d->device_type),
                frico_gfx_path_class_name(d->path_class),
                jb(d->direct_display_extensions_ready),
                frico_gfx_gamescope_ext_status_name(d->gamescope_ext.status));
    }
    fprintf(fp, "gamescope_ext: status=%s queried=%s all_required_present=%s reason=%s missing=",
            frico_gfx_gamescope_ext_status_name(r->gamescope_ext.status),
            jb(r->gamescope_ext.queried),
            jb(r->gamescope_ext.all_required_present),
            r->gamescope_ext.reason[0] ? r->gamescope_ext.reason : "none");
    if (!r->gamescope_ext.queried) {
        fputs("unqueried", fp);
    } else if (r->gamescope_ext.missing_count == 0u) {
        fputs("none", fp);
    } else {
        for (uint32_t i = 0u; i < r->gamescope_ext.missing_count && i < FRICO_GAMESCOPE_REQUIRED_EXT_COUNT; ++i) {
            if (i > 0u) {
                fputc(',', fp);
            }
            fputs(r->gamescope_ext.missing_names[i], fp);
        }
    }
    fputs(" (scope=required_extensions_only)\n", fp);
    if (r->render.attempted) {
        fprintf(fp, "stereo_render: %ux%u (eye=%ux%u) passed=%s verified=%" PRIu64 "/%" PRIu64
                " left_bad=%" PRIu64 " right_bad=%" PRIu64 " seam_bad=%" PRIu64 "\n",
                r->render.width, r->render.height,
                r->render.eye_width, r->render.eye_height,
                jb(r->render.passed),
                r->render.verified_pixels, r->render.total_pixels,
                r->render.left_bad, r->render.right_bad, r->render.seam_bad);
    }
    if (r->display.evaluated) {
        fprintf(fp, "display: ready=%s source=%s driver=%s connector=%s status=%s 90hz=%s 72hz=%s diag=%s\n",
                jb(r->display.ready),
                r->display_input.source,
                r->display_input.driver_name,
                r->display_input.connector_name,
                r->display_input.connection_status,
                jb(r->display.has_mode_90hz),
                jb(r->display.has_mode_72hz),
                r->display.diagnostic);
    }
}
