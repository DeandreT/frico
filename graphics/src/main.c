/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * frico-gfx-check: Lean native Linux PICO 4 (Adreno 650 / Mesa Turnip)
 * side-by-side stereo Vulkan render verification and non-mutating display
 * mode readiness tool.
 */

#include "frico_pico4_gfx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(FILE *fp) {
    fputs(
        "Usage: frico-gfx-check [options]\n"
        "\n"
        "Options:\n"
        "  --mode <hardware|gpu-only|lavapipe-test>\n"
        "                                    Gate mode (default: hardware)\n"
        "                                    hardware: requires Mesa Turnip Adreno 650 offscreen\n"
        "                                              4320x2160 stereo render + direct-display exts\n"
        "                                              AND a live refresh-verified 4320x2160 mode\n"
        "                                              (--drm-card or --probe-vk-display). Offline\n"
        "                                              mode files/sysfs never satisfy hardware_ready.\n"
        "                                    gpu-only: verifies Mesa Turnip Adreno 650 offscreen\n"
        "                                              stereo render + direct-display exts without\n"
        "                                              requiring a live display probe (hardware_ready=false).\n"
        "                                    lavapipe-test: requires Mesa lavapipe (CPU), refuses\n"
        "                                              hardware GPUs, always sets hardware_ready=false.\n"
        "  --target-hz <90|72>               Preferred PICO 4 panel mode refresh (default: 90)\n"
        "  --width <W> --height <H>          Stereo surface dimensions (default: 4320x2160)\n"
        "  --drm-sysfs-dir <DIR>             Read-only DRM sysfs connector dir (no /dev/dri open;\n"
        "                                    resolution-only on kernel sysfs, never implies hardware_ready)\n"
        "  --drm-card <PATH>                 Opt-in O_RDONLY DRM UAPI mode query (probe-free GETCONNECTOR,\n"
        "                                    no SETMASTER/SETCRTC/ATOMIC; note Linux may assign implicit\n"
        "                                    DRM master to the first opener of a primary node until closed)\n"
        "  --modes-file <PATH>               Offline mode-timing descriptor fixture (never implies hardware_ready)\n"
        "  --probe-vk-display                Opt-in read-only VK_KHR_display query (forbidden in lavapipe-test)\n"
        "  --skip-render                     Validate display mode input without running Vulkan\n"
        "  --inject-corrupt-eye <none|swap|bleed|zero>\n"
        "                                    Negative-test fault injection into stereo routing\n"
        "  --format <json|text>              Output format (default: json)\n"
        "  --help                            Show this help\n",
        fp);
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
    if (!s || *s == '\0') {
        return false;
    }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || *end != '\0' || v > 1000000ul) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

int main(int argc, char **argv) {
    FricoGfxConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = FRICO_RUN_MODE_HARDWARE;
    cfg.target_hz = 90u;
    cfg.width = FRICO_PICO4_SURFACE_WIDTH;
    cfg.height = FRICO_PICO4_SURFACE_HEIGHT;
    cfg.inject_fault = FRICO_FAULT_NONE;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(arg, "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "hardware") == 0) {
                cfg.mode = FRICO_RUN_MODE_HARDWARE;
            } else if (strcmp(m, "gpu-only") == 0) {
                cfg.mode = FRICO_RUN_MODE_GPU_ONLY;
            } else if (strcmp(m, "lavapipe-test") == 0) {
                cfg.mode = FRICO_RUN_MODE_LAVAPIPE_TEST;
            } else {
                fprintf(stderr, "error: invalid --mode '%s' (expected hardware, gpu-only, or lavapipe-test)\n", m);
                return 2;
            }
        } else if (strcmp(arg, "--target-hz") == 0 && i + 1 < argc) {
            uint32_t hz = 0u;
            if (!parse_u32_arg(argv[++i], &hz) || (hz != 90u && hz != 72u)) {
                fprintf(stderr, "error: --target-hz must be 90 or 72\n");
                return 2;
            }
            cfg.target_hz = hz;
        } else if (strcmp(arg, "--width") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.width)) {
                fprintf(stderr, "error: invalid --width\n");
                return 2;
            }
        } else if (strcmp(arg, "--height") == 0 && i + 1 < argc) {
            if (!parse_u32_arg(argv[++i], &cfg.height)) {
                fprintf(stderr, "error: invalid --height\n");
                return 2;
            }
        } else if (strcmp(arg, "--drm-sysfs-dir") == 0 && i + 1 < argc) {
            cfg.drm_sysfs_dir = argv[++i];
        } else if (strcmp(arg, "--drm-card") == 0 && i + 1 < argc) {
            cfg.drm_card_path = argv[++i];
        } else if (strcmp(arg, "--modes-file") == 0 && i + 1 < argc) {
            cfg.modes_file = argv[++i];
        } else if (strcmp(arg, "--probe-vk-display") == 0) {
            cfg.probe_vk_display = true;
        } else if (strcmp(arg, "--skip-render") == 0) {
            cfg.skip_render = true;
        } else if (strcmp(arg, "--inject-corrupt-eye") == 0 && i + 1 < argc) {
            const char *f = argv[++i];
            if (strcmp(f, "none") == 0) {
                cfg.inject_fault = FRICO_FAULT_NONE;
            } else if (strcmp(f, "swap") == 0) {
                cfg.inject_fault = FRICO_FAULT_SWAP_EYES;
            } else if (strcmp(f, "bleed") == 0) {
                cfg.inject_fault = FRICO_FAULT_BLEED_SEAM;
            } else if (strcmp(f, "zero") == 0) {
                cfg.inject_fault = FRICO_FAULT_ZERO_RIGHT;
            } else {
                fprintf(stderr, "error: invalid --inject-corrupt-eye '%s'\n", f);
                return 2;
            }
        } else if (strcmp(arg, "--format") == 0 && i + 1 < argc) {
            const char *fmt = argv[++i];
            if (strcmp(fmt, "json") == 0) {
                cfg.format_text = false;
            } else if (strcmp(fmt, "text") == 0) {
                cfg.format_text = true;
            } else {
                fprintf(stderr, "error: invalid --format '%s' (expected json or text)\n", fmt);
                return 2;
            }
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", arg);
            print_usage(stderr);
            return 2;
        }
    }

    /* Enforce host isolation: lavapipe-test must never probe live display hardware or DRM cards. */
    if (cfg.mode == FRICO_RUN_MODE_LAVAPIPE_TEST && (cfg.probe_vk_display || cfg.drm_card_path)) {
        fprintf(stderr,
                "error: --probe-vk-display and --drm-card are forbidden in --mode lavapipe-test\n");
        return 2;
    }

    int display_sources = (cfg.drm_sysfs_dir ? 1 : 0) +
                          (cfg.drm_card_path ? 1 : 0) +
                          (cfg.modes_file ? 1 : 0);
    if (display_sources > 1) {
        fprintf(stderr, "error: specify at most one of --drm-sysfs-dir, --drm-card, or --modes-file\n");
        return 2;
    }

    FricoGfxReport report;
    memset(&report, 0, sizeof(report));
    report.selected_device_index = -1;

    bool display_read_failed = false;
    if (cfg.drm_sysfs_dir) {
        if (!frico_gfx_read_drm_sysfs(cfg.drm_sysfs_dir, &report.display_input,
                                      report.error, sizeof(report.error))) {
            display_read_failed = true;
        }
    } else if (cfg.modes_file) {
        if (!frico_gfx_read_modes_file(cfg.modes_file, &report.display_input,
                                       report.error, sizeof(report.error))) {
            display_read_failed = true;
        }
    } else if (cfg.drm_card_path) {
        if (!frico_gfx_read_drm_card_readonly(cfg.drm_card_path, &report.display_input,
                                              report.error, sizeof(report.error))) {
            display_read_failed = true;
        }
    }

    if (display_read_failed) {
        report.display.evaluated = true;
        report.display.ready = false;
        report.display.target_hz = cfg.target_hz;
        report.display.selected_index = -1;
        snprintf(report.display.diagnostic, sizeof(report.display.diagnostic), "%s", report.error);
    }

    if (!cfg.skip_render) {
        (void)frico_gfx_run_vulkan(&cfg, &report);
    }

    frico_gfx_evaluate_report(&cfg, &report);

    if (cfg.format_text) {
        frico_gfx_print_text(stdout, &report);
    } else {
        frico_gfx_print_json(stdout, &report);
    }

    if (cfg.skip_render) {
        return (report.verdict == FRICO_VERDICT_DISPLAY_FIXTURE_OK ||
                report.verdict == FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY)
                   ? 0
                   : 1;
    }
    if (cfg.mode == FRICO_RUN_MODE_LAVAPIPE_TEST) {
        return (report.verdict == FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY &&
                report.software_test_passed && !report.hardware_ready && !report.gpu_offscreen_ready)
                   ? 0
                   : 1;
    }
    if (cfg.mode == FRICO_RUN_MODE_GPU_ONLY) {
        return (report.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY &&
                report.gpu_offscreen_ready && !report.hardware_ready)
                   ? 0
                   : 1;
    }
    return (report.verdict == FRICO_VERDICT_HARDWARE_READY &&
            report.hardware_ready &&
            report.gpu_offscreen_ready &&
            report.live_display_mode_advertised)
               ? 0
               : 1;
}
