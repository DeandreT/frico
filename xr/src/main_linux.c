// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Native Linux CLI entry point for the Frico OpenXR capability probe.
// Targets Linux ARM64 (Steam Frame OS / Holo Core aarch64) and Linux x86_64.

#include "frico_xr_json.h"
#include "frico_xr_probe.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(FILE *out) {
    fprintf(
        out,
        "Usage: frico-xr-probe [OPTIONS]\n"
        "\n"
        "Read-only userspace OpenXR capability test (no graphics session).\n"
        "Queries HMD availability, runtime version, stereo view recommendations,\n"
        "reported tracking capability flags, and controller/refresh extensions.\n"
        "\n"
        "Options:\n"
        "  --format <text|json>      Output format (default: text)\n"
        "  --api-version <auto|1.0|1.1>\n"
        "                            Requested OpenXR API version (default: auto)\n"
        "  --no-headless-refresh     Skip optional XR_MND_headless refresh-rate query\n"
        "  --require-pico4           Opt-in fail-closed PICO 4 OpenXR identity check\n"
        "                            (exact pinned pico4-monado runtime/system match;\n"
        "                            rejects simulated HMDs; omits raw names)\n"
#ifdef FRICO_XR_DLOPEN_LOADER
        "  --loader <path>           Override libopenxr_loader.so path for dlopen\n"
#endif
        "  -h, --help                Show this help and exit\n"
        "\n"
        "Runtime selection follows the Khronos OpenXR Loader specification\n"
        "(XR_RUNTIME_JSON or XDG active_runtime.json). This tool never modifies\n"
        "active runtime files, system settings, or display refresh rates.\n"
    );
}

int main(int argc, char **argv) {
    FricoXrProbeOptions opts;
    frico_xr_default_options(&opts);
    bool output_json = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--format") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --format requires 'text' or 'json'\n");
                return 2;
            }
            ++i;
            if (strcmp(argv[i], "json") == 0) {
                output_json = true;
            } else if (strcmp(argv[i], "text") == 0) {
                output_json = false;
            } else {
                fprintf(stderr, "error: invalid --format '%s' (expected 'text' or 'json')\n", argv[i]);
                return 2;
            }
            continue;
        }
        if (strcmp(argv[i], "--api-version") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --api-version requires 'auto', '1.0', or '1.1'\n");
                return 2;
            }
            ++i;
            if (strcmp(argv[i], "auto") == 0) {
                opts.api_preference = FRICO_XR_API_AUTO;
            } else if (strcmp(argv[i], "1.0") == 0) {
                opts.api_preference = FRICO_XR_API_1_0;
            } else if (strcmp(argv[i], "1.1") == 0) {
                opts.api_preference = FRICO_XR_API_1_1;
            } else {
                fprintf(stderr, "error: invalid --api-version '%s'\n", argv[i]);
                return 2;
            }
            continue;
        }
        if (strcmp(argv[i], "--no-headless-refresh") == 0) {
            opts.query_headless_refresh_rates = false;
            continue;
        }
        if (strcmp(argv[i], "--require-pico4") == 0) {
            opts.require_pico4 = true;
            continue;
        }
        if (strcmp(argv[i], "--loader") == 0) {
#ifdef FRICO_XR_DLOPEN_LOADER
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --loader requires a shared library path\n");
                return 2;
            }
            opts.loader_library_path = argv[++i];
            continue;
#else
            fprintf(
                stderr,
                "error: --loader is only supported when built with -DFRICO_XR_DLOPEN_LOADER\n"
            );
            return 2;
#endif
        }
        fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
        print_usage(stderr);
        return 2;
    }

    FricoXrReport report;
    int rc = frico_xr_run_probe(&opts, &report);

    char *rendered = output_json ? frico_xr_format_json(&report) : frico_xr_format_text(&report);
    if (rendered == NULL) {
        fprintf(stderr, "error: failed to format OpenXR capability report\n");
        frico_xr_report_free(&report);
        return 2;
    }

    fputs(rendered, stdout);
    free(rendered);
    frico_xr_report_free(&report);
    return rc;
}
