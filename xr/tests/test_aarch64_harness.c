// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// AArch64 userspace ABI and probe verification harness (executed under qemu-aarch64).
// Verifies ARM64 OpenXR header struct layout, Khronos loader negotiation,
// probe logic across deterministic profiles, JSON output, and privacy invariants.

#define _POSIX_C_SOURCE 200809L

#include "frico_xr_json.h"
#include "frico_xr_probe.h"

#include <openxr/openxr_loader_negotiation.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern XRAPI_ATTR XrResult XRAPI_CALL xrNegotiateLoaderRuntimeInterface(
    const XrNegotiateLoaderInfo *loaderInfo,
    XrNegotiateRuntimeRequest *runtimeRequest
);

static int assert_true(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        return 1;
    }
    return 0;
}

static int run_profile_case(
    const char *profile_name,
    uint16_t expect_api_minor,
    int expect_hmd,
    int expect_pos_tracking,
    uint32_t expect_rec_w,
    FricoXrRefreshQueryStatus expect_refresh_status,
    uint32_t expect_rate_count
) {
    if (setenv("FRICO_MOCK_PROFILE", profile_name, 1) != 0) {
        fprintf(stderr, "FAIL: setenv failed for %s\n", profile_name);
        return 1;
    }

    XrNegotiateLoaderInfo loader_info;
    memset(&loader_info, 0, sizeof(loader_info));
    loader_info.structType = XR_LOADER_INTERFACE_STRUCT_LOADER_INFO;
    loader_info.structVersion = XR_LOADER_INFO_STRUCT_VERSION;
    loader_info.structSize = sizeof(loader_info);
    loader_info.minInterfaceVersion = XR_CURRENT_LOADER_RUNTIME_VERSION;
    loader_info.maxInterfaceVersion = XR_CURRENT_LOADER_RUNTIME_VERSION;
    loader_info.minApiVersion = XR_MAKE_VERSION(1, 0, 0);
    loader_info.maxApiVersion = XR_CURRENT_API_VERSION;

    XrNegotiateRuntimeRequest req;
    memset(&req, 0, sizeof(req));
    req.structType = XR_LOADER_INTERFACE_STRUCT_RUNTIME_REQUEST;
    req.structVersion = XR_RUNTIME_INFO_STRUCT_VERSION;
    req.structSize = sizeof(req);

    XrResult nr = xrNegotiateLoaderRuntimeInterface(&loader_info, &req);
    if (assert_true(XR_SUCCEEDED(nr) && req.getInstanceProcAddr != NULL,
                    "xrNegotiateLoaderRuntimeInterface succeeded")) {
        return 1;
    }

    FricoXrProbeOptions opts;
    frico_xr_default_options(&opts);
    opts.injected_get_instance_proc_addr = req.getInstanceProcAddr;

    FricoXrReport report;
    int rc = frico_xr_run_probe(&opts, &report);

    int failures = 0;
    failures += assert_true(rc == 0, "probe returned 0");
    failures += assert_true(report.runtime_available, "runtime_available == true");
    failures += assert_true(
        report.has_negotiated_api_version && report.negotiated_api_minor == expect_api_minor,
        "negotiated API minor matched"
    );
    failures += assert_true(report.hmd_available == (expect_hmd != 0), "hmd_available matched");
    if (expect_hmd) {
        failures += assert_true(
            report.position_tracking ==
                (expect_pos_tracking ? FRICO_XR_TRISTATE_TRUE : FRICO_XR_TRISTATE_FALSE),
            "position_tracking matched"
        );
        failures += assert_true(
            report.stereo_view_count == 2 &&
                report.stereo_views[0].recommended_image_rect_width == expect_rec_w,
            "stereo view recommended width matched"
        );
    }
    failures += assert_true(
        report.refresh_query_status == expect_refresh_status,
        "refresh_query_status matched"
    );
    failures += assert_true(
        report.refresh_rate_count == expect_rate_count,
        "refresh_rate_count matched"
    );

    char *json = frico_xr_format_json(&report);
    failures += assert_true(json != NULL, "JSON formatted");
    if (json != NULL) {
        failures += assert_true(
            strstr(json, "\"target_platform\": \"linux-aarch64\"") != NULL,
            "target_platform is linux-aarch64"
        );
        failures += assert_true(
            strstr(json, "CANARY-SERIAL-DO-NOT-LEAK") == NULL,
            "systemName canary omitted"
        );
        failures += assert_true(
            strstr(json, "3735892305") == NULL && strstr(json, "dead5151") == NULL,
            "vendorId canary omitted"
        );
        failures += assert_true(
            strstr(json, "5eedbeef") == NULL && strstr(json, "6840331637184746872") == NULL,
            "systemId canary omitted"
        );
        free(json);
    }

    frico_xr_report_free(&report);
    if (failures == 0) {
        printf("PASS [aarch64] profile=%s\n", profile_name);
    }
    return failures;
}

int main(void) {
    int failures = 0;

    printf("AArch64 OpenXR ABI check: target=%s sizeof(XrSystemProperties)=%zu "
           "sizeof(XrViewConfigurationView)=%zu sizeof(XrInstanceCreateInfo)=%zu\n",
           frico_xr_target_platform(),
           sizeof(XrSystemProperties),
           sizeof(XrViewConfigurationView),
           sizeof(XrInstanceCreateInfo));

    failures += assert_true(
        strcmp(frico_xr_target_platform(), "linux-aarch64") == 0,
        "compiled for linux-aarch64"
    );
    failures += assert_true(sizeof(XrSystemProperties) == 304, "XrSystemProperties ABI == 304 bytes");
    failures += assert_true(sizeof(XrViewConfigurationView) == 40, "XrViewConfigurationView ABI == 40 bytes");

    failures += run_profile_case(
        "steam_frame_ref", 1, 1, 1, 2160, FRICO_XR_REFRESH_ENUMERATED_HEADLESS, 4
    );
    failures += run_profile_case(
        "pico4_baseline", 0, 1, 1, 2160, FRICO_XR_REFRESH_ENUMERATED_HEADLESS, 2
    );
    failures += run_profile_case(
        "hmd_unavailable", 1, 0, 0, 0, FRICO_XR_REFRESH_SKIPPED_NO_HMD, 0
    );
    failures += run_profile_case(
        "three_dof_only", 0, 1, 0, 1440, FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE, 0
    );

    // Also verify missing-loader failure path cleanly returns non-zero & valid JSON.
    {
        FricoXrProbeOptions opts;
        frico_xr_default_options(&opts);
        opts.loader_library_path = "/nonexistent/libopenxr_loader.so.1";
        FricoXrReport report;
        int rc = frico_xr_run_probe(&opts, &report);
        failures += assert_true(rc != 0, "missing loader returns non-zero");
        failures += assert_true(!report.loader_available, "loader_available == false");
        failures += assert_true(
            report.loader_status == FRICO_XR_LOADER_STATUS_OPEN_FAILED,
            "loader_status == open_failed"
        );
        char *json = frico_xr_format_json(&report);
        failures += assert_true(json != NULL, "missing loader JSON formatted");
        if (json != NULL) {
            failures += assert_true(
                strstr(json, "/nonexistent/libopenxr_loader.so.1") == NULL,
                "loader filesystem path omitted from report"
            );
            free(json);
        }
        frico_xr_report_free(&report);
        if (failures == 0) {
            printf("PASS [aarch64] missing_loader\n");
        }
    }

    if (failures > 0) {
        fprintf(stderr, "AArch64 harness failed (%d assertion failure(s))\n", failures);
        return 1;
    }
    printf("ALL AARCH64 CHECKS PASSED\n");
    return 0;
}
