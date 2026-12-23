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

static int run_pico4_identity_case(
    const char *profile_name,
    int expect_rc,
    bool expect_passed,
    FricoXrPico4IdentityStatus expect_status,
    const char *forbidden_raw_token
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
    opts.require_pico4 = true;
    opts.injected_get_instance_proc_addr = req.getInstanceProcAddr;

    FricoXrReport report;
    int rc = frico_xr_run_probe(&opts, &report);

    int failures = 0;
    failures += assert_true(rc == expect_rc, "require_pico4 rc matched");
    failures += assert_true(report.pico4_identity_requested, "pico4_identity_requested == true");
    failures += assert_true(report.pico4_identity_passed == expect_passed, "pico4_identity_passed matched");
    failures += assert_true(report.pico4_identity_status == expect_status, "pico4_identity_status matched");
    failures += assert_true(report.runtime_name[0] == '\0', "raw runtime_name omitted in require_pico4");

    char *json = frico_xr_format_json(&report);
    char *text = frico_xr_format_text(&report);
    failures += assert_true(json != NULL, "require_pico4 JSON formatted");
    failures += assert_true(text != NULL, "require_pico4 text formatted");
    if (json != NULL) {
        failures += assert_true(
            strstr(json, "\"pico4_identity_check\"") != NULL,
            "pico4_identity_check object present"
        );
        failures += assert_true(
            strstr(json, "\"physical_tracking_or_rendering_verified\": false") != NULL,
            "physical_tracking_or_rendering_verified is false"
        );
        failures += assert_true(
            strstr(json, "\"omits_raw_runtime_and_system_names\": true") != NULL,
            "omits_raw_runtime_and_system_names is true"
        );
        failures += assert_true(
            strstr(json, "Monado(XRT)") == NULL && strstr(json, "Monado: PICO 4") == NULL &&
                strstr(json, "Simulated HMD") == NULL && strstr(json, "CANARY-") == NULL,
            "raw runtime/system names absent from require_pico4 JSON"
        );
        if (forbidden_raw_token != NULL) {
            failures += assert_true(
                strstr(json, forbidden_raw_token) == NULL,
                "forbidden token absent from require_pico4 JSON"
            );
        }
        free(json);
    }
    if (text != NULL) {
        failures += assert_true(
            strstr(text, "PICO 4 Identity Check (--require-pico4, opt-in):") != NULL,
            "pico4 identity section present in text"
        );
        failures += assert_true(
            strstr(text, "Monado(XRT)") == NULL && strstr(text, "Monado: PICO 4") == NULL &&
                strstr(text, "Simulated HMD") == NULL && strstr(text, "CANARY-") == NULL,
            "raw runtime/system names absent from require_pico4 text"
        );
        if (forbidden_raw_token != NULL) {
            failures += assert_true(
                strstr(text, forbidden_raw_token) == NULL,
                "forbidden token absent from require_pico4 text"
            );
        }
        free(text);
    }

    frico_xr_report_free(&report);
    if (failures == 0) {
        printf("PASS [aarch64] require_pico4 profile=%s status=%s\n",
               profile_name, frico_xr_pico4_identity_status_to_string(expect_status));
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
    // Verify default mode still passes on simulated Monado profile without --require-pico4.
    failures += run_profile_case(
        "monado_simulated_hmd", 0, 1, 1, 320, FRICO_XR_REFRESH_ENUMERATED_HEADLESS, 0
    );

    // Verify opt-in --require-pico4 positive and fail-closed negative controls on AArch64.
    failures += run_pico4_identity_case(
        "pico4_monado_identity", 0, true, FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "pico4_monado_git_tag", 0, true, FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO, "g1234abc"
    );
    failures += run_pico4_identity_case(
        "monado_simulated_hmd", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED, "Simulated"
    );
    failures += run_pico4_identity_case(
        "monado_dummy_hmd", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED, "Dummy"
    );
    failures += run_pico4_identity_case(
        "monado_pico4_simulated", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED, "PICO 4 Simulated"
    );
    failures += run_pico4_identity_case(
        "mock_claims_pico4", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED, "Frico Mock"
    );
    failures += run_pico4_identity_case(
        "monado_pico4_pro", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "PICO 4 Pro"
    );
    failures += run_pico4_identity_case(
        "monado_pico4_ultra", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "PICO 4 Ultra"
    );
    failures += run_pico4_identity_case(
        "monado_pico4_slam_serial", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "(SLAM)"
    );
    failures += run_pico4_identity_case(
        "monado_bare_pico4", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "monado_untagged_runtime", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "Collabora"
    );
    failures += run_pico4_identity_case(
        "steamvr_unverified_pico4", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "SteamVR/OpenXR"
    );
    failures += run_pico4_identity_case(
        "monado_empty_system_name", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "monado_control_char_system_name", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "monado_non_nul_system_name", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES, "XXXXXXXX"
    );
    failures += run_pico4_identity_case(
        "monado_sys_props_error", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "monado_inst_props_error", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES, "v25.1.0"
    );
    failures += run_pico4_identity_case(
        "hmd_unavailable", 1, false, FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD, "Frico Mock No-HMD"
    );
    failures += run_pico4_identity_case(
        "canary_raw_names", 1, false, FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED, "SN778899"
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

    // Verify missing loader with require_pico4 fails closed with failed_no_runtime.
    {
        FricoXrProbeOptions opts;
        frico_xr_default_options(&opts);
        opts.require_pico4 = true;
        opts.loader_library_path = "/nonexistent/libopenxr_loader.so.1";
        FricoXrReport report;
        int rc = frico_xr_run_probe(&opts, &report);
        failures += assert_true(rc == 1, "require_pico4 missing loader returns 1");
        failures += assert_true(report.pico4_identity_requested, "missing loader identity requested");
        failures += assert_true(!report.pico4_identity_passed, "missing loader identity failed");
        failures += assert_true(
            report.pico4_identity_status == FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME,
            "missing loader status == failed_no_runtime"
        );
        char *json = frico_xr_format_json(&report);
        failures += assert_true(json != NULL, "require_pico4 missing loader JSON formatted");
        if (json != NULL) {
            failures += assert_true(
                strstr(json, "\"status\": \"failed_no_runtime\"") != NULL,
                "JSON reports failed_no_runtime"
            );
            failures += assert_true(
                strstr(json, "/nonexistent/libopenxr_loader.so.1") == NULL,
                "loader path omitted in require_pico4 mode"
            );
            free(json);
        }
        frico_xr_report_free(&report);
        if (failures == 0) {
            printf("PASS [aarch64] require_pico4 missing_loader\n");
        }
    }

    if (failures > 0) {
        fprintf(stderr, "AArch64 harness failed (%d assertion failure(s))\n", failures);
        return 1;
    }
    printf("ALL AARCH64 CHECKS PASSED\n");
    return 0;
}
