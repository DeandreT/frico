// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Supplementary Android JNI bridge reusing the exact same frico_xr_probe core
// to capture a pre-port baseline on stock PICO OS (Android 10 / arm64-v8a).
//
// Build with Android NDK (API 29+):
//   -DXR_USE_PLATFORM_ANDROID -DFRICO_XR_DLOPEN_LOADER
// At runtime, package an upstream Khronos OpenXR Android loader or vendor
// OpenXR loader AAR providing libopenxr_loader.so (not bundled by Frico).

#include "frico_xr_json.h"
#include "frico_xr_probe.h"

#include <jni.h>
#include <stdlib.h>

JNIEXPORT jstring JNICALL
Java_dev_frico_xr_FricoXrProbe_nativeRunProbeJson(
    JNIEnv *env,
    jclass clazz,
    jobject activity_context,
    jboolean query_headless_refresh
) {
    (void)clazz;
    if (env == NULL) {
        return NULL;
    }

    JavaVM *vm = NULL;
    if ((*env)->GetJavaVM(env, &vm) != JNI_OK || vm == NULL) {
        return NULL;
    }

    FricoXrProbeOptions opts;
    frico_xr_default_options(&opts);
    opts.query_headless_refresh_rates = (query_headless_refresh != JNI_FALSE);
    opts.android_vm = (void *)vm;
    opts.android_context = (void *)activity_context;

    FricoXrReport report;
    (void)frico_xr_run_probe(&opts, &report);
    char *json = frico_xr_format_json(&report);
    frico_xr_report_free(&report);

    if (json == NULL) {
        return NULL;
    }

    jstring out = (*env)->NewStringUTF(env, json);
    free(json);
    return out;
}
