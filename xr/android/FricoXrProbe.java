// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Minimal Android Activity/Context binding for the Frico OpenXR capability probe.
// Package alongside an upstream Khronos or vendor OpenXR Android loader
// (libopenxr_loader.so) in an owner-built diagnostic APK on stock PICO OS.

package dev.frico.xr;

import android.content.Context;

public final class FricoXrProbe {
    static {
        System.loadLibrary("frico_xr_probe");
    }

    private FricoXrProbe() {}

    /**
     * Runs the read-only OpenXR capability probe and returns a UTF-8 JSON report
     * matching the native Linux frico-xr-probe schema.
     *
     * @param activityContext Android Activity Context required by XR_KHR_loader_init_android
     *                        and XR_KHR_android_create_instance.
     * @param queryHeadlessRefresh Whether to query XR_FB_display_refresh_rate via an
     *                             ephemeral XR_MND_headless session if both are advertised.
     */
    public static String runProbeJson(Context activityContext, boolean queryHeadlessRefresh) {
        return nativeRunProbeJson(activityContext, queryHeadlessRefresh);
    }

    private static native String nativeRunProbeJson(
        Context activityContext,
        boolean queryHeadlessRefresh
    );
}
