// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#include <openvr/openvr_driver.h> // Valve's BSD-3-Clause declarations

static_assert(vr::VRInitError_None == 0);
static_assert(vr::VRInitError_Init_InterfaceNotFound == 105);

extern "C" const char *frico_openvr_server_interface() noexcept {
    return vr::IServerTrackedDeviceProvider_Version;
}

extern "C" const char *frico_openvr_watchdog_interface() noexcept {
    return vr::IVRWatchdogProvider_Version;
}

extern "C" const char *const *frico_openvr_interface_versions(void *provider) noexcept {
    return static_cast<vr::IServerTrackedDeviceProvider *>(provider)->GetInterfaceVersions();
}
