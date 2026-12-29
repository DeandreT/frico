// SPDX-License-Identifier: MIT
// Native stand-in. Only the SDK, logger and factory implementation are upstream.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <thread>
#include <unistd.h>
#include "ovrd_log.hpp"

namespace {
struct Device final : vr::ITrackedDeviceServerDriver {
    std::thread worker;
    int ends[2]{};

    vr::EVRInitError Activate(uint32_t index) override {
        assert(pipe(ends) == 0);
        worker = std::thread([this, index] {
            auto pose = GetPose();
            vr::VRServerDriverHost()->TrackedDevicePoseUpdated(index, pose, sizeof(pose));
            char byte;
            assert(read(ends[0], &byte, 1) == 0);
        });
        return vr::VRInitError_None;
    }
    void Deactivate() override {
        assert(close(ends[1]) == 0);
        worker.join();
        assert(close(ends[0]) == 0);
    }
    vr::DriverPose_t GetPose() override { return {}; }
    void EnterStandby() override {}
    void *GetComponent(const char *) override { return nullptr; }
    void DebugRequest(const char *, char *, uint32_t) override {}
};

struct Provider final : vr::IServerTrackedDeviceProvider {
    Device *devices = nullptr;
    vr::EVRInitError Init(vr::IVRDriverContext *context) override {
        VR_INIT_SERVER_DRIVER_CONTEXT(context);
        ovrd_log_init(vr::VRDriverLog());
        ovrd_log("init");
        assert(!devices);
        devices = new Device[3];
        const char *names[] = {"head", "left", "right"};
        for (unsigned i = 0; i < 3; ++i) {
            auto kind = i ? vr::TrackedDeviceClass_Controller : vr::TrackedDeviceClass_HMD;
            assert(vr::VRServerDriverHost()->TrackedDeviceAdded(names[i], kind, &devices[i]));
        }
        return vr::VRInitError_None;
    }
    void RunFrame() override { ovrd_log("frame"); }
    void Cleanup() override {
        delete[] devices;
        devices = nullptr;
        ovrd_log("cleanup");
#ifdef CLEAR_LOG
        ovrd_log_cleanup();
#endif
    }
    const char *const *GetInterfaceVersions() override { return vr::k_InterfaceVersions; }
    bool ShouldBlockStandbyMode() override { return false; }
    void EnterStandby() override {}
    void LeaveStandby() override {}
} g_serverDriverMonado;

struct Watchdog final : vr::IVRWatchdogProvider {
    vr::EVRInitError Init(vr::IVRDriverContext *) override {
        return vr::VRInitError_Driver_Failed;
    }
    void Cleanup() override {}
} g_watchdogDriverMonado;

#include "factory.inc"
}

extern "C" void *HmdDriverFactory(const char *name, int *error) {
    return ovrd_hmd_driver_impl(name, error);
}
