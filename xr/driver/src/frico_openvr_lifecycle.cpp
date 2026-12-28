// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

// Valve's unmodified BSD-3-Clause OpenVR 1.16.8 declarations from the pinned
// Monado v25.1.0 source. Compile-time and runtime checks prove the exact ABI
// versions compiled into the virtual tables (in particular IVRDriverInput_003).
#include <openvr/openvr_driver.h>
#include <cstring>

namespace {
static_assert(vr::k_nSteamVRVersionMajor == 1);
static_assert(vr::k_nSteamVRVersionMinor == 16);
static_assert(vr::k_nSteamVRVersionBuild == 8);
static_assert(vr::VRInitError_None == 0);
static_assert(vr::VRInitError_Init_InterfaceNotFound == 105);
}

extern "C" {
struct LifecyclePose {
    double offset;
    double position[3];
    double rotation[4];
    bool valid;
    bool connected;
    bool running;
};

bool frico_lifecycle_registered(const void *, const char *, int, void *);
void frico_lifecycle_pose(const void *, uint32_t, const LifecyclePose *);
void frico_lifecycle_eye_transform(const void *, uint32_t);
void frico_lifecycle_poll(const void *, bool);
void frico_lifecycle_log(const void *, const char *);
void frico_lifecycle_input_requested(const void *);
uint64_t frico_lifecycle_container(const void *, uint32_t);
bool frico_lifecycle_property(const void *, uint64_t);
uint64_t frico_lifecycle_input_create(const void *, uint64_t);
bool frico_lifecycle_input_update(const void *, uint64_t);
}

namespace {
LifecyclePose pose_view(const vr::DriverPose_t &pose) {
    return {
        pose.poseTimeOffset,
        {pose.vecPosition[0], pose.vecPosition[1], pose.vecPosition[2]},
        {pose.qRotation.w, pose.qRotation.x, pose.qRotation.y, pose.qRotation.z},
        pose.poseIsValid,
        pose.deviceIsConnected,
        pose.result == vr::TrackingResult_Running_OK,
    };
}

class Host final : public vr::IVRServerDriverHost {
    const void *state;
public:
    explicit Host(const void *s) : state(s) {}
    bool TrackedDeviceAdded(const char *serial, vr::ETrackedDeviceClass device_class,
                            vr::ITrackedDeviceServerDriver *device) override {
        int kind = device_class == vr::TrackedDeviceClass_HMD ? 1
                 : device_class == vr::TrackedDeviceClass_Controller ? 2 : 0;
        return frico_lifecycle_registered(state, serial, kind, device);
    }
    void TrackedDevicePoseUpdated(uint32_t index, const vr::DriverPose_t &pose, uint32_t size) override {
#ifdef FRICO_CALLBACK_TEST
        record_callback(index, pose, size);
#endif
        if (size != sizeof(pose)) {
            frico_lifecycle_pose(state, index, nullptr);
            return;
        }
        const auto view = pose_view(pose);
        frico_lifecycle_pose(state, index, &view);
    }
    bool PollNextEvent(vr::VREvent_t *event, uint32_t size) override {
        frico_lifecycle_poll(state, size == sizeof(vr::VREvent_t));
#ifdef FRICO_HEADSET_KEYS_TEST
        return controls::poll(event, size);
#else
        (void)event;
        return false;
#endif
    }
    void SetDisplayEyeToHead(uint32_t index, const vr::HmdMatrix34_t &left, const vr::HmdMatrix34_t &right) override {
#ifdef FRICO_MCU_TEST
        observe_eyes(index, left, right);
#else
        (void)left;
        (void)right;
#endif
        frico_lifecycle_eye_transform(state, index);
    }
    void VsyncEvent(double) override {}
    void VendorSpecificEvent(uint32_t, vr::EVREventType, const vr::VREvent_Data_t &, double) override {}
    bool IsExiting() override { return false; }
    void GetRawTrackedDevicePoses(float, vr::TrackedDevicePose_t *, uint32_t) override {}
    void RequestRestart(const char *, const char *, const char *, const char *) override {}
    uint32_t GetFrameTimings(vr::Compositor_FrameTiming *, uint32_t) override { return 0; }
    void SetDisplayProjectionRaw(uint32_t, const vr::HmdRect2_t &, const vr::HmdRect2_t &) override {}
    void SetRecommendedRenderTargetSize(uint32_t, uint32_t, uint32_t) override {}
};

class Properties final : public vr::IVRProperties {
    const void *state;
public:
    explicit Properties(const void *s) : state(s) {}
    vr::ETrackedPropertyError ReadPropertyBatch(uint64_t, vr::PropertyRead_t *batch, uint32_t count) override {
        for (uint32_t i = 0; i < count; ++i) {
            batch[i].eError = vr::TrackedProp_UnknownProperty;
            batch[i].unRequiredBufferSize = 0;
        }
        return vr::TrackedProp_UnknownProperty;
    }
    vr::ETrackedPropertyError WritePropertyBatch(uint64_t container, vr::PropertyWrite_t *batch,
                                                 uint32_t count) override {
        const auto error = frico_lifecycle_property(state, container)
            ? vr::TrackedProp_Success : vr::TrackedProp_InvalidDevice;
        for (uint32_t i = 0; i < count; ++i) {
            batch[i].eError = error;
#ifdef FRICO_CALLBACK_TEST
            record_role(container, batch[i]);
#endif
#ifdef FRICO_HEADSET_KEYS_TEST
            if (error == vr::TrackedProp_Success) headset_property(container, batch[i]);
#endif
        }
        return error;
    }
    const char *GetPropErrorNameFromEnum(vr::ETrackedPropertyError) override { return "fixture property status"; }
    uint64_t TrackedDeviceToPropertyContainer(uint32_t index) override {
        return frico_lifecycle_container(state, index);
    }
};

class Input final : public vr::IVRDriverInput {
    const void *state;
    vr::EVRInputError create(uint64_t container, uint64_t *handle) {
        if (!handle) {
            return vr::VRInputError_InvalidHandle;
        }
        *handle = frico_lifecycle_input_create(state, container);
        return *handle ? vr::VRInputError_None : vr::VRInputError_InvalidHandle;
    }
    vr::EVRInputError update(uint64_t handle) {
        return frico_lifecycle_input_update(state, handle) ? vr::VRInputError_None : vr::VRInputError_InvalidHandle;
    }
public:
    explicit Input(const void *s) : state(s) {}
    vr::EVRInputError CreateBooleanComponent(uint64_t c, const char *name, uint64_t *h) override {
        auto result = create(c, h);
#ifdef FRICO_HEADSET_KEYS_TEST
        if (result == vr::VRInputError_None) headset_component(c, name, *h);
#else
        (void)name;
#endif
        return result;
    }
    vr::EVRInputError UpdateBooleanComponent(uint64_t h, bool value, double) override {
#ifdef FRICO_HEADSET_KEYS_TEST
        headset_update(h, value);
#else
        (void)value;
#endif
        return update(h);
    }
#ifdef FRICO_HEADSET_KEYS_TEST
    vr::EVRInputError CreateScalarComponent(uint64_t c, const char *name, uint64_t *h, vr::EVRScalarType,
                                            vr::EVRScalarUnits) override {
        auto result = create(c, h);
        if (result == vr::VRInputError_None) controls::component(c, name, *h, controls::Scalar);
        return result;
    }
    vr::EVRInputError UpdateScalarComponent(uint64_t h, float value, double) override {
        controls::update(h, value, controls::Scalar);
        return update(h);
    }
    vr::EVRInputError CreateHapticComponent(uint64_t c, const char *name, uint64_t *h) override {
        auto result = create(c, h);
        if (result == vr::VRInputError_None) controls::component(c, name, *h, controls::Output);
        return result;
    }
#else
    vr::EVRInputError CreateScalarComponent(uint64_t c, const char *, uint64_t *h, vr::EVRScalarType,
                                            vr::EVRScalarUnits) override { return create(c, h); }
    vr::EVRInputError UpdateScalarComponent(uint64_t h, float, double) override { return update(h); }
    vr::EVRInputError CreateHapticComponent(uint64_t c, const char *, uint64_t *h) override { return create(c, h); }
#endif
    vr::EVRInputError CreateSkeletonComponent(uint64_t c, const char *, const char *, const char *,
                                              vr::EVRSkeletalTrackingLevel, const vr::VRBoneTransform_t *,
                                              uint32_t, uint64_t *h) override { return create(c, h); }
    vr::EVRInputError UpdateSkeletonComponent(uint64_t h, vr::EVRSkeletalMotionRange,
                                              const vr::VRBoneTransform_t *, uint32_t) override { return update(h); }
};

class Settings final : public vr::IVRSettings {
    static void missing(vr::EVRSettingsError *error) {
        if (error) *error = vr::VRSettingsError_UnsetSettingHasNoDefault;
    }
public:
    const char *GetSettingsErrorNameFromEnum(vr::EVRSettingsError) override { return "fixture settings status"; }
    void SetBool(const char *, const char *, bool, vr::EVRSettingsError *e) override { missing(e); }
    void SetInt32(const char *, const char *, int32_t, vr::EVRSettingsError *e) override { missing(e); }
    void SetFloat(const char *, const char *, float, vr::EVRSettingsError *e) override { missing(e); }
    void SetString(const char *, const char *, const char *, vr::EVRSettingsError *e) override { missing(e); }
    bool GetBool(const char *, const char *, vr::EVRSettingsError *e) override { missing(e); return false; }
    int32_t GetInt32(const char *, const char *, vr::EVRSettingsError *e) override { missing(e); return 0; }
    float GetFloat(const char *, const char *, vr::EVRSettingsError *e) override { missing(e); return 0; }
    void GetString(const char *, const char *, char *out, uint32_t size, vr::EVRSettingsError *e) override {
        if (size) out[0] = '\0';
        missing(e);
    }
    void RemoveSection(const char *, vr::EVRSettingsError *e) override { missing(e); }
    void RemoveKeyInSection(const char *, const char *, vr::EVRSettingsError *e) override { missing(e); }
};

class DriverLog final : public vr::IVRDriverLog {
    const void *state;
public:
    explicit DriverLog(const void *s) : state(s) {}
    void Log(const char *text) override { frico_lifecycle_log(state, text); }
};

class Manager final : public vr::IVRDriverManager {
public:
    uint32_t GetDriverCount() const override { return 0; }
    uint32_t GetDriverName(vr::DriverId_t, char *, uint32_t) override { return 0; }
    vr::DriverHandle_t GetDriverHandle(const char *) override { return vr::k_ulInvalidDriverHandle; }
    bool IsEnabled(vr::DriverId_t) const override { return false; }
};

class Resources final : public vr::IVRResources {
public:
    uint32_t LoadSharedResource(const char *, char *, uint32_t) override { return 0; }
    uint32_t GetResourceFullPath(const char *, const char *, char *, uint32_t) override { return 0; }
};

class Context final : public vr::IVRDriverContext {
    const void *state;
    bool withhold_settings;
    Host host;
    Properties properties;
    Input input;
    Settings settings;
    DriverLog log;
    Manager manager;
    Resources resources;
public:
    Context(const void *s, bool missing)
        : state(s), withhold_settings(missing), host(s), properties(s), input(s), log(s) {}
    void *GetGenericInterface(const char *name, vr::EVRInitError *error) override {
        void *interface = nullptr;
        if (std::strcmp(name, vr::IVRServerDriverHost_Version) == 0) interface = &host;
        else if (std::strcmp(name, vr::IVRProperties_Version) == 0) interface = &properties;
        else if (std::strcmp(name, vr::IVRSettings_Version) == 0 && !withhold_settings) interface = &settings;
        else if (std::strcmp(name, vr::IVRDriverLog_Version) == 0) interface = &log;
        else if (std::strcmp(name, vr::IVRDriverManager_Version) == 0) interface = &manager;
        else if (std::strcmp(name, vr::IVRResources_Version) == 0) interface = &resources;
        else if (std::strcmp(name, vr::IVRDriverInput_Version) == 0) {
            frico_lifecycle_input_requested(state);
            interface = &input;
        }
        if (error) *error = interface ? vr::VRInitError_None : vr::VRInitError_Init_InterfaceNotFound;
        return interface;
    }
    vr::DriverHandle_t GetDriverHandle() override { return 1; }
};
}

extern "C" {
bool frico_lifecycle_abi_ok() {
    return std::strcmp(vr::IServerTrackedDeviceProvider_Version, "IServerTrackedDeviceProvider_004") == 0
        && std::strcmp(vr::ITrackedDeviceServerDriver_Version, "ITrackedDeviceServerDriver_005") == 0
        && std::strcmp(vr::IVRServerDriverHost_Version, "IVRServerDriverHost_006") == 0
        && std::strcmp(vr::IVRProperties_Version, "IVRProperties_001") == 0
        && std::strcmp(vr::IVRDriverInput_Version, "IVRDriverInput_003") == 0
        && std::strcmp(vr::IVRSettings_Version, "IVRSettings_003") == 0
        && std::strcmp(vr::IVRDriverLog_Version, "IVRDriverLog_001") == 0
        && std::strcmp(vr::IVRDriverManager_Version, "IVRDriverManager_001") == 0
        && std::strcmp(vr::IVRResources_Version, "IVRResources_001") == 0;
}

void frico_lifecycle_with_context(const void *state, bool missing,
                                  void (*run)(const void *, void *), const void *runner) {
    Context context(state, missing);
    run(runner, &context);
}

void *frico_lifecycle_factory(void *symbol, int *error) {
    using Factory = void *(*)(const char *, int *);
    return reinterpret_cast<Factory>(symbol)(vr::IServerTrackedDeviceProvider_Version, error);
}

int frico_lifecycle_init(void *provider, void *context) {
    return static_cast<vr::IServerTrackedDeviceProvider *>(provider)->Init(
        static_cast<vr::IVRDriverContext *>(context));
}

void frico_lifecycle_frame(void *provider) {
    static_cast<vr::IServerTrackedDeviceProvider *>(provider)->RunFrame();
}

void frico_lifecycle_cleanup(void *provider) {
    static_cast<vr::IServerTrackedDeviceProvider *>(provider)->Cleanup();
}

int frico_lifecycle_activate(void *device, uint32_t index) {
    return static_cast<vr::ITrackedDeviceServerDriver *>(device)->Activate(index);
}

void frico_lifecycle_deactivate(void *device) {
    static_cast<vr::ITrackedDeviceServerDriver *>(device)->Deactivate();
}

void frico_lifecycle_get_pose(void *device, LifecyclePose *out) {
    *out = pose_view(static_cast<vr::ITrackedDeviceServerDriver *>(device)->GetPose());
}
}
