// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Executable offline OpenVR 2.18.4 driver-host harness for libfrico_pico4_openvr_bridge.so
// (strictly an offline contract test fixture; production uses upstream pico4-monado).
//
// Verifies:
//   - Activation safety guard (refuses Init() without FRICO_PICO4_ALLOW_TEST_FIXTURE=1)
//   - No fabricated hardware control (IsDisplayRealDisplay=false, no framerate switch)
//   - HMD 6DoF transforms, room relocalization, future/stale rejection, and exact
//     poseTimeOffset = (actual_clamped_predict_ns - sample_age_ns) * 1e-9
//   - Controller ble_mcu parsing, hand isolation, NEVER claiming fabricated controller
//     poses as tracked (poseIsValid=false), future/stale packet rejection, and
//     automatic release/disconnect on stopped feed / EOF aging out
//   - Aim-to-grip rigid transform + omega x r velocity lever arm physics

#include "frico_pico4_contract.h"

#include <openvr/openvr_driver.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace {

static bool g_trace_replay = false;

static bool near(double a, double b, double eps = 1e-4) {
    return std::fabs(a - b) <= eps;
}

static bool quat_near(const vr::HmdQuaternion_t &q, double w, double x, double y, double z, double eps = 1e-4) {
    bool pos = near(q.w, w, eps) && near(q.x, x, eps) && near(q.y, y, eps) && near(q.z, z, eps);
    bool neg = near(q.w, -w, eps) && near(q.x, -x, eps) && near(q.y, -y, eps) && near(q.z, -z, eps);
    return pos || neg;
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

struct StoredProp {
    vr::PropertyTypeTag_t tag = 0;
    std::vector<uint8_t> bytes;
};

class MockVRProperties final : public vr::IVRProperties {
public:
    vr::ETrackedPropertyError ReadPropertyBatch(
        vr::PropertyContainerHandle_t ulContainerHandle,
        vr::PropertyRead_t *pBatch,
        uint32_t unBatchEntryCount) override {
        for (uint32_t i = 0; i < unBatchEntryCount; ++i) {
            auto &r = pBatch[i];
            auto key = std::make_pair(ulContainerHandle, r.prop);
            auto it = m_props.find(key);
            if (it == m_props.end()) {
                r.eError = vr::TrackedProp_UnknownProperty;
                r.unRequiredBufferSize = 0;
                continue;
            }
            r.unTag = it->second.tag;
            r.unRequiredBufferSize = static_cast<uint32_t>(it->second.bytes.size());
            if (r.unBufferSize < r.unRequiredBufferSize) {
                r.eError = vr::TrackedProp_BufferTooSmall;
            } else {
                if (r.pvBuffer != nullptr && r.unRequiredBufferSize > 0) {
                    std::memcpy(r.pvBuffer, it->second.bytes.data(), r.unRequiredBufferSize);
                }
                r.eError = vr::TrackedProp_Success;
            }
        }
        return vr::TrackedProp_Success;
    }

    vr::ETrackedPropertyError WritePropertyBatch(
        vr::PropertyContainerHandle_t ulContainerHandle,
        vr::PropertyWrite_t *pBatch,
        uint32_t unBatchEntryCount) override {
        for (uint32_t i = 0; i < unBatchEntryCount; ++i) {
            auto &w = pBatch[i];
            auto key = std::make_pair(ulContainerHandle, w.prop);
            if (w.writeType == vr::PropertyWrite_Erase) {
                m_props.erase(key);
                w.eError = vr::TrackedProp_Success;
                continue;
            }
            StoredProp sp;
            sp.tag = w.unTag;
            if (w.pvBuffer != nullptr && w.unBufferSize > 0) {
                const uint8_t *src = static_cast<const uint8_t *>(w.pvBuffer);
                sp.bytes.assign(src, src + w.unBufferSize);
            }
            m_props[key] = std::move(sp);
            w.eError = vr::TrackedProp_Success;
            if (g_trace_replay && w.prop == vr::Prop_DeviceBatteryPercentage_Float &&
                w.pvBuffer != nullptr && w.unBufferSize == sizeof(float)) {
                float fraction;
                std::memcpy(&fraction, w.pvBuffer, sizeof(fraction));
                std::printf("battery %llu %a\n", static_cast<unsigned long long>(ulContainerHandle),
                            static_cast<double>(fraction));
            }
        }
        return vr::TrackedProp_Success;
    }

    const char *GetPropErrorNameFromEnum(vr::ETrackedPropertyError error) override {
        (void)error;
        return "TrackedProp";
    }

    vr::PropertyContainerHandle_t TrackedDeviceToPropertyContainer(vr::TrackedDeviceIndex_t nDevice) override {
        return static_cast<vr::PropertyContainerHandle_t>(0x1000u + nDevice);
    }

    bool GetString(uint32_t dev, vr::ETrackedDeviceProperty prop, std::string &out) const {
        auto it = m_props.find({static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev), prop});
        if (it == m_props.end() || it->second.bytes.empty()) {
            return false;
        }
        out.assign(reinterpret_cast<const char *>(it->second.bytes.data()));
        return true;
    }

    bool GetFloat(uint32_t dev, vr::ETrackedDeviceProperty prop, float &out) const {
        auto it = m_props.find({static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev), prop});
        if (it == m_props.end() || it->second.bytes.size() != sizeof(float)) {
            return false;
        }
        std::memcpy(&out, it->second.bytes.data(), sizeof(float));
        return true;
    }

    bool GetBool(uint32_t dev, vr::ETrackedDeviceProperty prop, bool &out) const {
        auto it = m_props.find({static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev), prop});
        if (it == m_props.end() || it->second.bytes.size() != sizeof(bool)) {
            return false;
        }
        std::memcpy(&out, it->second.bytes.data(), sizeof(bool));
        return true;
    }

    bool GetInt32(uint32_t dev, vr::ETrackedDeviceProperty prop, int32_t &out) const {
        auto it = m_props.find({static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev), prop});
        if (it == m_props.end() || it->second.bytes.size() != sizeof(int32_t)) {
            return false;
        }
        std::memcpy(&out, it->second.bytes.data(), sizeof(int32_t));
        return true;
    }

private:
    std::map<std::pair<vr::PropertyContainerHandle_t, vr::ETrackedDeviceProperty>, StoredProp> m_props;
};

struct InputComponentRecord {
    vr::PropertyContainerHandle_t container = 0;
    std::string path;
    bool is_scalar = false;
    bool is_haptic = false;
    bool bool_val = false;
    float scalar_val = 0.0f;
};

class MockVRDriverInput final : public vr::IVRDriverInput {
public:
    vr::EVRInputError CreateBooleanComponent(
        vr::PropertyContainerHandle_t ulContainer,
        const char *pchName,
        vr::VRInputComponentHandle_t *pHandle) override {
        return Register(ulContainer, pchName, false, false, pHandle);
    }

    vr::EVRInputError UpdateBooleanComponent(
        vr::VRInputComponentHandle_t ulComponent, bool bNewValue, double fTimeOffset) override {
        auto it = m_components.find(ulComponent);
        if (it == m_components.end()) {
            return vr::VRInputError_InvalidHandle;
        }
        it->second.bool_val = bNewValue;
        if (g_trace_replay) {
            std::printf("bool %llu %s %d %a\n", static_cast<unsigned long long>(it->second.container),
                        it->second.path.c_str(), static_cast<int>(bNewValue), fTimeOffset);
        }
        return vr::VRInputError_None;
    }

    vr::EVRInputError CreateScalarComponent(
        vr::PropertyContainerHandle_t ulContainer,
        const char *pchName,
        vr::VRInputComponentHandle_t *pHandle,
        vr::EVRScalarType eType,
        vr::EVRScalarUnits eUnits) override {
        (void)eType;
        (void)eUnits;
        return Register(ulContainer, pchName, true, false, pHandle);
    }

    vr::EVRInputError UpdateScalarComponent(
        vr::VRInputComponentHandle_t ulComponent, float fNewValue, double fTimeOffset) override {
        auto it = m_components.find(ulComponent);
        if (it == m_components.end()) {
            return vr::VRInputError_InvalidHandle;
        }
        it->second.scalar_val = fNewValue;
        if (g_trace_replay) {
            std::printf("scalar %llu %s %a %a\n", static_cast<unsigned long long>(it->second.container),
                        it->second.path.c_str(), static_cast<double>(fNewValue), fTimeOffset);
        }
        return vr::VRInputError_None;
    }

    vr::EVRInputError CreateHapticComponent(
        vr::PropertyContainerHandle_t ulContainer,
        const char *pchName,
        vr::VRInputComponentHandle_t *pHandle) override {
        return Register(ulContainer, pchName, false, true, pHandle);
    }

    vr::EVRInputError CreateSkeletonComponent(
        vr::PropertyContainerHandle_t, const char *, const char *, const char *,
        vr::EVRSkeletalTrackingLevel, const vr::VRBoneTransform_t *, uint32_t,
        vr::VRInputComponentHandle_t *) override {
        return vr::VRInputError_None;
    }

    vr::EVRInputError UpdateSkeletonComponent(
        vr::VRInputComponentHandle_t, vr::EVRSkeletalMotionRange,
        const vr::VRBoneTransform_t *, uint32_t) override {
        return vr::VRInputError_None;
    }

    vr::EVRInputError CreatePoseComponent(
        vr::PropertyContainerHandle_t, const char *, vr::VRInputComponentHandle_t *) override {
        return vr::VRInputError_None;
    }

    vr::EVRInputError UpdatePoseComponent(
        vr::VRInputComponentHandle_t, const vr::HmdMatrix34_t *, double) override {
        return vr::VRInputError_None;
    }

    vr::EVRInputError CreateEyeTrackingComponent(
        vr::PropertyContainerHandle_t, const char *, vr::VRInputComponentHandle_t *) override {
        return vr::VRInputError_None;
    }

    vr::EVRInputError UpdateEyeTrackingComponent(
        vr::VRInputComponentHandle_t, const vr::VREyeTrackingData_t *, double) override {
        return vr::VRInputError_None;
    }

    bool HasComponent(uint32_t dev, const std::string &path) const {
        auto c = static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev);
        for (const auto &kv : m_components) {
            if (kv.second.container == c && kv.second.path == path) {
                return true;
            }
        }
        return false;
    }

    bool GetBool(uint32_t dev, const std::string &path, bool &out) const {
        auto c = static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev);
        for (const auto &kv : m_components) {
            if (kv.second.container == c && kv.second.path == path && !kv.second.is_scalar) {
                out = kv.second.bool_val;
                return true;
            }
        }
        return false;
    }

    bool GetScalar(uint32_t dev, const std::string &path, float &out) const {
        auto c = static_cast<vr::PropertyContainerHandle_t>(0x1000u + dev);
        for (const auto &kv : m_components) {
            if (kv.second.container == c && kv.second.path == path && kv.second.is_scalar) {
                out = kv.second.scalar_val;
                return true;
            }
        }
        return false;
    }

private:
    vr::EVRInputError Register(
        vr::PropertyContainerHandle_t container,
        const char *name,
        bool is_scalar,
        bool is_haptic,
        vr::VRInputComponentHandle_t *pHandle) {
        if (name == nullptr || pHandle == nullptr) {
            return vr::VRInputError_InvalidParam;
        }
        vr::VRInputComponentHandle_t h = m_next_handle++;
        InputComponentRecord rec;
        rec.container = container;
        rec.path = name;
        rec.is_scalar = is_scalar;
        rec.is_haptic = is_haptic;
        m_components[h] = rec;
        *pHandle = h;
        return vr::VRInputError_None;
    }

    vr::VRInputComponentHandle_t m_next_handle = 1;
    std::map<vr::VRInputComponentHandle_t, InputComponentRecord> m_components;
};

struct RegisteredDevice {
    uint32_t id = 0;
    std::string serial;
    vr::ETrackedDeviceClass cls = vr::TrackedDeviceClass_Invalid;
    vr::ITrackedDeviceServerDriver *driver = nullptr;
    vr::DriverPose_t last_pose = {};
    uint64_t pose_updates = 0;
};

class MockVRServerDriverHost final : public vr::IVRServerDriverHost {
public:
    bool TrackedDeviceAdded(
        const char *pchDeviceSerialNumber,
        vr::ETrackedDeviceClass eDeviceClass,
        vr::ITrackedDeviceServerDriver *pDriver) override {
        if (pchDeviceSerialNumber == nullptr || pDriver == nullptr) {
            return false;
        }
        RegisteredDevice rd;
        rd.id = static_cast<uint32_t>(m_devices.size());
        rd.serial = pchDeviceSerialNumber;
        rd.cls = eDeviceClass;
        rd.driver = pDriver;
        m_devices.push_back(rd);
        return pDriver->Activate(rd.id) == vr::VRInitError_None;
    }

    void TrackedDevicePoseUpdated(
        uint32_t unWhichDevice, const vr::DriverPose_t &newPose, uint32_t unPoseStructSize) override {
        if (unWhichDevice < m_devices.size() && unPoseStructSize == sizeof(vr::DriverPose_t)) {
            m_devices[unWhichDevice].last_pose = newPose;
            m_devices[unWhichDevice].pose_updates++;
            if (g_trace_replay) {
                std::printf("pose %u %d %d %d %a\n", unWhichDevice,
                            static_cast<int>(newPose.deviceIsConnected),
                            static_cast<int>(newPose.poseIsValid),
                            static_cast<int>(newPose.result), newPose.poseTimeOffset);
            }
        }
    }

    void VsyncEvent(double) override {}
    void VendorSpecificEvent(uint32_t, vr::EVREventType, const vr::VREvent_Data_t &, double) override {}
    bool IsExiting() override { return false; }
    bool PollNextEvent(vr::VREvent_t *, uint32_t) override { return false; }
    void GetRawTrackedDevicePoses(float, vr::TrackedDevicePose_t *, uint32_t) override {}
    void RequestRestart(const char *, const char *, const char *, const char *) override {}
    uint32_t GetFrameTimings(vr::Compositor_FrameTiming *, uint32_t) override { return 0; }
    void SetDisplayEyeToHead(uint32_t, const vr::HmdMatrix34_t &, const vr::HmdMatrix34_t &) override {}
    void SetDisplayProjectionRaw(uint32_t, const vr::HmdRect2_t &, const vr::HmdRect2_t &) override {}
    void SetRecommendedRenderTargetSize(uint32_t, uint32_t, uint32_t) override {}

    std::vector<RegisteredDevice> m_devices;
};

class MockVRDriverContext final : public vr::IVRDriverContext {
public:
    MockVRDriverContext(
        MockVRServerDriverHost *host, MockVRProperties *props, MockVRDriverInput *input)
        : m_host(host), m_props(props), m_input(input) {}

    void *GetGenericInterface(const char *pchInterfaceVersion, vr::EVRInitError *peError) override {
        if (peError != nullptr) {
            *peError = vr::VRInitError_None;
        }
        if (std::strcmp(pchInterfaceVersion, vr::IVRServerDriverHost_Version) == 0) {
            return m_host;
        }
        if (std::strcmp(pchInterfaceVersion, vr::IVRProperties_Version) == 0) {
            return m_props;
        }
        if (std::strcmp(pchInterfaceVersion, vr::IVRDriverInput_Version) == 0) {
            return m_input;
        }
        if (peError != nullptr) {
            *peError = vr::VRInitError_Init_InterfaceNotFound;
        }
        return nullptr;
    }

    vr::DriverHandle_t GetDriverHandle() override { return 0x42; }

private:
    MockVRServerDriverHost *m_host;
    MockVRProperties *m_props;
    MockVRDriverInput *m_input;
};

// Build one fixture-only 200-byte ble_mcu radio packet (0x5A framing).
static void build_blemcu_fixture(
    uint8_t out_pkt[200],
    uint64_t station_time_us,
    int device_id,
    const std::vector<uint32_t> &imu_offsets_us,
    uint8_t trigger,
    uint8_t stick_y,
    uint8_t stick_x,
    uint8_t grip,
    uint8_t buttons,
    uint8_t touch,
    uint8_t battery_level) {
    std::memset(out_pkt, 0, 200);
    out_pkt[0] = FRICO_PICO4_BLEMCU_MAGIC;
    out_pkt[1] = 2;
    write_le32(out_pkt + 4, static_cast<uint32_t>(station_time_us & 0xffffffffULL));
    write_le32(out_pkt + 8, static_cast<uint32_t>((station_time_us >> 32) & 0xffffffffULL));

    size_t pos = 13;
    for (uint32_t off : imu_offsets_us) {
        out_pkt[pos + 0] = 21;
        out_pkt[pos + 1] = 0;
        out_pkt[pos + 2] = static_cast<uint8_t>((device_id & 0x3f) | 0x80);
        write_le16(out_pkt + pos + 3, static_cast<uint16_t>(off));
        write_le16(out_pkt + pos + 5, 100);
        write_le16(out_pkt + pos + 11, 1024);
        pos += 21;
    }

    out_pkt[pos + 0] = 9;
    out_pkt[pos + 1] = 1;
    out_pkt[pos + 2] = static_cast<uint8_t>(device_id & 0x3f);
    out_pkt[pos + 3] = trigger;
    out_pkt[pos + 4] = stick_y; // Y precedes X on wire
    out_pkt[pos + 5] = stick_x;
    out_pkt[pos + 6] = grip;
    out_pkt[pos + 7] = buttons;
    out_pkt[pos + 8] = touch;
    pos += 9;

    out_pkt[pos + 0] = 4;
    out_pkt[pos + 1] = 2;
    out_pkt[pos + 2] = static_cast<uint8_t>(device_id & 0x3f);
    out_pkt[pos + 3] = battery_level;
    pos += 4;

    out_pkt[12] = static_cast<uint8_t>(pos - 13);
}

static int g_failures = 0;

static void check(bool cond, const char *msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        g_failures++;
    }
}

static void push_slam_pose(FricoPico4SlamFeed *feed, const FricoPico4SlamFeedPose &pose) {
    uint64_t idx = __atomic_load_n(&feed->poses_written, __ATOMIC_RELAXED);
    feed->poses[idx % FRICO_PICO4_SLAM_FEED_POSES] = pose;
    __atomic_store_n(&feed->poses_written, idx + 1u, __ATOMIC_RELEASE);
}

static void test_replay_edges(
    vr::IServerTrackedDeviceProvider &provider, MockVRServerDriverHost &host,
    const MockVRDriverInput &input, const MockVRProperties &props, const std::string &ble_path) {
    auto &left = host.m_devices[1];
    auto &right = host.m_devices[2];
    auto frame = [&](const char *label, const char *now) {
        if (g_trace_replay) {
            std::printf("frame %s %s\n", label, now);
        }
        setenv("FRICO_PICO4_TEST_NOW_NS", now, 1);
        provider.RunFrame();
        for (auto *hand : {&left, &right}) {
            char status[160] = {};
            hand->driver->DebugRequest("status", status, sizeof(status));
            if (g_trace_replay) {
                std::printf("status %u %s\n", hand->id, status);
            }
        }
    };
    auto append = [&](const uint8_t *data, size_t size) {
        int fd = open(ble_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
        check(fd >= 0 && write(fd, data, size) == static_cast<ssize_t>(size), "append synthetic replay data");
        if (fd >= 0) {
            close(fd);
        }
    };
    auto left_status = [&](const char *expected) {
        char status[160] = {};
        left.driver->DebugRequest("status", status, sizeof(status));
        return std::strcmp(status, expected) == 0;
    };

    auto left_updates = left.pose_updates;
    auto right_updates = right.pose_updates;
    frame("repeated-eof", "10230000000");
    check(left.pose_updates == left_updates && right.pose_updates == right_updates,
          "EOF timeout publishes only one disconnect per hand");

    uint8_t packet[200], other[200];
    build_blemcu_fixture(packet, 11000000, FRICO_PICO4_BLEMCU_LEFT, {2000, 2000, 0},
                        200, 128, 128, 0, FRICO_PICO4_BTN_AX, 0, 3);
    build_blemcu_fixture(other, 11000000, FRICO_PICO4_BLEMCU_RIGHT, {1000},
                        0, 128, 128, 0, FRICO_PICO4_BTN_BY, 0, 4);
    std::memcpy(packet + 13 + packet[12], other + 13, other[12]);
    packet[12] += other[12];
    append(packet, sizeof(packet));
    frame("both-reconnect", "11000000000");
    check(left.last_pose.deviceIsConnected && right.last_pose.deviceIsConnected &&
              !left.last_pose.poseIsValid && !right.last_pose.poseIsValid,
          "both hands reconnect on one packet without synthesized poses");
    check(left_status("fixture=1 connected=1 pose_valid=0 accepted_imu=2 rejected_imu=1"),
          "duplicate IMU rejected and equal-now IMU dropped without counting rejection");

    build_blemcu_fixture(packet, 11000000, FRICO_PICO4_BLEMCU_LEFT, {2000, 1000},
                        30, 128, 128, 0, FRICO_PICO4_BTN_BY, 0, 6);
    append(packet, sizeof(packet));
    frame("equal-packet-time", "11020000000");
    bool button = false;
    float battery = 0.0f;
    check(input.GetBool(1, "/input/y/click", button) && button &&
              props.GetFloat(1, vr::Prop_DeviceBatteryPercentage_Float, battery) && near(battery, 0.6),
          "equal packet time updates keys and ignores invalid battery");
    check(left_status("fixture=1 connected=1 pose_valid=0 accepted_imu=3 rejected_imu=2"),
          "equal packet time preserves strict IMU ordering");

    build_blemcu_fixture(packet, 10999500, FRICO_PICO4_BLEMCU_LEFT, {0},
                        255, 255, 255, 255, FRICO_PICO4_BTN_AX, 0, 5);
    append(packet, sizeof(packet));
    frame("backward-packet-new-imu", "11030000000");
    check(left_status("fixture=1 connected=1 pose_valid=0 accepted_imu=4 rejected_imu=2") &&
              near(left.last_pose.poseTimeOffset, -0.0305) &&
              input.GetBool(1, "/input/y/click", button) && button &&
              props.GetFloat(1, vr::Prop_DeviceBatteryPercentage_Float, battery) && near(battery, 0.6),
          "older packet can refresh on newer IMU, but cannot roll back keys/battery");

    left_updates = left.pose_updates;
    right_updates = right.pose_updates;
    build_blemcu_fixture(packet, 11100000, FRICO_PICO4_BLEMCU_LEFT, {},
                        255, 255, 255, 255, FRICO_PICO4_BTN_AX, 0, 5);
    append(packet, 100); // well-formed record section, but not a complete transport frame
    frame("short-read", "11100000000");
    frame("one-ns-before-timeout", "11199999999");
    check(left.pose_updates == left_updates && right.pose_updates == right_updates &&
              left.last_pose.deviceIsConnected && right.last_pose.deviceIsConnected,
          "short read does not publish; packet age still below 200 ms");
    frame("exact-timeout", "11200000000");
    frame("timeout-once", "11200000001");
    check(left.pose_updates == left_updates + 1 && right.pose_updates == right_updates + 1 &&
              !left.last_pose.deviceIsConnected && !right.last_pose.deviceIsConnected &&
              !left.last_pose.poseIsValid && !right.last_pose.poseIsValid &&
              input.GetBool(1, "/input/y/click", button) && !button,
          "exact 200 ms packet age releases once despite more recent receive time");

    build_blemcu_fixture(packet, 12000000, FRICO_PICO4_BLEMCU_LEFT, {},
                        255, 128, 128, 0, FRICO_PICO4_BTN_AX, 0, 5);
    packet[12] -= 4; // omit the trailing battery record
    append(packet, sizeof(packet));
    frame("keys-only-reconnect", "12000000000");
    check(left.last_pose.deviceIsConnected && !left.last_pose.poseIsValid,
          "keys alone reconnect without tracking");
    left_updates = left.pose_updates;
    frame("backward-clock", "11999999999");
    frame("backward-clock-once", "11999999998");
    check(left.pose_updates == left_updates + 1 && !left.last_pose.deviceIsConnected &&
              input.GetBool(1, "/input/x/click", button) && !button,
          "backward clock disconnects and releases the hand once");

    left.driver->Deactivate();
    append(packet, sizeof(packet));
    frame("inactive-hand", "12000000000");
    check(left.pose_updates == left_updates + 1 && !left.last_pose.poseIsValid &&
              input.GetBool(1, "/input/x/click", button) && !button,
          "inactive hand ignores a fresh replay frame");

    build_blemcu_fixture(packet, 12500000, FRICO_PICO4_BLEMCU_RIGHT, {},
                        0, 128, 128, 0, 0, 0, 6);
    std::memmove(packet + 13, packet + 22, 4); // retain only the battery record
    packet[12] = 4;
    append(packet, sizeof(packet));
    frame("invalid-battery-only", "12500000000");
    check(right.last_pose.deviceIsConnected && !right.last_pose.poseIsValid &&
              props.GetFloat(2, vr::Prop_DeviceBatteryPercentage_Float, battery) && near(battery, 0.8),
          "invalid battery data refreshes liveness without publishing a charge value");
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4 || (argc == 4 && std::strcmp(argv[3], "--trace") != 0)) {
        std::fprintf(stderr, "Usage: %s <libfrico_pico4_openvr_bridge.so> <scratch_dir> [--trace]\n", argv[0]);
        return 2;
    }
    g_trace_replay = argc == 4;

    const std::string so_path = argv[1];
    const std::string scratch = argv[2];
    const std::string shm_path = scratch + "/fixture_pico4_slam.shm";
    const std::string ble_path = scratch + "/fixture_pico4_blemcu.bin";

    // 1. Create fixture-only mmap'd pico4_slam_feed SHM file
    int shm_fd = open(shm_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    check(shm_fd >= 0, "create fixture SHM file");
    check(ftruncate(shm_fd, static_cast<off_t>(sizeof(FricoPico4SlamFeed))) == 0, "size fixture SHM");
    auto *feed = static_cast<FricoPico4SlamFeed *>(
        mmap(nullptr, sizeof(FricoPico4SlamFeed), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
    check(feed != MAP_FAILED, "mmap fixture SHM");
    close(shm_fd);
    if (feed == MAP_FAILED) {
        return 1;
    }
    std::memset(feed, 0, sizeof(*feed));
    feed->magic = FRICO_PICO4_SLAM_FEED_MAGIC;
    feed->version = 1;
    feed->generation = 7;

    // 2. Create fixture-only ble_mcu binary packet stream:
    //    pkt 0: Left at 10.000s (valid at now=10.000s; IMU#1 offset 0 -> future -> dropped)
    //    pkt 1: Right at 10.010s (valid at now=10.015s; IMU#1 duplicate -> rejected)
    //    pkt 2: Right at 12.000s (future when read at now=10.015s -> MUST be rejected!)
    //    followed by EOF to test automatic timeout aging-out without manual DebugRequest!
    uint8_t pkt_left[200];
    uint8_t pkt_right[200];
    uint8_t pkt_future_right[200];
    build_blemcu_fixture(
        pkt_left,
        10000000ULL,
        FRICO_PICO4_BLEMCU_LEFT,
        {2000u, 0u},
        255u, // trigger 1.0
        255u, // stick_y +1.0 (wire byte 1)
        0u,   // stick_x -1.0 clamped (wire byte 2)
        128u, // grip ~0.502
        static_cast<uint8_t>(FRICO_PICO4_BTN_AX | FRICO_PICO4_BTN_APP | FRICO_PICO4_BTN_TRIGGER),
        static_cast<uint8_t>(FRICO_PICO4_TOUCH_AX | FRICO_PICO4_TOUCH_TRIGGER),
        4u // battery 4/5 = 0.8
    );
    build_blemcu_fixture(
        pkt_right,
        10010000ULL,
        FRICO_PICO4_BLEMCU_RIGHT,
        {5000u, 5000u},
        0u,   // trigger 0.0
        128u, // stick_y 0.0
        255u, // stick_x +1.0
        255u, // grip 1.0
        static_cast<uint8_t>(FRICO_PICO4_BTN_BY | FRICO_PICO4_BTN_HOME | FRICO_PICO4_BTN_GRIP),
        static_cast<uint8_t>(FRICO_PICO4_TOUCH_BY | FRICO_PICO4_TOUCH_STICK),
        1u // battery 1/5 = 0.2
    );
    build_blemcu_fixture(
        pkt_future_right,
        12000000ULL, // 2s in the future relative to now=10.015s!
        FRICO_PICO4_BLEMCU_RIGHT,
        {1000u},
        255u, 255u, 255u, 255u,
        static_cast<uint8_t>(FRICO_PICO4_BTN_AX),
        0u,
        5u
    );
    int ble_fd = open(ble_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    check(ble_fd >= 0, "create fixture ble_mcu file");
    check(write(ble_fd, pkt_left, sizeof(pkt_left)) == sizeof(pkt_left), "write left fixture");
    check(write(ble_fd, pkt_right, sizeof(pkt_right)) == sizeof(pkt_right), "write right fixture");
    check(write(ble_fd, pkt_future_right, sizeof(pkt_future_right)) == sizeof(pkt_future_right),
          "write future right fixture");
    close(ble_fd);

    setenv("FRICO_PICO4_SLAM_SHM", shm_path.c_str(), 1);
    setenv("FRICO_PICO4_BLEMCU_FILE", ble_path.c_str(), 1);
    setenv("FRICO_PICO4_TEST_NOW_NS", "10000000000", 1);
    unsetenv("FRICO_PICO4_PREDICT_NS");
    unsetenv("FRICO_PICO4_ALLOW_TEST_FIXTURE");

    // 3. Load OpenVR fixture shared object via dlopen + HmdDriverFactory
    void *dl = dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    check(dl != nullptr, "dlopen libfrico_pico4_openvr_bridge.so");
    if (dl == nullptr) {
        std::fprintf(stderr, "dlopen error: %s\n", dlerror());
        munmap(feed, sizeof(*feed));
        return 1;
    }

    using FactoryFn = void *(*)(const char *, int *);
    FactoryFn factory = nullptr;
    void *sym = dlsym(dl, "HmdDriverFactory");
    std::memcpy(&factory, &sym, sizeof(factory));
    check(factory != nullptr, "dlsym HmdDriverFactory");

    int rc = 0;
    void *bad_iface = factory("IVRNonExistent_999", &rc);
    check(bad_iface == nullptr && rc == vr::VRInitError_Init_InterfaceNotFound,
          "unknown OpenVR interface returns InterfaceNotFound");

    auto *provider = static_cast<vr::IServerTrackedDeviceProvider *>(
        factory(vr::IServerTrackedDeviceProvider_Version, &rc));
    check(provider != nullptr && rc == vr::VRInitError_None,
          "HmdDriverFactory returned IServerTrackedDeviceProvider_004");

    MockVRServerDriverHost host;
    MockVRProperties props;
    MockVRDriverInput input;
    MockVRDriverContext ctx(&host, &props, &input);

    // 4. Activation safety guard: MUST refuse Init() without explicit opt-in
    check(provider->Init(&ctx) == vr::VRInitError_Driver_Failed,
          "fixture refuses activation without FRICO_PICO4_ALLOW_TEST_FIXTURE=1");
    check(host.m_devices.empty(), "no devices added when activation refused");

    setenv("FRICO_PICO4_ALLOW_TEST_FIXTURE", "1", 1);
    check(provider->Init(&ctx) == vr::VRInitError_None, "provider->Init succeeded with explicit fixture opt-in");
    check(host.m_devices.size() == 3u, "registered fixture HMD + left + right controllers");

    // 5. Verify fixture does NOT advertise real display hardware or framerate control
    auto *disp = static_cast<vr::IVRDisplayComponent *>(
        host.m_devices[0].driver->GetComponent(vr::IVRDisplayComponent_Version));
    check(disp != nullptr, "HMD exposes IVRDisplayComponent_003");
    if (disp != nullptr) {
        check(!disp->IsDisplayRealDisplay(), "fixture IsDisplayRealDisplay() == false");
        int32_t wx = -1, wy = -1;
        uint32_t ww = 0, wh = 0, rw = 0, rh = 0, ex = 0, ey = 0, ew = 0, eh = 0;
        disp->GetWindowBounds(&wx, &wy, &ww, &wh);
        check(wx == 0 && wy == 0 && ww == 4320 && wh == 2160, "HMD nominal window bounds 4320x2160");
        disp->GetRecommendedRenderTargetSize(&rw, &rh);
        check(rw == 2160 && rh == 2160, "single-eye nominal render target 2160x2160");
        disp->GetEyeOutputViewport(vr::Eye_Right, &ex, &ey, &ew, &eh);
        check(ex == 2160 && ey == 0 && ew == 2160 && eh == 2160, "right eye viewport offset 2160");
        vr::HmdVector2_t inv = {0.0f, 0.0f};
        check(disp->ComputeInverseDistortion(&inv, vr::Eye_Left, 1, 0.25f, 0.75f) &&
                  near(inv.v[0], 0.25) && near(inv.v[1], 0.75),
              "ComputeInverseDistortion valid UV round-trip");
        check(!disp->ComputeInverseDistortion(&inv, vr::Eye_Left, 3, 0.5f, 0.5f),
              "ComputeInverseDistortion rejects invalid channel 3");
    }

    bool supports_rate_change = true;
    std::string track_sys;
    check(props.GetBool(0, vr::Prop_DisplaySupportsRuntimeFramerateChange_Bool, supports_rate_change) &&
              !supports_rate_change,
          "fixture must NOT advertise runtime framerate control");
    check(props.GetString(0, vr::Prop_TrackingSystemName_String, track_sys) &&
              track_sys == "frico_fixture_pico4",
          "fixture uses non-production tracking system name");

    // 6. Verify controller contract properties & hand-isolated IVRDriverInput_005 components
    std::string l_type, r_type, l_prof;
    int32_t l_role = 0, r_role = 0;
    check(props.GetString(1, vr::Prop_ControllerType_String, l_type) && l_type == "pico_controller",
          "left controller_type == pico_controller");
    check(props.GetString(2, vr::Prop_ControllerType_String, r_type) && r_type == "pico_controller",
          "right controller_type == pico_controller");
    check(props.GetString(1, vr::Prop_InputProfilePath_String, l_prof) &&
              l_prof == "{monado}/input/pico4_controller_profile.json",
          "input profile path matches upstream monado-steamvr-pico-controller.patch");
    check(props.GetInt32(1, vr::Prop_ControllerRoleHint_Int32, l_role) &&
              l_role == vr::TrackedControllerRole_LeftHand,
          "left role hint");
    check(props.GetInt32(2, vr::Prop_ControllerRoleHint_Int32, r_role) &&
              r_role == vr::TrackedControllerRole_RightHand,
          "right role hint");
    check(input.HasComponent(1, "/input/x/click") && !input.HasComponent(1, "/input/a/click"),
          "left controller isolates X/Y from A/B");
    check(input.HasComponent(2, "/input/a/click") && !input.HasComponent(2, "/input/x/click"),
          "right controller isolates A/B from X/Y");
    check(input.HasComponent(1, "/output/haptic") && input.HasComponent(2, "/output/haptic"),
          "both controllers expose /output/haptic");

    // 7. Frame 1: HMD pose 10ms old, predict=0 -> poseTimeOffset == -0.010s; Left packet arrives
    FricoPico4SlamFeedPose p1;
    std::memset(&p1, 0, sizeof(p1));
    p1.ts_ns = 9990000000LL; // 10ms older than now=10.000s
    p1.position[0] = 1.5;
    p1.position[1] = 0.2;
    p1.position[2] = -0.4;
    p1.orientation[0] = 1.0;
    p1.confidence = 1;
    push_slam_pose(feed, p1);

    provider->RunFrame();

    const auto &hmd_p1 = host.m_devices[0].last_pose;
    check(hmd_p1.poseIsValid && hmd_p1.result == vr::TrackingResult_Running_OK,
          "HMD pose 1 tracked and valid");
    check(near(hmd_p1.poseTimeOffset, -0.010),
          "HMD poseTimeOffset reflects -10ms sample age when predict=0");
    check(near(hmd_p1.vecPosition[0], -0.2) && near(hmd_p1.vecPosition[1], 1.5) &&
              near(hmd_p1.vecPosition[2], -0.4),
          "HMD body-to-OpenVR position transform (-y, x, z)");
    check(quat_near(hmd_p1.qRotation, 1.0, 0.0, 0.0, 0.0), "HMD identity orientation");

    // Regression check: Left controller inputs active, connected=true, NEVER claims fabricated tracked pose!
    float fval = 0.0f;
    bool bval = false;
    check(host.m_devices[1].last_pose.deviceIsConnected, "left controller connected on fresh ble_mcu");
    check(!host.m_devices[1].last_pose.poseIsValid &&
              host.m_devices[1].last_pose.result == vr::TrackingResult_Running_OutOfRange,
          "left controller MUST NOT claim fabricated hand pose as tracked without optical tracker");
    check(near(host.m_devices[1].last_pose.vecPosition[0], 0.0) &&
              near(host.m_devices[1].last_pose.vecPosition[1], 0.0) &&
              near(host.m_devices[1].last_pose.vecPosition[2], 0.0),
          "left controller has no fabricated non-zero static hand position");
    check(input.GetScalar(1, "/input/trigger/value", fval) && near(fval, 1.0), "left trigger value == 1.0");
    check(input.GetBool(1, "/input/trigger/click", bval) && bval, "left trigger click");
    check(input.GetScalar(1, "/input/joystick/y", fval) && near(fval, 1.0), "left stick Y == +1.0 (wire byte 1)");
    check(input.GetScalar(1, "/input/joystick/x", fval) && near(fval, -1.0), "left stick X == -1.0 clamped");
    check(input.GetBool(1, "/input/x/click", bval) && bval, "left X click");
    check(input.GetBool(1, "/input/menu/click", bval) && bval, "left menu click");
    check(input.GetBool(1, "/input/system/click", bval) && bval, "left system click maps to menu");
    check(props.GetFloat(1, vr::Prop_DeviceBatteryPercentage_Float, fval) && near(fval, 0.8),
          "left battery 4/5 -> 0.8");
    char dbg[160] = {};
    host.m_devices[1].driver->DebugRequest("status", dbg, sizeof(dbg));
    check(std::strstr(dbg, "accepted_imu=1") != nullptr && std::strstr(dbg, "pose_valid=0") != nullptr,
          "left controller accepted 1 IMU, dropped future IMU, pose_valid=0");

    // 8. Frame 2: +90 deg yaw + 10ms prediction (age=5ms -> poseTimeOffset=+0.005s) + Right packet
    const double s45 = std::sqrt(0.5);
    FricoPico4SlamFeedPose p2;
    std::memset(&p2, 0, sizeof(p2));
    p2.ts_ns = 10010000000LL; // age = 5ms at now=10.015s
    p2.position[0] = 1.6;
    p2.orientation[0] = s45;
    p2.orientation[1] = s45;
    p2.velocity[2] = -2.0;
    p2.confidence = 1;
    push_slam_pose(feed, p2);

    setenv("FRICO_PICO4_TEST_NOW_NS", "10015000000", 1);
    setenv("FRICO_PICO4_PREDICT_NS", "10000000", 1); // 10ms prediction -> offset = +10ms - 5ms = +5ms
    provider->RunFrame();

    const auto &hmd_p2 = host.m_devices[0].last_pose;
    check(hmd_p2.poseIsValid, "HMD pose 2 valid");
    check(near(hmd_p2.poseTimeOffset, 0.005),
          "HMD poseTimeOffset == +5ms (10ms prediction - 5ms sample age)");
    check(quat_near(hmd_p2.qRotation, s45, 0.0, s45, 0.0),
          "HMD +90 deg body-X yaw maps to +90 deg OpenVR-Y yaw");
    check(near(hmd_p2.vecPosition[1], 1.6) && near(hmd_p2.vecPosition[2], -0.02),
          "HMD forward velocity prediction applied over 10 ms");

    check(host.m_devices[2].last_pose.deviceIsConnected && !host.m_devices[2].last_pose.poseIsValid,
          "right controller connected with poseIsValid=false (no optical pose)");
    check(input.GetScalar(2, "/input/grip/value", fval) && near(fval, 1.0), "right grip value == 1.0");
    check(input.GetBool(2, "/input/b/click", bval) && bval, "right B click");
    check(input.GetBool(2, "/input/pico/click", bval) && bval, "right PICO/Home click");
    check(input.GetBool(2, "/input/system/click", bval) && bval, "right system click maps to Home");
    check(props.GetFloat(2, vr::Prop_DeviceBatteryPercentage_Float, fval) && near(fval, 0.2),
          "right battery 1/5 -> 0.2");
    host.m_devices[2].driver->DebugRequest("status", dbg, sizeof(dbg));
    check(std::strstr(dbg, "accepted_imu=1 rejected_imu=1") != nullptr,
          "right controller accepted 1 IMU and rejected 1 duplicate timestamp");

    // 9. Frame 3: Clamped prediction regression (request 250ms -> clamped to 100ms; age=5ms -> +0.095s)
    //    AND reads pkt_future_right (12.000s > now=10.015s -> MUST be rejected, A stays false!)
    setenv("FRICO_PICO4_PREDICT_NS", "250000000", 1);
    provider->RunFrame();
    check(host.m_devices[0].last_pose.poseIsValid &&
              near(host.m_devices[0].last_pose.poseTimeOffset, 0.095) &&
              near(host.m_devices[0].last_pose.vecPosition[2], -0.20),
          "clamped prediction reports actual 100ms - 5ms = +0.095s poseTimeOffset");
    check(input.GetBool(2, "/input/a/click", bval) && !bval,
          "future ble_mcu controller packet (12s > 10.015s) rejected");

    // 10. Future head pose regression (ts_ns > now_ns MUST be rejected!)
    unsetenv("FRICO_PICO4_PREDICT_NS");
    FricoPico4SlamFeedPose p_future = p2;
    p_future.ts_ns = 10050000000LL; // 35ms in the future relative to now=10.015s
    push_slam_pose(feed, p_future);
    provider->RunFrame();
    check(!host.m_devices[0].last_pose.poseIsValid &&
              host.m_devices[0].last_pose.result == vr::TrackingResult_Running_OutOfRange,
          "future head pose rejected");

    // 11. Stale head pose regression (age >= 500ms MUST be rejected!)
    FricoPico4SlamFeedPose p_stale = p2;
    p_stale.ts_ns = 9500000000LL; // 515ms old at now=10.015s
    push_slam_pose(feed, p_stale);
    provider->RunFrame();
    check(!host.m_devices[0].last_pose.poseIsValid &&
              host.m_devices[0].last_pose.result == vr::TrackingResult_Running_OutOfRange,
          "stale head pose (>= 500ms) rejected");

    // 12. Room relocalization (+90 deg yaw about body +X + shift)
    feed->room_yaw = M_PI / 2.0;
    feed->room_t[0] = 0.1;
    feed->room_t[1] = 0.5;
    feed->room_t[2] = -0.2;
    feed->room_generation = feed->generation;
    __atomic_store_n(&feed->room_state, 1u, __ATOMIC_RELEASE);

    FricoPico4SlamFeedPose p3;
    std::memset(&p3, 0, sizeof(p3));
    p3.ts_ns = 10014000000LL;
    p3.position[0] = 1.0;
    p3.position[1] = 1.0;
    p3.position[2] = 0.0;
    p3.orientation[0] = 1.0;
    p3.confidence = 1;
    push_slam_pose(feed, p3);
    provider->RunFrame();

    const auto &hmd_p3 = host.m_devices[0].last_pose;
    check(hmd_p3.poseIsValid && near(hmd_p3.vecPosition[0], -0.5) &&
              near(hmd_p3.vecPosition[1], 1.1) && near(hmd_p3.vecPosition[2], 0.8),
          "HMD room relocalization transform matches stock_in_room");

    // 13. Tracking loss (confidence == 0) & corrupt SHM magic
    FricoPico4SlamFeedPose p_lost = p3;
    p_lost.ts_ns = 10015000000LL;
    p_lost.confidence = 0;
    push_slam_pose(feed, p_lost);
    provider->RunFrame();
    check(!host.m_devices[0].last_pose.poseIsValid &&
              host.m_devices[0].last_pose.result == vr::TrackingResult_Running_OutOfRange,
          "HMD tracking loss sets poseIsValid=false & Running_OutOfRange");

    feed->magic = 0xBAD00000ULL;
    provider->RunFrame();
    check(!host.m_devices[0].last_pose.poseIsValid, "corrupt SHM magic rejected");

    // 14. Stopped feed / EOF automatic aging-out regression (NO manual DebugRequest!):
    //     ble_mcu file is now at EOF.
    //     At now = 10.150s (+150ms since left, +140ms since right): still within 200ms -> held.
    setenv("FRICO_PICO4_TEST_NOW_NS", "10150000000", 1);
    provider->RunFrame();
    check(host.m_devices[1].last_pose.deviceIsConnected &&
              input.GetBool(1, "/input/x/click", bval) && bval,
          "left inputs remain active before 200ms staleness timeout");
    check(host.m_devices[2].last_pose.deviceIsConnected &&
              input.GetBool(2, "/input/b/click", bval) && bval,
          "right inputs remain active before 200ms staleness timeout");

    //     At now = 10.220s (+220ms since left, +210ms since right, EOF on fd):
    //     BOTH controllers MUST automatically release all held inputs & disconnect!
    setenv("FRICO_PICO4_TEST_NOW_NS", "10220000000", 1);
    provider->RunFrame();
    check(!host.m_devices[1].last_pose.deviceIsConnected && !host.m_devices[1].last_pose.poseIsValid &&
              host.m_devices[1].last_pose.result == vr::TrackingResult_Uninitialized,
          "left controller automatically disconnects on EOF aging-out (>= 200ms)");
    check(input.GetBool(1, "/input/x/click", bval) && !bval &&
              input.GetScalar(1, "/input/trigger/value", fval) && near(fval, 0.0) &&
              input.GetScalar(1, "/input/joystick/x", fval) && near(fval, 0.0),
          "left held buttons/axes automatically released on EOF aging-out");
    check(!host.m_devices[2].last_pose.deviceIsConnected && !host.m_devices[2].last_pose.poseIsValid &&
              host.m_devices[2].last_pose.result == vr::TrackingResult_Uninitialized,
          "right controller automatically disconnects on EOF aging-out (>= 200ms)");
    check(input.GetBool(2, "/input/b/click", bval) && !bval &&
              input.GetScalar(2, "/input/grip/value", fval) && near(fval, 0.0),
          "right held buttons/axes automatically released on EOF aging-out");

    test_replay_edges(*provider, host, input, props, ble_path);

    // 15. Aim-to-Grip rigid transform & velocity lever arm physics
    FricoPico4RigidTransform raw_tf = {{0.0, 0.0, 0.05}, {0.0, 0.0, 0.0, 1.0}};
    FricoPico4RigidTransform norm_tf;
    check(frico_pico4_validate_aimgrip(&raw_tf, &norm_tf), "valid aim-to-grip accepted");
    FricoPico4RigidTransform bad_tf = {{0.5, 0.0, 0.0}, {0.0, 0.0, 0.0, 1.0}};
    check(!frico_pico4_validate_aimgrip(&bad_tf, &norm_tf), "excessive aim-to-grip offset rejected");

    FricoXrPoseRelation aim;
    std::memset(&aim, 0, sizeof(aim));
    aim.orientation = {0.0, 0.0, 0.0, 1.0};
    aim.position = {1.0, 2.0, 3.0};
    aim.linear_velocity = {0.0, 0.0, 0.0};
    aim.angular_velocity = {0.0, 2.0, 0.0};
    aim.orientation_valid = aim.position_valid = aim.velocity_valid = true;
    FricoXrPoseRelation grip;
    frico_pico4_apply_aimgrip(&norm_tf, &aim, &grip);
    check(near(grip.position.z, 3.05) && near(grip.linear_velocity.x, 0.1),
          "aim-to-grip applies position offset and omega x r linear velocity lever arm");

    provider->Cleanup();
    dlclose(dl);
    munmap(feed, sizeof(*feed));

    if (g_failures > 0) {
        std::fprintf(stderr, "OpenVR fixture regression suite failed (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("PASS: OpenVR 2.18.4 fixture & PICO 4 contract regression suite succeeded\n");
    return 0;
}
