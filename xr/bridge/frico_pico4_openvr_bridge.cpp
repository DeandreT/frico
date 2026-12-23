// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// OFFLINE OPENVR 2.18+ CONTRACT TEST FIXTURE ONLY.
// NOT FOR PRODUCTION HEADSET PATHS OR REAL STEAMVR ACTIVATION.
//
// For native Linux PICO 4 runtime use on Steam Frame OS, use the upstream
// released pico4-monado package (/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so)
// from overpressure/packages. This fixture only replays bounded SHM/ble_mcu
// test feeds through Valve's /usr/include/openvr/openvr_driver.h ABI to verify
// coordinate transforms, input mapping, disconnect aging, and ABI compatibility.
//
// Safety gates:
//   - Refuses Init() unless FRICO_PICO4_ALLOW_TEST_FIXTURE=1 is explicitly set.
//   - Never touches hardware buses (SPI, QMI/QRTR, V4L2, DRM) or advertises
//     real hardware/panel control (IsDisplayRealDisplay=false, no framerate switch).
//   - Never fabricates tracked controller poses (ble_mcu packet replay carries
//     no optical 6DoF tracker, so controller poseIsValid stays false).

#include "frico_pico4_contract.h"

#include <openvr/openvr_driver.h>

#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

static int64_t monotonic_now_ns() {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

static vr::DriverPose_t make_base_pose(bool connected) {
    vr::DriverPose_t pose;
    std::memset(&pose, 0, sizeof(pose));
    pose.qWorldFromDriverRotation = {1.0, 0.0, 0.0, 0.0};
    pose.qDriverFromHeadRotation = {1.0, 0.0, 0.0, 0.0};
    pose.qRotation = {1.0, 0.0, 0.0, 0.0};
    pose.deviceIsConnected = connected;
    pose.poseIsValid = false;
    pose.willDriftInYaw = false;
    pose.shouldApplyHeadModel = false;
    pose.result = connected ? vr::TrackingResult_Running_OutOfRange
                            : vr::TrackingResult_Uninitialized;
    return pose;
}

class FricoPico4FixtureHmd final : public vr::ITrackedDeviceServerDriver,
                                   public vr::IVRDisplayComponent {
public:
    FricoPico4FixtureHmd(vr::IVRServerDriverHost *host, vr::IVRProperties *props)
        : m_host(host), m_props(props), m_pose(make_base_pose(true)) {}

    vr::EVRInitError Activate(uint32_t unObjectId) override {
        m_object_id = unObjectId;
        if (m_props == nullptr) {
            return vr::VRInitError_Driver_Failed;
        }
        vr::CVRPropertyHelpers helper(m_props);
        m_container = m_props->TrackedDeviceToPropertyContainer(unObjectId);

        helper.SetStringProperty(m_container, vr::Prop_TrackingSystemName_String, "frico_fixture_pico4");
        helper.SetStringProperty(m_container, vr::Prop_ModelNumber_String, "PICO 4 (Frico Offline Fixture)");
        helper.SetStringProperty(m_container, vr::Prop_ManufacturerName_String, "Frico Test Fixture");
        helper.SetBoolProperty(m_container, vr::Prop_IsOnDesktop_Bool, false);
        helper.SetFloatProperty(m_container, vr::Prop_UserIpdMeters_Float, 0.064f);
        helper.SetFloatProperty(m_container, vr::Prop_UserHeadToEyeDepthMeters_Float, 0.0f);
        helper.SetFloatProperty(m_container, vr::Prop_DisplayFrequency_Float, 90.0f);
        helper.SetFloatProperty(m_container, vr::Prop_SecondsFromVsyncToPhotons_Float, 1.0f / 90.0f);
        // Test fixture does not own panel hardware and must not advertise runtime framerate control.
        helper.SetBoolProperty(
            m_container, vr::Prop_DisplaySupportsRuntimeFramerateChange_Bool, false);
        // OpenVR reserves universe 0 and 1.
        helper.SetUint64Property(m_container, vr::Prop_CurrentUniverseId_Uint64, 2);

        m_active = true;
        return vr::VRInitError_None;
    }

    void Deactivate() override {
        m_active = false;
        m_object_id = vr::k_unTrackedDeviceIndexInvalid;
    }

    void EnterStandby() override {}

    void *GetComponent(const char *pchComponentNameAndVersion) override {
        if (pchComponentNameAndVersion == nullptr) {
            return nullptr;
        }
        if (std::strcmp(pchComponentNameAndVersion, vr::IVRDisplayComponent_Version) == 0 ||
            std::strcmp(pchComponentNameAndVersion, "IVRDisplayComponent_002") == 0) {
            return static_cast<vr::IVRDisplayComponent *>(this);
        }
        return nullptr;
    }

    void DebugRequest(const char *pchRequest, char *pchResponseBuffer, uint32_t unResponseBufferSize) override {
        if (pchResponseBuffer == nullptr || unResponseBufferSize == 0) {
            return;
        }
        if (pchRequest != nullptr && std::strcmp(pchRequest, "status") == 0) {
            std::snprintf(
                pchResponseBuffer,
                unResponseBufferSize,
                "fixture=1 active=%d valid=%d",
                m_active ? 1 : 0,
                m_pose.poseIsValid ? 1 : 0);
            return;
        }
        pchResponseBuffer[0] = '\0';
    }

    vr::DriverPose_t GetPose() override { return m_pose; }

    // IVRDisplayComponent_003 (nominal pinhole fixture only; never real display hardware)
    void GetWindowBounds(int32_t *pnX, int32_t *pnY, uint32_t *pnWidth, uint32_t *pnHeight) override {
        *pnX = 0;
        *pnY = 0;
        *pnWidth = 4320;
        *pnHeight = 2160;
    }

    bool IsDisplayOnDesktop() override { return false; }
    bool IsDisplayRealDisplay() override { return false; }

    void GetRecommendedRenderTargetSize(uint32_t *pnWidth, uint32_t *pnHeight) override {
        // Single-eye nominal size matching PICO 4 per-eye dimensions (2160x2160).
        *pnWidth = 2160;
        *pnHeight = 2160;
    }

    void GetEyeOutputViewport(
        vr::EVREye eEye, uint32_t *pnX, uint32_t *pnY, uint32_t *pnWidth, uint32_t *pnHeight) override {
        *pnY = 0;
        *pnWidth = 2160;
        *pnHeight = 2160;
        *pnX = (eEye == vr::Eye_Left) ? 0u : 2160u;
    }

    void GetProjectionRaw(
        vr::EVREye eEye, float *pfLeft, float *pfRight, float *pfTop, float *pfBottom) override {
        (void)eEye;
        // Nominal ~105 deg symmetric pinhole FOV (factory lens polynomials are owner-only).
        constexpr float kHalfFovTan = 1.3032254f;
        *pfLeft = -kHalfFovTan;
        *pfRight = kHalfFovTan;
        *pfTop = -kHalfFovTan;
        *pfBottom = kHalfFovTan;
    }

    vr::DistortionCoordinates_t ComputeDistortion(vr::EVREye eEye, float fU, float fV) override {
        (void)eEye;
        vr::DistortionCoordinates_t coords;
        coords.rfRed[0] = fU;
        coords.rfRed[1] = fV;
        coords.rfGreen[0] = fU;
        coords.rfGreen[1] = fV;
        coords.rfBlue[0] = fU;
        coords.rfBlue[1] = fV;
        return coords;
    }

    bool ComputeInverseDistortion(
        vr::HmdVector2_t *pResult, vr::EVREye eEye, uint32_t unChannel, float fU, float fV) override {
        (void)eEye;
        if (pResult == nullptr || unChannel > 2u ||
            !std::isfinite(fU) || !std::isfinite(fV) ||
            fU < 0.0f || fU > 1.0f || fV < 0.0f || fV > 1.0f) {
            return false;
        }
        pResult->v[0] = fU;
        pResult->v[1] = fV;
        return true;
    }

    void UpdateFromSlamFeed(
        const FricoPico4SlamFeed *feed,
        int64_t now_ns,
        int64_t stale_ns,
        int64_t predict_dt_ns) {
        if (!m_active || m_host == nullptr) {
            return;
        }

        vr::DriverPose_t pose = make_base_pose(true);
        FricoPico4SlamFeedPose raw;
        FricoXrPoseRelation rel;

        if (now_ns > 0 &&
            feed != nullptr &&
            frico_pico4_slam_read_latest(feed, &raw) &&
            frico_pico4_slam_to_xr_pose(&raw, nullptr, now_ns, stale_ns, predict_dt_ns, &rel) &&
            rel.orientation_valid && rel.position_valid) {
            pose.poseIsValid = true;
            pose.result = vr::TrackingResult_Running_OK;
            // OpenVR DriverPose_t::poseTimeOffset = (pose_effective_time - PoseUpdated_call_time).
            // Effective pose time is raw.ts_ns + applied_predict_ns, so relative to now_ns:
            //   (raw.ts_ns + applied_predict_ns) - now_ns = applied_predict_ns - sample_age_ns.
            pose.poseTimeOffset =
                static_cast<double>(rel.applied_predict_ns - rel.sample_age_ns) * 1e-9;
            pose.qRotation.w = rel.orientation.w;
            pose.qRotation.x = rel.orientation.x;
            pose.qRotation.y = rel.orientation.y;
            pose.qRotation.z = rel.orientation.z;
            pose.vecPosition[0] = rel.position.x;
            pose.vecPosition[1] = rel.position.y;
            pose.vecPosition[2] = rel.position.z;
            pose.vecVelocity[0] = rel.linear_velocity.x;
            pose.vecVelocity[1] = rel.linear_velocity.y;
            pose.vecVelocity[2] = rel.linear_velocity.z;
            pose.vecAngularVelocity[0] = rel.angular_velocity.x;
            pose.vecAngularVelocity[1] = rel.angular_velocity.y;
            pose.vecAngularVelocity[2] = rel.angular_velocity.z;
        } else {
            pose.poseIsValid = false;
            pose.result = vr::TrackingResult_Running_OutOfRange;
        }

        m_pose = pose;
        m_host->TrackedDevicePoseUpdated(m_object_id, m_pose, sizeof(m_pose));
    }

private:
    vr::IVRServerDriverHost *m_host;
    vr::IVRProperties *m_props;
    vr::PropertyContainerHandle_t m_container = vr::k_ulInvalidPropertyContainer;
    uint32_t m_object_id = vr::k_unTrackedDeviceIndexInvalid;
    bool m_active = false;
    vr::DriverPose_t m_pose;
};

class FricoPico4FixtureController final : public vr::ITrackedDeviceServerDriver {
public:
    FricoPico4FixtureController(
        bool is_left,
        vr::IVRServerDriverHost *host,
        vr::IVRProperties *props,
        vr::IVRDriverInput *input)
        : m_is_left(is_left),
          m_host(host),
          m_props(props),
          m_input(input),
          m_pose(make_base_pose(false)) {
        std::memset(&m_order, 0, sizeof(m_order));
    }

    vr::EVRInitError Activate(uint32_t unObjectId) override {
        m_object_id = unObjectId;
        if (m_props == nullptr || m_input == nullptr) {
            return vr::VRInitError_Driver_Failed;
        }

        vr::CVRPropertyHelpers helper(m_props);
        m_container = m_props->TrackedDeviceToPropertyContainer(unObjectId);

        // Mirrors upstream monado-steamvr-pico-controller.patch contract paths for offline testing.
        helper.SetStringProperty(m_container, vr::Prop_TrackingSystemName_String, "frico_fixture_pico4");
        helper.SetStringProperty(m_container, vr::Prop_ControllerType_String, "pico_controller");
        helper.SetStringProperty(
            m_container,
            vr::Prop_InputProfilePath_String,
            "{monado}/input/pico4_controller_profile.json");
        helper.SetStringProperty(
            m_container,
            vr::Prop_ModelNumber_String,
            m_is_left ? "PICO 4 Left Controller (Offline Fixture)"
                      : "PICO 4 Right Controller (Offline Fixture)");
        helper.SetInt32Property(
            m_container,
            vr::Prop_ControllerRoleHint_Int32,
            m_is_left ? vr::TrackedControllerRole_LeftHand : vr::TrackedControllerRole_RightHand);
        helper.SetBoolProperty(m_container, vr::Prop_DeviceIsWireless_Bool, true);
        helper.SetBoolProperty(m_container, vr::Prop_DeviceProvidesBatteryStatus_Bool, true);

        // Exact IVRDriverInput_005 control table matching AddPico4Controls()
        m_input->CreateScalarComponent(
            m_container, "/input/trigger/value", &m_h_trigger_val,
            vr::VRScalarType_Absolute, vr::VRScalarUnits_NormalizedOneSided);
        m_input->CreateBooleanComponent(m_container, "/input/trigger/click", &m_h_trigger_click);
        m_input->CreateBooleanComponent(m_container, "/input/trigger/touch", &m_h_trigger_touch);

        m_input->CreateScalarComponent(
            m_container, "/input/grip/value", &m_h_grip_val,
            vr::VRScalarType_Absolute, vr::VRScalarUnits_NormalizedOneSided);
        m_input->CreateBooleanComponent(m_container, "/input/grip/click", &m_h_grip_click);

        m_input->CreateScalarComponent(
            m_container, "/input/joystick/x", &m_h_joy_x,
            vr::VRScalarType_Absolute, vr::VRScalarUnits_NormalizedTwoSided);
        m_input->CreateScalarComponent(
            m_container, "/input/joystick/y", &m_h_joy_y,
            vr::VRScalarType_Absolute, vr::VRScalarUnits_NormalizedTwoSided);
        m_input->CreateBooleanComponent(m_container, "/input/joystick/click", &m_h_joy_click);
        m_input->CreateBooleanComponent(m_container, "/input/joystick/touch", &m_h_joy_touch);

        if (m_is_left) {
            m_input->CreateBooleanComponent(m_container, "/input/x/click", &m_h_ax_click);
            m_input->CreateBooleanComponent(m_container, "/input/x/touch", &m_h_ax_touch);
            m_input->CreateBooleanComponent(m_container, "/input/y/click", &m_h_by_click);
            m_input->CreateBooleanComponent(m_container, "/input/y/touch", &m_h_by_touch);
        } else {
            m_input->CreateBooleanComponent(m_container, "/input/a/click", &m_h_ax_click);
            m_input->CreateBooleanComponent(m_container, "/input/a/touch", &m_h_ax_touch);
            m_input->CreateBooleanComponent(m_container, "/input/b/click", &m_h_by_click);
            m_input->CreateBooleanComponent(m_container, "/input/b/touch", &m_h_by_touch);
        }

        m_input->CreateBooleanComponent(m_container, "/input/menu/click", &m_h_menu_click);
        m_input->CreateBooleanComponent(m_container, "/input/pico/click", &m_h_pico_click);
        m_input->CreateBooleanComponent(m_container, "/input/system/click", &m_h_system_click);
        m_input->CreateHapticComponent(m_container, "/output/haptic", &m_h_haptic);

        m_active = true;
        return vr::VRInitError_None;
    }

    void Deactivate() override {
        m_active = false;
        m_object_id = vr::k_unTrackedDeviceIndexInvalid;
    }

    void EnterStandby() override {}

    void *GetComponent(const char *pchComponentNameAndVersion) override {
        (void)pchComponentNameAndVersion;
        return nullptr;
    }

    void DebugRequest(const char *pchRequest, char *pchResponseBuffer, uint32_t unResponseBufferSize) override {
        if (pchRequest != nullptr && std::strcmp(pchRequest, "disconnect") == 0) {
            SetConnected(false);
        }
        if (pchResponseBuffer != nullptr && unResponseBufferSize > 0) {
            std::snprintf(
                pchResponseBuffer,
                unResponseBufferSize,
                "fixture=1 connected=%d pose_valid=%d accepted_imu=%llu rejected_imu=%llu",
                m_connected ? 1 : 0,
                m_pose.poseIsValid ? 1 : 0,
                static_cast<unsigned long long>(m_accepted_imu),
                static_cast<unsigned long long>(m_order.rejected));
        }
    }

    vr::DriverPose_t GetPose() override { return m_pose; }

    void SetConnected(bool connected) {
        if (!m_active) {
            return;
        }
        m_connected = connected;
        if (!connected) {
            // Release all held inputs cleanly so SteamVR never keeps a button pressed.
            FricoPico4ControllerInputState zero;
            frico_pico4_keys_to_steamvr(m_is_left, false, nullptr, &zero);
            PushInputState(zero);
            m_pose = make_base_pose(false);
            if (m_host != nullptr) {
                m_host->TrackedDevicePoseUpdated(m_object_id, m_pose, sizeof(m_pose));
            }
        }
    }

    // Called on every RunFrame(), including after EOF or stopped feed, in RunFrame()'s
    // monotonic clock domain. Releases held inputs and disconnects once data ages out.
    void CheckTimeout(int64_t now_ns) {
        if (!m_active || !m_connected) {
            return;
        }
        bool clock_backward = (now_ns <= 0 || now_ns < m_last_rx_now_ns || now_ns < m_last_packet_ns);
        bool rx_expired = !clock_backward && (now_ns - m_last_rx_now_ns) >= FRICO_PICO4_BLEMCU_STALE_NS;
        bool pkt_expired = !clock_backward && (now_ns - m_last_packet_ns) >= FRICO_PICO4_BLEMCU_STALE_NS;
        if (clock_backward || rx_expired || pkt_expired) {
            SetConnected(false);
        }
    }

    void PushBlePacket(const FricoPico4BlePacket &pkt_in, int64_t packet_ns, int64_t now_ns) {
        if (!m_active || now_ns <= 0 || packet_ns <= 0) {
            return;
        }
        // Reject future or already-stale packets relative to the monotonic RunFrame() clock.
        if (packet_ns > now_ns || (now_ns - packet_ns) >= FRICO_PICO4_BLEMCU_STALE_NS) {
            return;
        }

        const int target_dev = m_is_left ? FRICO_PICO4_BLEMCU_LEFT : FRICO_PICO4_BLEMCU_RIGHT;

        FricoPico4BlePacket pkt = pkt_in;
        (void)frico_pico4_blemcu_drop_future(&pkt, packet_ns, now_ns);

        bool saw_fresh_data = false;
        for (int i = 0; i < pkt.imu_count; ++i) {
            if (pkt.imu[i].device != target_dev) {
                continue;
            }
            int64_t sample_ns = packet_ns - static_cast<int64_t>(pkt.imu[i].offset_us) * 1000LL;
            if (sample_ns <= 0 || (now_ns - sample_ns) >= FRICO_PICO4_BLEMCU_STALE_NS) {
                continue;
            }
            if (frico_pico4_order_accept(&m_order, sample_ns)) {
                m_accepted_imu++;
                saw_fresh_data = true;
            }
        }

        // Enforce monotonic packet order for key and battery state updates.
        bool packet_monotonic = (m_last_packet_ns == 0 || packet_ns >= m_last_packet_ns);
        if (packet_monotonic) {
            for (int i = 0; i < pkt.key_count; ++i) {
                if (pkt.keys[i].device != target_dev) {
                    continue;
                }
                saw_fresh_data = true;
                FricoPico4ControllerInputState st;
                frico_pico4_keys_to_steamvr(m_is_left, true, &pkt.keys[i], &st);
                PushInputState(st);
            }

            for (int i = 0; i < pkt.battery_count; ++i) {
                if (pkt.battery[i].device != target_dev) {
                    continue;
                }
                saw_fresh_data = true;
                float frac = 0.0f;
                if (frico_pico4_battery_fraction(pkt.battery[i].level, &frac) && m_props != nullptr) {
                    vr::CVRPropertyHelpers helper(m_props);
                    helper.SetFloatProperty(m_container, vr::Prop_DeviceBatteryPercentage_Float, frac);
                }
            }
        }

        if (saw_fresh_data) {
            m_connected = true;
            m_last_rx_now_ns = now_ns;
            if (packet_ns > m_last_packet_ns) {
                m_last_packet_ns = packet_ns;
            }
            // This ble_mcu replay fixture has NO optical 6DoF tracker (pico4_ctrack).
            // Never claim an invented hand position or identity rotation as tracked:
            // report connected=true with poseIsValid=false / TrackingResult_Running_OutOfRange.
            vr::DriverPose_t pose = make_base_pose(true);
            pose.poseIsValid = false;
            pose.result = vr::TrackingResult_Running_OutOfRange;
            pose.poseTimeOffset = -static_cast<double>(now_ns - packet_ns) * 1e-9;
            m_pose = pose;
            if (m_host != nullptr) {
                m_host->TrackedDevicePoseUpdated(m_object_id, m_pose, sizeof(m_pose));
            }
        }
    }

private:
    void PushInputState(const FricoPico4ControllerInputState &st) {
        if (m_input == nullptr) {
            return;
        }
        m_input->UpdateScalarComponent(m_h_trigger_val, st.trigger_value, 0.0);
        m_input->UpdateBooleanComponent(m_h_trigger_click, st.trigger_click, 0.0);
        m_input->UpdateBooleanComponent(m_h_trigger_touch, st.trigger_touch, 0.0);
        m_input->UpdateScalarComponent(m_h_grip_val, st.grip_value, 0.0);
        m_input->UpdateBooleanComponent(m_h_grip_click, st.grip_click, 0.0);
        m_input->UpdateScalarComponent(m_h_joy_x, st.joystick_x, 0.0);
        m_input->UpdateScalarComponent(m_h_joy_y, st.joystick_y, 0.0);
        m_input->UpdateBooleanComponent(m_h_joy_click, st.joystick_click, 0.0);
        m_input->UpdateBooleanComponent(m_h_joy_touch, st.joystick_touch, 0.0);

        if (m_is_left) {
            m_input->UpdateBooleanComponent(m_h_ax_click, st.x_click, 0.0);
            m_input->UpdateBooleanComponent(m_h_ax_touch, st.x_touch, 0.0);
            m_input->UpdateBooleanComponent(m_h_by_click, st.y_click, 0.0);
            m_input->UpdateBooleanComponent(m_h_by_touch, st.y_touch, 0.0);
        } else {
            m_input->UpdateBooleanComponent(m_h_ax_click, st.a_click, 0.0);
            m_input->UpdateBooleanComponent(m_h_ax_touch, st.a_touch, 0.0);
            m_input->UpdateBooleanComponent(m_h_by_click, st.b_click, 0.0);
            m_input->UpdateBooleanComponent(m_h_by_touch, st.b_touch, 0.0);
        }

        m_input->UpdateBooleanComponent(m_h_menu_click, st.menu_click, 0.0);
        m_input->UpdateBooleanComponent(m_h_pico_click, st.pico_click, 0.0);
        m_input->UpdateBooleanComponent(m_h_system_click, st.system_click, 0.0);
    }

    bool m_is_left;
    vr::IVRServerDriverHost *m_host;
    vr::IVRProperties *m_props;
    vr::IVRDriverInput *m_input;
    vr::PropertyContainerHandle_t m_container = vr::k_ulInvalidPropertyContainer;
    uint32_t m_object_id = vr::k_unTrackedDeviceIndexInvalid;
    bool m_active = false;
    bool m_connected = false;
    int64_t m_last_rx_now_ns = 0;
    int64_t m_last_packet_ns = 0;
    vr::DriverPose_t m_pose;
    FricoPico4SampleOrder m_order;
    uint64_t m_accepted_imu = 0;

    vr::VRInputComponentHandle_t m_h_trigger_val = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_trigger_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_trigger_touch = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_grip_val = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_grip_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_joy_x = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_joy_y = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_joy_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_joy_touch = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_ax_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_ax_touch = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_by_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_by_touch = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_menu_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_pico_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_system_click = vr::k_ulInvalidInputComponentHandle;
    vr::VRInputComponentHandle_t m_h_haptic = vr::k_ulInvalidInputComponentHandle;
};

class FricoPico4FixtureProvider final : public vr::IServerTrackedDeviceProvider {
public:
    vr::EVRInitError Init(vr::IVRDriverContext *pDriverContext) override {
        // Explicit activation guard: prevents accidental activation in any live SteamVR session.
        const char *allow = std::getenv("FRICO_PICO4_ALLOW_TEST_FIXTURE");
        if (allow == nullptr || std::strcmp(allow, "1") != 0) {
            return vr::VRInitError_Driver_Failed;
        }
        if (pDriverContext == nullptr) {
            return vr::VRInitError_Init_InvalidInterface;
        }
        vr::EVRInitError err = vr::VRInitError_None;
        m_host = static_cast<vr::IVRServerDriverHost *>(
            pDriverContext->GetGenericInterface(vr::IVRServerDriverHost_Version, &err));
        if (m_host == nullptr) {
            return err != vr::VRInitError_None ? err : vr::VRInitError_Init_InterfaceNotFound;
        }
        m_props = static_cast<vr::IVRProperties *>(
            pDriverContext->GetGenericInterface(vr::IVRProperties_Version, &err));
        if (m_props == nullptr) {
            return err != vr::VRInitError_None ? err : vr::VRInitError_Init_InterfaceNotFound;
        }
        m_input = static_cast<vr::IVRDriverInput *>(
            pDriverContext->GetGenericInterface(vr::IVRDriverInput_Version, &err));
        if (m_input == nullptr) {
            return err != vr::VRInitError_None ? err : vr::VRInitError_Init_InterfaceNotFound;
        }

        OpenOptionalFeeds();

        m_hmd = new FricoPico4FixtureHmd(m_host, m_props);
        m_left = new FricoPico4FixtureController(true, m_host, m_props, m_input);
        m_right = new FricoPico4FixtureController(false, m_host, m_props, m_input);

        if (!m_host->TrackedDeviceAdded("frico_fixture_pico4_hmd", vr::TrackedDeviceClass_HMD, m_hmd) ||
            !m_host->TrackedDeviceAdded("frico_fixture_pico4_controller_left", vr::TrackedDeviceClass_Controller, m_left) ||
            !m_host->TrackedDeviceAdded("frico_fixture_pico4_controller_right", vr::TrackedDeviceClass_Controller, m_right)) {
            Cleanup();
            return vr::VRInitError_Driver_Failed;
        }

        return vr::VRInitError_None;
    }

    void Cleanup() override {
        CloseFeeds();
        delete m_right;
        m_right = nullptr;
        delete m_left;
        m_left = nullptr;
        delete m_hmd;
        m_hmd = nullptr;
        m_host = nullptr;
        m_props = nullptr;
        m_input = nullptr;
    }

    const char *const *GetInterfaceVersions() override {
        return vr::k_InterfaceVersions;
    }

    void RunFrame() override {
        int64_t now_ns = monotonic_now_ns();
        int64_t stale_ns = FRICO_PICO4_SLAM_STALE_NS;
        int64_t predict_dt_ns = 0;

        // Deterministic offline test clock / prediction override (same monotonic clock domain as feeds).
        const char *env_now = std::getenv("FRICO_PICO4_TEST_NOW_NS");
        if (env_now != nullptr && env_now[0] != '\0') {
            now_ns = std::strtoll(env_now, nullptr, 10);
        }
        const char *env_predict = std::getenv("FRICO_PICO4_PREDICT_NS");
        if (env_predict != nullptr && env_predict[0] != '\0') {
            predict_dt_ns = std::strtoll(env_predict, nullptr, 10);
        }

        if (m_hmd != nullptr) {
            m_hmd->UpdateFromSlamFeed(m_slam_feed, now_ns, stale_ns, predict_dt_ns);
        }

        if (m_blemcu_fd >= 0) {
            uint8_t buf[200];
            ssize_t n = read(m_blemcu_fd, buf, sizeof(buf));
            if (n == static_cast<ssize_t>(sizeof(buf))) {
                FricoPico4BlePacket pkt;
                if (frico_pico4_blemcu_parse(buf, sizeof(buf), &pkt) &&
                    pkt.station_time_us <= static_cast<uint64_t>(INT64_MAX / 1000LL)) {
                    int64_t packet_ns = static_cast<int64_t>(pkt.station_time_us) * 1000LL;
                    if (m_left != nullptr) {
                        m_left->PushBlePacket(pkt, packet_ns, now_ns);
                    }
                    if (m_right != nullptr) {
                        m_right->PushBlePacket(pkt, packet_ns, now_ns);
                    }
                }
            }
        }

        // Always age out stale/stopped feeds (including EOF) so held inputs never stick.
        if (m_left != nullptr) {
            m_left->CheckTimeout(now_ns);
        }
        if (m_right != nullptr) {
            m_right->CheckTimeout(now_ns);
        }
    }

    bool ShouldBlockStandbyMode() override { return false; }
    void EnterStandby() override {}
    void LeaveStandby() override {}

private:
    void OpenOptionalFeeds() {
        const char *slam_path = std::getenv("FRICO_PICO4_SLAM_SHM");
        if (slam_path != nullptr && slam_path[0] != '\0') {
            int fd = open(slam_path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 &&
                    static_cast<size_t>(st.st_size) >= sizeof(FricoPico4SlamFeed)) {
                    void *mem = mmap(nullptr, sizeof(FricoPico4SlamFeed), PROT_READ, MAP_SHARED, fd, 0);
                    if (mem != MAP_FAILED) {
                        m_slam_feed = static_cast<const FricoPico4SlamFeed *>(mem);
                    }
                }
                close(fd);
            }
        }

        const char *ble_path = std::getenv("FRICO_PICO4_BLEMCU_FILE");
        if (ble_path != nullptr && ble_path[0] != '\0') {
            m_blemcu_fd = open(ble_path, O_RDONLY | O_CLOEXEC);
        }
    }

    void CloseFeeds() {
        if (m_slam_feed != nullptr) {
            munmap(const_cast<FricoPico4SlamFeed *>(m_slam_feed), sizeof(FricoPico4SlamFeed));
            m_slam_feed = nullptr;
        }
        if (m_blemcu_fd >= 0) {
            close(m_blemcu_fd);
            m_blemcu_fd = -1;
        }
    }

    vr::IVRServerDriverHost *m_host = nullptr;
    vr::IVRProperties *m_props = nullptr;
    vr::IVRDriverInput *m_input = nullptr;
    FricoPico4FixtureHmd *m_hmd = nullptr;
    FricoPico4FixtureController *m_left = nullptr;
    FricoPico4FixtureController *m_right = nullptr;
    const FricoPico4SlamFeed *m_slam_feed = nullptr;
    int m_blemcu_fd = -1;
};

FricoPico4FixtureProvider g_provider;

} // namespace

extern "C" __attribute__((visibility("default"))) void *
HmdDriverFactory(const char *pInterfaceName, int *pReturnCode) {
    if (pInterfaceName != nullptr &&
        std::strcmp(pInterfaceName, vr::IServerTrackedDeviceProvider_Version) == 0) {
        if (pReturnCode != nullptr) {
            *pReturnCode = vr::VRInitError_None;
        }
        return static_cast<vr::IServerTrackedDeviceProvider *>(&g_provider);
    }
    if (pReturnCode != nullptr) {
        *pReturnCode = vr::VRInitError_Init_InterfaceNotFound;
    }
    return nullptr;
}
