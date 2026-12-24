// SPDX-License-Identifier: MIT

use alloc::{string::String, vec::Vec};
use serde::{Serialize, Serializer};

use crate::{
    abi::*,
    lifecycle::frames_ok,
    options::{Mode, Options},
};

macro_rules! named_code {
    ($name:ident, $raw:ty, $fallback:literal; $($constant:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub(crate) struct $name(pub $raw);
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                match self.0 {
                    $($constant => serializer.serialize_str(stringify!($constant)),)+
                    unknown => serializer.collect_str(&format_args!($fallback, unknown)),
                }
            }
        }
    };
}

named_code!(XrCode, XrResult, "XR_RESULT({})";
    XR_SUCCESS, XR_TIMEOUT_EXPIRED, XR_SESSION_LOSS_PENDING, XR_EVENT_UNAVAILABLE,
    XR_SESSION_NOT_FOCUSED, XR_FRAME_DISCARDED, XR_ERROR_VALIDATION_FAILURE,
    XR_ERROR_RUNTIME_FAILURE, XR_ERROR_OUT_OF_MEMORY, XR_ERROR_API_VERSION_UNSUPPORTED,
    XR_ERROR_INITIALIZATION_FAILED, XR_ERROR_FUNCTION_UNSUPPORTED, XR_ERROR_FEATURE_UNSUPPORTED,
    XR_ERROR_EXTENSION_NOT_PRESENT, XR_ERROR_LIMIT_REACHED, XR_ERROR_SIZE_INSUFFICIENT,
    XR_ERROR_HANDLE_INVALID, XR_ERROR_INSTANCE_LOST, XR_ERROR_SESSION_RUNNING,
    XR_ERROR_SESSION_NOT_RUNNING, XR_ERROR_SESSION_LOST, XR_ERROR_SYSTEM_INVALID,
    XR_ERROR_PATH_INVALID, XR_ERROR_PATH_UNSUPPORTED, XR_ERROR_FORM_FACTOR_UNSUPPORTED,
    XR_ERROR_FORM_FACTOR_UNAVAILABLE, XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED,
    XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED, XR_ERROR_REFERENCE_SPACE_UNSUPPORTED,
    XR_ERROR_GRAPHICS_DEVICE_INVALID, XR_ERROR_CALL_ORDER_INVALID, XR_ERROR_LAYER_INVALID,
    XR_ERROR_LAYER_LIMIT_EXCEEDED, XR_ERROR_SWAPCHAIN_RECT_INVALID, XR_ERROR_SWAPCHAIN_FORMAT_UNSUPPORTED,
    XR_ERROR_POSE_INVALID, XR_ERROR_RUNTIME_UNAVAILABLE, XR_ERROR_SESSION_NOT_READY,
    XR_ERROR_SESSION_NOT_STOPPING, XR_ERROR_TIME_INVALID, XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING,
);

named_code!(VkCode, VkResult, "VK_RESULT({})";
    VK_SUCCESS, VK_NOT_READY, VK_TIMEOUT, VK_ERROR_OUT_OF_HOST_MEMORY, VK_ERROR_OUT_OF_DEVICE_MEMORY,
    VK_ERROR_INITIALIZATION_FAILED, VK_ERROR_DEVICE_LOST, VK_ERROR_LAYER_NOT_PRESENT,
    VK_ERROR_EXTENSION_NOT_PRESENT, VK_ERROR_FEATURE_NOT_PRESENT, VK_ERROR_INCOMPATIBLE_DRIVER,
    VK_ERROR_FORMAT_NOT_SUPPORTED,
);

pub(crate) fn succeeded(code: XrResult) -> bool {
    code >= 0
}

pub(crate) fn device_type_name(kind: VkPhysicalDeviceType) -> &'static str {
    match kind {
        VK_PHYSICAL_DEVICE_TYPE_OTHER => "VK_PHYSICAL_DEVICE_TYPE_OTHER",
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU => "VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU",
        VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU => "VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU",
        VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU => "VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU",
        VK_PHYSICAL_DEVICE_TYPE_CPU => "VK_PHYSICAL_DEVICE_TYPE_CPU",
        _ => "VK_PHYSICAL_DEVICE_TYPE_UNKNOWN",
    }
}

pub(crate) const FORMATS: [VkFormat; 4] = [
    VK_FORMAT_R8G8B8A8_UNORM,
    VK_FORMAT_B8G8R8A8_UNORM,
    VK_FORMAT_R8G8B8A8_SRGB,
    VK_FORMAT_B8G8R8A8_SRGB,
];

pub(crate) fn format_name(format: VkFormat) -> &'static str {
    match format {
        VK_FORMAT_R8G8B8A8_UNORM => "VK_FORMAT_R8G8B8A8_UNORM",
        VK_FORMAT_B8G8R8A8_UNORM => "VK_FORMAT_B8G8R8A8_UNORM",
        VK_FORMAT_R8G8B8A8_SRGB => "VK_FORMAT_R8G8B8A8_SRGB",
        VK_FORMAT_B8G8R8A8_SRGB => "VK_FORMAT_B8G8R8A8_SRGB",
        _ => "VK_FORMAT_UNSUPPORTED",
    }
}

pub(crate) fn session_state_name(state: XrSessionState) -> &'static str {
    match state {
        XR_SESSION_STATE_UNKNOWN => "UNKNOWN",
        XR_SESSION_STATE_IDLE => "IDLE",
        XR_SESSION_STATE_READY => "READY",
        XR_SESSION_STATE_SYNCHRONIZED => "SYNCHRONIZED",
        XR_SESSION_STATE_VISIBLE => "VISIBLE",
        XR_SESSION_STATE_FOCUSED => "FOCUSED",
        XR_SESSION_STATE_STOPPING => "STOPPING",
        XR_SESSION_STATE_LOSS_PENDING => "LOSS_PENDING",
        XR_SESSION_STATE_EXITING => "EXITING",
        _ => "OTHER",
    }
}

fn hash_string<S: Serializer>(hash: &u64, out: S) -> Result<S::Ok, S::Error> {
    out.collect_str(&format_args!("{hash:016x}"))
}

fn separation<S: Serializer>(value: &Option<f64>, out: S) -> Result<S::Ok, S::Error> {
    value
        .map(|metres| (metres * 10_000.0).round_ties_even() / 10_000.0)
        .serialize(out)
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct EyeReport {
    pub acquire_result: Option<XrCode>,
    pub image_index: u32,
    pub wait_result: Option<XrCode>,
    pub wait_attempts: u32,
    pub render_submitted: bool,
    pub readback_verified: bool,
    pub width: u32,
    pub height: u32,
    pub verified_pixel_count: u64,
    pub bg_pixels_verified: u64,
    pub center_pixels_verified: u64,
    pub mismatched_pixels: u64,
    #[serde(serialize_with = "hash_string")]
    pub pixel_fnv1a: u64,
    pub release_result: Option<XrCode>,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct FrameReport {
    pub frame_index: u32,
    pub wait_frame_result: XrCode,
    pub should_render: bool,
    pub predicted_display_time: XrTime,
    pub predicted_display_period: XrDuration,
    pub begin_frame_result: XrCode,
    pub locate_views_result: Option<XrCode>,
    pub located_view_count: u32,
    pub views_orientation_valid: bool,
    pub views_position_valid: bool,
    pub views_math_valid: bool,
    #[serde(serialize_with = "separation")]
    pub stereo_view_separation_m: Option<f64>,
    pub locate_space_result: Option<XrCode>,
    pub space_orientation_valid: bool,
    pub space_position_valid: bool,
    pub space_math_valid: bool,
    pub left_eye: EyeReport,
    pub right_eye: EyeReport,
    pub distinct_eye_renders: bool,
    pub submitted_layer_count: u32,
    pub submitted_projection_views: u32,
    pub end_frame_result: Option<XrCode>,
}

#[derive(Default, Serialize)]
pub(crate) struct NegativeControls {
    pub wait_frame_before_begin_result: Option<XrCode>,
    pub end_session_before_begin_result: Option<XrCode>,
    pub release_without_acquire_result: Option<XrCode>,
    pub end_frame_without_begin_result: Option<XrCode>,
    pub negative_control_passed: bool,
}

#[derive(Default, Serialize)]
pub(crate) struct Boundaries {
    pub simulated_hmd_system: bool,
    pub software_vulkan_renderer: bool,
    pub allow_software_gpu: bool,
    pub not_physical_pico4_gpu_or_display: bool,
    pub scope_note: &'static str,
}

#[derive(Default, Serialize)]
pub(crate) struct Report {
    pub tool: &'static str,
    pub mode: Option<Mode>,
    pub session_mode: &'static str,
    pub emulation_boundaries: Boundaries,
    pub loader_ok: bool,
    pub vulkan_loader_ok: bool,
    pub enumerate_extensions_result: XrCode,
    pub extension_count: u32,
    pub vulkan_enable2_advertised: bool,
    pub create_instance_result: Option<XrCode>,
    pub negotiated_api_version: Option<&'static str>,
    pub runtime_name: Option<String>,
    pub runtime_version: Option<String>,
    pub get_system_result: Option<XrCode>,
    pub get_system_properties_result: Option<XrCode>,
    pub system_name: Option<String>,
    pub orientation_tracking: bool,
    pub position_tracking: bool,
    pub stereo_view_count: u32,
    pub recommended_view_size: [u32; 2],
    pub graphics_requirements_result: Option<XrCode>,
    pub xr_create_vulkan_instance_result: Option<XrCode>,
    pub vk_create_instance_result: Option<VkCode>,
    pub xr_get_vulkan_device_result: Option<XrCode>,
    pub vulkan_device_name: Option<String>,
    pub vulkan_device_type: Option<&'static str>,
    pub software_renderer: bool,
    pub software_renderer_rejected: bool,
    pub xr_create_vulkan_device_result: Option<XrCode>,
    pub vk_create_device_result: Option<VkCode>,
    pub create_session_result: Option<XrCode>,
    pub swapchain_format_count: u32,
    pub swapchain_format_selected: Option<&'static str>,
    pub create_swapchain_result: Option<XrCode>,
    pub swapchains_created: u32,
    pub session_states: Vec<&'static str>,
    pub begin_session_result: Option<XrCode>,
    pub total_wait_frames: u32,
    pub frame_attempts_recorded: usize,
    pub rendered_frames_submitted: u32,
    pub frames: Vec<FrameReport>,
    pub end_session_result: Option<XrCode>,
    pub negative_controls: NegativeControls,
    pub error_detail: Option<&'static str>,
    pub session_lifecycle_ok: bool,
}

impl Report {
    pub(crate) fn new(options: Options) -> Self {
        Self {
            tool: "frico-xr-stereo-frame",
            mode: Some(options.mode),
            session_mode: "vulkan_graphics_stereo",
            emulation_boundaries: Boundaries {
                allow_software_gpu: options.allow_software,
                not_physical_pico4_gpu_or_display: true,
                scope_note: "Isolated XR_KHR_vulkan_enable2 stereo swapchain/render/submission diagnostic only; emulation with Monado simulated HMD + null compositor + Mesa Lavapipe never proves physical PICO 4 Adreno GPU, tracking, or display panel output.",
                ..Boundaries::default()
            },
            enumerate_extensions_result: XrCode(XR_ERROR_RUNTIME_UNAVAILABLE),
            ..Self::default()
        }
    }

    pub(crate) fn finish(&mut self, mode: Mode, frames: u32) -> bool {
        let xr_ok = |code: Option<XrCode>| code.is_some_and(|code| succeeded(code.0));
        self.frame_attempts_recorded = self.frames.len();
        self.emulation_boundaries.simulated_hmd_system = self
            .system_name
            .as_deref()
            .is_some_and(|name| name.contains("Simulated"));
        self.emulation_boundaries.software_vulkan_renderer = self.software_renderer;
        self.session_lifecycle_ok = mode == Mode::Render
            && self.loader_ok
            && self.vulkan_loader_ok
            && self.vulkan_enable2_advertised
            && xr_ok(self.create_instance_result)
            && xr_ok(self.get_system_result)
            && xr_ok(self.get_system_properties_result)
            && self.stereo_view_count == 2
            && xr_ok(self.graphics_requirements_result)
            && xr_ok(self.xr_create_vulkan_instance_result)
            && self.vk_create_instance_result == Some(VkCode(VK_SUCCESS))
            && xr_ok(self.xr_get_vulkan_device_result)
            && !self.software_renderer_rejected
            && xr_ok(self.xr_create_vulkan_device_result)
            && self.vk_create_device_result == Some(VkCode(VK_SUCCESS))
            && xr_ok(self.create_session_result)
            && self.swapchains_created == 2
            && xr_ok(self.begin_session_result)
            && frames_ok(&self.frames, self.rendered_frames_submitted, frames)
            && xr_ok(self.end_session_result);
        let neg = &mut self.negative_controls;
        neg.negative_control_passed = self.rendered_frames_submitted == 0
            && match mode {
                Mode::Render => false,
                Mode::NegativeMissingGraphicsReq => {
                    self.create_session_result
                        == Some(XrCode(XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING))
                }
                Mode::NegativeLifecycleOrder => {
                    xr_ok(self.create_session_result)
                        && neg.wait_frame_before_begin_result
                            == Some(XrCode(XR_ERROR_SESSION_NOT_RUNNING))
                        && matches!(
                            neg.end_session_before_begin_result,
                            Some(XrCode(
                                XR_ERROR_SESSION_NOT_RUNNING | XR_ERROR_SESSION_NOT_STOPPING
                            ))
                        )
                        && xr_ok(self.begin_session_result)
                        && neg.release_without_acquire_result
                            == Some(XrCode(XR_ERROR_CALL_ORDER_INVALID))
                        && neg.end_frame_without_begin_result
                            == Some(XrCode(XR_ERROR_CALL_ORDER_INVALID))
                        && xr_ok(self.end_session_result)
                }
            };
        self.session_lifecycle_ok || neg.negative_control_passed
    }
}
