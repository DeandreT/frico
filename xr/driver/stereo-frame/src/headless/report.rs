// SPDX-License-Identifier: MIT

use serde::{Serialize, Serializer};

use crate::{
    abi::*,
    xr_values::{XrCode, succeeded},
};

#[derive(Clone, Copy, Default)]
pub(super) struct Code(pub XrResult);

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            XR_ERROR_LAYER_LIMIT_EXCEEDED
            | XR_ERROR_SWAPCHAIN_RECT_INVALID
            | XR_ERROR_SWAPCHAIN_FORMAT_UNSUPPORTED => {
                serializer.collect_str(&format_args!("XR_RESULT({})", self.0))
            }
            other => XrCode(other).serialize(serializer),
        }
    }
}

pub(super) fn ok(code: Option<Code>) -> bool {
    code.is_some_and(|code| succeeded(code.0))
}

#[derive(Default, Serialize)]
pub(super) struct Report {
    tool: &'static str,
    scope_note: &'static str,
    pub loader_ok: bool,
    pub enumerate_extensions_result: Code,
    pub extension_count: u32,
    pub headless_extension_advertised: bool,
    pub timespec_extension_advertised: bool,
    pub bd_controller_extension_advertised: bool,
    pub refresh_extension_advertised: bool,
    pub create_instance_result: Option<Code>,
    pub negotiated_api_version: Option<&'static str>,
    pub runtime_name: Option<String>,
    pub runtime_version: Option<String>,
    pub get_system_result: Option<Code>,
    pub get_system_properties_result: Option<Code>,
    pub system_name: Option<String>,
    pub orientation_tracking: bool,
    pub position_tracking: bool,
    pub stereo_view_count: u32,
    pub recommended_view_size: [u32; 2],
    pub simple_controller_profile_accepted: bool,
    pub pico4_controller_profile_accepted: bool,
    pub create_session_result: Option<Code>,
    pub enumerate_refresh_rates_result: Option<Code>,
    pub enumerated_refresh_rates_hz: Vec<f64>,
    pub get_refresh_rate_result: Option<Code>,
    pub refresh_rate_queried: bool,
    pub reported_refresh_rate_hz: Option<f64>,
    pub saw_session_ready: bool,
    pub begin_session_result: Option<Code>,
    pub convert_timespec_result: Option<Code>,
    pub converted_display_time: XrTime,
    pub wait_frame_result: Option<Code>,
    pub wait_frame_should_render: bool,
    pub predicted_display_time: XrTime,
    pub predicted_display_period: XrDuration,
    pub begin_frame_result: Option<Code>,
    pub locate_time_source: Option<&'static str>,
    pub locate_display_time: XrTime,
    pub locate_views_result: Option<Code>,
    pub located_view_count: u32,
    pub views_orientation_valid: bool,
    pub views_position_valid: bool,
    pub views_math_valid: bool,
    pub stereo_view_separation_m: Option<f64>,
    pub locate_space_result: Option<Code>,
    pub space_orientation_valid: bool,
    pub space_position_valid: bool,
    pub space_math_valid: bool,
    pub end_frame_result: Option<Code>,
    frame_loop_supported: bool,
    pub end_session_result: Option<Code>,
    session_lifecycle_ok: bool,
}

impl Report {
    pub(super) fn new() -> Self {
        Self {
            tool: "frico-xr-headless-session-check",
            scope_note: concat!(
                "Test-only XR_MND_headless software session check; proves IPC, session ",
                "lifecycle, and simulated stereo view/pose APIs only, never real PICO 4 ",
                "tracking, controller input, or physical display Hz."
            ),
            enumerate_extensions_result: Code(XR_ERROR_RUNTIME_UNAVAILABLE),
            ..Self::default()
        }
    }

    pub(super) fn choose_locate_time(&mut self) {
        if ok(self.wait_frame_result) && self.predicted_display_time > 0 {
            self.locate_display_time = self.predicted_display_time;
            self.locate_time_source = Some("wait_frame");
        } else if ok(self.convert_timespec_result) && self.converted_display_time > 0 {
            self.locate_display_time = self.converted_display_time;
            self.locate_time_source = Some("convert_timespec");
        }
    }

    pub(super) fn finish(&mut self) -> bool {
        self.frame_loop_supported = ok(self.wait_frame_result)
            && self.predicted_display_time > 0
            && self.predicted_display_period > 0
            && ok(self.begin_frame_result)
            && ok(self.end_frame_result);
        self.session_lifecycle_ok = self.loader_ok
            && succeeded(self.enumerate_extensions_result.0)
            && self.headless_extension_advertised
            && ok(self.create_instance_result)
            && ok(self.get_system_result)
            && ok(self.get_system_properties_result)
            && self.stereo_view_count == 2
            && self.simple_controller_profile_accepted
            && self.pico4_controller_profile_accepted
            && ok(self.create_session_result)
            && self.saw_session_ready
            && ok(self.begin_session_result)
            && self.locate_display_time > 0
            && self.locate_time_source.is_some()
            && ok(self.locate_views_result)
            && self.located_view_count == 2
            && self.views_orientation_valid
            && self.views_position_valid
            && self.views_math_valid
            && ok(self.locate_space_result)
            && self.space_orientation_valid
            && self.space_position_valid
            && self.space_math_valid
            && (!ok(self.begin_frame_result) || ok(self.end_frame_result))
            && ok(self.end_session_result);
        self.session_lifecycle_ok
    }
}
