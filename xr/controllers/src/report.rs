// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::abi::{self, ResultCode};
use serde::{Serialize, Serializer};
use std::ffi::CStr;

pub const PICO4: &CStr = c"/interaction_profiles/bytedance/pico4_controller";
pub const WMR: &CStr = c"/interaction_profiles/microsoft/motion_controller";
const SIMPLE: &CStr = c"/interaction_profiles/khr/simple_controller";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Pico4Only,
    Pico4SimulatedFallback,
    NegativeNoBdExt,
    NegativeProfiles,
    NegativeSequences,
}

impl Mode {
    pub fn parse(value: &std::ffi::OsStr) -> Option<Self> {
        Some(match value.to_str()? {
            "pico4-only" => Self::Pico4Only,
            "pico4-simulated-fallback" => Self::Pico4SimulatedFallback,
            "negative-no-bd-ext" => Self::NegativeNoBdExt,
            "negative-profiles" => Self::NegativeProfiles,
            "negative-sequences" => Self::NegativeSequences,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Pico4,
    Wmr,
    Simple,
    Other,
    Unresolved,
}

impl Profile {
    fn token(self) -> &'static str {
        match self {
            Self::Pico4 => PICO4.to_str().unwrap_or_default(),
            Self::Wmr => WMR.to_str().unwrap_or_default(),
            Self::Simple => SIMPLE.to_str().unwrap_or_default(),
            Self::Other => "other_interaction_profile",
            Self::Unresolved => "unresolved_non_null_profile",
        }
    }
}

impl Serialize for Profile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.token())
    }
}

// A path conversion failure never looks like XR_NULL_PATH in the report.
pub fn resolve_profile(path: abi::Path, converted: Option<&[u8]>) -> Option<Profile> {
    if path == 0 {
        return None;
    }
    let name = converted.and_then(|bytes| CStr::from_bytes_until_nul(bytes).ok());
    Some(match name {
        Some(name) if name == PICO4 => Profile::Pico4,
        Some(name) if name == WMR => Profile::Wmr,
        Some(name) if name == SIMPLE => Profile::Simple,
        Some(other) if !other.is_empty() => Profile::Other,
        _ => Profile::Unresolved,
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    #[default]
    Unavailable,
    MissingOrMalformed,
    OtherOrUnknown,
    MonadoOpenxr,
    SimulatedMonadoHmd,
    Pico4MonadoHmd,
}

pub fn classify_runtime(bytes: &[u8]) -> Identity {
    let Ok(name) = CStr::from_bytes_until_nul(bytes) else {
        return Identity::MissingOrMalformed;
    };
    let bytes = name.to_bytes();
    let prefix = b"Monado(XRT) by Collabora et al '";
    if bytes.starts_with(prefix) && bytes.len() > prefix.len() + 1 && bytes.ends_with(b"'") {
        Identity::MonadoOpenxr
    } else {
        Identity::OtherOrUnknown
    }
}

pub fn classify_system(bytes: &[u8]) -> Identity {
    match CStr::from_bytes_until_nul(bytes) {
        Ok(name) if name == c"Monado: Simulated HMD" => Identity::SimulatedMonadoHmd,
        Ok(name) if name == c"Monado: PICO 4" => Identity::Pico4MonadoHmd,
        Ok(_) => Identity::OtherOrUnknown,
        Err(_) => Identity::MissingOrMalformed,
    }
}

#[derive(Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    #[default]
    PipelineIncomplete,
    AcceptedBindingsNoActiveControllers,
    AcceptedBindingsProfileReportedNoActiveInputs,
    EmulatedSimulatedFallbackActive,
    EmulatedSimulatedPico4ProfileActive,
    Pico4ProfileActiveNonSimulated,
    OtherOrPartialProfileActive,
}

pub fn classify_activation(
    bindings_accepted: bool,
    sync_succeeded: bool,
    simulated_hmd: bool,
    profiles: [Option<Profile>; 2],
    any_action_active: bool,
) -> Activation {
    use Activation::*;
    match (
        bindings_accepted && sync_succeeded,
        any_action_active,
        simulated_hmd,
        profiles,
    ) {
        (false, _, _, _) => PipelineIncomplete,
        (true, false, _, [None, None]) => AcceptedBindingsNoActiveControllers,
        (true, false, _, _) => AcceptedBindingsProfileReportedNoActiveInputs,
        (true, true, true, [Some(Profile::Pico4), _] | [_, Some(Profile::Pico4)]) => {
            EmulatedSimulatedPico4ProfileActive
        }
        (true, true, true, _) => EmulatedSimulatedFallbackActive,
        (true, true, false, [Some(Profile::Pico4), Some(Profile::Pico4)]) => {
            Pico4ProfileActiveNonSimulated
        }
        (true, true, false, _) => OtherOrPartialProfileActive,
    }
}

pub fn validate_pose_math(location: &abi::SpaceLocation) -> bool {
    const VALID: u64 = abi::ORIENTATION_VALID | abi::POSITION_VALID;
    if location.flags & VALID != VALID {
        return false;
    }
    let q = location.pose.orientation.map(f64::from);
    let norm_squared = q.into_iter().map(|value| value * value).sum::<f64>();
    (0.98..=1.02).contains(&norm_squared)
        && location
            .pose
            .position
            .iter()
            .all(|value| value.abs() <= 1000.0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XrResult(pub ResultCode);

impl XrResult {
    pub fn succeeded(self) -> bool {
        self.0 >= abi::SUCCESS
    }

    fn token(self) -> &'static str {
        match self.0 {
            abi::SUCCESS => "XR_SUCCESS",
            1 => "XR_TIMEOUT_EXPIRED",
            3 => "XR_SESSION_LOSS_PENDING",
            4 => "XR_EVENT_UNAVAILABLE",
            7 => "XR_SPACE_BOUNDS_UNAVAILABLE",
            abi::SESSION_NOT_FOCUSED => "XR_SESSION_NOT_FOCUSED",
            9 => "XR_FRAME_DISCARDED",
            -1 => "XR_ERROR_VALIDATION_FAILURE",
            -2 => "XR_ERROR_RUNTIME_FAILURE",
            -3 => "XR_ERROR_OUT_OF_MEMORY",
            -4 => "XR_ERROR_API_VERSION_UNSUPPORTED",
            -6 => "XR_ERROR_INITIALIZATION_FAILED",
            -7 => "XR_ERROR_FUNCTION_UNSUPPORTED",
            -8 => "XR_ERROR_FEATURE_UNSUPPORTED",
            -9 => "XR_ERROR_EXTENSION_NOT_PRESENT",
            -10 => "XR_ERROR_LIMIT_REACHED",
            -11 => "XR_ERROR_SIZE_INSUFFICIENT",
            -12 => "XR_ERROR_HANDLE_INVALID",
            -13 => "XR_ERROR_INSTANCE_LOST",
            -14 => "XR_ERROR_SESSION_RUNNING",
            -16 => "XR_ERROR_SESSION_NOT_RUNNING",
            -17 => "XR_ERROR_SESSION_LOST",
            -18 => "XR_ERROR_SYSTEM_INVALID",
            -19 => "XR_ERROR_PATH_INVALID",
            -20 => "XR_ERROR_PATH_COUNT_EXCEEDED",
            -21 => "XR_ERROR_PATH_FORMAT_INVALID",
            abi::ERROR_PATH_UNSUPPORTED => "XR_ERROR_PATH_UNSUPPORTED",
            abi::ERROR_ACTION_TYPE_MISMATCH => "XR_ERROR_ACTION_TYPE_MISMATCH",
            -28 => "XR_ERROR_SESSION_NOT_READY",
            -29 => "XR_ERROR_SESSION_NOT_STOPPING",
            -30 => "XR_ERROR_TIME_INVALID",
            -31 => "XR_ERROR_REFERENCE_SPACE_UNSUPPORTED",
            -32 => "XR_ERROR_FILE_ACCESS_ERROR",
            -33 => "XR_ERROR_FILE_CONTENTS_INVALID",
            -34 => "XR_ERROR_FORM_FACTOR_UNSUPPORTED",
            -35 => "XR_ERROR_FORM_FACTOR_UNAVAILABLE",
            -37 => "XR_ERROR_CALL_ORDER_INVALID",
            -39 => "XR_ERROR_POSE_INVALID",
            -41 => "XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED",
            abi::ERROR_ACTIONSET_NOT_ATTACHED => "XR_ERROR_ACTIONSET_NOT_ATTACHED",
            abi::ERROR_ACTIONSETS_ALREADY_ATTACHED => "XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
            -51 => "XR_ERROR_RUNTIME_UNAVAILABLE",
            _ => "XR_RESULT_OTHER",
        }
    }
}

impl Serialize for XrResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.token())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionState {
    #[default]
    Unknown,
    Idle,
    Ready,
    Synchronized,
    Visible,
    Focused,
    Stopping,
    LossPending,
    Exiting,
    Other,
}

impl From<u32> for SessionState {
    fn from(state: u32) -> Self {
        match state {
            0 => Self::Unknown,
            1 => Self::Idle,
            2 => Self::Ready,
            3 => Self::Synchronized,
            4 => Self::Visible,
            5 => Self::Focused,
            6 => Self::Stopping,
            7 => Self::LossPending,
            8 => Self::Exiting,
            _ => Self::Other,
        }
    }
}

#[derive(Default, Serialize)]
pub struct BoolAction {
    pub queried: bool,
    pub result: Option<XrResult>,
    pub is_active: bool,
    pub current_state: bool,
    pub changed_since_last_sync: bool,
}

#[derive(Default, Serialize)]
pub struct FloatAction {
    pub queried: bool,
    pub result: Option<XrResult>,
    pub is_active: bool,
    pub value_finite: bool,
    pub value_in_unit_range: bool,
    pub changed_since_last_sync: bool,
}

#[derive(Default, Serialize)]
pub struct PoseAction {
    pub state_queried: bool,
    pub state_result: Option<XrResult>,
    pub is_active: bool,
    pub space_created: bool,
    pub space_create_result: Option<XrResult>,
    pub located: bool,
    pub locate_result: Option<XrResult>,
    pub orientation_valid: bool,
    pub position_valid: bool,
    pub orientation_tracked: bool,
    pub position_tracked: bool,
    pub pose_math_valid: bool,
}

impl PoseAction {
    fn query_succeeded(&self) -> bool {
        self.state_result.is_some_and(XrResult::succeeded)
            && self.space_created
            && self.locate_result.is_some_and(XrResult::succeeded)
    }
}

#[derive(Default, Serialize)]
pub struct HandReport {
    pub profile_queried: bool,
    pub profile_result: Option<XrResult>,
    pub current_interaction_profile: Option<Profile>,
    pub primary_button: BoolAction,
    pub secondary_button: BoolAction,
    pub menu_button: BoolAction,
    pub trigger_click: BoolAction,
    pub trigger_value: FloatAction,
    pub grip_pose: PoseAction,
    pub aim_pose: PoseAction,
}

impl HandReport {
    pub fn queries_succeeded(&self) -> bool {
        self.current_interaction_profile != Some(Profile::Unresolved)
            && [
                self.profile_result,
                self.primary_button.result,
                self.secondary_button.result,
                self.menu_button.result,
                self.trigger_click.result,
                self.trigger_value.result,
            ]
            .into_iter()
            .all(|result| result.is_some_and(XrResult::succeeded))
            && self.trigger_value.value_finite
            && self.grip_pose.query_succeeded()
            && self.aim_pose.query_succeeded()
    }

    fn any_active(&self) -> bool {
        self.primary_button.is_active
            || self.secondary_button.is_active
            || self.menu_button.is_active
            || self.trigger_click.is_active
            || self.trigger_value.is_active
            || self.grip_pose.is_active
            || self.aim_pose.is_active
    }
}

#[derive(Default, Serialize)]
pub struct Hands {
    pub left: HandReport,
    pub right: HandReport,
}

#[derive(Default, Serialize)]
pub struct Extensions {
    #[serde(rename = "XR_MND_headless")]
    pub headless: bool,
    #[serde(rename = "XR_KHR_convert_timespec_time")]
    pub timespec_time: bool,
    #[serde(rename = "XR_BD_controller_interaction")]
    pub bd_controller: bool,
}

#[derive(Serialize)]
pub struct Boundaries {
    pub runtime_classification: Identity,
    pub runtime_version: Option<String>,
    pub system_classification: Identity,
    pub simulated_hmd_system: bool,
    pub allow_simulated_fallback_profile: bool,
    pub controller_input_classification: Activation,
    physical_pico4_controllers_verified: bool,
    haptics_invoked: bool,
    raw_pose_values_omitted: bool,
    identifiers_and_paths_omitted: bool,
}

#[derive(Serialize)]
pub struct Bindings {
    target_profile: Profile,
    pub pico4_profile_suggest_result: Option<XrResult>,
    pico4_profile_bindings_accepted: bool,
    simulated_fallback_profile: Option<Profile>,
    pub simulated_fallback_suggest_result: Option<XrResult>,
}

#[derive(Default, Serialize)]
pub struct SessionReport {
    pub create_session_result: Option<XrResult>,
    pub attach_action_sets_result: Option<XrResult>,
    pub saw_ready: bool,
    pub begin_session_result: Option<XrResult>,
    pub saw_focused: bool,
    pub saw_interaction_profile_changed: bool,
    pub final_state: SessionState,
    pub sync_actions_result: Option<XrResult>,
    pub end_session_result: Option<XrResult>,
}

#[derive(Default, Serialize)]
pub struct NegativeProfiles {
    pub pico4_without_bd_extension_result: Option<XrResult>,
    pub unknown_profile_result: Option<XrResult>,
    pub wrong_hand_component_result: Option<XrResult>,
    pub wrong_profile_component_result: Option<XrResult>,
}

#[derive(Default, Serialize)]
pub struct NegativeSequences {
    pub sync_before_attach_result: Option<XrResult>,
    pub get_profile_before_attach_result: Option<XrResult>,
    pub get_state_before_attach_result: Option<XrResult>,
    pub attach_duplicate_result: Option<XrResult>,
    pub suggest_after_attach_result: Option<XrResult>,
    pub sync_unfocused_result: Option<XrResult>,
    pub unfocused_action_inactive: bool,
    pub get_bool_on_float_result: Option<XrResult>,
    pub sync_unattached_action_set_result: Option<XrResult>,
}

#[derive(Serialize)]
pub struct Report {
    tool: &'static str,
    pub mode: Mode,
    pub overall_ok: bool,
    pub error_detail: Option<&'static str>,
    pub emulation_boundaries: Boundaries,
    pub loader_ok: bool,
    pub enumerate_extensions_result: Option<XrResult>,
    pub extension_count: u32,
    pub extensions_advertised: Extensions,
    pub create_instance_result: Option<XrResult>,
    pub negotiated_api_version: Option<&'static str>,
    pub get_system_result: Option<XrResult>,
    pub get_system_properties_result: Option<XrResult>,
    pub bindings: Bindings,
    pub session: SessionReport,
    pub hands: Hands,
    pub unbound_control_action: BoolAction,
    pub negative_profile_checks: NegativeProfiles,
    pub negative_sequence_checks: NegativeSequences,
}

impl Report {
    pub fn new(mode: Mode, allow_simulated_fallback_profile: bool) -> Self {
        Self {
            tool: "frico-xr-controller-actions",
            mode,
            overall_ok: false,
            error_detail: None,
            emulation_boundaries: Boundaries {
                runtime_classification: Identity::Unavailable,
                runtime_version: None,
                system_classification: Identity::Unavailable,
                simulated_hmd_system: false,
                allow_simulated_fallback_profile,
                controller_input_classification: Activation::default(),
                physical_pico4_controllers_verified: false,
                haptics_invoked: false,
                raw_pose_values_omitted: true,
                identifiers_and_paths_omitted: true,
            },
            loader_ok: false,
            enumerate_extensions_result: None,
            extension_count: 0,
            extensions_advertised: Extensions::default(),
            create_instance_result: None,
            negotiated_api_version: None,
            get_system_result: None,
            get_system_properties_result: None,
            bindings: Bindings {
                target_profile: Profile::Pico4,
                pico4_profile_suggest_result: None,
                pico4_profile_bindings_accepted: false,
                simulated_fallback_profile: (mode == Mode::Pico4SimulatedFallback)
                    .then_some(Profile::Wmr),
                simulated_fallback_suggest_result: None,
            },
            session: SessionReport::default(),
            hands: Hands::default(),
            unbound_control_action: BoolAction::default(),
            negative_profile_checks: NegativeProfiles::default(),
            negative_sequence_checks: NegativeSequences::default(),
        }
    }

    pub fn classify(&mut self) {
        self.bindings.pico4_profile_bindings_accepted = self
            .bindings
            .pico4_profile_suggest_result
            .is_some_and(XrResult::succeeded);
        self.emulation_boundaries.controller_input_classification = classify_activation(
            self.bindings.pico4_profile_bindings_accepted,
            self.session.sync_actions_result == Some(XrResult(abi::SUCCESS)),
            self.emulation_boundaries.simulated_hmd_system,
            [
                self.hands.left.current_interaction_profile,
                self.hands.right.current_interaction_profile,
            ],
            self.hands.left.any_active() || self.hands.right.any_active(),
        );
    }
}

#[cfg(test)]
mod tests;
