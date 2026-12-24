// SPDX-License-Identifier: MIT

use crate::ffi::*;
use core::ffi::{CStr, c_char};

macro_rules! label {
    ($public:ident, $name:ident, $ty:ty, $fallback:literal, {$($value:ident => $text:literal,)*}) => {
        pub(crate) fn $name(value: $ty) -> &'static CStr {
            match value {
                $($value => $text,)*
                _ => $fallback,
            }
        }

        #[unsafe(no_mangle)]
        extern "C" fn $public(value: $ty) -> *const c_char {
            $name(value).as_ptr()
        }
    };
}

label!(frico_xr_result_to_string, result, XrResult, c"XR_RESULT_OTHER", {
    XR_SUCCESS => c"XR_SUCCESS",
    XR_TIMEOUT_EXPIRED => c"XR_TIMEOUT_EXPIRED",
    XR_SESSION_LOSS_PENDING => c"XR_SESSION_LOSS_PENDING",
    XR_EVENT_UNAVAILABLE => c"XR_EVENT_UNAVAILABLE",
    XR_SPACE_BOUNDS_UNAVAILABLE => c"XR_SPACE_BOUNDS_UNAVAILABLE",
    XR_SESSION_NOT_FOCUSED => c"XR_SESSION_NOT_FOCUSED",
    XR_FRAME_DISCARDED => c"XR_FRAME_DISCARDED",
    XR_ERROR_VALIDATION_FAILURE => c"XR_ERROR_VALIDATION_FAILURE",
    XR_ERROR_RUNTIME_FAILURE => c"XR_ERROR_RUNTIME_FAILURE",
    XR_ERROR_OUT_OF_MEMORY => c"XR_ERROR_OUT_OF_MEMORY",
    XR_ERROR_API_VERSION_UNSUPPORTED => c"XR_ERROR_API_VERSION_UNSUPPORTED",
    XR_ERROR_INITIALIZATION_FAILED => c"XR_ERROR_INITIALIZATION_FAILED",
    XR_ERROR_FUNCTION_UNSUPPORTED => c"XR_ERROR_FUNCTION_UNSUPPORTED",
    XR_ERROR_FEATURE_UNSUPPORTED => c"XR_ERROR_FEATURE_UNSUPPORTED",
    XR_ERROR_EXTENSION_NOT_PRESENT => c"XR_ERROR_EXTENSION_NOT_PRESENT",
    XR_ERROR_LIMIT_REACHED => c"XR_ERROR_LIMIT_REACHED",
    XR_ERROR_SIZE_INSUFFICIENT => c"XR_ERROR_SIZE_INSUFFICIENT",
    XR_ERROR_HANDLE_INVALID => c"XR_ERROR_HANDLE_INVALID",
    XR_ERROR_INSTANCE_LOST => c"XR_ERROR_INSTANCE_LOST",
    XR_ERROR_SESSION_RUNNING => c"XR_ERROR_SESSION_RUNNING",
    XR_ERROR_SESSION_NOT_RUNNING => c"XR_ERROR_SESSION_NOT_RUNNING",
    XR_ERROR_SESSION_LOST => c"XR_ERROR_SESSION_LOST",
    XR_ERROR_SYSTEM_INVALID => c"XR_ERROR_SYSTEM_INVALID",
    XR_ERROR_PATH_INVALID => c"XR_ERROR_PATH_INVALID",
    XR_ERROR_PATH_COUNT_EXCEEDED => c"XR_ERROR_PATH_COUNT_EXCEEDED",
    XR_ERROR_PATH_FORMAT_INVALID => c"XR_ERROR_PATH_FORMAT_INVALID",
    XR_ERROR_PATH_UNSUPPORTED => c"XR_ERROR_PATH_UNSUPPORTED",
    XR_ERROR_LAYER_INVALID => c"XR_ERROR_LAYER_INVALID",
    XR_ERROR_LAYER_LIMIT_EXCEEDED => c"XR_ERROR_LAYER_LIMIT_EXCEEDED",
    XR_ERROR_API_LAYER_NOT_PRESENT => c"XR_ERROR_API_LAYER_NOT_PRESENT",
    XR_ERROR_CALL_ORDER_INVALID => c"XR_ERROR_CALL_ORDER_INVALID",
    XR_ERROR_GRAPHICS_DEVICE_INVALID => c"XR_ERROR_GRAPHICS_DEVICE_INVALID",
    XR_ERROR_FORM_FACTOR_UNSUPPORTED => c"XR_ERROR_FORM_FACTOR_UNSUPPORTED",
    XR_ERROR_FORM_FACTOR_UNAVAILABLE => c"XR_ERROR_FORM_FACTOR_UNAVAILABLE",
    XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED => c"XR_ERROR_VIEW_CONFIGURATION_TYPE_UNSUPPORTED",
    XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED => c"XR_ERROR_ENVIRONMENT_BLEND_MODE_UNSUPPORTED",
    XR_ERROR_NAME_DUPLICATED => c"XR_ERROR_NAME_DUPLICATED",
    XR_ERROR_NAME_INVALID => c"XR_ERROR_NAME_INVALID",
    XR_ERROR_ACTIONSET_NOT_ATTACHED => c"XR_ERROR_ACTIONSET_NOT_ATTACHED",
    XR_ERROR_ACTIONSETS_ALREADY_ATTACHED => c"XR_ERROR_ACTIONSETS_ALREADY_ATTACHED",
    XR_ERROR_LOCALIZED_NAME_DUPLICATED => c"XR_ERROR_LOCALIZED_NAME_DUPLICATED",
    XR_ERROR_LOCALIZED_NAME_INVALID => c"XR_ERROR_LOCALIZED_NAME_INVALID",
    XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING => c"XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING",
    XR_ERROR_RUNTIME_UNAVAILABLE => c"XR_ERROR_RUNTIME_UNAVAILABLE",
    XR_ERROR_FILE_ACCESS_ERROR => c"XR_ERROR_FILE_ACCESS_ERROR",
    XR_ERROR_FILE_CONTENTS_INVALID => c"XR_ERROR_FILE_CONTENTS_INVALID",
    XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED => c"XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED",
    XR_ERROR_DISPLAY_REFRESH_RATE_UNSUPPORTED_FB => c"XR_ERROR_DISPLAY_REFRESH_RATE_UNSUPPORTED_FB",
});

label!(frico_xr_view_config_to_string, view_config, XrViewConfigurationType, c"OTHER", {
    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_MONO => c"PRIMARY_MONO",
    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO => c"PRIMARY_STEREO",
    XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO_WITH_FOVEATED_INSET => c"PRIMARY_STEREO_WITH_FOVEATED_INSET",
});

label!(frico_xr_blend_mode_to_string, blend_mode, XrEnvironmentBlendMode, c"OTHER", {
    XR_ENVIRONMENT_BLEND_MODE_OPAQUE => c"OPAQUE",
    XR_ENVIRONMENT_BLEND_MODE_ADDITIVE => c"ADDITIVE",
    XR_ENVIRONMENT_BLEND_MODE_ALPHA_BLEND => c"ALPHA_BLEND",
});

label!(frico_xr_loader_mode_to_string, loader_mode, FricoXrLoaderMode, c"unknown", {
    FRICO_XR_LOADER_DIRECT => c"direct",
    FRICO_XR_LOADER_DLOPEN => c"dlopen",
    FRICO_XR_LOADER_INJECTED => c"injected",
});

label!(frico_xr_loader_status_to_string, loader_status, FricoXrLoaderStatus, c"unknown", {
    FRICO_XR_LOADER_STATUS_OK => c"ok",
    FRICO_XR_LOADER_STATUS_OPEN_FAILED => c"open_failed",
    FRICO_XR_LOADER_STATUS_SYMBOL_MISSING => c"symbol_missing",
});

label!(frico_xr_refresh_status_to_string, refresh_status, FricoXrRefreshQueryStatus, c"unknown", {
    FRICO_XR_REFRESH_SKIPPED_NO_RUNTIME => c"skipped_no_runtime",
    FRICO_XR_REFRESH_SKIPPED_NO_HMD => c"skipped_no_hmd",
    FRICO_XR_REFRESH_SKIPPED_BY_OPTION => c"skipped_by_option",
    FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE => c"skipped_extension_unavailable",
    FRICO_XR_REFRESH_HEADLESS_SESSION_FAILED => c"headless_session_failed",
    FRICO_XR_REFRESH_QUERY_FAILED => c"query_failed",
    FRICO_XR_REFRESH_ENUMERATED_HEADLESS => c"enumerated_headless",
});

label!(frico_xr_profile_status_to_string, profile_status, FricoXrProfileStatus, c"unknown", {
    FRICO_XR_PROFILE_SKIPPED_NO_RUNTIME => c"skipped_no_runtime",
    FRICO_XR_PROFILE_SKIPPED_MISSING_EXTENSION => c"skipped_missing_extension",
    FRICO_XR_PROFILE_ACCEPTED => c"accepted",
    FRICO_XR_PROFILE_UNSUPPORTED => c"unsupported",
    FRICO_XR_PROFILE_ERROR => c"error",
});

label!(frico_xr_pico4_identity_status_to_string, pico4_identity_status, FricoXrPico4IdentityStatus, c"unknown", {
    FRICO_XR_PICO4_IDENTITY_NOT_REQUESTED => c"not_requested",
    FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO => c"matched_pico4_monado",
    FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME => c"failed_no_runtime",
    FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES => c"failed_missing_properties",
    FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD => c"failed_no_hmd",
    FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED => c"rejected_simulated",
    FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED => c"rejected_unrecognized",
});

pub(crate) fn target_platform() -> &'static CStr {
    if cfg!(target_os = "android") {
        if cfg!(target_arch = "aarch64") {
            c"android-arm64-v8a"
        } else if cfg!(target_arch = "arm") {
            c"android-armeabi-v7a"
        } else if cfg!(target_arch = "x86_64") {
            c"android-x86_64"
        } else {
            c"android-unknown"
        }
    } else if cfg!(target_os = "linux") {
        if cfg!(target_arch = "aarch64") {
            c"linux-aarch64"
        } else if cfg!(target_arch = "x86_64") {
            c"linux-x86_64"
        } else if cfg!(target_arch = "riscv64") {
            c"linux-riscv64"
        } else {
            c"linux-unknown"
        }
    } else {
        c"unknown"
    }
}

#[unsafe(no_mangle)]
extern "C" fn frico_xr_target_platform() -> *const c_char {
    target_platform().as_ptr()
}
