// SPDX-License-Identifier: MIT

use core::ffi::c_char;

use crate::abi::*;

macro_rules! named_code {
    ($name:ident, $raw:ty, $fallback:literal; $($constant:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub(crate) struct $name(pub $raw);
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                match self.0 {
                    $($constant => serializer.serialize_str(stringify!($constant)),)+
                    unknown => serializer.collect_str(&format_args!($fallback, unknown)),
                }
            }
        }
    };
}

#[allow(unused_imports)] // The headless binary needs only XrCode.
pub(crate) use named_code;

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

pub(crate) fn succeeded(code: XrResult) -> bool {
    code >= 0
}

pub(crate) fn copy_name(dst: &mut [c_char], text: &[u8]) {
    let limit = dst.len().saturating_sub(1);
    for (dst, src) in dst[..limit].iter_mut().zip(text) {
        *dst = *src as c_char;
    }
}

pub(crate) fn chars(chars: &[c_char]) -> &[u8] {
    let end = chars.iter().position(|c| *c == 0).unwrap_or(chars.len());
    // SAFETY: c_char is one byte, and end is bounded by the header array.
    unsafe { core::slice::from_raw_parts(chars.as_ptr().cast(), end) }
}

pub(crate) fn name(text: &[c_char]) -> Option<String> {
    let limit = text.len().saturating_sub(1);
    let text = chars(&text[..limit]);
    (!text.is_empty()).then(|| {
        String::from_utf8_lossy(text)
            .chars()
            .map(|ch| if ch < ' ' || ch == '\u{7f}' { ' ' } else { ch })
            .collect()
    })
}

pub(crate) fn pose_valid(pose: XrPosef) -> bool {
    let q = pose.orientation;
    let p = pose.position;
    let [x, y, z, w] = [q.x, q.y, q.z, q.w].map(f64::from);
    let length = (x * x + y * y + z * z + w * w).sqrt();
    [p.x, p.y, p.z].into_iter().all(f32::is_finite) && (length - 1.0).abs() <= 1e-2
}

pub(crate) fn fov_valid(fov: XrFovf) -> bool {
    [fov.angleLeft, fov.angleRight, fov.angleDown, fov.angleUp]
        .into_iter()
        .all(f32::is_finite)
        && fov.angleLeft < fov.angleRight
        && fov.angleDown < fov.angleUp
}
