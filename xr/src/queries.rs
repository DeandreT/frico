// SPDX-License-Identifier: MIT

use crate::{
    ffi::*,
    loader::{Loader, xr_proc},
    probe::{copy_name, valid_name},
};
use alloc::vec::Vec;
use core::{
    ffi::{CStr, c_void},
    ptr,
};

struct Profile {
    path: &'static CStr,
    prerequisite: &'static CStr,
    button: &'static CStr,
}

const PROFILES: [Profile; FRICO_XR_INTERACTION_PROFILE_COUNT as usize] = [
    Profile {
        path: c"/interaction_profiles/khr/simple_controller",
        prerequisite: c"OpenXR 1.0 core",
        button: c"/user/hand/left/input/select/click",
    },
    Profile {
        path: c"/interaction_profiles/bytedance/pico4_controller",
        prerequisite: c"OpenXR 1.1 or XR_BD_controller_interaction",
        button: c"/user/hand/left/input/trigger/click",
    },
    Profile {
        path: c"/interaction_profiles/oculus/touch_controller",
        prerequisite: c"OpenXR 1.0 core",
        button: c"/user/hand/left/input/x/click",
    },
    Profile {
        path: c"/interaction_profiles/valve/index_controller",
        prerequisite: c"OpenXR 1.0 core",
        button: c"/user/hand/left/input/a/click",
    },
    Profile {
        path: c"/interaction_profiles/khr/generic_controller",
        prerequisite: c"XR_KHR_generic_controller",
        button: c"/user/hand/left/input/primary/click",
    },
];

pub(crate) fn default_profiles() -> [FricoXrProfileCheck; PROFILES.len()] {
    PROFILES.map(|profile| FricoXrProfileCheck {
        profile_path: profile.path.as_ptr(),
        prerequisite: profile.prerequisite.as_ptr(),
        ..Default::default()
    })
}

pub(crate) fn profiles(
    loader: &Loader,
    instance: XrInstance,
    pico: bool,
    generic: bool,
    report: &mut FricoXrReport,
) {
    if let Err(result) = suggest_profiles(
        loader,
        instance,
        [true, pico, true, true, generic],
        &mut report.profile_checks,
    ) {
        for check in &mut report.profile_checks {
            check.status = FRICO_XR_PROFILE_ERROR;
            check.xr_result = result;
            check.has_xr_result = true;
        }
    }
}

fn suggest_profiles(
    loader: &Loader,
    instance: XrInstance,
    eligible: [bool; PROFILES.len()],
    checks: &mut [FricoXrProfileCheck; PROFILES.len()],
) -> Result<(), XrResult> {
    let path = xr_proc!(loader, instance, "xrStringToPath", PFN_xrStringToPath);
    let create_set = xr_proc!(loader, instance, "xrCreateActionSet", PFN_xrCreateActionSet);
    let destroy_set = xr_proc!(
        loader,
        instance,
        "xrDestroyActionSet",
        PFN_xrDestroyActionSet
    );
    let create_action = xr_proc!(loader, instance, "xrCreateAction", PFN_xrCreateAction);
    let destroy_action = xr_proc!(loader, instance, "xrDestroyAction", PFN_xrDestroyAction);
    let suggest = xr_proc!(
        loader,
        instance,
        "xrSuggestInteractionProfileBindings",
        PFN_xrSuggestInteractionProfileBindings
    );
    let (
        Some(path),
        Some(create_set),
        Some(destroy_set),
        Some(create_action),
        Some(destroy_action),
        Some(suggest),
    ) = (
        path,
        create_set,
        destroy_set,
        create_action,
        destroy_action,
        suggest,
    )
    else {
        return Err(XR_ERROR_FUNCTION_UNSUPPORTED);
    };

    let mut set_info = XrActionSetCreateInfo {
        type_: XR_TYPE_ACTION_SET_CREATE_INFO,
        ..Default::default()
    };
    copy_name(&mut set_info.actionSetName, b"frico_probe_actions");
    copy_name(
        &mut set_info.localizedActionSetName,
        b"Frico Probe Action Set",
    );
    let mut set = ptr::null_mut();
    let result = unsafe { create_set(instance, &set_info, &mut set) };
    if result < 0 {
        return Err(result);
    }

    let action = |kind, name, label| {
        let mut info = XrActionCreateInfo {
            type_: XR_TYPE_ACTION_CREATE_INFO,
            actionType: kind,
            ..Default::default()
        };
        copy_name(&mut info.actionName, name);
        copy_name(&mut info.localizedActionName, label);
        let mut handle = ptr::null_mut();
        let result = unsafe { create_action(set, &info, &mut handle) };
        if result < 0 { Err(result) } else { Ok(handle) }
    };
    let find_path = |name: &CStr| {
        let mut handle = 0;
        let result = unsafe { path(instance, name.as_ptr(), &mut handle) };
        if result < 0 { Err(result) } else { Ok(handle) }
    };
    // The temporary action set only checks schema acceptance; it is never
    // attached to a session and the probe never reads controller state.
    let result = action(
        XR_ACTION_TYPE_POSE_INPUT,
        b"probe_grip_pose",
        b"Probe Grip Pose",
    )
    .and_then(|pose| {
        let result = action(
            XR_ACTION_TYPE_BOOLEAN_INPUT,
            b"probe_primary_click",
            b"Probe Primary Click",
        )
        .map(|button| {
            for ((profile, check), eligible) in PROFILES.iter().zip(checks).zip(eligible) {
                if !eligible {
                    check.status = FRICO_XR_PROFILE_SKIPPED_MISSING_EXTENSION;
                    continue;
                }
                let submit = || {
                    let profile_path = find_path(profile.path)?;
                    let bindings = [
                        XrActionSuggestedBinding {
                            action: pose,
                            binding: find_path(c"/user/hand/left/input/grip/pose")?,
                        },
                        XrActionSuggestedBinding {
                            action: button,
                            binding: find_path(profile.button)?,
                        },
                    ];
                    let info = XrInteractionProfileSuggestedBinding {
                        type_: XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING,
                        interactionProfile: profile_path,
                        countSuggestedBindings: bindings.len() as u32,
                        suggestedBindings: bindings.as_ptr(),
                        ..Default::default()
                    };
                    Ok(unsafe { suggest(instance, &info) })
                };
                let (result, status) = match submit() {
                    Ok(result) if result >= 0 => (result, FRICO_XR_PROFILE_ACCEPTED),
                    Ok(XR_ERROR_PATH_UNSUPPORTED) => {
                        (XR_ERROR_PATH_UNSUPPORTED, FRICO_XR_PROFILE_UNSUPPORTED)
                    }
                    Ok(result) | Err(result) => (result, FRICO_XR_PROFILE_ERROR),
                };
                check.status = status;
                check.xr_result = result;
                check.has_xr_result = true;
            }
            unsafe { destroy_action(button) };
        });
        if !pose.is_null() {
            unsafe { destroy_action(pose) };
        }
        result
    });
    unsafe { destroy_set(set) };
    result
}

pub(crate) fn get_system(
    loader: &Loader,
    instance: XrInstance,
    report: &mut FricoXrReport,
) -> Option<XrSystemId> {
    let get = xr_proc!(loader, instance, "xrGetSystem", PFN_xrGetSystem)?;
    let info = XrSystemGetInfo {
        type_: XR_TYPE_SYSTEM_GET_INFO,
        formFactor: XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY,
        ..Default::default()
    };
    let mut system = 0;
    report.get_system_result = unsafe { get(instance, &info, &mut system) };
    report.has_get_system_result = true;
    report.hmd_available = report.get_system_result >= 0 && system != 0;
    report.hmd_available.then_some(system)
}

fn tracking(flag: XrBool32) -> FricoXrTriState {
    if flag == 0 {
        FRICO_XR_TRISTATE_FALSE
    } else {
        FRICO_XR_TRISTATE_TRUE
    }
}

pub(crate) fn system_properties(
    loader: &Loader,
    instance: XrInstance,
    system: XrSystemId,
    [hand_enabled, eye_enabled, presence_enabled]: [bool; 3],
    report: &mut FricoXrReport,
) -> Option<Vec<u8>> {
    let get = xr_proc!(
        loader,
        instance,
        "xrGetSystemProperties",
        PFN_xrGetSystemProperties
    )?;
    let mut next: *mut c_void = ptr::null_mut();
    let mut hand = XrSystemHandTrackingPropertiesEXT::default();
    let mut eye = XrSystemEyeGazeInteractionPropertiesEXT::default();
    let mut presence = XrSystemUserPresencePropertiesEXT::default();
    if hand_enabled {
        hand.type_ = XR_TYPE_SYSTEM_HAND_TRACKING_PROPERTIES_EXT;
        hand.next = next;
        next = ptr::from_mut(&mut hand).cast();
    }
    if eye_enabled {
        eye.type_ = XR_TYPE_SYSTEM_EYE_GAZE_INTERACTION_PROPERTIES_EXT;
        eye.next = next;
        next = ptr::from_mut(&mut eye).cast();
    }
    if presence_enabled {
        presence.type_ = XR_TYPE_SYSTEM_USER_PRESENCE_PROPERTIES_EXT;
        presence.next = next;
        next = ptr::from_mut(&mut presence).cast();
    }
    let mut props = XrSystemProperties {
        type_: XR_TYPE_SYSTEM_PROPERTIES,
        next,
        ..Default::default()
    };
    report.system_properties_result = unsafe { get(instance, system, &mut props) };
    if report.system_properties_result < 0 {
        return None;
    }
    report.has_system_properties = true;
    report.orientation_tracking = tracking(props.trackingProperties.orientationTracking);
    report.position_tracking = tracking(props.trackingProperties.positionTracking);
    report.max_swapchain_image_width = props.graphicsProperties.maxSwapchainImageWidth;
    report.max_swapchain_image_height = props.graphicsProperties.maxSwapchainImageHeight;
    report.max_layer_count = props.graphicsProperties.maxLayerCount;
    if hand_enabled {
        report.hand_tracking_supported = tracking(hand.supportsHandTracking);
    }
    if eye_enabled {
        report.eye_gaze_interaction_supported = tracking(eye.supportsEyeGazeInteraction);
    }
    if presence_enabled {
        report.user_presence_supported = tracking(presence.supportsUserPresence);
    }
    valid_name(&props.systemName)
}

fn enumerate<T>(
    buffer: &mut [T],
    mut query: impl FnMut(u32, *mut u32, *mut T) -> XrResult,
) -> Result<u32, XrResult> {
    let mut count = 0;
    let result = query(0, &mut count, ptr::null_mut());
    if result < 0 {
        return Err(result);
    }
    let cap = count.min(buffer.len() as u32);
    if cap == 0 {
        return Ok(0);
    }
    let mut written = 0;
    let result = query(cap, &mut written, buffer.as_mut_ptr());
    if result < 0 {
        Err(result)
    } else {
        Ok(written.min(cap))
    }
}

pub(crate) fn stereo(
    loader: &Loader,
    instance: XrInstance,
    system: XrSystemId,
    report: &mut FricoXrReport,
) {
    let stereo = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
    if let Some(configs) = xr_proc!(
        loader,
        instance,
        "xrEnumerateViewConfigurations",
        PFN_xrEnumerateViewConfigurations
    ) {
        report.view_config_count =
            enumerate(&mut report.view_configs, |cap, count, output| unsafe {
                configs(instance, system, cap, count, output)
            })
            .unwrap_or(0);
        report.primary_stereo_available =
            report.view_configs[..report.view_config_count as usize].contains(&stereo);
    }
    if !report.primary_stereo_available {
        return;
    }
    if let Some(query) = xr_proc!(
        loader,
        instance,
        "xrGetViewConfigurationProperties",
        PFN_xrGetViewConfigurationProperties
    ) {
        let mut props = XrViewConfigurationProperties {
            type_: XR_TYPE_VIEW_CONFIGURATION_PROPERTIES,
            ..Default::default()
        };
        if unsafe { query(instance, system, stereo, &mut props) } >= 0 {
            report.has_stereo_properties = true;
            report.stereo_fov_mutable = props.fovMutable != 0;
        }
    }
    if let Some(views) = xr_proc!(
        loader,
        instance,
        "xrEnumerateViewConfigurationViews",
        PFN_xrEnumerateViewConfigurationViews
    ) {
        let mut raw = [XrViewConfigurationView {
            type_: XR_TYPE_VIEW_CONFIGURATION_VIEW,
            ..Default::default()
        }; FRICO_XR_MAX_STEREO_VIEWS as usize];
        let count = enumerate(&mut raw, |cap, count, output| unsafe {
            views(instance, system, stereo, cap, count, output)
        })
        .unwrap_or(0);
        report.stereo_view_count = count;
        for (view, raw) in report.stereo_views.iter_mut().zip(&raw[..count as usize]) {
            *view = FricoXrViewReport {
                recommended_image_rect_width: raw.recommendedImageRectWidth,
                recommended_image_rect_height: raw.recommendedImageRectHeight,
                max_image_rect_width: raw.maxImageRectWidth,
                max_image_rect_height: raw.maxImageRectHeight,
                recommended_swapchain_sample_count: raw.recommendedSwapchainSampleCount,
                max_swapchain_sample_count: raw.maxSwapchainSampleCount,
            };
        }
    }
    if let Some(blends) = xr_proc!(
        loader,
        instance,
        "xrEnumerateEnvironmentBlendModes",
        PFN_xrEnumerateEnvironmentBlendModes
    ) {
        report.blend_mode_count = enumerate(&mut report.blend_modes, |cap, count, output| unsafe {
            blends(instance, system, stereo, cap, count, output)
        })
        .unwrap_or(0);
    }
}

fn valid_rate(hz: f32) -> bool {
    hz > 0.0 && hz <= 10_000.0
}

pub(crate) fn refresh(
    loader: &Loader,
    instance: XrInstance,
    system: XrSystemId,
    requested: bool,
    enabled: bool,
    report: &mut FricoXrReport,
) {
    if !requested {
        report.refresh_query_status = FRICO_XR_REFRESH_SKIPPED_BY_OPTION;
        return;
    }
    if !enabled {
        report.refresh_query_status = FRICO_XR_REFRESH_SKIPPED_EXTENSION_UNAVAILABLE;
        return;
    }
    report.has_refresh_xr_result = true;
    let (status, result) = read_rates(loader, instance, system, report);
    report.refresh_query_status = status;
    report.refresh_xr_result = result;
}

fn read_rates(
    loader: &Loader,
    instance: XrInstance,
    system: XrSystemId,
    report: &mut FricoXrReport,
) -> (FricoXrRefreshQueryStatus, XrResult) {
    let create = xr_proc!(loader, instance, "xrCreateSession", PFN_xrCreateSession);
    let destroy = xr_proc!(loader, instance, "xrDestroySession", PFN_xrDestroySession);
    let rates = xr_proc!(
        loader,
        instance,
        "xrEnumerateDisplayRefreshRatesFB",
        PFN_xrEnumerateDisplayRefreshRatesFB
    );
    let current = xr_proc!(
        loader,
        instance,
        "xrGetDisplayRefreshRateFB",
        PFN_xrGetDisplayRefreshRateFB
    );
    let (Some(create), Some(destroy), Some(rates)) = (create, destroy, rates) else {
        return (FRICO_XR_REFRESH_QUERY_FAILED, XR_ERROR_FUNCTION_UNSUPPORTED);
    };
    // No graphics binding, xrBeginSession, or refresh-rate changes.
    let info = XrSessionCreateInfo {
        type_: XR_TYPE_SESSION_CREATE_INFO,
        systemId: system,
        ..Default::default()
    };
    let mut session = ptr::null_mut();
    let result = unsafe { create(instance, &info, &mut session) };
    if result < 0 {
        return (FRICO_XR_REFRESH_HEADLESS_SESSION_FAILED, result);
    }
    let mut buffer = [0.0; FRICO_XR_MAX_REFRESH_RATES as usize];
    let result = enumerate(&mut buffer, |cap, count, output| unsafe {
        rates(session, cap, count, output)
    });
    if let Ok(count) = result {
        for rate in buffer[..count as usize]
            .iter()
            .copied()
            .filter(|&rate| valid_rate(rate))
        {
            report.refresh_rates_hz[report.refresh_rate_count as usize] = rate;
            report.refresh_rate_count += 1;
        }
        let mut current_hz = 0.0;
        if let Some(current) = current
            && unsafe { current(session, &mut current_hz) } >= 0
            && valid_rate(current_hz)
        {
            report.has_current_refresh_rate = true;
            report.current_refresh_rate_hz = current_hz;
        }
    }
    unsafe { destroy(session) };
    match result {
        Ok(_) => (FRICO_XR_REFRESH_ENUMERATED_HEADLESS, XR_SUCCESS),
        Err(result) => (FRICO_XR_REFRESH_QUERY_FAILED, result),
    }
}
