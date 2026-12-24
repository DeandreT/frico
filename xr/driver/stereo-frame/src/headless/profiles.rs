// SPDX-License-Identifier: MIT

use core::{ffi::CStr, ptr::null_mut};

use crate::{
    Instance,
    abi::*,
    dispatch::{call, dispatch_table},
    report::Report,
    xr_values::{copy_name, succeeded},
};

dispatch_table!(Actions {
    path: PFN_xrStringToPath = c"xrStringToPath",
    create_set: PFN_xrCreateActionSet = c"xrCreateActionSet",
    destroy_set: PFN_xrDestroyActionSet = c"xrDestroyActionSet",
    create: PFN_xrCreateAction = c"xrCreateAction",
    suggest: PFN_xrSuggestInteractionProfileBindings = c"xrSuggestInteractionProfileBindings",
});

pub(super) fn check(instance: &Instance<'_>, report: &mut Report) {
    let Some(action) = Actions::load(|name| instance.proc(name)) else {
        return;
    };
    let mut info = XrActionSetCreateInfo {
        type_: XR_TYPE_ACTION_SET_CREATE_INFO,
        ..Default::default()
    };
    copy_name(&mut info.actionSetName, b"frico_check_set");
    copy_name(&mut info.localizedActionSetName, b"Frico Check");
    let mut set = null_mut();
    if !succeeded(call!(action.create_set; instance.handle, &info, &mut set)) || set.is_null() {
        return;
    }
    let mut info = XrActionCreateInfo {
        type_: XR_TYPE_ACTION_CREATE_INFO,
        actionType: XR_ACTION_TYPE_POSE_INPUT,
        ..Default::default()
    };
    copy_name(&mut info.actionName, b"hand_pose");
    copy_name(&mut info.localizedActionName, b"Hand Pose");
    let mut pose = null_mut();
    if succeeded(call!(action.create; set, &info, &mut pose)) && !pose.is_null() {
        let check = |path: &CStr| {
            let mut profile = 0;
            let mut binding = XrActionSuggestedBinding {
                action: pose,
                binding: 0,
            };
            if !succeeded(call!(action.path; instance.handle, path.as_ptr(), &mut profile))
                || !succeeded(call!(action.path; instance.handle,
                    c"/user/hand/left/input/grip/pose".as_ptr(), &mut binding.binding))
            {
                return false;
            }
            let info = XrInteractionProfileSuggestedBinding {
                type_: XR_TYPE_INTERACTION_PROFILE_SUGGESTED_BINDING,
                interactionProfile: profile,
                countSuggestedBindings: 1,
                suggestedBindings: &binding,
                ..Default::default()
            };
            succeeded(call!(action.suggest; instance.handle, &info))
        };
        report.simple_controller_profile_accepted =
            check(c"/interaction_profiles/khr/simple_controller");
        report.pico4_controller_profile_accepted =
            check(c"/interaction_profiles/bytedance/pico4_controller");
    }
    call!(action.destroy_set; set);
}
