// SPDX-License-Identifier: MIT

use core::ptr::{self, null_mut};
use std::{thread, time::Duration};

use crate::{
    Instance,
    abi::*,
    dispatch::{call, dispatch_table, proc_address},
    report::{Code, Report, ok},
    xr_values::{fov_valid, pose_valid, succeeded},
};

dispatch_table!(SessionFns {
    create_space: PFN_xrCreateReferenceSpace = c"xrCreateReferenceSpace",
    poll: PFN_xrPollEvent = c"xrPollEvent",
    begin_session: PFN_xrBeginSession = c"xrBeginSession",
    end_session: PFN_xrEndSession = c"xrEndSession",
    wait_frame: PFN_xrWaitFrame = c"xrWaitFrame",
    begin_frame: PFN_xrBeginFrame = c"xrBeginFrame",
    end_frame: PFN_xrEndFrame = c"xrEndFrame",
    locate_views: PFN_xrLocateViews = c"xrLocateViews",
    locate_space: PFN_xrLocateSpace = c"xrLocateSpace",
});

pub(super) struct Session<'a> {
    instance: &'a Instance<'a>,
    handle: XrSession,
    local: XrSpace,
    view: XrSpace,
    destroy_session: PFN_xrDestroySession,
    destroy_space: PFN_xrDestroySpace,
}

impl<'a> Session<'a> {
    pub(super) fn create(
        instance: &'a Instance<'a>,
        system: XrSystemId,
        report: &mut Report,
    ) -> Option<Self> {
        let create = proc_address!(instance.proc(c"xrCreateSession"), PFN_xrCreateSession)?;
        let destroy_session =
            proc_address!(instance.proc(c"xrDestroySession"), PFN_xrDestroySession);
        let destroy_space = proc_address!(instance.proc(c"xrDestroySpace"), PFN_xrDestroySpace);
        let mut handle = null_mut();
        // A null next chain is the XR_MND_headless session, with no graphics binding.
        let info = XrSessionCreateInfo {
            type_: XR_TYPE_SESSION_CREATE_INFO,
            systemId: system,
            ..Default::default()
        };
        let result = call!(Some(create); instance.handle, &info, &mut handle);
        report.create_session_result = Some(Code(result));
        if !succeeded(result) || handle.is_null() {
            return None;
        }
        Some(Self {
            instance,
            handle,
            local: null_mut(),
            view: null_mut(),
            destroy_session,
            destroy_space,
        })
    }

    pub(super) fn check(&mut self, report: &mut Report) {
        self.refresh(report);
        let Some(fns) = SessionFns::load(|name| self.instance.proc(name)) else {
            return;
        };
        let mut space = XrReferenceSpaceCreateInfo {
            type_: XR_TYPE_REFERENCE_SPACE_CREATE_INFO,
            referenceSpaceType: XR_REFERENCE_SPACE_TYPE_LOCAL,
            ..Default::default()
        };
        space.poseInReferenceSpace.orientation.w = 1.0;
        if !succeeded(call!(fns.create_space; self.handle, &space, &mut self.local))
            || self.local.is_null()
        {
            return;
        }
        space.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_VIEW;
        if !succeeded(call!(fns.create_space; self.handle, &space, &mut self.view))
            || self.view.is_null()
        {
            return;
        }
        report.saw_session_ready = self.poll(&fns, XR_SESSION_STATE_READY);
        let begin = XrSessionBeginInfo {
            type_: XR_TYPE_SESSION_BEGIN_INFO,
            primaryViewConfigurationType: XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
            ..Default::default()
        };
        let result = call!(fns.begin_session; self.handle, &begin);
        report.begin_session_result = Some(Code(result));
        if !succeeded(result) {
            return;
        }
        self.frames(&fns, report);
        if let Some(exit) = proc_address!(
            self.instance.proc(c"xrRequestExitSession"),
            PFN_xrRequestExitSession
        ) {
            call!(Some(exit); self.handle);
            self.poll(&fns, XR_SESSION_STATE_STOPPING);
        }
        report.end_session_result = Some(Code(call!(fns.end_session; self.handle)));
    }

    fn refresh(&self, report: &mut Report) {
        if !report.refresh_extension_advertised {
            return;
        }
        if let Some(enumerate) = proc_address!(
            self.instance.proc(c"xrEnumerateDisplayRefreshRatesFB"),
            PFN_xrEnumerateDisplayRefreshRatesFB
        ) {
            let mut count = 0;
            let result = call!(Some(enumerate); self.handle, 0, &mut count, null_mut());
            report.enumerate_refresh_rates_result = Some(Code(result));
            if succeeded(result) && count > 0 {
                let mut rates = [0.0; 16];
                let capacity = count.min(rates.len() as u32);
                let result =
                    call!(Some(enumerate); self.handle, capacity, &mut count, rates.as_mut_ptr());
                report.enumerate_refresh_rates_result = Some(Code(result));
                if succeeded(result) {
                    report.enumerated_refresh_rates_hz = rates[..count.min(capacity) as usize]
                        .iter()
                        .map(|&rate| (f64::from(rate) * 100.0).round_ties_even() / 100.0)
                        .collect();
                }
            }
        }
        if let Some(get) = proc_address!(
            self.instance.proc(c"xrGetDisplayRefreshRateFB"),
            PFN_xrGetDisplayRefreshRateFB
        ) {
            let mut hz = 0.0;
            let result = call!(Some(get); self.handle, &mut hz);
            report.get_refresh_rate_result = Some(Code(result));
            if succeeded(result) && hz.is_finite() && hz > 0.0 {
                report.refresh_rate_queried = true;
                report.reported_refresh_rate_hz =
                    Some((f64::from(hz) * 100.0).round_ties_even() / 100.0);
            }
        }
    }

    fn poll(&self, fns: &SessionFns, target: XrSessionState) -> bool {
        for _ in 0..40 {
            let mut event = XrEventDataBuffer {
                type_: XR_TYPE_EVENT_DATA_BUFFER,
                ..Default::default()
            };
            let result = call!(fns.poll; self.instance.handle, &mut event);
            match result {
                XR_EVENT_UNAVAILABLE => thread::sleep(Duration::from_millis(20)),
                XR_SUCCESS if event.type_ == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED => {
                    // SAFETY: the runtime wrote a tagged session event into the sized buffer.
                    let changed = unsafe {
                        ptr::from_ref(&event)
                            .cast::<XrEventDataSessionStateChanged>()
                            .read_unaligned()
                    };
                    if changed.session == self.handle && changed.state == target {
                        return true;
                    }
                }
                XR_SUCCESS if target == XR_SESSION_STATE_READY => {}
                _ => break,
            }
        }
        false
    }

    fn frames(&self, fns: &SessionFns, report: &mut Report) {
        if report.timespec_extension_advertised
            && let Some(convert) = proc_address!(
                self.instance.proc(c"xrConvertTimespecTimeToTimeKHR"),
                PFN_xrConvertTimespecTimeToTimeKHR
            )
        {
            let mut monotonic = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: monotonic points to a writable native timespec.
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut monotonic) } == 0 {
                report.convert_timespec_result = Some(Code(call!(Some(convert);
                    self.instance.handle, &monotonic, &mut report.converted_display_time)));
            }
        }
        let wait = XrFrameWaitInfo {
            type_: XR_TYPE_FRAME_WAIT_INFO,
            ..Default::default()
        };
        let mut state = XrFrameState {
            type_: XR_TYPE_FRAME_STATE,
            ..Default::default()
        };
        let result = call!(fns.wait_frame; self.handle, &wait, &mut state);
        report.wait_frame_result = Some(Code(result));
        if succeeded(result) {
            report.wait_frame_should_render = state.shouldRender == XR_TRUE;
            report.predicted_display_time = state.predictedDisplayTime;
            report.predicted_display_period = state.predictedDisplayPeriod;
        }
        let begin = XrFrameBeginInfo {
            type_: XR_TYPE_FRAME_BEGIN_INFO,
            ..Default::default()
        };
        report.begin_frame_result = Some(Code(call!(fns.begin_frame; self.handle, &begin)));
        report.choose_locate_time();
        if report.locate_display_time > 0 {
            self.locate(fns, report);
        }
        if ok(report.begin_frame_result) {
            let end = XrFrameEndInfo {
                type_: XR_TYPE_FRAME_END_INFO,
                displayTime: report.locate_display_time,
                environmentBlendMode: XR_ENVIRONMENT_BLEND_MODE_OPAQUE,
                ..Default::default()
            };
            report.end_frame_result = Some(Code(call!(fns.end_frame; self.handle, &end)));
        }
    }

    fn locate(&self, fns: &SessionFns, report: &mut Report) {
        let info = XrViewLocateInfo {
            type_: XR_TYPE_VIEW_LOCATE_INFO,
            viewConfigurationType: XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
            displayTime: report.locate_display_time,
            space: self.local,
            ..Default::default()
        };
        let mut state = XrViewState {
            type_: XR_TYPE_VIEW_STATE,
            ..Default::default()
        };
        let mut views = [XrView {
            type_: XR_TYPE_VIEW,
            ..Default::default()
        }; 2];
        let result = call!(fns.locate_views; self.handle, &info, &mut state, 2,
            &mut report.located_view_count, views.as_mut_ptr());
        report.locate_views_result = Some(Code(result));
        if succeeded(result) {
            report.views_orientation_valid =
                state.viewStateFlags & XR_VIEW_STATE_ORIENTATION_VALID_BIT != 0;
            report.views_position_valid =
                state.viewStateFlags & XR_VIEW_STATE_POSITION_VALID_BIT != 0;
            report.views_math_valid = report.located_view_count == 2
                && views
                    .iter()
                    .all(|view| pose_valid(view.pose) && fov_valid(view.fov));
            if report.views_math_valid {
                let [a, b] = views.map(|view| view.pose.position);
                let [x, y, z] =
                    [(a.x, b.x), (a.y, b.y), (a.z, b.z)].map(|(a, b)| f64::from(b) - f64::from(a));
                let distance = (x * x + y * y + z * z).sqrt();
                report.stereo_view_separation_m = distance
                    .is_finite()
                    .then_some((distance * 10000.0).round_ties_even() / 10000.0);
            }
        }
        let mut location = XrSpaceLocation {
            type_: XR_TYPE_SPACE_LOCATION,
            ..Default::default()
        };
        let result = call!(fns.locate_space; self.view, self.local, report.locate_display_time, &mut location);
        report.locate_space_result = Some(Code(result));
        if succeeded(result) {
            report.space_orientation_valid =
                location.locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT != 0;
            report.space_position_valid =
                location.locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT != 0;
            report.space_math_valid = pose_valid(location.pose);
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy_space {
            for space in [self.view, self.local] {
                if !space.is_null() {
                    call!(Some(destroy); space);
                }
            }
        }
        if let Some(destroy) = self.destroy_session {
            call!(Some(destroy); self.handle);
        }
    }
}
