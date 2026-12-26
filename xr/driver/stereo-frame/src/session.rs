// SPDX-License-Identifier: MIT
//! OpenXR session states, swapchains, negative controls and frame submission.

use alloc::vec::Vec;
use core::ptr::{self, null_mut};
use std::{thread, time::Duration};

use crate::{
    abi::*,
    dispatch::{call, dispatch_table, proc_address},
    gpu::Gpu,
    lifecycle::{self, Begin, Draw, EyeOps, Swapchain},
    openxr::{GraphicsFns, Instance},
    options::{MAX_FRAMES, Mode, Options},
    renderer::{EyeImages, Renderer},
    report::{
        EyeReport, FORMATS, FrameReport, Report, XrCode, format_name, session_state_name, succeeded,
    },
    xr_values::{fov_valid, pose_valid},
};

const MAX_SWAPCHAIN_IMAGES: u32 = 16;
const MAX_STATE_HISTORY: usize = 32;
const WAIT_INTERVAL: Duration = Duration::from_millis(25);

dispatch_table!(SessionFns {
    formats: PFN_xrEnumerateSwapchainFormats = c"xrEnumerateSwapchainFormats",
    create_swapchain: PFN_xrCreateSwapchain = c"xrCreateSwapchain",
    images: PFN_xrEnumerateSwapchainImages = c"xrEnumerateSwapchainImages",
    acquire: PFN_xrAcquireSwapchainImage = c"xrAcquireSwapchainImage",
    wait_image: PFN_xrWaitSwapchainImage = c"xrWaitSwapchainImage",
    release: PFN_xrReleaseSwapchainImage = c"xrReleaseSwapchainImage",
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

pub(crate) struct Session<'a> {
    instance: &'a Instance<'a>,
    handle: XrSession,
    fns: Option<SessionFns>,
    exit: PFN_xrRequestExitSession,
    destroy: PFN_xrDestroySession,
    destroy_swapchain: PFN_xrDestroySwapchain,
    destroy_space: PFN_xrDestroySpace,
    local: XrSpace,
    view: XrSpace,
    eyes: [EyeImages; 2],
    format: VkFormat,
    state: XrSessionState,
    history: Vec<XrSessionState>,
}

impl<'a> Session<'a> {
    pub(crate) fn create(
        instance: &'a Instance<'a>,
        gfx: &GraphicsFns,
        gpu: &Gpu<'_>,
        mode: Mode,
        report: &mut Report,
    ) -> Result<Option<Self>, &'static str> {
        let binding = XrGraphicsBindingVulkan2KHR {
            type_: XR_TYPE_GRAPHICS_BINDING_VULKAN2_KHR,
            instance: gpu.instance,
            physicalDevice: gpu.physical,
            device: gpu.device,
            queueFamilyIndex: gpu.queue_family,
            queueIndex: 0,
            ..Default::default()
        };
        let info = XrSessionCreateInfo {
            type_: XR_TYPE_SESSION_CREATE_INFO,
            next: ptr::from_ref(&binding).cast(),
            systemId: instance.system,
            ..Default::default()
        };
        let mut handle = null_mut();
        let code = call!(gfx.create_session; instance.handle, &info, &mut handle);
        report.create_session_result = Some(XrCode(code));
        let mut session = Self {
            instance,
            handle,
            fns: None,
            exit: None,
            destroy: proc_address!(instance.proc(c"xrDestroySession"), PFN_xrDestroySession),
            destroy_space: proc_address!(instance.proc(c"xrDestroySpace"), PFN_xrDestroySpace),
            destroy_swapchain: proc_address!(
                instance.proc(c"xrDestroySwapchain"),
                PFN_xrDestroySwapchain
            ),
            local: null_mut(),
            view: null_mut(),
            eyes: Default::default(),
            format: VK_FORMAT_UNDEFINED,
            state: XR_SESSION_STATE_UNKNOWN,
            history: Vec::with_capacity(MAX_STATE_HISTORY),
        };
        if mode == Mode::NegativeMissingGraphicsReq {
            return Ok(None);
        }
        if !succeeded(code) || handle.is_null() {
            return Err("xrCreateSession(Vulkan2) failed");
        }
        session.fns = Some(
            SessionFns::load(|name| instance.proc(name))
                .ok_or("failed resolving OpenXR session/swapchain functions")?,
        );
        session.exit = proc_address!(
            instance.proc(c"xrRequestExitSession"),
            PFN_xrRequestExitSession
        );
        session.select_format(report)?;
        Ok(Some(session))
    }

    fn fns(&self) -> &SessionFns {
        self.fns.as_ref().expect("session dispatch loaded")
    }

    fn select_format(&mut self, report: &mut Report) -> Result<(), &'static str> {
        let enumerate = self.fns().formats;
        let mut count = 0;
        let code = call!(enumerate; self.handle, 0, &mut count, null_mut());
        report.swapchain_format_count = count;
        if succeeded(code) && (1..=256).contains(&count) {
            let mut formats = [0_i64; 256];
            let mut written = 0;
            if succeeded(call!(enumerate; self.handle, count, &mut written, formats.as_mut_ptr()))
                && written <= count
                && let Some(format) = FORMATS
                    .into_iter()
                    .find(|format| formats[..written as usize].contains(&i64::from(*format)))
            {
                self.format = format;
                report.swapchain_format_selected = Some(format_name(format));
                return Ok(());
            }
        }
        Err("no supported 8-bit RGBA/BGRA swapchain format advertised")
    }

    fn create_swapchain(
        &mut self,
        eye: usize,
        readback: bool,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        let [width, height] = self.instance.sizes[eye];
        let mut flags = XR_SWAPCHAIN_USAGE_COLOR_ATTACHMENT_BIT;
        if readback {
            flags |= XR_SWAPCHAIN_USAGE_TRANSFER_SRC_BIT;
        }
        let info = XrSwapchainCreateInfo {
            type_: XR_TYPE_SWAPCHAIN_CREATE_INFO,
            usageFlags: flags,
            format: i64::from(self.format),
            sampleCount: 1,
            width,
            height,
            faceCount: 1,
            arraySize: 1,
            mipCount: 1,
            ..Default::default()
        };
        let create = self.fns().create_swapchain;
        let mut handle = null_mut();
        let code = call!(create; self.handle, &info, &mut handle);
        report.create_swapchain_result = Some(XrCode(code));
        if !succeeded(code) || handle.is_null() {
            return Err(if readback {
                "xrCreateSwapchain failed"
            } else {
                "negative-lifecycle-order: xrCreateSwapchain failed"
            });
        }
        self.eyes[eye].swapchain = Swapchain {
            handle,
            width,
            height,
        };
        report.swapchains_created += 1;
        if !readback {
            return Ok(());
        }
        let enumerate = self.fns().images;
        let mut count = 0;
        if !succeeded(call!(enumerate; handle, 0, &mut count, null_mut()))
            || !(1..=MAX_SWAPCHAIN_IMAGES).contains(&count)
        {
            return Err("xrEnumerateSwapchainImages count failed");
        }
        let mut images = [XrSwapchainImageVulkan2KHR {
            type_: XR_TYPE_SWAPCHAIN_IMAGE_VULKAN2_KHR,
            ..Default::default()
        }; MAX_SWAPCHAIN_IMAGES as usize];
        let mut written = 0;
        if !succeeded(call!(enumerate; handle, count, &mut written, images.as_mut_ptr().cast()))
            || written == 0
            || written > count
        {
            return Err("xrEnumerateSwapchainImages failed");
        }
        #[cfg(feature = "fex-visible")]
        if written != 3
            || count != 3
            || images[..3].iter().enumerate().any(|(i, item)| {
                item.image.is_null()
                    || images[..i].iter().any(|prev| prev.image == item.image)
                    || self.eyes[1 - eye].images.contains(&item.image)
            })
        {
            return Err("expected three distinct images per eye");
        }
        self.eyes[eye].images = images[..written as usize]
            .iter()
            .map(|image| image.image)
            .collect();
        Ok(())
    }

    fn create_spaces(&mut self) -> Result<(), &'static str> {
        let create = self.fns().create_space;
        let mut info = XrReferenceSpaceCreateInfo {
            type_: XR_TYPE_REFERENCE_SPACE_CREATE_INFO,
            referenceSpaceType: XR_REFERENCE_SPACE_TYPE_LOCAL,
            poseInReferenceSpace: XrPosef {
                orientation: XrQuaternionf {
                    w: 1.0,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        if !succeeded(call!(create; self.handle, &info, &mut self.local)) || self.local.is_null() {
            return Err("xrCreateReferenceSpace(LOCAL) failed");
        }
        info.referenceSpaceType = XR_REFERENCE_SPACE_TYPE_VIEW;
        if !succeeded(call!(create; self.handle, &info, &mut self.view)) || self.view.is_null() {
            return Err("xrCreateReferenceSpace(VIEW) failed");
        }
        Ok(())
    }

    fn poll(&mut self) {
        for _ in 0..16 {
            let mut event = XrEventDataBuffer {
                type_: XR_TYPE_EVENT_DATA_BUFFER,
                ..Default::default()
            };
            let result = call!(self.fns().poll; self.instance.handle, &mut event);
            if result == XR_EVENT_UNAVAILABLE || !succeeded(result) {
                break;
            }
            if event.type_ == XR_TYPE_EVENT_DATA_SESSION_STATE_CHANGED {
                // SAFETY: OpenXR wrote the tagged event into its sized buffer.
                let changed = unsafe {
                    ptr::from_ref(&event)
                        .cast::<XrEventDataSessionStateChanged>()
                        .read_unaligned()
                };
                self.state = changed.state;
                if self.history.len() < MAX_STATE_HISTORY
                    && self.history.last() != Some(&self.state)
                {
                    self.history.push(self.state);
                }
            }
        }
    }

    fn begin(&mut self, negative: bool, report: &mut Report) -> Result<(), &'static str> {
        for _ in 0..if negative { 60 } else { 80 } {
            if self.state == XR_SESSION_STATE_READY {
                break;
            }
            self.poll();
            if self.state != XR_SESSION_STATE_READY {
                thread::sleep(WAIT_INTERVAL);
            }
        }
        let info = XrSessionBeginInfo {
            type_: XR_TYPE_SESSION_BEGIN_INFO,
            primaryViewConfigurationType: XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
            ..Default::default()
        };
        let code = call!(self.fns().begin_session; self.handle, &info);
        report.begin_session_result = Some(XrCode(code));
        if !succeeded(code) {
            return Err(if negative {
                "negative-lifecycle-order: xrBeginSession failed"
            } else {
                "xrBeginSession failed"
            });
        }
        Ok(())
    }

    fn shutdown(&mut self, report: &mut Report) {
        if self.exit.is_some() {
            call!(self.exit; self.handle);
        }
        for step in 0..40 {
            if self.state == XR_SESSION_STATE_STOPPING {
                break;
            }
            self.poll();
            if self.state == XR_SESSION_STATE_STOPPING {
                break;
            }
            if step % 4 == 0 {
                let (code, state) = self.wait_frame();
                if succeeded(code) && succeeded(self.begin_frame()) {
                    self.end_frame(&lifecycle::empty_end(state.predictedDisplayTime));
                }
            }
            thread::sleep(WAIT_INTERVAL);
        }
        report.end_session_result = Some(XrCode(call!(self.fns().end_session; self.handle)));
    }

    fn wait_frame(&self) -> (XrResult, XrFrameState) {
        let info = XrFrameWaitInfo {
            type_: XR_TYPE_FRAME_WAIT_INFO,
            ..Default::default()
        };
        let mut state = XrFrameState {
            type_: XR_TYPE_FRAME_STATE,
            ..Default::default()
        };
        let result = call!(self.fns().wait_frame; self.handle, &info, &mut state);
        (result, state)
    }

    fn begin_frame(&self) -> XrResult {
        let info = XrFrameBeginInfo {
            type_: XR_TYPE_FRAME_BEGIN_INFO,
            ..Default::default()
        };
        call!(self.fns().begin_frame; self.handle, &info)
    }

    fn end_frame(&self, info: &XrFrameEndInfo) -> XrResult {
        call!(self.fns().end_frame; self.handle, info)
    }

    pub(crate) fn run(
        &mut self,
        gpu: &Gpu<'_>,
        options: &mut Options,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        let result = if options.mode == Mode::NegativeLifecycleOrder {
            self.negative(report)
        } else {
            self.render_stereo(gpu, options, report)
        };
        report.session_states = self
            .history
            .iter()
            .copied()
            .map(session_state_name)
            .collect();
        result
    }

    fn negative(&mut self, report: &mut Report) -> Result<(), &'static str> {
        report.negative_controls.wait_frame_before_begin_result = Some(XrCode(self.wait_frame().0));
        report.negative_controls.end_session_before_begin_result =
            Some(XrCode(call!(self.fns().end_session; self.handle)));
        self.create_swapchain(0, false, report)?;
        self.begin(true, report)?;
        let release = XrSwapchainImageReleaseInfo {
            type_: XR_TYPE_SWAPCHAIN_IMAGE_RELEASE_INFO,
            ..Default::default()
        };
        report.negative_controls.release_without_acquire_result = Some(XrCode(
            call!(self.fns().release; self.eyes[0].swapchain.handle, &release),
        ));
        report.negative_controls.end_frame_without_begin_result =
            Some(XrCode(self.end_frame(&lifecycle::empty_end(1))));
        self.shutdown(report);
        Ok(())
    }

    #[cfg(any(feature = "fex-stereo", feature = "fex-visible"))]
    fn checkpoint(&self, step: u32) -> Result<(), &'static str> {
        use std::{
            fs,
            time::{Duration, Instant},
        };
        let [left, right] = &self.eyes;
        let record = format!(
            "{step} {} {} {} {} {} {} {}",
            std::process::id(),
            left.images.len(),
            right.images.len(),
            self.instance.sizes[0][0],
            self.instance.sizes[0][1],
            self.instance.sizes[1][0],
            self.instance.sizes[1][1]
        );
        let path = format!("/run/gfx/step-{step}");
        fs::write("/run/gfx/pending", record)
            .and_then(|()| fs::rename("/run/gfx/pending", &path))
            .map_err(|_| "publish stereo checkpoint")?;
        let ack = format!("{path}.ack");
        let end = Instant::now() + Duration::from_secs(12);
        while Instant::now() < end {
            if std::path::Path::new(&ack).is_file() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Err("stereo inspection deadline")
    }

    fn render_stereo(
        &mut self,
        gpu: &Gpu<'_>,
        options: &mut Options,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        #[cfg(any(feature = "fex-stereo", feature = "fex-visible"))]
        self.checkpoint(0)?;
        for eye in 0..2 {
            self.create_swapchain(eye, true, report)?;
            #[cfg(any(feature = "fex-stereo", feature = "fex-visible"))]
            self.checkpoint(eye as u32 + 1)?;
        }
        let renderer = Renderer::create(gpu, self.format, &self.eyes)?;
        self.create_spaces()?;
        self.begin(false, report)?;
        let result = self.frames(&renderer, options, report);
        self.shutdown(report);
        result
    }

    fn frames(
        &mut self,
        renderer: &Renderer<'_>,
        options: &mut Options,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        for _ in 0..options.wait_frames {
            if report.rendered_frames_submitted >= options.frames {
                break;
            }
            self.poll();
            if matches!(
                self.state,
                XR_SESSION_STATE_STOPPING
                    | XR_SESSION_STATE_EXITING
                    | XR_SESSION_STATE_LOSS_PENDING
            ) {
                break;
            }
            let (wait, state) = self.wait_frame();
            report.total_wait_frames += 1;
            if !succeeded(wait) {
                return Err("xrWaitFrame failed");
            }
            let begin = self.begin_frame();
            if matches!(begin, XR_SUCCESS | XR_FRAME_DISCARDED) {
                self.poll();
            }
            if lifecycle::begin_action(
                begin,
                state.shouldRender,
                state.predictedDisplayTime,
                |info| self.end_frame(info),
            )? == Begin::Skipped
            {
                continue;
            }
            if report.frames.len() >= MAX_FRAMES as usize {
                self.end_frame(&lifecycle::empty_end(state.predictedDisplayTime));
                return Err("frame report capacity exceeded");
            }
            let mut frame = FrameReport {
                frame_index: report.frames.len() as u32,
                wait_frame_result: XrCode(wait),
                should_render: true,
                predicted_display_time: state.predictedDisplayTime,
                predicted_display_period: state.predictedDisplayPeriod,
                begin_frame_result: XrCode(begin),
                ..Default::default()
            };
            let views = self.locate(&mut frame);
            #[cfg(feature = "fex-visible")]
            let (views, eye_views) = match self.view_eyes(&views, &mut frame).and_then(|eyes| {
                crate::guard::project(views, &mut frame.projection).map(|guarded| (guarded, eyes))
            }) {
                Some(pair) => pair,
                None => {
                    self.end_frame(&lifecycle::empty_end(state.predictedDisplayTime));
                    return Err("unsupported LOCAL view geometry");
                }
            };
            let mut ops = LiveEyes {
                session: self,
                renderer,
            };
            let eyes_ok = lifecycle::stereo_eyes(&mut ops, &mut frame);
            let swaps = [self.eyes[0].swapchain, self.eyes[1].swapchain];
            let submitted = lifecycle::submit(
                &mut frame,
                eyes_ok,
                &views,
                self.local,
                #[cfg(feature = "fex-visible")]
                (self.view, &eye_views),
                &swaps,
                |info| self.end_frame(info),
                &mut report.rendered_frames_submitted,
            );
            report.frames.push(frame);
            if !submitted {
                return Err("stereo frame render/readback/submission failed");
            }
            #[cfg(any(feature = "fex-stereo", feature = "fex-visible"))]
            if report.rendered_frames_submitted == 1 {
                self.checkpoint(3)?;
            }
            #[cfg(feature = "audio-barrier")]
            if report.rendered_frames_submitted == 1 {
                if !first_frame_barrier_ready(options, report) {
                    return Err("audio barrier requires verified first stereo frame");
                }
                crate::audio_barrier::wait_after_first_frame()?;
            }
            #[cfg(feature = "visible-capture")]
            if capture_acknowledged(report.rendered_frames_submitted)?
                && report.rendered_frames_submitted >= 2
            {
                options.frames = report.rendered_frames_submitted;
                return Ok(());
            }
        }
        #[cfg(feature = "fex-visible")]
        return Err("visible capture was not acknowledged during submission");
        #[cfg(not(feature = "fex-visible"))]
        Ok(())
    }

    #[cfg(feature = "fex-visible")]
    fn view_eyes(&self, local: &[XrView; 2], frame: &mut FrameReport) -> Option<[XrView; 2]> {
        let info = XrViewLocateInfo {
            type_: XR_TYPE_VIEW_LOCATE_INFO,
            viewConfigurationType: XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
            displayTime: frame.predicted_display_time,
            space: self.view,
            ..Default::default()
        };
        let mut state = XrViewState {
            type_: XR_TYPE_VIEW_STATE,
            ..Default::default()
        };
        let mut eyes = [XrView {
            type_: XR_TYPE_VIEW,
            ..Default::default()
        }; 2];
        let mut count = 0;
        let result = call!(self.fns().locate_views;self.handle,&info,&mut state,2,&mut count,eyes.as_mut_ptr());
        let valid = XR_VIEW_STATE_ORIENTATION_VALID_BIT | XR_VIEW_STATE_POSITION_VALID_BIT;
        frame.view_result = Some(XrCode(result));
        frame.view_count = count;
        frame.view_valid = state.viewStateFlags & valid == valid;
        if result != XR_SUCCESS || count != 2 || !frame.view_valid || info.space == self.local {
            return None;
        }
        frame.view_time = info.displayTime;
        for (i, v) in eyes.iter().enumerate() {
            if !pose_valid(v.pose)
                || !fov_valid(v.fov)
                || crate::guard::angles(v.fov) != crate::guard::angles(local[i].fov)
            {
                return None;
            }
            frame.projection[i].view_pose = crate::guard::pose(v.pose);
            frame.projection[i].view_fov = crate::guard::angles(v.fov);
        }
        Some(eyes)
    }

    fn locate(&self, frame: &mut FrameReport) -> [XrView; 2] {
        let info = XrViewLocateInfo {
            type_: XR_TYPE_VIEW_LOCATE_INFO,
            viewConfigurationType: XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
            displayTime: frame.predicted_display_time,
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
        let result = call!(self.fns().locate_views; self.handle, &info, &mut state, 2, &mut frame.located_view_count, views.as_mut_ptr());
        #[cfg(feature = "fex-visible")]
        {
            frame.local_time = info.displayTime;
        }
        frame.locate_views_result = Some(XrCode(result));
        if succeeded(result) {
            frame.views_orientation_valid =
                state.viewStateFlags & XR_VIEW_STATE_ORIENTATION_VALID_BIT != 0;
            frame.views_position_valid =
                state.viewStateFlags & XR_VIEW_STATE_POSITION_VALID_BIT != 0;
            frame.views_math_valid = frame.located_view_count == 2
                && views
                    .iter()
                    .all(|view| pose_valid(view.pose) && fov_valid(view.fov));
            if frame.views_math_valid {
                let [a, b] = views.map(|view| view.pose.position);
                let [x, y, z] =
                    [(a.x, b.x), (a.y, b.y), (a.z, b.z)].map(|(a, b)| f64::from(b) - f64::from(a));
                let distance = (x * x + y * y + z * z).sqrt();
                frame.stereo_view_separation_m = distance.is_finite().then_some(distance);
            }
        }
        let mut location = XrSpaceLocation {
            type_: XR_TYPE_SPACE_LOCATION,
            ..Default::default()
        };
        let result = call!(self.fns().locate_space; self.view, self.local, frame.predicted_display_time, &mut location);
        frame.locate_space_result = Some(XrCode(result));
        if succeeded(result) {
            frame.space_orientation_valid =
                location.locationFlags & XR_SPACE_LOCATION_ORIENTATION_VALID_BIT != 0;
            frame.space_position_valid =
                location.locationFlags & XR_SPACE_LOCATION_POSITION_VALID_BIT != 0;
            frame.space_math_valid = pose_valid(location.pose);
            #[cfg(feature = "fex-visible")]
            {
                frame.head_in_local = crate::guard::pose(location.pose);
            }
        }
        views
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.destroy_swapchain.is_some() {
            for eye in &self.eyes {
                if !eye.swapchain.handle.is_null() {
                    call!(self.destroy_swapchain; eye.swapchain.handle);
                }
            }
        }
        if self.destroy_space.is_some() {
            for space in [self.view, self.local] {
                if !space.is_null() {
                    call!(self.destroy_space; space);
                }
            }
        }
        if !self.handle.is_null() && self.destroy.is_some() {
            call!(self.destroy; self.handle);
        }
    }
}

struct LiveEyes<'a> {
    session: &'a Session<'a>,
    renderer: &'a Renderer<'a>,
}

impl EyeOps for LiveEyes<'_> {
    fn acquire(&mut self, eye: usize, index: &mut u32) -> XrResult {
        let info = XrSwapchainImageAcquireInfo {
            type_: XR_TYPE_SWAPCHAIN_IMAGE_ACQUIRE_INFO,
            ..Default::default()
        };
        call!(self.session.fns().acquire; self.session.eyes[eye].swapchain.handle, &info, index)
    }

    fn wait(&mut self, eye: usize, timeout: XrDuration) -> XrResult {
        let info = XrSwapchainImageWaitInfo {
            type_: XR_TYPE_SWAPCHAIN_IMAGE_WAIT_INFO,
            timeout,
            ..Default::default()
        };
        call!(self.session.fns().wait_image; self.session.eyes[eye].swapchain.handle, &info)
    }

    fn render(&mut self, eye: usize, index: u32, report: &mut EyeReport) -> Draw {
        self.renderer
            .render(eye, index, self.session.eyes[eye].swapchain, report)
    }

    fn release(&mut self, eye: usize) -> XrResult {
        let info = XrSwapchainImageReleaseInfo {
            type_: XR_TYPE_SWAPCHAIN_IMAGE_RELEASE_INFO,
            ..Default::default()
        };
        call!(self.session.fns().release; self.session.eyes[eye].swapchain.handle, &info)
    }
}

#[cfg(feature = "visible-capture")]
fn capture_acknowledged(submitted: u32) -> Result<bool, &'static str> {
    use std::io::Write;
    let mut progress =
        std::fs::File::create("/run/xr/count.tmp").map_err(|_| "capture progress unavailable")?;
    writeln!(progress, "{submitted}")
        .and_then(|_| progress.flush())
        .map_err(|_| "capture progress was not published")?;
    drop(progress);
    std::fs::rename("/run/xr/count.tmp", "/run/xr/count")
        .map_err(|_| "capture progress was not published")?;
    Ok(std::fs::File::open("/run/xr/captured").is_ok())
}

#[cfg(feature = "audio-barrier")]
fn first_frame_barrier_ready(options: &Options, report: &Report) -> bool {
    options.mode == Mode::Render
        && options.frames == 2
        && report.rendered_frames_submitted == 1
        && lifecycle::frames_ok(&report.frames, 1, 1)
}

#[cfg(all(test, feature = "audio-barrier"))]
mod audio_barrier_gate_tests {
    use super::*;

    fn verified_eye(hash: u64) -> EyeReport {
        EyeReport {
            acquire_result: Some(XrCode(XR_SUCCESS)),
            wait_result: Some(XrCode(XR_SUCCESS)),
            render_submitted: true,
            readback_verified: true,
            pixel_fnv1a: hash,
            release_result: Some(XrCode(XR_SUCCESS)),
            ..EyeReport::default()
        }
    }

    fn verified_first_frame() -> FrameReport {
        FrameReport {
            frame_index: 0,
            wait_frame_result: XrCode(XR_SUCCESS),
            should_render: true,
            predicted_display_time: 100,
            predicted_display_period: 16_000_000,
            begin_frame_result: XrCode(XR_SUCCESS),
            locate_views_result: Some(XrCode(XR_SUCCESS)),
            located_view_count: 2,
            views_orientation_valid: true,
            views_position_valid: true,
            views_math_valid: true,
            stereo_view_separation_m: Some(0.063),
            locate_space_result: Some(XrCode(XR_SUCCESS)),
            space_orientation_valid: true,
            space_position_valid: true,
            space_math_valid: true,
            left_eye: verified_eye(1),
            right_eye: verified_eye(2),
            distinct_eye_renders: true,
            submitted_layer_count: 1,
            submitted_projection_views: 2,
            end_frame_result: Some(XrCode(XR_SUCCESS)),
        }
    }

    #[test]
    fn first_frame_barrier_requires_verified_render_readback_and_submission() {
        let options = Options {
            mode: Mode::Render,
            frames: 2,
            wait_frames: 16,
            allow_software: true,
        };
        let mut report = Report::new(options);
        report.rendered_frames_submitted = 1;
        report.frames.push(verified_first_frame());
        assert!(first_frame_barrier_ready(&options, &report));

        // Missing readback verification must block the barrier.
        let mut unverified_readback = Report::new(options);
        let mut bad_frame = verified_first_frame();
        bad_frame.right_eye.readback_verified = false;
        unverified_readback.rendered_frames_submitted = 1;
        unverified_readback.frames.push(bad_frame);
        assert!(!first_frame_barrier_ready(&options, &unverified_readback));

        // Failed xrEndFrame submission must block the barrier.
        let mut failed_submit = Report::new(options);
        let mut bad_submit = verified_first_frame();
        bad_submit.end_frame_result = Some(XrCode(XR_ERROR_CALL_ORDER_INVALID));
        failed_submit.rendered_frames_submitted = 1;
        failed_submit.frames.push(bad_submit);
        assert!(!first_frame_barrier_ready(&options, &failed_submit));

        // Non-two-frame requests must never pass the gate.
        let three_frames = Options {
            frames: 3,
            ..options
        };
        assert!(!first_frame_barrier_ready(&three_frames, &report));
    }
}
