// SPDX-License-Identifier: MIT

use core::ptr;

use crate::{
    abi::*,
    report::{EyeReport, FrameReport, XrCode},
};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Swapchain {
    pub handle: XrSwapchain,
    pub width: u32,
    pub height: u32,
}

pub(crate) trait EyeOps {
    fn acquire(&mut self, eye: usize, index: &mut u32) -> XrResult;
    fn wait(&mut self, eye: usize, timeout: XrDuration) -> XrResult;
    fn render(&mut self, eye: usize, index: u32, report: &mut EyeReport) -> Draw;
    fn release(&mut self, eye: usize) -> XrResult;
}

pub(crate) enum Draw {
    Complete(bool),
    Pending,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Begin {
    Render,
    Skipped,
}

pub(crate) fn empty_end(time: XrTime) -> XrFrameEndInfo {
    XrFrameEndInfo {
        type_: XR_TYPE_FRAME_END_INFO,
        displayTime: time,
        environmentBlendMode: XR_ENVIRONMENT_BLEND_MODE_OPAQUE,
        ..Default::default()
    }
}

pub(crate) fn begin_action(
    result: XrResult,
    should_render: XrBool32,
    time: XrTime,
    end: impl FnOnce(&XrFrameEndInfo) -> XrResult,
) -> Result<Begin, &'static str> {
    if !matches!(result, XR_SUCCESS | XR_FRAME_DISCARDED) {
        return Err("xrBeginFrame failed");
    }
    if result == XR_FRAME_DISCARDED || should_render != XR_TRUE {
        // XR_FRAME_DISCARDED starts a new frame, even though the previous one was discarded.
        return if end(&empty_end(time)) == XR_SUCCESS {
            Ok(Begin::Skipped)
        } else {
            Err("zero-layer xrEndFrame failed")
        };
    }
    Ok(Begin::Render)
}

pub(crate) fn eye_step(
    ops: &mut impl EyeOps,
    eye: usize,
    timeout: XrDuration,
    retries: u32,
    report: &mut EyeReport,
) -> bool {
    let acquired = ops.acquire(eye, &mut report.image_index);
    report.acquire_result = Some(XrCode(acquired));
    if acquired != XR_SUCCESS {
        return false;
    }
    for attempt in 1..=retries + 1 {
        let waited = ops.wait(eye, timeout);
        report.wait_result = Some(XrCode(waited));
        report.wait_attempts = attempt;
        if waited != XR_TIMEOUT_EXPIRED {
            break;
        }
    }
    // XR_TIMEOUT_EXPIRED is nonnegative but never grants access or permits release.
    if report.wait_result != Some(XrCode(XR_SUCCESS)) {
        return false;
    }
    let Draw::Complete(rendered) = ops.render(eye, report.image_index, report) else {
        // A device fence that did not retire must not expose an in-flight image.
        return false;
    };
    let released = ops.release(eye);
    report.release_result = Some(XrCode(released));
    #[cfg(feature = "fex-visible")]
    if released == XR_SUCCESS {
        report.released_image = Some([eye as u32, report.image_index]);
    }
    rendered && released == XR_SUCCESS
}

pub(crate) fn stereo_eyes(ops: &mut impl EyeOps, frame: &mut FrameReport) -> bool {
    let ok = eye_step(ops, 0, 5_000_000_000, 1, &mut frame.left_eye)
        && eye_step(ops, 1, 5_000_000_000, 1, &mut frame.right_eye);
    frame.distinct_eye_renders = frame.left_eye.readback_verified
        && frame.right_eye.readback_verified
        && frame.left_eye.pixel_fnv1a != frame.right_eye.pixel_fnv1a;
    ok
}

fn eye_ready(eye: &EyeReport) -> bool {
    eye.acquire_result == Some(XrCode(XR_SUCCESS))
        && eye.wait_result == Some(XrCode(XR_SUCCESS))
        && eye.render_submitted
        && eye.readback_verified
        && eye.release_result == Some(XrCode(XR_SUCCESS))
}

fn stereo_ready(frame: &FrameReport) -> bool {
    frame.wait_frame_result == XrCode(XR_SUCCESS)
        && frame.should_render
        && frame.begin_frame_result == XrCode(XR_SUCCESS)
        && frame.locate_views_result == Some(XrCode(XR_SUCCESS))
        && frame.located_view_count == 2
        && frame.views_orientation_valid
        && frame.views_position_valid
        && frame.views_math_valid
        && frame
            .stereo_view_separation_m
            .is_some_and(|separation| separation > 0.0)
        && frame.locate_space_result == Some(XrCode(XR_SUCCESS))
        && frame.space_orientation_valid
        && frame.space_position_valid
        && frame.space_math_valid
        && eye_ready(&frame.left_eye)
        && eye_ready(&frame.right_eye)
        && frame.distinct_eye_renders
}

const LAYERS: u32 = if cfg!(feature = "fex-visible") { 3 } else { 1 };

pub(crate) fn submit(
    frame: &mut FrameReport,
    eyes_ok: bool,
    views: &[XrView; 2],
    space: XrSpace,
    #[cfg(feature = "fex-visible")] chart: (XrSpace, &[XrView; 2]),
    swapchains: &[Swapchain; 2],
    end: impl FnOnce(&XrFrameEndInfo) -> XrResult,
    submitted: &mut u32,
) -> bool {
    let queued = eyes_ok && stereo_ready(frame);
    #[cfg(feature = "fex-visible")]
    let queued = queued
        && !space.is_null()
        && !chart.0.is_null()
        && chart.0 != space
        && swapchains[0].handle != swapchains[1].handle
        && swapchains
            .iter()
            .all(|s| !s.handle.is_null() && (s.width, s.height) == (896, 1007));
    let mut info = empty_end(frame.predicted_display_time);
    let projection_views = core::array::from_fn::<_, 2, _>(|eye| {
        let swapchain = swapchains[eye];
        XrCompositionLayerProjectionView {
            type_: XR_TYPE_COMPOSITION_LAYER_PROJECTION_VIEW,
            pose: views[eye].pose,
            fov: views[eye].fov,
            subImage: XrSwapchainSubImage {
                swapchain: swapchain.handle,
                imageRect: XrRect2Di {
                    extent: XrExtent2Di {
                        width: swapchain.width as i32,
                        height: if cfg!(feature = "fex-visible") {
                            496
                        } else {
                            swapchain.height as i32
                        },
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    });
    let projection = XrCompositionLayerProjection {
        type_: XR_TYPE_COMPOSITION_LAYER_PROJECTION,
        space,
        viewCount: 2,
        views: projection_views.as_ptr(),
        ..Default::default()
    };
    let base = ptr::from_ref(&projection).cast::<XrCompositionLayerBaseHeader>();
    #[cfg(not(feature = "fex-visible"))]
    let layers = [base];
    #[cfg(feature = "fex-visible")]
    let quads = core::array::from_fn::<_, 2, _>(|i| {
        crate::guard::quad(chart.1[i], chart.0, swapchains[i].handle, i)
    });
    #[cfg(feature = "fex-visible")]
    let layers = [
        base,
        ptr::from_ref(&quads[0]).cast(),
        ptr::from_ref(&quads[1]).cast(),
    ];
    if queued {
        #[cfg(feature = "fex-visible")]
        {
            use crate::guard::{angles, pose, subimage};
            let releases = [
                frame.left_eye.released_image,
                frame.right_eye.released_image,
            ];
            frame.submission_time = info.displayTime;
            for (i, e) in frame.projection.iter_mut().enumerate() {
                let q = &quads[i];
                let p = &projection_views[i];
                e.local_space = projection.space == space && projection.layerFlags == 0;
                e.view_space = q.space == chart.0 && q.layerFlags == 0;
                e.submitted_pose = pose(p.pose);
                e.submitted_fov = angles(p.fov);
                e.quad_pose = pose(q.pose);
                e.size = [q.size.width, q.size.height];
                e.visibility = q.eyeVisibility as i32;
                e.background = subimage(p.subImage, swapchains, releases);
                e.chart = subimage(q.subImage, swapchains, releases);
            }
        }
        info.layerCount = layers.len() as u32;
        info.layers = layers.as_ptr();
    }
    frame.submitted_layer_count = info.layerCount;
    frame.submitted_projection_views = if queued { 2 } else { 0 };
    let result = end(&info);
    frame.end_frame_result = Some(XrCode(result));
    if queued && result == XR_SUCCESS {
        *submitted += 1;
        true
    } else {
        false
    }
}

pub(crate) fn frames_ok(frames: &[FrameReport], submitted: u32, target: u32) -> bool {
    if target == 0 || submitted != target || frames.len() != submitted as usize {
        return false;
    }
    let mut prior_time = 0;
    frames.iter().all(|frame| {
        let ordered = frame.predicted_display_time > prior_time;
        prior_time = frame.predicted_display_time;
        ordered
            && frame.predicted_display_period > 0
            && stereo_ready(frame)
            && frame.submitted_layer_count == LAYERS
            && frame.submitted_projection_views == 2
            && frame.end_frame_result == Some(XrCode(XR_SUCCESS))
    })
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;
