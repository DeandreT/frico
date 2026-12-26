// SPDX-License-Identifier: MIT

use super::*;

#[derive(Default)]
struct Simulated {
    waits: [[XrResult; 2]; 2],
    wait_calls: [usize; 2],
    render_calls: [usize; 2],
    release_calls: [usize; 2],
    pending_gpu: bool,
    end_calls: usize,
    end_code: XrResult,
    last_layers: u32,
    last_view_count: u32,
    last_time: XrTime,
}

impl Simulated {
    fn end(&mut self, info: &XrFrameEndInfo) -> XrResult {
        self.end_calls += 1;
        self.last_layers = info.layerCount;
        self.last_time = info.displayTime;
        self.last_view_count = if info.layerCount == LAYERS {
            // SAFETY: submit provides one projection-layer pointer for the duration of this call.
            let layer = unsafe { &*(*info.layers).cast::<XrCompositionLayerProjection>() };
            assert_eq!(layer.type_, XR_TYPE_COMPOSITION_LAYER_PROJECTION);
            assert!(!layer.views.is_null());
            #[cfg(feature = "fex-visible")]
            for i in 0..2 {
                // SAFETY: submit keeps both quads and both views alive during end.
                let (q, p) = unsafe {
                    (
                        &*(*info.layers.add(i + 1)).cast::<XrCompositionLayerQuad>(),
                        &*layer.views.add(i),
                    )
                };
                assert_eq!(q.type_, XR_TYPE_COMPOSITION_LAYER_QUAD);
                assert_ne!(q.space, layer.space);
                assert_eq!(
                    q.eyeVisibility,
                    [XR_EYE_VISIBILITY_LEFT, XR_EYE_VISIBILITY_RIGHT][i]
                );
                assert_eq!(q.subImage.swapchain, p.subImage.swapchain);
                assert_eq!(q.subImage.swapchain as usize, i + 1);
                assert_eq!(p.subImage.imageRect.extent.height, 496);
                assert_eq!(q.subImage.imageRect.offset.y, 500);
                assert_eq!(q.layerFlags, 0);
            }
            layer.viewCount
        } else {
            assert!(info.layers.is_null());
            0
        };
        self.end_code
    }
}

impl EyeOps for Simulated {
    fn acquire(&mut self, _: usize, index: &mut u32) -> XrResult {
        *index = 1;
        XR_SUCCESS
    }
    fn wait(&mut self, eye: usize, timeout: XrDuration) -> XrResult {
        assert_eq!(timeout, 5_000_000_000);
        let call = self.wait_calls[eye];
        self.wait_calls[eye] += 1;
        self.waits[eye][call]
    }
    fn render(&mut self, eye: usize, index: u32, report: &mut EyeReport) -> Draw {
        assert_eq!(index, 1);
        self.render_calls[eye] += 1;
        report.render_submitted = true;
        if self.pending_gpu {
            return Draw::Pending;
        }
        report.readback_verified = true;
        report.pixel_fnv1a = eye as u64 + 1;
        Draw::Complete(true)
    }
    fn release(&mut self, eye: usize) -> XrResult {
        self.release_calls[eye] += 1;
        XR_SUCCESS
    }
}

fn frame() -> FrameReport {
    FrameReport {
        should_render: true,
        predicted_display_time: 222_222_222,
        predicted_display_period: 11_111_111,
        locate_views_result: Some(XrCode(XR_SUCCESS)),
        located_view_count: 2,
        views_orientation_valid: true,
        views_position_valid: true,
        views_math_valid: true,
        stereo_view_separation_m: Some(0.064),
        locate_space_result: Some(XrCode(XR_SUCCESS)),
        space_orientation_valid: true,
        space_position_valid: true,
        space_math_valid: true,
        ..Default::default()
    }
}

fn run_frame(sim: &mut Simulated, frame: &mut FrameReport, submitted: &mut u32) -> bool {
    let eyes_ok = stereo_eyes(sim, frame);
    submit(
        frame,
        eyes_ok,
        &[XrView::default(); 2],
        ptr::without_provenance_mut(3),
        #[cfg(feature = "fex-visible")]
        (ptr::without_provenance_mut(4), &[XrView::default(); 2]),
        &[1, 2].map(|i| Swapchain {
            handle: ptr::without_provenance_mut(i),
            width: 896,
            height: 1007,
        }),
        |info| sim.end(info),
        submitted,
    )
}

#[test]
fn pending_gpu_work_never_releases_the_image_or_queues_a_layer() {
    let mut sim = Simulated {
        pending_gpu: true,
        ..Default::default()
    };
    let mut frame = frame();
    let mut count = 0;
    assert!(!run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(sim.render_calls, [1, 0]);
    assert_eq!(sim.release_calls, [0, 0]);
    assert!(frame.left_eye.render_submitted);
    assert!(!frame.left_eye.readback_verified);
    assert_eq!((sim.end_calls, sim.last_layers, count), (1, 0, 0));
}

#[test]
fn persistent_timeout_does_not_render_release_or_count() {
    let mut sim = Simulated {
        waits: [[XR_TIMEOUT_EXPIRED; 2], [XR_SUCCESS; 2]],
        ..Default::default()
    };
    let mut frame = frame();
    let mut count = 0;
    assert!(!run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(sim.wait_calls, [2, 0]);
    assert_eq!(sim.render_calls, [0, 0]);
    assert_eq!(sim.release_calls, [0, 0]);
    assert_eq!(frame.left_eye.wait_result, Some(XrCode(XR_TIMEOUT_EXPIRED)));
    assert_eq!(frame.left_eye.wait_attempts, 2);
    assert!(!frame.left_eye.render_submitted);
    assert_eq!(frame.left_eye.release_result, None);
    assert_eq!((sim.end_calls, sim.last_layers), (1, 0));
    assert_eq!(frame.end_frame_result, Some(XrCode(XR_SUCCESS)));
    assert_eq!(
        (
            frame.submitted_layer_count,
            frame.submitted_projection_views,
            count
        ),
        (0, 0, 0)
    );
    assert!(!frames_ok(&[frame], count, 1));
}

#[test]
fn transient_timeout_recovers_on_bounded_retry() {
    let mut sim = Simulated {
        waits: [[XR_TIMEOUT_EXPIRED, XR_SUCCESS], [XR_SUCCESS; 2]],
        ..Default::default()
    };
    let mut frame = frame();
    let mut count = 0;
    assert!(run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(sim.wait_calls, [2, 1]);
    assert_eq!(sim.render_calls, [1, 1]);
    assert_eq!(sim.release_calls, [1, 1]);
    assert_eq!(frame.left_eye.wait_result, Some(XrCode(XR_SUCCESS)));
    assert_eq!(frame.left_eye.wait_attempts, 2);
    assert_eq!(
        (sim.end_calls, sim.last_layers, sim.last_view_count, count),
        (1, LAYERS, 2, 1)
    );
    assert!(frames_ok(&[frame], count, 1));
}

#[test]
fn failed_wait_no_retry_no_render_no_release() {
    let mut sim = Simulated {
        waits: [[XR_SUCCESS; 2], [XR_ERROR_CALL_ORDER_INVALID, XR_SUCCESS]],
        ..Default::default()
    };
    let mut frame = frame();
    let mut count = 0;
    assert!(!run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(sim.wait_calls, [1, 1]);
    assert_eq!(sim.render_calls, [1, 0]);
    assert_eq!(sim.release_calls, [1, 0]);
    assert_eq!(
        frame.right_eye.wait_result,
        Some(XrCode(XR_ERROR_CALL_ORDER_INVALID))
    );
    assert_eq!(frame.right_eye.release_result, None);
    assert_eq!((sim.end_calls, sim.last_layers, count), (1, 0, 0));
    assert!(!frames_ok(&[frame], count, 1));
}

#[test]
fn invalid_orientation_or_position_prevents_layer_queue() {
    for (orientation, position) in [(false, true), (true, false)] {
        let mut sim = Simulated::default();
        let mut frame = FrameReport {
            views_orientation_valid: orientation,
            views_position_valid: position,
            ..frame()
        };
        let mut count = 0;
        assert!(!run_frame(&mut sim, &mut frame, &mut count));
        assert_eq!(
            (sim.end_calls, sim.last_layers, sim.last_view_count),
            (1, 0, 0)
        );
        assert_eq!(
            (
                frame.submitted_layer_count,
                frame.submitted_projection_views,
                count
            ),
            (0, 0, 0)
        );
        assert!(!frames_ok(&[frame], count, 1));
    }
}

#[test]
fn failed_end_frame_does_not_increment_submitted() {
    let mut sim = Simulated {
        end_code: XR_ERROR_TIME_INVALID,
        ..Default::default()
    };
    let mut frame = frame();
    let mut count = 0;
    assert!(!run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(
        (sim.end_calls, sim.last_layers, sim.last_view_count, count),
        (1, LAYERS, 2, 0)
    );
    assert_eq!(frame.end_frame_result, Some(XrCode(XR_ERROR_TIME_INVALID)));
    assert!(!frames_ok(&[frame], count, 1));
}

#[test]
fn native_evaluator_rejects_timeout_even_with_forged_flags() {
    let mut sim = Simulated::default();
    let mut frame = frame();
    let mut count = 0;
    assert!(run_frame(&mut sim, &mut frame, &mut count));
    assert!(frames_ok(std::slice::from_ref(&frame), count, 1));
    frame.left_eye.wait_result = Some(XrCode(XR_TIMEOUT_EXPIRED));
    assert!(!frames_ok(std::slice::from_ref(&frame), count, 1));
    frame.left_eye.wait_result = Some(XrCode(XR_SUCCESS));
    assert!(frames_ok(std::slice::from_ref(&frame), 1, 1));
    assert!(!frames_ok(&[frame, self::frame()], 1, 1));
}

#[test]
fn begin_frame_discarded_ends_current_frame_and_fails_on_end_error() {
    let mut sim = Simulated::default();
    assert_eq!(
        begin_action(XR_FRAME_DISCARDED, XR_TRUE, 222_222_222, |info| sim
            .end(info)),
        Ok(Begin::Skipped)
    );
    assert_eq!(
        (
            sim.end_calls,
            sim.last_layers,
            sim.last_view_count,
            sim.last_time
        ),
        (1, 0, 0, 222_222_222)
    );
    let mut frame = FrameReport {
        predicted_display_time: 272_222_222,
        ..frame()
    };
    let mut count = 0;
    assert_eq!(
        begin_action(
            XR_SUCCESS,
            XR_TRUE,
            frame.predicted_display_time,
            |_| panic!("render will end it")
        ),
        Ok(Begin::Render)
    );
    assert!(run_frame(&mut sim, &mut frame, &mut count));
    assert_eq!(
        (sim.end_calls, sim.last_layers, sim.last_time, count),
        (2, LAYERS, 272_222_222, 1)
    );
    assert!(frames_ok(&[frame], count, 1));
    for (code, should_render, end_code) in [
        (XR_FRAME_DISCARDED, XR_TRUE, XR_ERROR_TIME_INVALID),
        (XR_SUCCESS, XR_FALSE, XR_ERROR_SESSION_NOT_RUNNING),
    ] {
        let mut sim = Simulated {
            end_code,
            ..Default::default()
        };
        assert_eq!(
            begin_action(code, should_render, 333_333_333, |info| sim.end(info)),
            Err("zero-layer xrEndFrame failed")
        );
        assert_eq!(
            (sim.end_calls, sim.last_layers, sim.last_time),
            (1, 0, 333_333_333)
        );
    }
    assert_eq!(
        begin_action(
            XR_ERROR_CALL_ORDER_INVALID,
            XR_TRUE,
            555_555_555,
            |_| panic!("invalid begin cannot end")
        ),
        Err("xrBeginFrame failed")
    );
}

#[cfg(feature = "fex-visible")]
#[test]
fn layered_receipt_uses_released_indices_and_fits_transport() {
    let mut sim = Simulated::default();
    let mut f = frame();
    let mut submitted = 0;
    let mut eyes = [XrView::default(); 2];
    for (i, v) in eyes.iter_mut().enumerate() {
        v.pose.orientation.w = 1.;
        v.pose.position.x = (i as f32 - 0.5) * 0.063;
        v.fov = XrFovf {
            angleLeft: -0.7417649,
            angleRight: 0.7417649,
            angleUp: 0.7787636,
            angleDown: -0.7787636,
        };
        f.projection[i].view_pose = crate::guard::pose(v.pose);
        f.projection[i].view_fov = crate::guard::angles(v.fov);
    }
    let views = crate::guard::project(eyes, &mut f.projection).unwrap();
    let swaps = [1, 2].map(|i| Swapchain {
        handle: ptr::without_provenance_mut(i),
        width: 896,
        height: 1007,
    });
    assert!(stereo_eyes(&mut sim, &mut f));
    assert!(submit(
        &mut f,
        true,
        &views,
        ptr::without_provenance_mut(3),
        (ptr::without_provenance_mut(4), &eyes),
        &swaps,
        |info| sim.end(info),
        &mut submitted
    ));
    let json = serde_json::to_value(&f).unwrap();
    for i in 0..2 {
        let e = &json["projection"][i];
        assert_eq!(e["chart"], serde_json::json!([i, 1, 0, 224, 500, 448, 503]));
        assert_eq!(
            e["background"],
            serde_json::json!([i, 1, 0, 0, 0, 896, 496])
        );
        assert_eq!(e["visibility"], i + 1);
        assert_eq!(e["local_space"], true);
        assert_eq!(e["view_space"], true);
    }
    assert_eq!(f.submission_time, f.predicted_display_time);
    assert!(serde_json::to_vec(&vec![&f; 96]).unwrap().len() + 65536 < 524288);
}
