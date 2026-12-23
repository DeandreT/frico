// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Focused C regression harness exercising the exact production decision logic
// from frico_xr_stereo_frame.c (execute_stereo_eye_step, can_queue_stereo_layer,
// execute_stereo_frame_submission, evaluate_native_frames_ok) with synthetic
// OpenXR/Vulkan stubs.

#define FRICO_XR_STEREO_NO_MAIN
#include "../src/frico_xr_stereo_frame.c"

#include <assert.h>

typedef struct StubCtx {
    XrResult acquire_res[2];
    XrResult wait_seq[2][4];
    uint32_t wait_seq_len[2];
    uint32_t wait_calls[2];
    uint32_t render_calls[2];
    uint32_t release_calls[2];
    bool render_ok[2];
    XrResult release_res[2];
    uint64_t eye_hash[2];

    uint32_t end_frame_calls;
    uint32_t last_layer_count;
    uint32_t last_projection_views;
    XrTime last_display_time;
    XrResult end_frame_res;
} StubCtx;

static XrResult stub_acquire(void *ctx, int eye, uint32_t *image_index) {
    StubCtx *s = (StubCtx *)ctx;
    *image_index = (uint32_t)eye;
    return s->acquire_res[eye];
}

static XrResult stub_wait(void *ctx, int eye, XrDuration timeout_ns) {
    (void)timeout_ns;
    StubCtx *s = (StubCtx *)ctx;
    uint32_t idx = s->wait_calls[eye];
    s->wait_calls[eye]++;
    if (idx < s->wait_seq_len[eye]) {
        return s->wait_seq[eye][idx];
    }
    return s->wait_seq[eye][s->wait_seq_len[eye] - 1u];
}

static bool stub_render(void *ctx, int eye, uint32_t image_index, EyeFrameReport *er) {
    (void)image_index;
    StubCtx *s = (StubCtx *)ctx;
    s->render_calls[eye]++;
    er->render_submitted = true;
    er->width = 320;
    er->height = 240;
    er->bg_pixels_verified = 57600;
    er->center_pixels_verified = 19200;
    er->verified_pixel_count = 76800;
    er->mismatched_pixels = 0;
    er->pixel_fnv1a = s->eye_hash[eye];
    er->readback_verified = s->render_ok[eye];
    return s->render_ok[eye];
}

static XrResult stub_release(void *ctx, int eye) {
    StubCtx *s = (StubCtx *)ctx;
    s->release_calls[eye]++;
    return s->release_res[eye];
}

static XrResult stub_end_frame(void *ctx, const XrFrameEndInfo *fei) {
    StubCtx *s = (StubCtx *)ctx;
    s->end_frame_calls++;
    s->last_layer_count = fei->layerCount;
    s->last_display_time = fei->displayTime;
    if (fei->layerCount == 1u && fei->layers != NULL) {
        const XrCompositionLayerProjection *proj = (const XrCompositionLayerProjection *)fei->layers[0];
        s->last_projection_views = proj->viewCount;
    } else {
        s->last_projection_views = 0;
    }
    return s->end_frame_res;
}

static void init_valid_stub(StubCtx *s) {
    memset(s, 0, sizeof(*s));
    for (int e = 0; e < 2; ++e) {
        s->acquire_res[e] = XR_SUCCESS;
        s->wait_seq[e][0] = XR_SUCCESS;
        s->wait_seq_len[e] = 1;
        s->render_ok[e] = true;
        s->release_res[e] = XR_SUCCESS;
    }
    s->eye_hash[0] = 0xfe4a921cda97cb25ULL;
    s->eye_hash[1] = 0x4548b9574a0f7325ULL;
    s->end_frame_res = XR_SUCCESS;
}

static void init_valid_frame_and_views(FrameReport *fr, XrView views[2], EyeSwapchain eye_sc[2]) {
    memset(fr, 0, sizeof(*fr));
    fr->frame_index = 0;
    fr->wait_frame_result = XR_SUCCESS;
    fr->should_render = true;
    fr->predicted_display_time = 100000000;
    fr->predicted_display_period = 16000000;
    fr->begin_frame_result = XR_SUCCESS;
    fr->locate_views_called = true;
    fr->locate_views_result = XR_SUCCESS;
    fr->located_view_count = 2;
    fr->views_orientation_valid = true;
    fr->views_position_valid = true;
    fr->views_math_valid = true;
    fr->has_view_separation = true;
    fr->stereo_view_separation_m = 0.063;
    fr->locate_space_called = true;
    fr->locate_space_result = XR_SUCCESS;
    fr->space_orientation_valid = true;
    fr->space_position_valid = true;
    fr->space_math_valid = true;

    memset(views, 0, sizeof(XrView) * 2u);
    memset(eye_sc, 0, sizeof(EyeSwapchain) * 2u);
    for (int e = 0; e < 2; ++e) {
        views[e].type = XR_TYPE_VIEW;
        views[e].pose.orientation.w = 1.0f;
        views[e].pose.position.x = (e == 0) ? -0.0315f : 0.0315f;
        views[e].fov.angleLeft = -0.5f;
        views[e].fov.angleRight = 0.5f;
        views[e].fov.angleDown = -0.5f;
        views[e].fov.angleUp = 0.5f;
        eye_sc[e].width = 320;
        eye_sc[e].height = 240;
    }
}

static bool run_frame_step(
    StubCtx *s,
    FrameReport *fr,
    const XrView views[2],
    const EyeSwapchain eye_sc[2],
    uint32_t *submitted_count
) {
    const StereoEyeOps ops = {stub_acquire, stub_wait, stub_render, stub_release};
    bool both_eyes_ok = true;
    for (int e = 0; e < 2; ++e) {
        if (!execute_stereo_eye_step(&ops, s, e, 5000000000LL, MAX_SWAPCHAIN_WAIT_RETRIES, &fr->eyes[e])) {
            both_eyes_ok = false;
            break;
        }
    }
    fr->distinct_eye_renders =
        fr->eyes[0].readback_verified && fr->eyes[1].readback_verified &&
        (fr->eyes[0].pixel_fnv1a != fr->eyes[1].pixel_fnv1a);

    return execute_stereo_frame_submission(
        fr, both_eyes_ok, views, XR_NULL_HANDLE, eye_sc,
        fr->predicted_display_time, stub_end_frame, s, submitted_count
    );
}

static void test_persistent_timeout_does_not_render_release_or_count(void) {
    StubCtx s;
    init_valid_stub(&s);
    s.wait_seq[0][0] = XR_TIMEOUT_EXPIRED;
    s.wait_seq[0][1] = XR_TIMEOUT_EXPIRED;
    s.wait_seq_len[0] = 2;

    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);

    uint32_t submitted = 0;
    bool ok = run_frame_step(&s, &fr, views, eye_sc, &submitted);

    assert(!ok);
    assert(s.wait_calls[0] == 2u);       // 1 initial + 1 permitted retry
    assert(s.render_calls[0] == 0u);     // MUST NOT touch/render unready image
    assert(s.release_calls[0] == 0u);    // MUST NOT release unready image
    assert(s.wait_calls[1] == 0u);       // stopped before touching eye 1
    assert(fr.eyes[0].wait_called && fr.eyes[0].wait_result == XR_TIMEOUT_EXPIRED);
    assert(fr.eyes[0].wait_attempts == 2u);
    assert(!fr.eyes[0].render_submitted);
    assert(!fr.eyes[0].release_called);
    assert(s.end_frame_calls == 1u);     // safely closed begun frame
    assert(s.last_layer_count == 0u);    // with zero layers
    assert(fr.end_frame_called && fr.end_frame_result == XR_SUCCESS);
    assert(fr.submitted_layer_count == 0u && fr.submitted_projection_views == 0u);
    assert(submitted == 0u);             // zero-layer endFrame MUST NOT increment submitted
    assert(!evaluate_native_frames_ok(&fr, 1u, submitted, 1));
}

static void test_transient_timeout_recovers_on_bounded_retry(void) {
    StubCtx s;
    init_valid_stub(&s);
    s.wait_seq[0][0] = XR_TIMEOUT_EXPIRED;
    s.wait_seq[0][1] = XR_SUCCESS;
    s.wait_seq_len[0] = 2;

    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);

    uint32_t submitted = 0;
    bool ok = run_frame_step(&s, &fr, views, eye_sc, &submitted);

    assert(ok);
    assert(s.wait_calls[0] == 2u);
    assert(s.render_calls[0] == 1u && s.release_calls[0] == 1u);
    assert(s.render_calls[1] == 1u && s.release_calls[1] == 1u);
    assert(fr.eyes[0].wait_result == XR_SUCCESS && fr.eyes[0].wait_attempts == 2u);
    assert(s.end_frame_calls == 1u && s.last_layer_count == 1u && s.last_projection_views == 2u);
    assert(submitted == 1u);
    assert(evaluate_native_frames_ok(&fr, 1u, submitted, 1));
}

static void test_failed_wait_no_retry_no_render_no_release(void) {
    StubCtx s;
    init_valid_stub(&s);
    s.wait_seq[1][0] = XR_ERROR_CALL_ORDER_INVALID;
    s.wait_seq_len[1] = 1;

    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);

    uint32_t submitted = 0;
    bool ok = run_frame_step(&s, &fr, views, eye_sc, &submitted);

    assert(!ok);
    // Eye 0 completed and released cleanly; Eye 1 failed wait immediately without render/release
    assert(s.render_calls[0] == 1u && s.release_calls[0] == 1u);
    assert(s.wait_calls[1] == 1u);
    assert(s.render_calls[1] == 0u);
    assert(s.release_calls[1] == 0u);
    assert(fr.eyes[1].wait_result == XR_ERROR_CALL_ORDER_INVALID);
    assert(!fr.eyes[1].release_called);
    assert(s.end_frame_calls == 1u && s.last_layer_count == 0u);
    assert(submitted == 0u);
    assert(!evaluate_native_frames_ok(&fr, 1u, submitted, 1));
}

static void test_invalid_orientation_or_position_prevents_layer_queue(void) {
    for (int which = 0; which < 2; ++which) {
        StubCtx s;
        init_valid_stub(&s);

        FrameReport fr;
        XrView views[2];
        EyeSwapchain eye_sc[2];
        init_valid_frame_and_views(&fr, views, eye_sc);
        if (which == 0) {
            fr.views_orientation_valid = false;
        } else {
            fr.views_position_valid = false;
        }

        uint32_t submitted = 0;
        bool ok = run_frame_step(&s, &fr, views, eye_sc, &submitted);

        assert(!ok);
        assert(s.end_frame_calls == 1u);
        assert(s.last_layer_count == 0u && s.last_projection_views == 0u);
        assert(fr.submitted_layer_count == 0u && fr.submitted_projection_views == 0u);
        assert(submitted == 0u);
        assert(!evaluate_native_frames_ok(&fr, 1u, submitted, 1));
    }
}

static void test_failed_end_frame_does_not_increment_submitted(void) {
    StubCtx s;
    init_valid_stub(&s);
    s.end_frame_res = XR_ERROR_TIME_INVALID;

    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);

    uint32_t submitted = 0;
    bool ok = run_frame_step(&s, &fr, views, eye_sc, &submitted);

    assert(!ok);
    assert(s.end_frame_calls == 1u && s.last_layer_count == 1u && s.last_projection_views == 2u);
    assert(fr.end_frame_called && fr.end_frame_result == XR_ERROR_TIME_INVALID);
    assert(submitted == 0u); // failed xrEndFrame MUST NOT increment rendered_frames_submitted
    assert(!evaluate_native_frames_ok(&fr, 1u, submitted, 1));
}

static void test_native_evaluator_rejects_timeout_even_with_forged_flags(void) {
    StubCtx s;
    init_valid_stub(&s);

    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);

    uint32_t submitted = 0;
    assert(run_frame_step(&s, &fr, views, eye_sc, &submitted));
    assert(evaluate_native_frames_ok(&fr, 1u, submitted, 1));

    // Mutate wait_result to positive XR_TIMEOUT_EXPIRED: native evaluator MUST fail
    fr.eyes[0].wait_result = XR_TIMEOUT_EXPIRED;
    assert(!evaluate_native_frames_ok(&fr, 1u, submitted, 1));

    // Restore wait_result, test attempts != submitted rejection
    fr.eyes[0].wait_result = XR_SUCCESS;
    assert(evaluate_native_frames_ok(&fr, 1u, 1u, 1));
    assert(!evaluate_native_frames_ok(&fr, 2u, 1u, 1));
}

static void test_begin_frame_discarded_ends_current_frame_and_fails_on_end_error(void) {
    // 1. XR_FRAME_DISCARDED with shouldRender=XR_TRUE must end the current begun frame
    //    with zero layers + current predicted time, never count it, and allow the next frame to proceed.
    StubCtx s;
    init_valid_stub(&s);
    XrResult empty_end = XR_ERROR_RUNTIME_FAILURE;
    FrameBeginAction act = handle_begin_frame_result(
        XR_FRAME_DISCARDED, XR_TRUE, 222222222LL, stub_end_frame, &s, &empty_end
    );
    assert(act == FRAME_ACTION_SKIP_ENDED);
    assert(empty_end == XR_SUCCESS);
    assert(s.end_frame_calls == 1u);
    assert(s.last_layer_count == 0u && s.last_projection_views == 0u);
    assert(s.last_display_time == 222222222LL);

    // Next normal frame succeeds cleanly (discarded frame was NOT counted).
    FrameReport fr;
    XrView views[2];
    EyeSwapchain eye_sc[2];
    init_valid_frame_and_views(&fr, views, eye_sc);
    fr.predicted_display_time = 272222222LL;
    uint32_t submitted = 0;
    assert(handle_begin_frame_result(XR_SUCCESS, XR_TRUE, fr.predicted_display_time, stub_end_frame, &s, NULL) == FRAME_ACTION_RENDER);
    assert(run_frame_step(&s, &fr, views, eye_sc, &submitted));
    assert(submitted == 1u);
    assert(s.end_frame_calls == 2u && s.last_layer_count == 1u && s.last_display_time == 272222222LL);
    assert(evaluate_native_frames_ok(&fr, 1u, submitted, 1));

    // 2. XR_FRAME_DISCARDED fails cleanly when zero-layer xrEndFrame fails.
    init_valid_stub(&s);
    s.end_frame_res = XR_ERROR_TIME_INVALID;
    empty_end = XR_SUCCESS;
    act = handle_begin_frame_result(
        XR_FRAME_DISCARDED, XR_TRUE, 333333333LL, stub_end_frame, &s, &empty_end
    );
    assert(act == FRAME_ACTION_FAIL);
    assert(empty_end == XR_ERROR_TIME_INVALID);
    assert(s.end_frame_calls == 1u && s.last_layer_count == 0u && s.last_display_time == 333333333LL);

    // 3. !shouldRender also fails cleanly when zero-layer xrEndFrame fails.
    init_valid_stub(&s);
    s.end_frame_res = XR_ERROR_SESSION_NOT_RUNNING;
    act = handle_begin_frame_result(
        XR_SUCCESS, XR_FALSE, 444444444LL, stub_end_frame, &s, &empty_end
    );
    assert(act == FRAME_ACTION_FAIL);
    assert(empty_end == XR_ERROR_SESSION_NOT_RUNNING);
    assert(s.end_frame_calls == 1u && s.last_layer_count == 0u);

    // 4. Non-success/non-discarded xrBeginFrame fails without calling xrEndFrame.
    init_valid_stub(&s);
    act = handle_begin_frame_result(
        XR_ERROR_CALL_ORDER_INVALID, XR_TRUE, 555555555LL, stub_end_frame, &s, NULL
    );
    assert(act == FRAME_ACTION_FAIL);
    assert(s.end_frame_calls == 0u);
}

int main(void) {
    test_persistent_timeout_does_not_render_release_or_count();
    test_transient_timeout_recovers_on_bounded_retry();
    test_failed_wait_no_retry_no_render_no_release();
    test_invalid_orientation_or_position_prevents_layer_queue();
    test_failed_end_frame_does_not_increment_submitted();
    test_native_evaluator_rejects_timeout_even_with_forged_flags();
    test_begin_frame_discarded_ends_current_frame_and_fails_on_end_error();
    printf("PASS: all 7 frico_xr_stereo_frame C lifecycle/wait/submission regression tests succeeded\n");
    return 0;
}
