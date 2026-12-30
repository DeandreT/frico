// SPDX-License-Identifier: MIT
// Reuse the unmodified BSL-1.0 upstream trajectory, noise and controls.
#define main upstream_main
#include "test_pico4_fusion.c"
#undef main

static void init_head(struct pico4_fusion *f)
{
    struct pico4_fusion_config head = config;
    head.gate_rad = 10.0f * (float)M_PI / 180.0f; // setup_track, upstream tests round to 0.17
    pico4_fusion_init(f, &head);
}

static void trajectory(int bad_frames, float amplitude)
{
    seed = 12345;
    struct scenario s = plain;
    s.amplitude = amplitude;
    s.drop_from = 2;
    s.drop_to = 2.8;
    s.bad_from = s.drop_to;
    s.bad_to = s.bad_from + bad_frames * 0.04 - 0.001;
    struct run r = simulate(&s);
    printf("gap bad=%d motion=%.2f rms=%.5f final=%.5f kink=%.5f rejected=%d anchors=%d\n",
           bad_frames, amplitude, r.rms_error, r.final_error, r.max_kink,
           r.results[PICO4_FUSION_OUTLIER], r.results[PICO4_FUSION_ANCHORED]);
    EXPECT(r.tracking && r.results[PICO4_FUSION_RUNAWAY] == 0);
    EXPECT(r.results[PICO4_FUSION_RESET] == 1);
    if (bad_frames && !CANDIDATE) {
        EXPECT(r.final_error > 0.45f && r.results[PICO4_FUSION_ANCHORED] == 1);
        EXPECT(r.results[PICO4_FUSION_OUTLIER] == 4);
    } else {
        EXPECT(r.final_error < 0.02f && r.results[PICO4_FUSION_ANCHORED] == 0);
        if (amplitude) {
            EXPECT(r.results[PICO4_FUSION_OUTLIER] == 0);
            EXPECT(r.rms_error < 0.07f && r.max_kink < 0.18f);
        } else {
            EXPECT(r.max_kink < 0.03f);
            EXPECT(r.results[PICO4_FUSION_OUTLIER] == bad_frames);
        }
    }
}

static void imu(struct pico4_fusion *f, int64_t ts)
{
    struct xrt_quat q = XRT_QUAT_IDENTITY;
    struct xrt_vec3 gyro = {0}, accel = {0, 9.80665f, 0};
    pico4_fusion_imu(f, ts, &q, &gyro, &accel);
}

static enum pico4_fusion_result offer(struct pico4_fusion *f, int64_t ts, float x, float yaw)
{
    // Same newest-pose check as pico4_hmd.c after the gyro step.
    if (ts <= f->seen_ts_ns)
        return PICO4_FUSION_IGNORED;
    struct pico4_fusion_slam m = {.ts_ns = ts, .orientation = yaw_q(yaw), .position = {x, 0, 0}};
    return pico4_fusion_slam(f, &m);
}

static void bounds(void)
{
    struct pico4_fusion f;
    init_head(&f);
    for (int i = 1; i <= 1025; i++)
        imu(&f, i * MS);
    EXPECT(offer(&f, 2 * MS - 1, 0, 0) == PICO4_FUSION_IGNORED);
    EXPECT(offer(&f, 2 * MS, 0, 0) == PICO4_FUSION_STARTED);
    EXPECT(!pico4_fusion_tracking(&f));
    EXPECT(offer(&f, 1025 * MS, 0, 0) == PICO4_FUSION_RESET);
    // Deliberately violate Basalt ordering. The watermark consumes this offer.
    EXPECT(offer(&f, 1026 * MS, 0, 0) == PICO4_FUSION_IGNORED);
    imu(&f, 1026 * MS);
    EXPECT(offer(&f, 1026 * MS, 0, 0) == PICO4_FUSION_IGNORED);
    EXPECT(f.slam_ts_ns == 1025 * MS);
    for (int i = 1027; i <= 1066; i++)
        imu(&f, i * MS);
    EXPECT(offer(&f, 1066 * MS, 0, 0) == PICO4_FUSION_CORRECTED);
}

static void recovery(void)
{
    struct pico4_fusion f;
    init_head(&f);
    for (int i = 1; i <= 1000; i++)
        imu(&f, i * MS);
    EXPECT(offer(&f, 1000 * MS, 0, 0) == PICO4_FUSION_STARTED);
    for (int i = 1001; i <= 1500; i++)
        imu(&f, i * MS);
    EXPECT(pico4_fusion_tracking(&f));
    imu(&f, 1501 * MS);
    EXPECT(!pico4_fusion_tracking(&f));
    // A delayed in-gate correction must not restore tracking while still old.
    for (int i = 1502; i <= 1700; i++)
        imu(&f, i * MS);
    EXPECT(offer(&f, 1100 * MS, 0, 0) == PICO4_FUSION_RESET);
    EXPECT(!pico4_fusion_tracking(&f));
    // A plausible speed does not make a displaced pose reliable. Use
    // ordinary 120 ms delivery and the production angular gate.
    struct pico4_fusion transient = f;
    EXPECT(offer(&transient, 1580 * MS, 0.5f, 0) ==
           (CANDIDATE ? PICO4_FUSION_OUTLIER : PICO4_FUSION_RESET));
    EXPECT(pico4_fusion_tracking(&transient) == !CANDIDATE);
    for (int i = 1701; i <= 2100; i++) {
        imu(&transient, i * MS);
        if ((i - 1700) % 40 == 0)
            offer(&transient, (i - 120) * MS, 0, 0);
    }
    struct xrt_space_relation rel;
    pico4_fusion_relation(&transient, &rel);
    EXPECT(rel.relation_flags & XRT_SPACE_RELATION_POSITION_TRACKED_BIT);
    EXPECT(transient.anchors == (CANDIDATE ? 0u : 1u));
    EXPECT(fabsf(rel.pose.position.x - config.lever.x - (CANDIDATE ? 0 : 0.5f)) < 0.01f);
    if (!CANDIDATE)
        return;
    // Movement early in the gap can end before the ordinary stillness
    // window. It must not delay legitimate recovery.
    struct pico4_fusion moving = f;
    struct xrt_quat q = XRT_QUAT_IDENTITY;
    struct xrt_vec3 turn = {0, 0.3f, 0}, accel = {0, 9.80665f, 0};
    pico4_fusion_imu(&moving, 1701 * MS, &q, &turn, &accel);
    for (int i = 1702; i <= 2400; i++)
        imu(&moving, i * MS);
    EXPECT(offer(&moving, 2280 * MS, 0.4f, 0) == PICO4_FUSION_RESET);
    EXPECT(pico4_fusion_tracking(&moving));
    // First a heading spike, then inconsistent displacements. A stable new
    // location must still be accepted in full, without moving the anchor.
    for (int n = 0; n < 7; n++) {
        for (int i = 1; i <= 40; i++)
            imu(&f, (1700 + n * 40 + i) * MS);
        int64_t image = f.ts_ns - 120 * MS;
        float x = n == 0 ? 0 : n == 1 ? -0.5f : 0.4f;
        enum pico4_fusion_result result = offer(&f, image, x, n == 0 ? 0.4f : 0);
        EXPECT(result == (n == 6 ? PICO4_FUSION_RESET : PICO4_FUSION_OUTLIER));
        EXPECT(pico4_fusion_tracking(&f) == (n == 6));
        EXPECT(f.anchors == 0 && fabsf(f.p.x - (n == 6 ? x : 0)) < 0.001f);
        EXPECT(offer(&f, image, x, 0) == PICO4_FUSION_IGNORED);
    }
}

int main(void)
{
    if (upstream_main())
        return 1;
    bounds();
    recovery();
    trajectory(0, 0);
    trajectory(1, 0);
    trajectory(2, 0);
    trajectory(0, 0.25f);
    return failures != 0;
}
