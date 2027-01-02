// SPDX-License-Identifier: MIT
// Reuse the unmodified BSL-1.0 upstream trajectory, noise and controls.
#define main upstream_main
#include "test_pico4_fusion.c"
#undef main

#include <string.h>

#define IMU_HZ 1024
#define FRAME_72_NS 13888889LL
#define PRED_17_S 0.017f
#define PRED_28_S 0.028f

static struct pico4_fusion_config head_cfg(void)
{
    struct pico4_fusion_config head = config;
    head.gate_rad = 10.0f * (float)M_PI / 180.0f; // setup_track in pico4_hmd.c
    return head;
}

static float vec_len(struct xrt_vec3 a)
{
    return sqrtf(a.x * a.x + a.y * a.y + a.z * a.z);
}

static struct xrt_vec3 vec_sub(struct xrt_vec3 a, struct xrt_vec3 b)
{
    return (struct xrt_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static struct xrt_vec3 vec_add(struct xrt_vec3 a, struct xrt_vec3 b)
{
    return (struct xrt_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static struct xrt_vec3 vec_scale(struct xrt_vec3 a, float s)
{
    return (struct xrt_vec3){a.x * s, a.y * s, a.z * s};
}

enum motion_kind {
    MOTION_STILL = 0,
    MOTION_GENTLE, // 0.10 m @ 0.5 Hz
    MOTION_MOD,    // 0.25 m @ 0.7 Hz (upstream amplitude and frequency)
    MOTION_LEAN,   // 0.25 m minimum-jerk lean over [1.8, 2.5] s then full stop
};

struct kin {
    struct xrt_vec3 p, v, a, gyro;
    struct xrt_quat q;
};

static struct kin kin_at(double t, enum motion_kind kind, double yaw_amp, double phase)
{
    struct kin s = {
        .p = {1.0f, 1.6f, -0.5f},
        .q = yaw_q(0.4f),
    };
    if (kind == MOTION_GENTLE || kind == MOTION_MOD) {
        float amp = (kind == MOTION_GENTLE) ? 0.10f : 0.25f;
        double hz = (kind == MOTION_GENTLE) ? 0.5 : 0.7;
        double w = 2.0 * M_PI * hz;
        double tt = t + phase;
        s.p.x = (float)(1.0 + amp * sin(w * tt));
        s.p.y = (float)(1.6 + 0.3 * amp * sin(2.0 * w * tt));
        s.v.x = (float)(amp * w * cos(w * tt));
        s.v.y = (float)(0.6 * amp * w * cos(2.0 * w * tt));
        s.a.x = (float)(-amp * w * w * sin(w * tt));
        s.a.y = (float)(-1.2 * amp * w * w * sin(2.0 * w * tt));
        s.q = yaw_q(0.4f + (float)(yaw_amp * sin(w * tt)));
        s.gyro = (struct xrt_vec3){0.0f, (float)(yaw_amp * w * cos(w * tt)), 0.0f};
    } else if (kind == MOTION_LEAN) {
        const double t0 = 1.8, dur = 0.7, dist = 0.25;
        if (t >= t0 + dur) {
            s.p.x += (float)dist;
        } else if (t > t0) {
            double u = (t - t0) / dur;
            double u2 = u * u, u3 = u2 * u, u4 = u3 * u, u5 = u4 * u;
            s.p.x += (float)(dist * (10.0 * u3 - 15.0 * u4 + 6.0 * u5));
            s.v.x = (float)((dist / dur) * (30.0 * u2 - 60.0 * u3 + 30.0 * u4));
            s.a.x = (float)((dist / (dur * dur)) * (60.0 * u - 180.0 * u2 + 120.0 * u3));
        }
    }
    return s;
}

struct vis_frame {
    int64_t img_ns;
    int64_t deliver_ns;
};

struct delay_case {
    const char *name;
    enum motion_kind motion;
    double seconds;
    double yaw_amp;
    double phase;
    int noisy;
    int base_lat_ms;
    int drop_from_ms, drop_to_ms;
    int hi_from_ms, hi_to_ms, hi_lat_ms;
    int stall_from_ms, stall_to_ms;
    int ramp_hilat;
};

struct metrics {
    float rms_mm, max_mm, fin_mm;
    float max_kink, max_vel_err, max_72hz_mm, max_pred28_mm;
    int hold_ms, rec_ms;
    int valid_during_hold;
    int results[7];
};

static int build_schedule(const struct delay_case *cs, struct vis_frame *out, int cap)
{
    int n = 0;
    const int64_t offset_ns = 17300000LL; // fractional exposure middle between 1024 Hz steps
    if (cs->stall_to_ms > cs->stall_from_ms) {
        // Model basalt-realtime-input.patch: 2 waiting in vision_data_queue,
        // 1 replaceable slot in image_data_queue.
        int queued_vio = 0;
        int64_t last_replaced = -1;
        for (int img_ms = 0; img_ms < (int)(cs->seconds * 1000) && n < cap; img_ms += 40) {
            int64_t img_ns = (int64_t)img_ms * MS + offset_ns;
            int64_t del_ns = img_ns + (int64_t)cs->base_lat_ms * MS;
            if (del_ns < (int64_t)cs->stall_from_ms * MS) {
                out[n++] = (struct vis_frame){img_ns, del_ns};
            } else if (del_ns < (int64_t)cs->stall_to_ms * MS) {
                if (queued_vio < 2) {
                    int64_t d = (int64_t)(cs->stall_to_ms + queued_vio * 40) * MS;
                    out[n++] = (struct vis_frame){img_ns, d};
                    queued_vio++;
                } else {
                    last_replaced = img_ns;
                }
            } else {
                if (last_replaced >= 0 && n < cap) {
                    int64_t d = (int64_t)(cs->stall_to_ms + queued_vio * 40) * MS;
                    int64_t min_d = last_replaced + (int64_t)cs->base_lat_ms * MS;
                    if (d < min_d)
                        d = min_d;
                    out[n++] = (struct vis_frame){last_replaced, d};
                    last_replaced = -1;
                }
                int64_t d = del_ns;
                if (n > 0 && d <= out[n - 1].deliver_ns)
                    d = out[n - 1].deliver_ns + 40 * MS;
                if (n < cap)
                    out[n++] = (struct vis_frame){img_ns, d};
            }
        }
        return n;
    }

    int64_t last_del = -1;
    for (int img_ms = 0; img_ms < (int)(cs->seconds * 1000) && n < cap; img_ms += 40) {
        if (cs->drop_to_ms > cs->drop_from_ms && img_ms >= cs->drop_from_ms && img_ms < cs->drop_to_ms)
            continue;
        int lat = cs->base_lat_ms;
        if (cs->hi_to_ms > cs->hi_from_ms) {
            if (cs->ramp_hilat) {
                if (img_ms >= cs->hi_from_ms - 500 && img_ms < cs->hi_from_ms) {
                    lat = cs->base_lat_ms +
                          (cs->hi_lat_ms - cs->base_lat_ms) * (img_ms - (cs->hi_from_ms - 500)) / 500;
                } else if (img_ms >= cs->hi_from_ms && img_ms < cs->hi_to_ms) {
                    lat = cs->hi_lat_ms;
                } else if (img_ms >= cs->hi_to_ms && img_ms < cs->hi_to_ms + (cs->hi_lat_ms - cs->base_lat_ms)) {
                    continue; // replaced while draining back to nominal latency
                }
            } else if (img_ms >= cs->hi_from_ms && img_ms < cs->hi_to_ms) {
                lat = cs->hi_lat_ms;
            }
        }
        int64_t img_ns = (int64_t)img_ms * MS + offset_ns;
        int64_t del_ns = img_ns + (int64_t)lat * MS;
        if (cs->ramp_hilat && last_del >= 0 && del_ns <= last_del)
            del_ns = last_del + 10 * MS;
        out[n++] = (struct vis_frame){img_ns, del_ns};
        last_del = del_ns;
    }
    return n;
}

static struct metrics run_delay_case(const struct delay_case *cs, int verbose)
{
    seed = 12345;
    struct pico4_fusion *f = calloc(1, sizeof(*f));
    struct pico4_fusion_config head = head_cfg();
    pico4_fusion_init(f, &head);

    struct vis_frame frames[256];
    int nframes = build_schedule(cs, frames, 256);

    struct metrics m = {.rec_ms = -1, .valid_during_hold = 1};
    int next_f = 0;
    int64_t total_steps = (int64_t)(cs->seconds * IMU_HZ);
    int64_t last_512_ns = -1;
    int64_t hold_steps = 0;
    int64_t fresh_return_ns = -1;
    int64_t event_start_ns = 0;
    if (cs->drop_to_ms > cs->drop_from_ms)
        event_start_ns = (int64_t)cs->drop_from_ms * MS;
    else if (cs->hi_to_ms > cs->hi_from_ms)
        event_start_ns = (int64_t)cs->hi_from_ms * MS;
    else if (cs->stall_to_ms > cs->stall_from_ms)
        event_start_ns = (int64_t)cs->stall_from_ms * MS;

    double sum_sq = 0.0;
    int n_err = 0, settled = 0;
    struct xrt_vec3 prev_p[2] = {{0}}, prev_72_p = {0}, prev_72_true = {0};
    int have_p = 0, have_72 = 0;
    int64_t last_72_ns = 0;

    for (int64_t k = 0; k < total_steps; k++) {
        int64_t ts = (k * 1000000000LL) / IMU_HZ;
        if ((k & 1) == 0)
            last_512_ns = ts; // PICO4_SLAM_IMU_DIVISOR=2 -> 512 Hz Basalt IMU

        double t_s = (double)ts * 1e-9;
        struct kin s = kin_at(t_s, cs->motion, cs->yaw_amp, cs->phase);
        struct xrt_quat q3 = mul(yaw_q(0.3f), s.q);
        struct xrt_vec3 force = {s.a.x, s.a.y + 9.80665f, s.a.z};
        struct xrt_quat inv = {-s.q.x, -s.q.y, -s.q.z, s.q.w};
        struct xrt_vec3 accel = rotate(inv, force);
        if (cs->noisy) {
            accel.x += noise(0.02f) + 0.03f;
            accel.y += noise(0.02f);
            accel.z += noise(0.02f);
        }
        pico4_fusion_imu(f, ts, &q3, &s.gyro, &accel);

        int latest = -1;
        while (next_f < nframes && frames[next_f].deliver_ns <= ts &&
               last_512_ns >= frames[next_f].img_ns) {
            latest = next_f++;
        }
        if (latest >= 0 && frames[latest].img_ns > f->seen_ts_ns) {
            int64_t img_ns = frames[latest].img_ns;
            struct kin th = kin_at((double)img_ns * 1e-9, cs->motion, cs->yaw_amp, cs->phase);
            float tilt = cs->noisy ? noise(0.0035f) : 0.0f;
            struct xrt_quat wobble = {sinf(tilt * 0.5f), 0.0f, 0.0f, cosf(tilt * 0.5f)};
            struct pico4_fusion_slam pose = {
                .ts_ns = img_ns,
                .orientation = mul(th.q, wobble),
                .position = {th.p.x + (cs->noisy ? noise(0.002f) : 0.0f),
                             th.p.y + (cs->noisy ? noise(0.002f) : 0.0f),
                             th.p.z + (cs->noisy ? noise(0.002f) : 0.0f)},
                .velocity = {th.v.x + (cs->noisy ? noise(0.03f) : 0.0f),
                             th.v.y + (cs->noisy ? noise(0.03f) : 0.0f),
                             th.v.z + (cs->noisy ? noise(0.03f) : 0.0f)},
            };
            // Verify C1 output continuity across every post-start update.
            struct xrt_space_relation before, after;
            int was_started = f->started;
            if (was_started)
                pico4_fusion_relation(f, &before);
            enum pico4_fusion_result r = pico4_fusion_slam(f, &pose);
            m.results[r]++;
            if (was_started) {
                pico4_fusion_relation(f, &after);
                EXPECT(vec_len(vec_sub(after.pose.position, before.pose.position)) < 1e-4f);
                EXPECT(vec_len(vec_sub(after.linear_velocity, before.linear_velocity)) < 1e-3f);
            }
            if (event_start_ns > 0 && ts > event_start_ns + 500 * MS && fresh_return_ns < 0 &&
                pico4_fusion_tracking(f) &&
                (r == PICO4_FUSION_RESET || r == PICO4_FUSION_CORRECTED || r == PICO4_FUSION_ANCHORED)) {
                fresh_return_ns = ts;
            }
        }

        struct xrt_space_relation rel;
        pico4_fusion_relation(f, &rel);
        if (!(rel.relation_flags & XRT_SPACE_RELATION_POSITION_VALID_BIT))
            continue;
        if (ts < 1000 * MS)
            continue;

        int tracked = (rel.relation_flags & XRT_SPACE_RELATION_POSITION_TRACKED_BIT) != 0;
        if (!tracked) {
            hold_steps++;
            if (!(rel.relation_flags & XRT_SPACE_RELATION_POSITION_VALID_BIT))
                m.valid_during_hold = 0;
        }
        struct xrt_vec3 lw = rotate(rel.pose.orientation, head.lever);
        struct xrt_vec3 imu_p = vec_sub(rel.pose.position, lw);
        float err_m = vec_len(vec_sub(imu_p, s.p));
        sum_sq += (double)err_m * (double)err_m;
        n_err++;
        if (err_m * 1000.0f > m.max_mm)
            m.max_mm = err_m * 1000.0f;
        m.fin_mm = err_m * 1000.0f;

        struct xrt_vec3 lever_v = {
            rel.angular_velocity.y * lw.z - rel.angular_velocity.z * lw.y,
            rel.angular_velocity.z * lw.x - rel.angular_velocity.x * lw.z,
            rel.angular_velocity.x * lw.y - rel.angular_velocity.y * lw.x,
        };
        float ve = vec_len(vec_sub(vec_sub(rel.linear_velocity, lever_v), s.v));
        if (ve > m.max_vel_err)
            m.max_vel_err = ve;

        if (have_p == 2) {
            struct xrt_vec3 p = rel.pose.position;
            struct xrt_vec3 kvec = {
                p.x - 2.0f * prev_p[1].x + prev_p[0].x,
                p.y - 2.0f * prev_p[1].y + prev_p[0].y,
                p.z - 2.0f * prev_p[1].z + prev_p[0].z,
            };
            float kink = vec_len(kvec) * (float)IMU_HZ;
            if (kink > m.max_kink)
                m.max_kink = kink;
        }
        prev_p[0] = prev_p[1];
        prev_p[1] = rel.pose.position;
        if (have_p < 2)
            have_p++;

        // 72 Hz display cadence with driver (+17 ms) and SteamVR (+28 ms) linear extrapolation.
        if (!have_72 || ts - last_72_ns >= FRAME_72_NS) {
            struct xrt_vec3 pred17 = vec_add(rel.pose.position, vec_scale(rel.linear_velocity, PRED_17_S));
            struct xrt_vec3 pred28 = vec_add(rel.pose.position, vec_scale(rel.linear_velocity, PRED_28_S));
            struct kin s17 = kin_at(t_s + PRED_17_S, cs->motion, cs->yaw_amp, cs->phase);
            struct kin s28 = kin_at(t_s + PRED_28_S, cs->motion, cs->yaw_amp, cs->phase);
            struct xrt_vec3 true17 = vec_add(s17.p, rotate(s17.q, head.lever));
            struct xrt_vec3 true28 = vec_add(s28.p, rotate(s28.q, head.lever));
            float e28 = vec_len(vec_sub(pred28, true28)) * 1000.0f;
            if (e28 > m.max_pred28_mm)
                m.max_pred28_mm = e28;
            if (have_72) {
                struct xrt_vec3 step_out = vec_sub(pred17, prev_72_p);
                struct xrt_vec3 step_true = vec_sub(true17, prev_72_true);
                float j72 = vec_len(vec_sub(step_out, step_true)) * 1000.0f;
                if (j72 > m.max_72hz_mm)
                    m.max_72hz_mm = j72;
            }
            prev_72_p = pred17;
            prev_72_true = true17;
            last_72_ns = ts;
            have_72 = 1;
        }

        if (fresh_return_ns > 0 && m.rec_ms < 0) {
            if (err_m < 0.010f) {
                if (++settled >= 50)
                    m.rec_ms = (int)((ts - fresh_return_ns) / MS) - 50;
            } else {
                settled = 0;
            }
        }
    }
    m.rms_mm = n_err > 0 ? sqrtf((float)(sum_sq / (double)n_err)) * 1000.0f : -1.0f;
    m.hold_ms = (int)((hold_steps * 1000LL) / IMU_HZ);
    if (verbose) {
        printf("%-26s rms=%5.1f max=%5.1f fin=%4.1fmm | kink=%.3f velE=%.2f 72Hz=%4.1f p28=%5.1fmm | "
               "hold=%4dms rec=%4dms | C=%3d O=%2d R=%2d A=%d W=%d I=%2d\n",
               cs->name, m.rms_mm, m.max_mm, m.fin_mm, m.max_kink, m.max_vel_err,
               m.max_72hz_mm, m.max_pred28_mm, m.hold_ms, m.rec_ms,
               m.results[PICO4_FUSION_CORRECTED], m.results[PICO4_FUSION_OUTLIER],
               m.results[PICO4_FUSION_RESET], m.results[PICO4_FUSION_ANCHORED],
               m.results[PICO4_FUSION_RUNAWAY], m.results[PICO4_FUSION_IGNORED]);
    }
    free(f);
    return m;
}

static void check_boundaries(void)
{
    struct pico4_fusion f;
    struct pico4_fusion_config head = head_cfg();
    struct xrt_quat q = XRT_QUAT_IDENTITY;
    struct xrt_vec3 g = {0}, a = {0.0f, 9.80665f, 0.0f};

    // 1. Exact stale boundary at start and recovery (500 ms + 1 ns vs 500 ms).
    pico4_fusion_init(&f, &head);
    for (int i = 1; i <= 1000; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);

    struct pico4_fusion_slam m_old = {.ts_ns = 500 * MS - 1, .orientation = q};
    EXPECT(pico4_fusion_slam(&f, &m_old) == (CANDIDATE ? PICO4_FUSION_IGNORED : PICO4_FUSION_STARTED));
    EXPECT(!pico4_fusion_tracking(&f));
    EXPECT(f.started == !CANDIDATE);

    struct pico4_fusion_slam m_edge = {.ts_ns = 500 * MS, .orientation = q};
    EXPECT(pico4_fusion_slam(&f, &m_edge) == (CANDIDATE ? PICO4_FUSION_STARTED : PICO4_FUSION_RESET));
    EXPECT(pico4_fusion_tracking(&f));
    // Duplicate and older timestamps remain ignored.
    EXPECT(pico4_fusion_slam(&f, &m_edge) == PICO4_FUSION_IGNORED);
    EXPECT(pico4_fusion_slam(&f, &m_old) == PICO4_FUSION_IGNORED);

    for (int i = 1001; i <= 1700; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    EXPECT(!pico4_fusion_tracking(&f));
    struct xrt_space_relation held;
    pico4_fusion_relation(&f, &held);
    EXPECT((held.relation_flags & XRT_SPACE_RELATION_POSITION_VALID_BIT) != 0);
    EXPECT((held.relation_flags & XRT_SPACE_RELATION_POSITION_TRACKED_BIT) == 0);

    struct pico4_fusion_slam rec_stale = {
        .ts_ns = 1200 * MS - 1, .orientation = q, .position = {0.4f, 0.0f, 0.0f},
    };
    EXPECT(pico4_fusion_slam(&f, &rec_stale) == (CANDIDATE ? PICO4_FUSION_IGNORED : PICO4_FUSION_RESET));
    EXPECT(!pico4_fusion_tracking(&f));
    EXPECT(CANDIDATE ? fabsf(f.p.x) < 1e-5f : fabsf(f.p.x - 0.4f) < 1e-3f);

    struct pico4_fusion_slam rec_fresh = {.ts_ns = 1200 * MS, .orientation = q};
    EXPECT(pico4_fusion_slam(&f, &rec_fresh) == PICO4_FUSION_RESET);
    EXPECT(pico4_fusion_tracking(&f));

    // 2. IMU >= 50 ms dropout inside [m->ts_ns, f->ts_ns] must not integrate across the gap.
    pico4_fusion_init(&f, &head);
    for (int i = 1; i <= 200; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    struct pico4_fusion_slam m_start = {.ts_ns = 100 * MS, .orientation = q};
    EXPECT(pico4_fusion_slam(&f, &m_start) == PICO4_FUSION_STARTED);
    for (int i = 201; i <= 700; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    for (int i = 760; i <= 820; i++) // 60 ms IMU dropout
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    struct pico4_fusion_slam m_gap = {
        .ts_ns = 680 * MS, .orientation = q, .velocity = {1.0f, 0.0f, 0.0f},
    };
    EXPECT(pico4_fusion_slam(&f, &m_gap) == PICO4_FUSION_RESET);
    EXPECT(fabsf(f.p.x - (CANDIDATE ? 0.080f : 0.140f)) < 0.002f);

    // 3. Stale consistent poses during f->lost must not exit lost while tracking remains false.
    pico4_fusion_init(&f, &head);
    for (int i = 1; i <= 600; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    struct pico4_fusion_slam s0 = {.ts_ns = 500 * MS, .orientation = q};
    EXPECT(pico4_fusion_slam(&f, &s0) == PICO4_FUSION_STARTED);
    // Trip runaway with 3 impossible-speed poses.
    for (int j = 1; j <= 3; j++) {
        for (int i = 1; i <= 40; i++)
            pico4_fusion_imu(&f, (600 + (j - 1) * 40 + i) * MS, &q, &g, &a);
        struct pico4_fusion_slam bad = {
            .ts_ns = (500 + j * 40) * MS, .orientation = q, .velocity = {6.0f, 0.0f, 0.0f},
        };
        enum pico4_fusion_result r = pico4_fusion_slam(&f, &bad);
        EXPECT(r == (j == 3 ? PICO4_FUSION_RUNAWAY : PICO4_FUSION_OUTLIER));
    }
    EXPECT(f.lost);
    // Advance IMU so returning poses at 600 ms age are still inside history but > stale_ns.
    for (int i = 721; i <= 1400; i++)
        pico4_fusion_imu(&f, (int64_t)i * MS, &q, &g, &a);
    int relocked_stale = 0;
    for (int j = 0; j < 20; j++) {
        for (int i = 1; i <= 40; i++)
            pico4_fusion_imu(&f, (1400 + j * 40 + i) * MS, &q, &g, &a);
        struct pico4_fusion_slam old_ok = {.ts_ns = (800 + j * 40) * MS, .orientation = q};
        if (pico4_fusion_slam(&f, &old_ok) == PICO4_FUSION_ANCHORED)
            relocked_stale = 1;
    }
    EXPECT(relocked_stale == !CANDIDATE);
    EXPECT(f.lost == CANDIDATE);
    EXPECT(!pico4_fusion_tracking(&f));
}

static void check_runaway_while_stale(void)
{
    struct pico4_fusion_config head = head_cfg();
    struct xrt_quat q = yaw_q(0.4f);
    struct xrt_vec3 g = {0}, a = {0.0f, 9.80665f, 0.0f};
    for (int kind = 0; kind < 2; kind++) {
        struct pico4_fusion *f = calloc(1, sizeof(*f));
        pico4_fusion_init(f, &head);
        int res[7] = {0};
        int64_t next_img = 0;
        for (int64_t k = 0; k < 5 * IMU_HZ; k++) {
            int64_t ts = (k * 1000000000LL) / IMU_HZ;
            pico4_fusion_imu(f, ts, &q, &g, &a);
            int64_t latest = -1;
            while (next_img + (next_img >= 2000 * MS ? 600 : 120) * MS <= ts) {
                latest = next_img;
                next_img += 40 * MS;
            }
            if (latest >= 0 && latest > f->seen_ts_ns) {
                struct pico4_fusion_slam m = {
                    .ts_ns = latest, .orientation = q, .position = {1.0f, 1.6f, -0.5f},
                };
                if (latest >= 2000 * MS) {
                    float d = (float)((double)(latest - 2000 * MS) * 1e-9);
                    if (kind == 0) {
                        m.position.z += 0.3f * d;
                        m.velocity.z = 0.3f;
                    } else {
                        m.position.x += d * d;
                        m.velocity.x = 2.0f * d;
                    }
                }
                res[pico4_fusion_slam(f, &m)]++;
            }
        }
        float drift_mm = vec_len(vec_sub(f->p, (struct xrt_vec3){1.0f, 1.6f, -0.5f})) * 1000.0f;
        printf("runaway_stale_%-5s        lost=%d trk=%d RUN=%d RST=%d IGN=%d drift=%4.1fmm\n",
               kind == 0 ? "creep" : "drift", f->lost, pico4_fusion_tracking(f),
               res[PICO4_FUSION_RUNAWAY], res[PICO4_FUSION_RESET], res[PICO4_FUSION_IGNORED], drift_mm);
        EXPECT(f->lost && !pico4_fusion_tracking(f) && res[PICO4_FUSION_RUNAWAY] == 1);
        if (kind == 1) {
            if (CANDIDATE) {
                EXPECT(res[PICO4_FUSION_RESET] == 0 && drift_mm < 1.0f);
            } else {
                EXPECT(res[PICO4_FUSION_RESET] >= 2 && drift_mm > 40.0f);
            }
        }
        free(f);
    }
}

static void check_moving_startup(void)
{
    struct pico4_fusion_config head = head_cfg();
    for (int lat = 140; lat <= 200; lat += 60) {
        float worst_fin = 0.0f;
        int tot_out = 0, tot_anc = 0;
        for (int ph = 0; ph < 10; ph++) {
            struct pico4_fusion *f = calloc(1, sizeof(*f));
            pico4_fusion_init(f, &head);
            double phase = (double)ph / 7.0;
            int64_t next_img = 37300000LL;
            int64_t last_512 = -1;
            float fin = 0.0f;
            for (int64_t k = 0; k < 3 * IMU_HZ; k++) {
                int64_t ts = (k * 1000000000LL) / IMU_HZ;
                if ((k & 1) == 0)
                    last_512 = ts;
                struct kin s = kin_at((double)ts * 1e-9, MOTION_MOD, 0.2, phase);
                struct xrt_quat q3 = mul(yaw_q(0.3f), s.q);
                struct xrt_vec3 force = {s.a.x, s.a.y + 9.80665f, s.a.z};
                struct xrt_quat inv = {-s.q.x, -s.q.y, -s.q.z, s.q.w};
                struct xrt_vec3 acc = rotate(inv, force);
                pico4_fusion_imu(f, ts, &q3, &s.gyro, &acc);
                int64_t latest = -1;
                while (next_img + (int64_t)lat * MS <= ts && last_512 >= next_img) {
                    latest = next_img;
                    next_img += 40 * MS;
                }
                if (latest >= 0 && latest > f->seen_ts_ns) {
                    struct kin th = kin_at((double)latest * 1e-9, MOTION_MOD, 0.2, phase);
                    struct pico4_fusion_slam pose = {latest, th.q, th.p, th.v};
                    enum pico4_fusion_result r = pico4_fusion_slam(f, &pose);
                    if (r == PICO4_FUSION_OUTLIER)
                        tot_out++;
                    else if (r == PICO4_FUSION_ANCHORED)
                        tot_anc++;
                }
                struct xrt_space_relation rel;
                pico4_fusion_relation(f, &rel);
                if (rel.relation_flags & XRT_SPACE_RELATION_POSITION_VALID_BIT) {
                    struct xrt_vec3 lw = rotate(rel.pose.orientation, head.lever);
                    fin = vec_len(vec_sub(vec_sub(rel.pose.position, lw), s.p)) * 1000.0f;
                }
            }
            if (fin > worst_fin)
                worst_fin = fin;
            free(f);
        }
        printf("moving_startup_%dms       worst_fin=%5.1fmm OUT=%2d ANC=%d\n",
               lat, worst_fin, tot_out, tot_anc);
        if (CANDIDATE) {
            EXPECT(tot_out == 0 && tot_anc == 0 && worst_fin < 2.0f);
        } else {
            EXPECT(tot_anc >= 2 && worst_fin > 150.0f);
        }
    }
}

static void check_moving_relock(void)
{
    struct pico4_fusion_config head = head_cfg();
    float worst_post_mm = 0.0f;
    int worst_rec_ms = 0, tot_anc = 0;
    for (int ph = 0; ph < 10; ph++) {
        struct pico4_fusion *f = calloc(1, sizeof(*f));
        pico4_fusion_init(f, &head);
        double phase = (double)ph / 7.0;
        int64_t next_img = 37300000LL, last_512 = -1, relock_ns = -1;
        struct xrt_vec3 world_shift = {0};
        int settled = 0, rec_ms = -1;
        for (int64_t k = 0; k < 7 * IMU_HZ; k++) {
            int64_t ts = (k * 1000000000LL) / IMU_HZ;
            if ((k & 1) == 0)
                last_512 = ts;
            struct kin s = kin_at((double)ts * 1e-9, MOTION_MOD, 0.2, phase);
            struct xrt_quat q3 = mul(yaw_q(0.3f), s.q);
            struct xrt_vec3 force = {s.a.x, s.a.y + 9.80665f, s.a.z};
            struct xrt_quat inv = {-s.q.x, -s.q.y, -s.q.z, s.q.w};
            struct xrt_vec3 acc = rotate(inv, force);
            pico4_fusion_imu(f, ts, &q3, &s.gyro, &acc);
            if (k == 4 * IMU_HZ)
                pico4_fusion_tracker_reset(f, ts);
            int64_t latest = -1;
            while (next_img + 120 * MS <= ts && last_512 >= next_img) {
                latest = next_img;
                next_img += 40 * MS;
            }
            if (latest >= 0 && latest > f->seen_ts_ns) {
                double ls = (double)latest * 1e-9;
                struct kin th = kin_at(ls, MOTION_MOD, 0.2, phase);
                struct pico4_fusion_slam pose = {latest, th.q, th.p, th.v};
                if (ls >= 4.0) {
                    pose.position = vec_add(pose.position, (struct xrt_vec3){-2.0f, 0.3f, 1.5f});
                } else if (ls >= 2.0) {
                    float d = (float)(ls - 2.0);
                    pose.position.x += d * d;
                    pose.velocity.x += 2.0f * d;
                }
                enum pico4_fusion_result r = pico4_fusion_slam(f, &pose);
                if (r == PICO4_FUSION_ANCHORED) {
                    relock_ns = ts;
                    tot_anc++;
                    struct xrt_vec3 mapped = vec_add(rotate(f->anchor_q, pose.position), f->anchor_p);
                    world_shift = vec_sub(mapped, th.p);
                }
            }
            if (relock_ns >= 0) {
                struct xrt_space_relation rel;
                pico4_fusion_relation(f, &rel);
                struct xrt_vec3 lw = rotate(rel.pose.orientation, head.lever);
                struct xrt_vec3 expected = vec_add(s.p, world_shift);
                float e_mm = vec_len(vec_sub(vec_sub(rel.pose.position, lw), expected)) * 1000.0f;
                if (ts >= relock_ns + 250 * MS && e_mm > worst_post_mm)
                    worst_post_mm = e_mm;
                if (rec_ms < 0) {
                    if (e_mm < 10.0f) {
                        if (++settled >= 50)
                            rec_ms = (int)((ts - relock_ns) / MS) - 50;
                    } else {
                        settled = 0;
                    }
                }
            }
        }
        if (rec_ms > worst_rec_ms)
            worst_rec_ms = rec_ms;
        free(f);
    }
    printf("moving_relock_10phases     post250=%5.1fmm worst_rec=%3dms ANC=%d/10\n",
           worst_post_mm, worst_rec_ms, tot_anc);
    EXPECT(tot_anc == 10);
    if (CANDIDATE) {
        EXPECT(worst_post_mm < 10.0f && worst_rec_ms < 260);
    } else {
        EXPECT(worst_post_mm > 80.0f && worst_rec_ms > 500);
    }
}

int main(void)
{
    if (upstream_main())
        return 1;
    check_boundaries();
    check_runaway_while_stale();
    check_moving_startup();
    check_moving_relock();

    // Expected-protection controls.
    struct delay_case ctrl_quiet = {"ctrl_quiet_120ms", MOTION_STILL, 6.0, 0.0, 0.0, 1, 120, 0,0, 0,0,0, 0,0, 0};
    struct metrics r = run_delay_case(&ctrl_quiet, 1);
    EXPECT(r.rms_mm < 8.0f && r.hold_ms == 0 && r.results[PICO4_FUSION_RESET] == 0);

    struct delay_case ctrl_mod = {"ctrl_mod_120ms", MOTION_MOD, 6.0, 0.0, 0.0, 1, 120, 0,0, 0,0,0, 0,0, 0};
    r = run_delay_case(&ctrl_mod, 1);
    EXPECT(r.rms_mm < 8.0f && r.hold_ms == 0 && r.results[PICO4_FUSION_RESET] == 0);

    struct delay_case gap300 = {"mod_gap_300ms_ctrl", MOTION_MOD, 6.0, 0.0, 0.0, 1, 120, 2000,2300, 0,0,0, 0,0, 0};
    r = run_delay_case(&gap300, 1);
    EXPECT(r.rms_mm < 10.0f && r.hold_ms == 0 && r.results[PICO4_FUSION_RESET] == 0);

    struct delay_case quiet800 = {"quiet_gap_800ms_ctrl", MOTION_STILL, 6.0, 0.0, 0.0, 1, 120, 2000,2800, 0,0,0, 0,0, 0};
    r = run_delay_case(&quiet800, 1);
    EXPECT(r.max_mm < 20.0f && r.hold_ms > 400 && r.valid_during_hold && r.results[PICO4_FUSION_RESET] == 1);

    // Defect 1: Stale-on-arrival poses (>500 ms old, still inside ring).
    struct delay_case q600 = {"quiet_hilat_600ms", MOTION_STILL, 6.0, 0.0, 0.0, 1, 120, 0,0, 2000,3000,600, 0,0, 0};
    r = run_delay_case(&q600, 1);
    EXPECT(r.valid_during_hold && r.hold_ms > 1000);
    if (CANDIDATE) {
        EXPECT(r.results[PICO4_FUSION_RESET] == 1 && r.results[PICO4_FUSION_IGNORED] >= 20);
        EXPECT(r.max_mm < 22.0f && r.max_vel_err < 0.15f && r.max_72hz_mm < 3.0f);
    } else {
        EXPECT(r.results[PICO4_FUSION_RESET] >= 20 && r.max_mm > 30.0f && r.max_vel_err > 0.40f && r.max_72hz_mm > 6.0f);
    }

    struct delay_case lean600 = {"lean_stop_hilat_600ms", MOTION_LEAN, 6.0, 0.0, 0.0, 0, 120, 0,0, 1800,2800,600, 0,0, 0};
    r = run_delay_case(&lean600, 1);
    EXPECT(r.valid_during_hold && r.fin_mm < 1.0f);
    if (CANDIDATE) {
        EXPECT(r.results[PICO4_FUSION_RESET] == 1 && r.max_mm < 32.0f && r.max_72hz_mm < 4.5f && r.rec_ms < 120);
    } else {
        EXPECT(r.results[PICO4_FUSION_RESET] >= 20 && r.max_mm > 50.0f && r.max_72hz_mm > 12.0f);
    }

    struct delay_case mod650 = {"mod_hilat_650ms", MOTION_MOD, 6.0, 0.0, 0.0, 1, 120, 0,0, 2000,3000,650, 0,0, 0};
    r = run_delay_case(&mod650, 1);
    if (CANDIDATE) {
        EXPECT(r.results[PICO4_FUSION_RESET] == 1 && r.max_72hz_mm < 35.0f && r.rec_ms < 250);
    } else {
        EXPECT(r.results[PICO4_FUSION_RESET] >= 20 && r.max_mm > 600.0f && r.max_72hz_mm > 70.0f);
    }

    struct delay_case stall550 = {"mod_stall_550ms", MOTION_MOD, 6.0, 0.0, 0.0, 1, 120, 0,0, 0,0,0, 2120,2670, 0};
    r = run_delay_case(&stall550, 1);
    if (CANDIDATE) {
        EXPECT(r.results[PICO4_FUSION_RESET] == 1 && r.results[PICO4_FUSION_IGNORED] == 2);
        EXPECT(r.max_mm < 180.0f && r.rec_ms < 260);
    } else {
        EXPECT(r.results[PICO4_FUSION_RESET] == 3 && r.max_mm > 260.0f && r.rec_ms > 800);
    }

    // Defect 2: Hold-decayed ring steps on stale-to-fresh recovery and 480 ms chatter.
    struct delay_case gap440 = {"mod_gap_440ms_clean", MOTION_MOD, 6.0, 0.0, 0.0, 0, 120, 2000,2480, 0,0,0, 0,0, 0};
    r = run_delay_case(&gap440, 1);
    EXPECT(r.results[PICO4_FUSION_RESET] == 1 && r.hold_ms > 100);
    if (CANDIDATE) {
        EXPECT(r.rms_mm < 12.0f && r.max_mm < 70.0f && r.rec_ms < 190);
    } else {
        EXPECT(r.rms_mm > 20.0f && r.max_mm > 80.0f && r.rec_ms > 550);
    }

    struct delay_case lat480 = {"mod_ramp_480ms_chatter", MOTION_MOD, 6.0, 0.2, 0.0, 1, 120, 0,0, 2000,2800,480, 0,0, 1};
    r = run_delay_case(&lat480, 1);
    EXPECT(r.results[PICO4_FUSION_RESET] >= 15);
    if (CANDIDATE) {
        EXPECT(r.max_mm < 45.0f && r.fin_mm < 15.0f);
    } else {
        EXPECT(r.max_mm > 300.0f);
    }

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    return 0;
}
