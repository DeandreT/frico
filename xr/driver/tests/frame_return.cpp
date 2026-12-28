// SPDX-License-Identifier: MIT
#include "handler.inc"

namespace {
constexpr long ms = 1000000, dark = 1000 * ms, restore = 4040 * ms, end = 4720 * ms;
constexpr int sets = 118;
const Levers arms{Vec3(.015, -.02, .032), Vec3(-.012, .014, .028)};

void inputs() {
    for (int n = 0; n <= 1180; ++n)
        assert(valid_pair(generate(n), n));
    auto rig = cameras();
    Models models{};
    for (auto &m : models)
        for (int j = 0; j < kLeds; ++j) {
            m.position[j] = Vec3(.009 * (j % 5 - 2), .012 * (j / 5 - 1.5), 0);
            m.normal[j] = Vec3::UnitZ();
        }
    auto peer = models;
    for (auto &p : peer[0].position)
        p = Vec3(0, 0, 10); // behind every camera
    for (int i = 0; i < sets; ++i)
        for (long e : {epoch, epoch + 1}) {
            long t = ns(e + 307200 + (2 * i + 1) * 384000 + 7223) - ns(e) - 376173;
            Hands poses{stimulus(0, origin + t).pose, stimulus(1, origin + t).pose};
            Exposure image(rig, models, poses, i >= 25 && i < 101 ? 2 : 3);
            for (int k : {0, 2, 1, 3}) {
                auto expected = raster(rig[k], dark <= t && t < restore ? peer : models, t);
                assert(expected == image.pixels[k]);
                assert(*std::max_element(expected.begin(), expected.end()) > 4);
                if (i == 25 || i == 101)
                    assert(expected != raster(rig[k], i == 25 ? models : peer, t));
            }
        }
    puts("1181 staggered pairs; 944 independently reconstructed views");
}

// Synthetic fits and hand lock, native fusion state. As in process_frame,
// dispatch once from tracked_before, never again after report_init.
struct Solve {
    long processed = 0;
    bool body = false, before = false, after = false, locked = false;
    bool init = false, failed = false, confirmation = false, reset = false;
    bool ordinary = false, accepted = false;
    int bodies = 0;
};
using Reports = std::array<std::vector<Solve>, 2>;
Reports generate_reports() {
    ControllerFusion left(kLeft), right(kRight);
    left.set_other_hand(&right);
    right.set_other_hand(&left);
    Reports reports;
    long next[2]{origin, origin + 250000};
    for (int i = 0; i < sets; ++i) {
        const long exposure = origin + i * frame + 36 * ms + 24;
        for (int h : {1, 0}) {
            auto &fusion = h ? right : left;
            for (; next[h] <= exposure; next[h] += tick)
                fusion.add_imu(stimulus(h, next[h]).sample);
            Solve f;
            f.processed = origin + i * frame + 38 * ms;
            f.body = fusion.begin_frame(exposure, Pose{}).has_body;
            f.before = fusion.tracked();
            bool fit = h || i < 25 || i >= 101;
            auto pose = stimulus(h, exposure).pose;
            if (f.body && !f.before) {
                f.init = true;
                if (!fit) {
                    f.failed = true;
                    fusion.report_init_failure();
                } else {
                    f.confirmation = true;
                    f.locked = fusion.report_init(pose);
                }
            } else if (f.body) {
                f.ordinary = true;
                f.locked = fit;
                if (fit) {
                    OpticalReport r;
                    r.T_WM = pose;
                    r.tracking_ok = true;
                    r.residual_count = r.matched_leds = 16;
                    r.residual_mean = .25;
                    auto result = fusion.report_optical(r);
                    f.accepted = result.accepted;
                    f.reset = result.reset;
                } else {
                    f.reset = !fusion.report_no_optical({});
                }
            }
            f.after = fusion.tracked();
            f.bodies = fusion.window_size();
            reports[h].push_back(f);
        }
    }
    return reports;
}
struct Event {
    Selection selected;
    long published;
    Callback cb;
};
struct History {
    Reports solves;
    std::vector<Event> calls[2];
};
void pack(double *a, const Pose &p) {
    Eigen::Map<Vec3> xyz(a);
    xyz = p.t;
    a[3] = p.q.w();
    Eigen::Map<Vec3> ijk(a + 4);
    ijk = p.q.vec();
}

History generate_history() {
    History history;
    history.solves = generate_reports();
    static Trace data;
    trace = &data;
    Host host(nullptr);
    long sequence = 0;
    for (int index : {1, 2}) {
        int h = 2 - index;
        auto &stream = trace->streams[index];
        assert(frico_lifecycle_registered(nullptr, h ? "PICO 4 right controller" : "PICO 4 left controller",
                                          2, &stream));
        int32_t role = h + 1;
        vr::PropertyWrite_t write{};
        write.prop = vr::Prop_ControllerRoleHint_Int32;
        write.writeType = vr::PropertyWrite_Set;
        write.unTag = vr::k_unInt32PropertyTag;
        write.pvBuffer = &role;
        write.unBufferSize = sizeof role;
        record_role(index + 1, write);
        int latest = 0;
        for (int n = 80; n < 1180; ++n) {
            Event e{};
            auto &r = e.selected.row;
            e.selected.counter = 1000 * h + n;
            r.hand = h;
            r.device = role;
            r.sequence = sequence++;
            r.sample = origin + n * tick + h * 250000;
            e.published = r.sample + ms;
            r.request = r.sample + 2 * ms;
            r.enter = r.request + 1000;
            r.leave = r.enter + 4000;
            control_time = r.request + 100000;
            const auto &frames = history.solves[h];
            while (latest + 1 < sets && frames[latest + 1].processed < r.sample)
                ++latest;
            const auto &selected = frames[latest];
            bool six = selected.accepted;
            bool held = !six && selected.after;
            r.valid = r.placed = six || held;
            r.three = !six;
            r.optical = six ? 1 : held ? 2 : 0;
            r.status = six ? 1 : 0;
            r.flags = six ? 63 : held ? 31 : 0;
            vr::DriverPose_t p{};
            p.deviceIsConnected = true;
            p.poseIsValid = six;
            p.result = six ? vr::TrackingResult_Running_OK : vr::TrackingResult_Running_OutOfRange;
            p.qWorldFromDriverRotation.w = p.qDriverFromHeadRotation.w = 1;
            if (r.flags) {
                OutputPose o{};
                o.valid = o.has_position = true;
                o.is_3dof = false;
                o.status = OutputStatus::kTracked;
                o.optical_state = 1;
                o.t_unpredicted_ns = r.sample;
                o.t_ns = r.stamp = r.sample + 41 * ms;
                o.T_WM = stimulus(h, r.stamp).pose;
                auto x = reference(h, r.stamp - origin);
                o.v = x.velocity;
                o.omega = x.omega;
                pack(r.model, o.T_WM);
                pack(r.unpredicted, stimulus(h, r.sample).pose);
                std::copy_n(o.v.data(), 3, r.velocity);
                std::copy_n(o.omega.data(), 3, r.omega);
                auto aim = convert(predict_output(o, r.request), h, arms);
                if (held)
                    aim = aim_truth(stimulus(h, origin + dark).pose, arms[h]);
                pack(r.aim, aim);
                xrt_space_relation rel{};
                rel.relation_flags = static_cast<xrt_space_relation_flags>(r.flags);
                auto q = aim.q.cast<float>().normalized();
                rel.pose.orientation = {q.x(), q.y(), q.z(), q.w()};
                rel.pose.position = {float(aim.t.x()), float(aim.t.y()) + pinned::height(), float(aim.t.z())};
                Vec3 w = x.R * x.omega;
                rel.linear_velocity = {float(-o.v.y()), float(o.v.x()), float(o.v.z())};
                rel.angular_velocity = {float(-w.y()), float(w.x()), float(w.z())};
                auto v = rel.linear_velocity, rate = rel.angular_velocity;
                std::array<double, 3> linear{v.x, v.y, v.z}, angular{rate.x, rate.y, rate.z};
                std::copy_n(linear.data(), 3, returned_linear);
                std::copy_n(angular.data(), 3, returned_angular);
                pinned::apply_pose(&rel, &p);
            }
            awaiting = &r;
            pending = role;
            host.TrackedDevicePoseUpdated(index, p, sizeof p);
            history.calls[h].push_back(e);
        }
    }
    assert(!trace->error && matched == unsigned(sequence));
    FILE *f = fopen("export", "w+b");
    assert(f);
    export_callbacks(f);
    rewind(f);
    for (int h : {1, 0}) {
        int index, role, count, late;
        assert(fscanf(f, "STREAM %d %d %d %d\n", &index, &role, &count, &late) == 4);
        assert(index == 2 - h && role == h + 1 && count == 1100 && !late);
        for (auto &e : history.calls[h])
            assert(read_callback(f, e.cb));
    }
    assert(fgetc(f) == EOF && !fclose(f));
    return history;
}

using Failures = std::set<std::string>;
struct Diagnostics {
    int grants = 0, opportunities = 0, accepted = 0;
    int held = 0, inferred = 0, invalid = 0;
    long first = 0;
};
Failures score(const History &history, Diagnostics &diag, bool report = false) {
    diag = {};
    Failures bad;
    for (int h : {0, 1}) {
        const auto &frames = history.solves[h];
        if (frames.size() != sets) {
            bad.insert("missing observation");
            continue;
        }
        long miss = 0, loss = 0, lock = 0, accept = 0, recovered = 0;
        int lit[3]{}, confirmations = 0, attempts = 0, failed = 0;
        long identified = 0, opportunity = 0;
        for (int i = 0; i < sets; ++i) {
            auto f = frames[i];
            long exposure = origin + i * frame + 36 * ms + 24;
            if (f.processed <= exposure || (i && f.processed <= frames[i - 1].processed))
                bad.insert("order");
            if (!f.body || f.before != (i && frames[i - 1].after) ||
                f.init != !f.before || f.ordinary != f.before ||
                int(f.failed) + int(f.confirmation) != int(f.init))
                bad.insert("dispatch");
            if (f.init) {
                attempts++;
                failed += f.failed;
                confirmations = f.failed ? 0 : confirmations + 1;
                if (f.reset || f.bodies != confirmations || f.after != (confirmations == 3) ||
                    f.locked != f.after || f.accepted)
                    bad.insert("confirmation");
            } else {
                confirmations = 0;
                if (f.after == f.reset || (f.accepted && (!f.after || !f.locked)))
                    bad.insert("reset");
            }
            if (f.accepted && (!f.ordinary || !f.before || !f.locked || !f.after))
                bad.insert("identity");
            if (i >= 8)
                lit[i < 25 ? 0 : i < 101 ? 1 : 2] += f.accepted;
            if (!h && i >= 25 && i < 101) {
                if (f.accepted)
                    bad.insert("dark accept");
                if (f.locked || f.confirmation || (!f.before && f.after))
                    bad.insert("dark identification");
                if (!miss && f.ordinary && !f.accepted)
                    miss = f.processed;
                if (!loss && f.before && !f.after && f.reset)
                    loss = f.processed;
            }
            if (!h && i >= 101) {
                if (f.confirmation && !identified)
                    identified = f.processed;
                if (!lock && f.init && f.confirmation && f.after && confirmations == 3)
                    lock = f.processed;
                if (f.ordinary && f.before && !f.init) {
                    ++diag.opportunities;
                    if (!opportunity)
                        opportunity = f.processed;
                    if (f.accepted && f.after && f.locked) {
                        ++diag.accepted;
                        if (!accept)
                            accept = f.processed;
                    }
                }
            }
        }
        if (lit[0] < 16 || (h && (lit[1] < 69 || lit[2] < 16)))
            bad.insert("lit acceptance");
        if (!h && diag.accepted < 16)
            bad.insert("restored acceptance");
        if (!h && !(miss && miss <= loss && loss < origin + restore && loss < identified &&
                    identified < lock && lock < opportunity && opportunity <= accept))
            bad.insert("loss/relock");
        Delivery d;
        Peak replay, request, source;
        long prev = origin + start, ordinal = 0, last_pose = 0;
        Pose prior;
        int held = 0, inferred = 0, invalid = 0, running = 0, tracked = 0;
        long age_max = 0, dark_age = 0;
        for (const auto &e : history.calls[h]) {
            auto &s = e.selected;
            auto &r = s.row;
            auto &c = e.cb;
            auto t = c.entry - origin;
            long n = s.counter - 1000 * h;
            if (c.index != 2 - h || c.role != h + 1 || r.hand != h || c.ordinal != ordinal ||
                c.query != (1 - h) * 1100 + ordinal || c.query != r.sequence || c.late ||
                c.entry <= prev || t >= end || c.entry - prev > 100 * ms || c.entry != r.callback_ns ||
                r.sample > e.published || e.published > r.enter || r.enter > r.leave || r.leave > c.entry ||
                r.request > r.enter || c.offset || r.callback != c.role || r.device != c.role ||
                !r.connected || c.state != (1 | r.pose_valid << 1) || c.result != r.result)
                bad.insert("stream");
            ++ordinal;
            prev = c.entry;
            if (n < 0 || n >= 1180 || r.sample != origin + n * tick + h * 250000)
                bad.insert("source identity");
            long age = c.entry - r.sample;
            age_max = std::max(age_max, age);
            if (age > 25 * ms || r.sample > r.request)
                bad.insert("age");
            bool ok = c.result == 200 && c.state == 3;
            bool six = r.valid && r.placed && !r.three && r.flags == 63 && r.optical == 1 &&
                       (r.status == 0 || r.status == 1);
            bool hidden = !h && t >= dark && t < restore;
            if (hidden) {
                dark_age = std::max(dark_age, age);
                held += r.flags && !six;
                inferred += !r.flags;
                invalid += !(c.state & 2);
                running += ok;
                tracked += !!(r.flags & 32);
                if (ok || (r.flags & 32))
                    bad.insert("physical");
            }
            // No serial witness in this fixture: equality cannot establish order.
            if (!h && std::any_of(frames.begin(), frames.end(), [&](const Solve &f) {
                    return f.processed == e.published || f.processed == r.sample;
                }))
                bad.insert("ambiguous");
            bool fresh = six && ok && age >= 0 && age <= 25 * ms && r.sample <= r.request &&
                         accept && e.published > accept && r.sample > accept;
            if (!h && miss && e.published > miss && !recovered && !fresh && (ok || (r.flags & 32))) {
                ++diag.grants;
                bad.insert("causal");
            }
            if (!h && t >= restore && !recovered && !fresh) {
                diag.held += r.flags && !six;
                diag.inferred += !r.flags;
                diag.invalid += !(c.state & 2);
            }
            if (h || t < dark || recovered) {
                if (!six || !ok)
                    bad.insert("lit freshness");
            }
            if (!h && t >= restore && !recovered && (six || ok || (r.flags & 32)) && !fresh)
                bad.insert("premature");
            if (!six || !ok || hidden || (!h && t >= restore && !fresh)) {
                if (!h && r.flags && (c.state & 2)) {
                    prior = unpack(c.pose);
                    last_pose = c.entry;
                }
                continue;
            }
            if (!check_callback(c, s, origin, arms, d))
                bad.insert("conversion/age");
            auto target = [&](long at) {
                auto x = reference(h, at - origin);
                return aim_truth(Pose(Quat(x.R), x.position), arms[h]);
            };
            OutputPose o{};
            o.t_ns = r.stamp;
            o.T_WM = unpack(r.model);
            o.v = vector3(r.velocity);
            o.omega = vector3(r.omega);
            replay.add(unpack(r.aim), signed_replay(o, r.request, arms[h], r.startup), true);
            source.add(aim_truth(unpack(r.unpredicted), arms[h]), target(r.sample));
            request.add(unpack(r.aim), target(r.request));
            if (!h && t >= restore && !recovered && fresh) {
                diag.first = recovered = c.entry;
                if (report && last_pose) {
                    auto now = unpack(c.pose);
                    auto expected = target(c.entry);
                    expected.t.y() += 1.6f;
                    printf("first residual %.6f mm %.6f deg; restore to SDK %ld ns; "
                           "previous valid interval %ld ns, change %.5f mm %.5f deg\n",
                           (now.t - expected.t).norm() * 1000, now.q.angularDistance(expected.q) * 180 / pi,
                           t - restore, c.entry - last_pose, (now.t - prior.t).norm() * 1000,
                           now.q.angularDistance(prior.q) * 180 / pi);
                }
            }
            prior = unpack(c.pose);
            last_pose = c.entry;
        }
        if (ordinal != 1100 || origin + end - prev > 100 * ms)
            bad.insert("stream");
        if (!h && (!recovered || recovered > origin + restore + 100 * ms))
            bad.insert("return delay");
        if (d.conversion.misses)
            bad.insert("conversion");
        if (d.truth.misses || !d.truth.count)
            bad.insert("truth");
        if (source.misses || request.misses)
            bad.insert("numerical");
        if (replay.misses)
            bad.insert("replay");
        auto gaps = [&](long lo, long hi, const auto &times) {
            long last = lo;
            for (long t : times)
                if (t >= lo && t < hi) {
                    if (t - last > 100 * ms)
                        bad.insert("coverage");
                    last = t;
                }
            if (hi - last > 100 * ms)
                bad.insert("coverage");
        };
        auto window = [&](long lo, long hi) {
            gaps(lo, hi, d.calls);
            gaps(lo, hi, d.first);
            gaps(lo, hi, d.sources);
        };
        window(start, dark);
        window(500 * ms + h * 250000, dark);
        window(restore, end);
        if (h) {
            window(dark, restore);
            window(start, end);
        }
        if (report) {
            printf("hand=%d accepts=%d/%d/%d age max=%ld ns unique=%zu derivative=%.6g m/s\n",
                   h, lit[0], lit[1], lit[2], age_max, d.sources.size(), d.derivative_error);
            if (!h)
                printf("miss/loss/lock/accept ms=%ld/%ld/%ld/%ld dark held/inferred/invalid/OK/tracked="
                       "%d/%d/%d/%d/%d\n", (miss-origin)/ms, (loss-origin)/ms, (lock-origin)/ms,
                       (accept-origin)/ms, held, inferred, invalid, running, tracked);
            if (!h)
                printf("dark max age=%ld ns; post-miss grants=%d; return until fresh held/inferred/invalid="
                       "%d/%d/%d; init attempts/failed=%d/%d; accepted/ordinary=%d/%d\n"
                       "restore to first confirmation=%ld ns; confirmation to lock=%ld ns; "
                       "lock to first opportunity=%ld ns; opportunity to accept=%ld ns; accept to SDK=%ld ns\n",
                       dark_age, diag.grants, diag.held, diag.inferred, diag.invalid, attempts, failed,
                       diag.accepted, diag.opportunities, identified-origin-restore, lock-identified,
                       opportunity-lock, accept-opportunity, recovered-accept);
            printf("velocity conversion %.8g m/s %.8g rad/s\n", d.velocity_error, d.angular_error);
            source.report(h, "source");
            request.report(h, "request");
            d.conversion.report(h, "conversion");
            d.truth.report(h, "SDK");
            replay.report(h, "signed");
        }
    }
    return bad;
}
} // namespace

int main() {
    inputs();
    auto clean = generate_history();
    Diagnostics diag;
    Failures expected{"physical", "restored acceptance", "return delay", "coverage"};
    auto actual = score(clean, diag, true);
    for (const auto &name : actual)
        printf("strict failure: %s\n", name.c_str());
    fflush(stdout);
    assert(actual == expected);
    assert(diag.first == origin + restore + 162100000 && !diag.grants);
    assert(diag.accepted == 14 && diag.opportunities == 14);
    assert(diag.inferred == 30 && diag.held == 10 && diag.invalid == 40);
    for (int i = 101; i <= 103; ++i) {
        auto f = clean.solves[0][i];
        assert(f.init && f.confirmation && f.bodies == i - 100 && !f.ordinary && !f.accepted);
    }
    // A separate invalid-output control must clear only the strict flags.
    for (int j = 170; j < 180; ++j) {
        auto &e = clean.calls[0][j];
        e.cb.state = 1;
        e.cb.result = e.selected.row.result = 201;
        e.selected.row.pose_valid = 0;
        e.selected.row.flags = 31;
        e.selected.row.three = 1;
    }
    expected.erase("physical");
    assert(score(clean, diag) == expected);
    auto reject = [&](const char *name, auto mutate) {
        auto history = clean;
        mutate(history);
        assert(!expected.count(name) && score(history, diag).count(name));
        printf("rejected: %s\n", name);
    };
    reject("missing observation", [](auto &x) { x.solves[0].erase(x.solves[0].begin() + 25); });
    reject("dark accept", [](auto &x) { x.solves[0][26].accepted = true; });
    reject("dark identification", [](auto &x) { x.solves[0][25].locked = true; });
    reject("dark identification", [](auto &x) {
        auto &f = x.solves[0][100];
        f.failed = false;
        f.confirmation = true;
        f.bodies = 1;
    });
    reject("loss/relock", [](auto &x) {
        for (auto &f : x.solves[0]) f.reset = false;
    });
    reject("dispatch", [](auto &x) { x.solves[0][102].before = true; });
    reject("dispatch", [](auto &x) { x.solves[0][101].init = false; });
    reject("confirmation", [](auto &x) { x.solves[0][101].bodies = 3; });
    reject("confirmation", [](auto &x) {
        auto &f = x.solves[0][102];
        f.failed = true;
        f.confirmation = false;
        f.bodies = 0; // Third frame cannot reuse the first confirmation.
    });
    reject("confirmation", [](auto &x) { x.solves[0][103].accepted = true; });
    reject("dispatch", [](auto &x) { x.solves[0][103].ordinary = true; });
    reject("reset", [](auto &x) { x.solves[0][104].reset = true; });
    reject("ambiguous", [](auto &x) { x.solves[0][25].processed = x.calls[0][179].published; });
    reject("ambiguous", [](auto &x) { x.solves[0][104].processed = x.calls[0][970].published; });
    reject("lit acceptance", [](auto &x) {
        for (int i = 25; i < 33; ++i) x.solves[1][i].accepted = false;
    });
    auto flag = [](Event &e) {
        e.cb.state = 3;
        e.selected.row.pose_valid = 1;
        e.cb.result = e.selected.row.result = 200;
    };
    auto early = clean;
    flag(early.calls[0][170]);
    auto physical = expected;
    physical.insert("physical");
    assert(score(early, diag) == physical && !diag.grants);
    reject("causal", [&](auto &x) {
        for (int j : {180, 181, 960}) flag(x.calls[0][j]);
    });
    assert(diag.grants == 3);
    reject("premature", [&](auto &x) { flag(x.calls[0][940]); });
    reject("stream", [](auto &x) { x.calls[0][950].cb.role = 2; });
    reject("stream", [](auto &x) { x.calls[0].pop_back(); });
    reject("age", [](auto &x) {
        auto &s = x.calls[1][700].selected;
        s.counter -= 6;
        s.row.sample -= 6 * tick;
    });
    reject("lit freshness", [](auto &x) { x.calls[1][750].selected.row.three = 1; });
    reject("premature", [&](auto &x) {
        flag(x.calls[0][950]); // Superseded 82.1 ms grant.
    });
    auto delayed = clean;
    for (int j = 970; j < 980; ++j) {
        auto &e = delayed.calls[0][j];
        e.selected.row.three = 1;
        e.selected.row.flags = 31;
        e.cb.state = 1;
        e.selected.row.pose_valid = 0;
        e.cb.result = e.selected.row.result = 201;
    }
    assert(score(delayed, diag) == expected && diag.first == origin + restore + 202100000 &&
           diag.held == 20 && diag.invalid == 50);
    reject("replay", [](auto &x) { x.calls[0][970].selected.row.stamp += 100 * ms; });
    reject("conversion/age", [](auto &x) { x.calls[1][750].cb.angular[0] += .1; });
    reject("truth", [](auto &x) {
        for (int j = 971; j < 1100; ++j) {
            auto &e = x.calls[0][j];
            std::copy_n(x.calls[0][970].cb.pose, 7, e.cb.pose);
            std::copy_n(x.calls[0][970].selected.row.aim, 7, e.selected.row.aim);
        }
    });
    puts("Controls passed; generated history fails original strict gates");
}
