// SPDX-License-Identifier: MIT
#include "frame_callbacks.h"
#include <set>

struct Selection {
    Reading row;
    int64_t counter;
};
static_assert(sizeof(Selection) == 344);
static Vec3 vector3(const double *v) { return Eigen::Map<const Vec3>(v); }

struct Delivery {
    Peak conversion, truth;
    long max_age = 0, max_delay = 0;
    double velocity_error = 0, angular_error = 0, lever_speed = 0, derivative_error = 0;
    unsigned disconnected = 0, inferred = 0, held = 0, stale = 0, tail = 0, late = 0;
    std::vector<long> calls, first;
    std::set<long> sources;
};
static long edge_gap(const std::vector<long> &times, long lo) {
    long prev = lo, gap = 0;
    for (auto t : times)
        if (t >= lo && t < 1000000000) {
            gap = std::max(gap, t - prev);
            prev = t;
        }
    return std::max(gap, 1000000000L - prev);
}
static bool coverage(const Delivery &d, int h, bool report) {
    bool ok = true;
    std::vector<long> stamps(d.sources.begin(), d.sources.end());
    for (long lo : {320000000L, 500000000L + h * 250000L}) {
        auto a = edge_gap(d.calls, lo), b = edge_gap(d.first, lo), c = edge_gap(stamps, lo);
        if (report)
            printf("hand=%d from=%ld callback/first/source gaps ns %ld/%ld/%ld\n", h, lo, a, b, c);
        ok &= std::max({a, b, c}) <= 100000000;
    }
    return ok;
}

static bool check_callback(const Callback &c, const Selection &s, long zero, const Levers &xyz, Delivery &d) {
    const auto &r = s.row;
    const int h = r.hand;
    if (unsigned(h) > 1 || c.query != r.sequence || c.role != h + 1 || r.device != c.role ||
        r.callback != c.role || r.callback_ns != c.entry || r.request > r.enter || r.enter > r.leave ||
        r.leave > c.entry || c.result != r.result || c.state != (r.connected | (r.pose_valid << 1)) ||
        !r.connected || c.offset != 0)
        return false;
    if (!r.flags) {
        ++d.inferred;
        return true;
    }
    const double identity[] = {0, 0, 0, 1, 0, 0, 0};
    if (!std::equal(c.world, c.world + 7, identity) || !std::equal(c.head, c.head + 7, identity) ||
        c.state != 3 || c.result != 200 || !vector3(c.accel).isZero(0) || !vector3(c.alpha).isZero(0))
        return false;
    const Vec3 height(0, 1.6f, 0);
    Pose expected = unpack(r.aim);
    expected.t += height;
    expected.q.normalize();
    Pose got = unpack(c.pose);
    d.conversion.add(got, expected, true);
    const Vec3 lv = vector3(c.returned_linear), av = vector3(c.returned_angular);
    const Vec3 local = expected.q.conjugate() * av;
    const double error = (vector3(c.angular) - local).norm();
    // Float quaternion normalization and two float products in apply_pose.
    // This bounds representation error only, not tracking velocity error.
    if (!lv.allFinite() || !av.allFinite() || vector3(c.linear) != lv ||
        !(error <= 64 * std::numeric_limits<float>::epsilon() * av.norm()))
        return false;
    d.velocity_error = std::max(d.velocity_error, (vector3(c.linear) - lv).norm());
    d.angular_error = std::max(d.angular_error, error);
    if (s.counter == 1000 * h + 250) {
        ++d.tail;
        return true;
    }
    if (s.counter < 1000 * h || s.counter >= 1000 * h + 250)
        return false;
    if (r.flags != 63 || r.three || r.optical != 1 || (r.status != 0 && r.status != 1)) {
        ++d.held;
        return true;
    }
    // The SDK declares zero offset. Do not move a request across the
    // scoring boundary, or predict its returned aim a second time.
    long effective = c.entry - zero;
    if (effective < start || effective >= 1000000000)
        return true;
    const long age = c.entry - r.sample;
    if (r.sample > r.request || age > 25000000) {
        ++d.stale;
        return false;
    }
    d.max_age = std::max(d.max_age, age);
    d.max_delay = std::max(d.max_delay, c.entry - r.request);
    d.calls.push_back(effective);
    if (d.sources.insert(r.sample - zero).second)
        d.first.push_back(effective);
    auto x = reference(h, effective);
    Pose target = aim_truth(Pose(Quat(x.R), x.position), xyz[h]);
    target.t += height;
    d.truth.add(got, target);
    const Vec3 omega = x.R * x.omega;
    const Vec3 world(-omega.y(), omega.x(), omega.z());
    const Vec3 tangent = world.cross(target.q * xyz[h]);
    const Vec3 model(-x.velocity.y(), x.velocity.x(), x.velocity.z());
    d.lever_speed = std::max(d.lever_speed, tangent.norm());
    d.derivative_error = std::max(d.derivative_error, (lv - model - tangent).norm());
    return true;
}

static bool read_callback(FILE *f, Callback &c) {
    char line[2 * sizeof(c) + 5];
    if (!fgets(line, sizeof line, f) || strncmp(line, "CB ", 3) || strlen(line) != sizeof(line) - 1 ||
        line[sizeof(line) - 2] != '\n')
        return false;
    const char *hex = "0123456789abcdef";
    auto *bytes = reinterpret_cast<unsigned char *>(&c);
    for (size_t j = 0; j < sizeof(c); ++j) {
        auto hi = strchr(hex, line[3 + j * 2]), lo = strchr(hex, line[4 + j * 2]);
        if (!hi || !lo)
            return false;
        bytes[j] = (hi - hex) * 16 + (lo - hex);
    }
    return true;
}

static bool score_callbacks(FILE *f, const std::vector<Selection> &queries, long zero, const Levers &xyz,
                            Delivery (&hands)[2], bool report) {
    std::vector<bool> seen(queries.size());
    unsigned roles = 0;
    bool ok = true;
    for (int index : {1, 2}) {
        int device, role, n, late;
        if (fscanf(f, "STREAM %d %d %d %d\n", &device, &role, &n, &late) != 4 || device != index ||
            (role != 1 && role != 2) || (roles & (1 << role)) || n <= 0 || n > 32768)
            return false;
        roles |= 1 << role;
        auto &d = hands[role - 1];
        long prev = 0, last = -1;
        for (int j = 0; j < n; ++j) {
            Callback c{};
            if (!read_callback(f, c) || c.index != index || c.role != role || c.ordinal != j ||
                c.entry <= prev || c.offset != 0 || (c.late != 0 && c.late != 1))
                return false;
            prev = c.entry;
            d.late += c.late;
            if (c.query == -1) {
                if (c.state || c.result != 1)
                    return false;
                ++d.disconnected;
                continue;
            }
            if (c.query <= last || size_t(c.query) >= queries.size() || seen[c.query])
                return false;
            seen[c.query] = true;
            last = c.query;
            if (!c.late)
                ok &= check_callback(c, queries[c.query], zero, xyz, d);
        }
        ok &= !late && !d.late && !d.conversion.misses && !d.truth.misses;
        ok &= coverage(d, role - 1, report);
        if (report) {
            d.conversion.report(role - 1, "callback conversion");
            d.truth.report(role - 1, "effective callback truth");
            printf("stream=%d role=%d total=%d disconnected/inferred/held/stale/tail/late=%u/%u/%u/%u/%u/%u "
                   "age/delay ns=%ld/%ld unique=%zu\n",
                   index, role, n, d.disconnected, d.inferred, d.held, d.stale, d.tail, d.late, d.max_age,
                   d.max_delay, d.sources.size());
            printf("role=%d velocity conversion m/s=%.9g rad/s=%.9g diagnostic lever speed/aim derivative "
                   "error m/s=%.9g/%.9g\n",
                   role, d.velocity_error, d.angular_error, d.lever_speed, d.derivative_error);
        }
    }
    return ok && fgetc(f) == EOF && !ferror(f) && std::find(seen.begin(), seen.end(), false) == seen.end();
}
