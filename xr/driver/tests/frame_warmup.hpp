// SPDX-License-Identifier: MIT
// Score after shutdown. All times here are nanoseconds from the radio epoch.
#pragma once
#include <algorithm>
#include <cstdio>

namespace warmup {
constexpr long ms = 1000000;
struct Window {
    long last, gap = 0, age = 0;
    unsigned valid = 0, invalid = 0, disconnected = 0, other = 0;
    void advance(long t) {
        gap = std::max(gap, t - last);
        last = t;
    }
};

template<class Stream>
bool score(const Stream &s, unsigned role, long start, const long *ready, int count, bool report) {
    if (s.role != role || role > 2 || count != 750 || s.completed != s.count || s.late)
        return false;
    const int skip = role == 2 ? 125 : 0;
    const long onset = (4400 + 4 * skip) * ms;
    const long edges[] = {3300 * ms, onset, onset + 100 * ms, 6800 * ms};
    Window windows[] = {{edges[0]}, {edges[1]}, {edges[2]}};
    int n = skip;
    long first = -1, previous = -1, before = -1, peak_gap = 0;
    unsigned early = 0, first_count = 0;
    bool ok = true;
    for (unsigned j = 0; j < s.completed; ++j) {
        const auto &row = s.data[j];
        const auto &p = row.pose;
        long t = row.ns - start;
        while (n < count && ready[n] <= row.radio_ns) ++n;
        int available = n - skip;
        bool valid = p.deviceIsConnected && p.poseIsValid && p.result == 200;
        bool bare = p.deviceIsConnected && !p.poseIsValid && p.result == 201;
        if (role && p.poseIsValid && (t < onset || available < 101)) ++early;
        if (role && valid && first == -1) {
            first = t;
            first_count = available;
        }
        long status = (long(p.deviceIsConnected) << 33) | (long(p.poseIsValid) << 32) | unsigned(p.result);
        if (report && previous != status)
            printf("WARM role=%u ns=%ld connected=%d valid=%d result=%d available=%d\n",
                   role, t, p.deviceIsConnected, p.poseIsValid, int(p.result), role ? available : 0);
        previous = status;
        if (t < edges[0] || t >= edges[3]) continue;
        int phase = t < edges[1] ? 0 : t < edges[2] ? 1 : 2;
        auto &w = windows[phase];
        if (before >= 0) {
            ok &= t >= before;
            peak_gap = std::max(peak_gap, t - before);
        }
        before = t;
        w.advance(t);
        if (valid) ++w.valid;
        else if (bare) ++w.invalid;
        else if (!p.deviceIsConnected) ++w.disconnected;
        else ++w.other;
        if (!role) ok &= valid;
        else {
            ok &= ((phase == 2 || first != -1) ? valid : bare);
            if (valid) {
                long age = row.radio_ns - (4000 + 4 * (n - 1)) * ms;
                w.age = std::max(w.age, age);
                ok &= age >= 0 && age <= 25 * ms;
            }
        }
    }
    if (role) ok &= !early && first >= onset && first < edges[2] && first_count >= 101;
    for (int k = 0; k < 3; ++k) {
        auto &w = windows[k];
        w.advance(edges[k+1]);
        peak_gap = std::max(peak_gap, w.gap);
        ok &= w.valid + w.invalid > 0;
        if (report)
            printf("WARM role=%u phase=%d valid200=%u invalid201=%u disconnected=%u other=%u gap_ns=%ld age_ns=%ld\n",
                   role, k, w.valid, w.invalid, w.disconnected, w.other, w.gap, w.age);
    }
    ok &= peak_gap <= 100 * ms;
    if (report)
        printf("WARM role=%u first_ns=%ld available=%u early=%u gap_ns=%ld pass=%d\n",
               role, first, first_count, early, peak_gap, ok);
    return ok;
}
} // namespace warmup
