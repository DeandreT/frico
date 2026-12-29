// SPDX-License-Identifier: MIT
#include "frame_warmup.hpp"
#include <cassert>
#include <vector>
using namespace warmup;

struct Pose { bool deviceIsConnected, poseIsValid; int result; };
struct Row { long ns, radio_ns; Pose pose; };
struct Feed {
    unsigned role, completed, count, late;
    std::vector<Row> data;
};
int main() {
    long ready[750];
    for (int i = 0; i < 750; ++i) ready[i] = (4001 + 4 * i) * ms;
    for (unsigned role : {1u, 2u}) {
        long onset = role == 1 ? 4400 : 4900;
        auto run = [&](long change, int fault = 0) {
            Feed s{role, 0, 0, 0, {}};
            for (long i = 3200; i < 6800; i += 2) {
                if (fault == 1 && i >= 5300 && i < 5450) continue;
                bool valid = i >= change && !(fault == 2 && i == 5500);
                s.data.push_back({i * ms, i * ms, {fault != 3 || i != 5500, valid, valid ? 200 : 201}});
            }
            s.count = s.completed = s.data.size();
            if (fault == 4) --s.completed;
            if (fault == 5) s.role = 3 - role;
            if (fault == 6) ++s.late;
            return score(s, role, 0, ready, fault == 7 ? 749 : 750, false);
        };
        assert(run(onset + 4));
        assert(!run(onset - 2) && !run(onset) && !run(onset + 100) && !run(8000));
        for (int i = 1; i <= 7; ++i) assert(!run(onset + 4, i));
        // Delay a batch without opening a callback gap.
        for (int i = 400; i < 410; ++i) ready[i] = ready[410];
        assert(!run(onset + 4));
        for (int i = 400; i < 410; ++i) ready[i] = (4001 + 4 * i) * ms;
    }
    puts("Warmup positive and rejection controls passed");
}
