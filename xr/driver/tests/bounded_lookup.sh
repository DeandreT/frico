# SPDX-License-Identifier: MIT
# Sourced only inside the disposable combined launcher, after parent verification.
layout() {
    c++ "${flags[@]}" -x c++ - -o layout <<'CPP'
#include "pico4_ctrack_runner.hpp"
#include <cstdio>
using namespace pico4::ctrack;
int main() {
    std::printf("bytes OutputPose=%zu ControllerFusion=%zu Tracker=%zu Runner=%zu\n",
                sizeof(OutputPose), sizeof(ControllerFusion), sizeof(Tracker), sizeof(Runner));
}
CPP
    ./layout
}
layout
git apply --unidiff-zero "$here/bounded_lookup.patch"
sha256sum --check <<EOF
64bb073f7be91f6608637925ad992090559eeda5752111a2cd97b32f13b92341  pico4_ctrack_imu.cpp
27d9838533eb6825f7edf863bffb11fd764e09342d0ce781d68bf6a97a472b21  pico4_ctrack_imu.hpp
EOF
layout
