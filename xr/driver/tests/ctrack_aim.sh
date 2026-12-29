#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
case "$#:${4-}" in
    3:|4:--candidate|4:freshness) args=() ;;
    4:--conditional-bound) args=("$4") ;;
    *) exit 2 ;;
esac
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?packages checkout}")
xrt=$(realpath "${2:?Monado src/xrt}")
models=$(realpath "${3:?private calibration/controllers}")
work=$(mktemp -d "${TMPDIR:?private scratch}/aim.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_blemcu.c pico4_tcam.h pico4_tcam.c
fixture=ctrack_aim.cpp
if [[ ${4:-} == freshness ]]; then
    fixture=ctrack_freshness.cpp
    cc -std=c11 -O2 -c pico4_blemcu.c
else
# Observe the two effective prediction horizons just before smoothing. The
# archive is private to this invocation. No values flow back into the filter.
    python3 -IB - <<'PY'
from pathlib import Path
p = Path("pico4_ctrack_imu.cpp")
src = p.read_text()
anchor = "if (!hfkf_.update(p, v, q, gain, params_.rate_flag)) {"
if src.count(anchor) != 1:
    raise SystemExit("unexpected prediction source")
def insert(key, text, count=1):
    global src
    if src.count(key) != count:
        raise SystemExit("unexpected smoother boundary: " + key)
    src = src.replace(key, key + "\n" + text)

src = src.replace(anchor, """::timing::record(hand_, pose.t_ns, p, v, q, ramp * hT, hR);
        ::timing::begin(hand_, pose.t_ns);
        """ + anchor)
insert("hfkf_.reset();", "::timing::reset(hand_);", 2)
insert("HighFreqSmoother::update(Vec3 &p, Vec3 &v, Quat &q, double s, bool rate_flag)\n{",
       "::timing::start(initialized_, p, v, q, s, rate_flag);")
insert("P_[i] *= 1.0 - K;", "::timing::channel(i, K, P_[i]);")
insert("q = (q_ref_ * quat_exp(Vec3(x_[6], x_[7], x_[8]))).normalized();",
       "::timing::finish(p, v, q);")
insert("finish_output(pose, s, zero_acc, zero_ang_acc);",
       "::timing::observe(hand_, s.t, still3dof_, tracked_, out_);")
p.write_text(src)
PY
fi
cc -std=c11 -O2 -c pico4_tcam.c
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
if [[ ${4-} == --candidate ]]; then
    python3 -IB "$here/ctrack_candidate.py"
    flags+=(-DCTRACK_CANDIDATE)
fi
for part in model solve init blob imu engine calib runner; do
    observe=()
    if [[ $part == imu && $fixture == ctrack_aim.cpp ]]; then
        observe=(-include "$here/ctrack_timing.hpp")
    fi
    c++ "${flags[@]}" "${observe[@]}" -c "pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" -Wall -Wextra -Werror "$here/$fixture" ./*.o -Wl,--gc-sections -lcjson -o aim
./aim "$models" "${args[@]}"
