#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?packages checkout}")
xrt=$(realpath "${2:?Monado src/xrt}")
models=$(realpath "${3:?private calibration/controllers}")
work=$(mktemp -d "${TMPDIR:?private scratch}/aim.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h pico4_tcam.c
cc -std=c11 -O2 -c pico4_tcam.c
# Observe the two effective prediction horizons just before smoothing. The
# archive is private to this invocation. No values flow back into the filter.
python3 -IB - <<'PY'
from pathlib import Path
p = Path("pico4_ctrack_imu.cpp")
src = p.read_text()
anchor = "if (!hfkf_.update(p, v, q, gain, params_.rate_flag)) {"
if src.count(anchor) != 1:
    raise SystemExit("unexpected prediction source")
p.write_text(src.replace(anchor, """::timing::record(hand_, pose.t_ns, p, v, q, ramp * hT, hR);
        """ + anchor))
PY
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
for part in model solve init blob imu engine calib runner; do
    observe=()
    if [[ $part == imu ]]; then
        observe=(-include "$here/ctrack_timing.hpp")
    fi
    c++ "${flags[@]}" "${observe[@]}" -c "pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" -Wall -Wextra -Werror "$here/ctrack_aim.cpp" ./*.o -Wl,--gc-sections -lcjson -o aim
./aim "$models"
