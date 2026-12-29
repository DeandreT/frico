#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?public packages checkout}")
archive=$(realpath "${2:?pinned Monado archive}")
models=$(realpath "${3:?approved family controllers directory}")
test "$(git hash-object "$here/ctrack_still.cpp")" = e00a9507935609bcc218949bfbd3b10bf9c055c2
test "$(git hash-object "$here/quiet_trace.cpp")" = 34213ec224a347a74570ce3a47f4efb1b23ba69d
work=$(mktemp -d "${TMPDIR:?private scratch}/combined.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
pin=3b450e37b624f5edea366492ee2d267d673a35aa
echo "c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227  $archive" | sha256sum --check --status
xrt=monado-$pin/src/xrt
tar -xzf "$archive" "$xrt/include" "$xrt/auxiliary"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h pico4_tcam.c
# Frozen source-only recipe from #830. Check both orders before compiling either file.
candidate=0453ca1bff755d382430e68ec9fb5d790cdda3f7
git -C "$here" show "$candidate:xr/driver/tests/ctrack_candidate.py" |
    sed '/^# Observation only:/,$d' >transition.py
printf '%s\n' 'header.write_text(h)' 'source.write_text(c)' >>transition.py
python3 -IB "$here/combined_source.py"

flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
c++ "${flags[@]}" -c pico4_ctrack_imu.cpp
sed '/^int main(/,$d' "$here/quiet_controls.cpp" >quiet_helpers.hpp
for control in quiet_controls combined_controls; do
    c++ "${flags[@]}" -Wall -Wextra -Werror -fno-access-control "$here/$control.cpp" pico4_ctrack_imu.o -o "$control"
    timeout 15 "./$control"
done
cc -std=c11 -O2 -c pico4_tcam.c
for part in model solve init blob engine calib runner; do
    c++ "${flags[@]}" -c "pico4_ctrack_$part.cpp"
done
sed '/^struct Result {/,$d' "$here/ctrack_aim.cpp" >aim_helpers.hpp
# Observe only across the parent's existing publication barriers. No estimator probes.
sed -e 's/^int main(/int original_history(/' \
    -e '/^struct History {/i #include "combined_stages.hpp"\nLeftStages stages;' \
    -e '/const int64_t t = stamp(i);/a\            stages.snapshot(r.tracker_.hands_[kLeft].fusion);' \
    -e '/bucket.add(o.T_WM_unpredicted/a\                if (h==kLeft \&\& window \&\& credit) stages.observe(i,f,actual,xyz[h]);' \
    "$here/ctrack_still.cpp" >history.cpp
cat >>history.cpp <<'EOF'
int history_main(int argc, char **argv) {
    int rc = original_history(argc,argv);
    std::printf("original #835 exit=%d\n",rc);
    stages.report();
    return rc ? rc : int(stages.mismatched || !stages.moving);
}
EOF
report=_ZN5pico46ctrack16ControllerFusion14report_opticalERKNS0_13OpticalReportE
add=_ZN5pico46ctrack16ControllerFusion7add_imuERKNS0_9ImuSampleEPKNS0_4PoseE
c++ "${flags[@]}" -I"$here" -Wall -Wextra -Werror -fno-access-control \
    history.cpp "$here/quiet_trace.cpp" ./*.o -Wl,--gc-sections,--wrap="$report",--wrap="$add" -lcjson -o combined
sha256sum --check --status <<EOF
047bba372ca321ab48aac31a666fe7f48370c8f24786968c0077a9f1534f8cf1  $models/led-models.json
ed2044ec4a0cd5d8633490cbbe5b8910ef6ace9a56b7fe81cd884fe4b445b582  $models/lever-arm.json
EOF
timeout 120 ./combined "$models"
