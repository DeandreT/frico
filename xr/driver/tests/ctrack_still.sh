#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?public packages checkout}")
archive=$(realpath "${2:?pinned Monado archive}")
models=$(realpath "${3:?approved family controllers directory}")
work=$(mktemp -d "${TMPDIR:?private scratch}/still.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
pin=3b450e37b624f5edea366492ee2d267d673a35aa
echo "c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227  $archive" | sha256sum --check --status
xrt=monado-$pin/src/xrt
tar -xzf "$archive" "$xrt/include" "$xrt/auxiliary"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h pico4_tcam.c
cc -std=c11 -O2 -c pico4_tcam.c
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
for part in model solve init blob imu engine calib runner; do
    c++ "${flags[@]}" -c "pico4_ctrack_$part.cpp"
done
# Import only the parent's fixture helpers. No edits to the estimator or wrapper.
sed '/^struct Result {/,$d' "$here/ctrack_aim.cpp" >aim_helpers.hpp
report=_ZN5pico46ctrack16ControllerFusion14report_opticalERKNS0_13OpticalReportE
c++ "${flags[@]}" -I"$here" -Wall -Wextra -Werror -fno-access-control \
    "$here/ctrack_still.cpp" ./*.o -Wl,--gc-sections,--wrap="$report" -lcjson -o still
sha256sum --check --status <<EOF
047bba372ca321ab48aac31a666fe7f48370c8f24786968c0077a9f1534f8cf1  $models/led-models.json
ed2044ec4a0cd5d8633490cbbe5b8910ef6ace9a56b7fe81cd884fe4b445b582  $models/lever-arm.json
EOF
timeout 120 ./still "$models"
