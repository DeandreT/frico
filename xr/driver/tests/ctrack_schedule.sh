#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?packages checkout}")
xrt=$(realpath "${2:?Monado src/xrt}")
models=$(realpath "${3:?private calibration/controllers}")
work=$(mktemp -d "${TMPDIR:?private scratch}/schedule.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h pico4_tcam.c
cc -std=c11 -O2 -c pico4_tcam.c
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
for part in model solve init blob imu engine calib runner; do
    c++ "${flags[@]}" -c "pico4_ctrack_$part.cpp"
done
# The aim fixture already renames the motion fixture's main internally.
sed 's/^int main(/int original_aim_main(/' "$here/ctrack_aim.cpp" >aim_fixture.inc
c++ "${flags[@]}" -I"$here" -Wall -Wextra -Werror -c "$here/ctrack_schedule.cpp" -o fixture.o
# Redirect only unresolved calls in the two callers. The forwarding object
# still calls the original definitions. Require a unique ABI match per edge.
redirect() {
    local obj=$1 from=$2 to=$3 symbol
    symbol=$(nm -u "$obj" | awk -v p="$from" '$2 ~ p {print $2}')
    [[ -n $symbol && $symbol != *$'\n'* ]]
    objcopy --redefine-sym "$symbol=$to" "$obj"
}
redirect fixture.o '6Runner7pose_at' observe_pose
redirect pico4_ctrack_runner.o '14predict_output' observe_prediction
redirect pico4_ctrack_runner.o '7Tracker7add_imu' observe_sample
redirect pico4_ctrack_runner.o '7Tracker13process_frame' observe_solve
c++ "${flags[@]}" -Wall -Wextra -Werror "$here/ctrack_observe.cpp" ./*.o -Wl,--gc-sections -lcjson -o schedule
./schedule "$models"
