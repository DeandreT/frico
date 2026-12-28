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
    tar -x --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_blemcu.c pico4_tcam.h pico4_tcam.c
fixture=ctrack_aim.cpp
if [[ ${4:-} == freshness ]]; then
    fixture=ctrack_freshness.cpp
    cc -std=c11 -O2 -c pico4_blemcu.c
fi
cc -std=c11 -O2 -c pico4_tcam.c
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem "$xrt/include" -isystem "$xrt/auxiliary" -I.)
for part in model solve init blob imu engine calib runner; do
    c++ "${flags[@]}" -c "pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" -Wall -Wextra -Werror "$here/$fixture" ./*.o -Wl,--gc-sections -lcjson -o aim
./aim "$models"
