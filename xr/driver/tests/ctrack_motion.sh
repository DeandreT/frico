#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?overpressure/packages checkout}")
headers=$(realpath "${2:?Monado src/xrt/include}")
models=$(realpath "${3:?private calibration/controllers}")
work=$(mktemp -d "${TMPDIR:?private build directory}/ctrack.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
src=$packages/phoenix/pico4-monado
pin=a78867170d00cbc4cfc6854eb6968813da10eaf3
git -C "$packages" diff --quiet "$pin" -- phoenix/pico4-monado
cd "$work"
cc -std=c11 -O2 -Wall -Wextra -Werror -c "$src/pico4_tcam.c"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$src" -I"$headers" -c "$here/ctrack_grip.c"
flags=(-std=c++17 -O2 -ffp-contract=off -Wall -Wextra -Werror -isystem /usr/include/eigen3)
for part in model solve init blob imu engine calib; do
    c++ "${flags[@]}" -c "$src/pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" "$src/test_pico4_ctrack_engine.cpp" ./pico4_*.o -o reference
c++ "${flags[@]}" -isystem "$src" "$here/ctrack_motion.cpp" ./*.o -lcjson -o motion
./reference
./motion "$models"
