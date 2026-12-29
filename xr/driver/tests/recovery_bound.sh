#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Use only the public tracker and analytic motion from the moving fixture.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
[[ $# == 1 ]]
setup=$(sed '/^motion=/,$d' "$here/frame_moving.sh")
[[ $setup == *'transition(Path("src"), True)'"'" ]]
exec bash -c "$setup
"'
sed "/^--- a\\/pico4_ctrack_runner.cpp/,\$d" "$here/optical_validity.patch" |
    patch --batch --fuzz=0 -p1 -d src
git -C "$repo" show 85b088c1fe15a3469152e726ac681f89540a00d7:xr/driver/tests/ctrack_motion.cpp |
    sed -n "1,20p;48,74p" >src/motion.inc
sed -n "/^constexpr int64_t start =/,+1p;/^static Truth stimulus(/,/^}/p" \
    "$here/frame_moving.cpp" >src/stimulus.inc
c++ -std=c++17 -O2 -ffp-contract=off -Wall -Wextra -Werror -isystem /usr/include/eigen3 \
    -Isrc "$here/recovery_bound.cpp" src/pico4_ctrack_imu.cpp -o bound
./bound
' "$here/frame_moving.sh" "$1" .
