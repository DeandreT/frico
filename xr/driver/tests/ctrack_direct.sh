#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# From the repo root with TMPDIR set to disposable scratch:
# bash xr/driver/tests/ctrack_direct.sh /path/to/overpressure-packages
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?public packages checkout}")
work=$(mktemp -d "${TMPDIR:?disposable scratch}/direct.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado \
    pico4_ctrack_imu.cpp pico4_ctrack_imu.hpp pico4_ctrack_types.hpp | tar -x
flags=(-std=c++17 -O2 -ffp-contract=off -isystem /usr/include/eigen3 -I.)
c++ "${flags[@]}" -c pico4_ctrack_imu.cpp
c++ "${flags[@]}" -Wall -Wextra -Werror "$here/ctrack_direct.cpp" pico4_ctrack_imu.o -o direct
./direct
