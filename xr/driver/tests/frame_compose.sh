#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
old=1cf31f1e76143ff7cc6d47537479a51b3df9164c
host=ab91135ddcecd1ed672677d2876ab9f7f56f3805
mkdir -p fixture/tests
git -C "$repo" archive "$old:xr/driver/tests/optical_age" \
    build.sh guest.sh native.cpp observe.cpp transport.c wire.h | tar -x -C fixture/tests
git -C "$repo" archive "$host:xr/driver" src/frico_openvr_lifecycle.cpp \
    tests/{driver_callbacks.cpp,driver_unload.cpp} | tar -x -C fixture
git -C "$repo" show "$old:xr/driver/tests/pico_sensors.c" >fixture/pico_sensors.c
for part in optical tail primer icount live callbacks; do
    patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_$part.patch"
done
cp "$here/frame_live.cpp" fixture/tests/native.cpp
cp "$here"/frame_{moving.cpp,callbacks.h,pair.inc,export.inc,callback_score.inc} fixture/tests/
