#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Only local pinned public sources and a verified private family copy.
set -euo pipefail
umask 077
ulimit -c 0
export GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
packages=$(realpath "${1:?local packages checkout}")
models=$(realpath "${2:?independent family copy}")
if [[ $# == 3 ]]; then archive=$(realpath "$3"); fi
work=$(mktemp -d "${TMPDIR:?private scratch}/moving.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir src
pin=a78867170d00cbc4cfc6854eb6968813da10eaf3
git -C "$packages" archive "$pin:phoenix/pico4-monado" |
    tar -x -C src --wildcards 'pico4_ctrack*' pico4_tcam.c pico4_tcam.h pico4_blemcu.c pico4_blemcu.h
PYTHONPATH="$here:$repo/xr/driver:$repo/system/src:$repo/src:$repo/vm" \
    python3 -B -c 'from frame_elapsed import Path, transition; transition(Path("src"), True)'
motion=85b088c1fe15a3469152e726ac681f89540a00d7:xr/driver/tests
git -C "$repo" show "$motion/ctrack_motion.cpp" | sed -n '1,108p' >src/motion.inc
git -C "$repo" show "$motion/ctrack_aim.cpp" | sed -n '4p;9,34p' >src/aim.inc
git -C "$repo" show aabdcadbdcda47c2912bcf9c6bd2f4d5cff02e33:xr/driver/tests/publication_oracle.hpp |
    sed -n '44,55p' >src/replay.inc
sed -n '43,48p' src/pico4_ctrack.cpp >src/axes.inc
sed -n '235p;242p' src/pico4_ctrack.cpp >src/convert.inc
cc -std=c11 -O2 -Wall -Wextra -Werror -c src/pico4_{tcam,blemcu}.c
flags=(-std=c++17 -O2 -ffp-contract=off -ffunction-sections -fdata-sections
       -Wall -Wextra -Werror -isystem /usr/include/eigen3 -Isrc)
for part in model calib imu; do
    c++ "${flags[@]}" -c "src/pico4_ctrack_$part.cpp"
done
if [[ $# == 3 ]]; then
    echo "c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227  $archive" | sha256sum -c -
    prefix=monado-3b450e37b624f5edea366492ee2d267d673a35aa/src
    mkdir -p sdk/openvr sdk/xrt
    tar -xOf "$archive" "$prefix/external/openvr_includes/openvr_driver.h" >sdk/openvr/openvr_driver.h
    echo "3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  sdk/openvr/openvr_driver.h" | sha256sum -c -
    for name in xrt_defines xrt_results xrt_compiler; do
        tar -xOf "$archive" "$prefix/xrt/include/xrt/$name.h" >"sdk/xrt/$name.h"
    done
    tar -xOf "$archive" "$prefix/xrt/auxiliary/util/u_builders.c" | sed -n '31,37p;105,176p' >src/origin.inc
    tar -xOf "$archive" "$prefix/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp" >provider.cpp
    git -C "$packages" show "$pin:phoenix/pico4-monado/monado-steamvr-pico4.patch" |
        sed -n '19,44p' | patch --batch --fuzz=0 provider.cpp
    sed -n '104,153p' provider.cpp >src/apply.inc
    bash "$here/frame_compose.sh"
    cp "$here/frame_handler.cpp" fixture/tests/
    c++ "${flags[@]}" fixture/tests/native.cpp ./*.o -Wl,--gc-sections -lcjson -o native
    c++ "${flags[@]}" -isystem sdk -Wno-unused-function fixture/tests/frame_handler.cpp \
        ./*.o -Wl,--gc-sections -lcjson -o handler
    ./handler "$models"
    python3 -IB "$here/frame_callback_bridge.py" "$models"
else
    c++ "${flags[@]}" "$here/frame_moving.cpp" ./*.o -Wl,--gc-sections -lcjson -o moving
    ./moving "$models"
fi
