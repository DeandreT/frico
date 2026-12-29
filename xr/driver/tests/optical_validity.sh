#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Public inputs only. Reuse the verified combined host setup and disposable trap.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
[[ $# == 2 ]]
setup=$(sed '/^    cp .*frame_handler.cpp/,$d' "$here/frame_moving.sh")
[[ $setup == *'bash "$here/frame_compose.sh"' ]]
exec bash -c "$setup
fi
"'
export PYTHONPATH="$here:$repo/xr/driver:$repo/system/src:$repo/src:$repo/vm"
git -C "$packages" archive "$pin:phoenix/pico4-monado" pico4_controller.c pico4_aimgrip.h pico4_hmd.c |
    tar -xf - -C src
sed "/^\\/\\/ Compare the wrapper/,\$d" "$here/frame_elapsed_combined.cpp" >src/quiet.inc
python3 -B "$here/optical_validity.py" "$packages" "$archive"
sed "/^enum Fault/,\$d" "$here/frame_handler.cpp" >fixture/tests/handler.inc
cc -std=c11 -Isdk -Isrc -x c -c -o grip.o - <<EOF
#include "pico4_aimgrip.h"
void grip(const struct xrt_pose *p, const struct xrt_space_relation *a, struct xrt_space_relation *g)
{
    pico4_aimgrip_apply(p, a, g);
}
EOF
for mode in before after; do
    if [[ $mode == after ]]; then
        patch -d src -p1 --batch --fuzz=0 <"$here/optical_validity.patch"
        c++ "${flags[@]}" -c src/pico4_ctrack_imu.cpp
    fi
    python3 -B "$here/optical_validity.py" extract
    for part in blob init solve engine runner; do
        c++ "${flags[@]}" -c "src/pico4_ctrack_$part.cpp"
    done
    c++ "${flags[@]}" -Ifixture/tests -isystem sdk -Wno-unused-function \
        "$here/optical_validity.cpp" ./*.o -pthread -Wl,--gc-sections -lcjson -o "$mode"
    "./$mode" "$mode"
done
' "$here/frame_moving.sh" "$1" . "$2"
