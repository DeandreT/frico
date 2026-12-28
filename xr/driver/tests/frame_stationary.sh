#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# From the repository root after frame_elapsed.py WORK --combined.
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
w=$(realpath "${1:?private combined build with Image}")
[[ $# == 1 || ( $# == 2 && $2 == --warmup ) ]] || exit 2
export TMPDIR="$w" ZIG_GLOBAL_CACHE_DIR="$w/zig" ZIG_LOCAL_CACHE_DIR="$w/local"
export PYTHONPATH="$here:${PYTHONPATH:?Frame recipe paths}"
mkdir "$w/guest"
python3 -B - "$w" <<'PY'
from pathlib import Path
import sys
from frame_elapsed_check import COMBINED_PIN, smoke, verify

w = Path(sys.argv[1])
verify(w / "test-only/driver_monado.so", COMBINED_PIN)
report = smoke.stage_verified_sysroot(smoke.load_manifest(smoke.DEFAULT_MANIFEST_PATH),
                                     w / "pkg", w / "guest/frame")
if report["verified_elf_members_count"] != 51:
    raise ValueError("unexpected Frame closure")
PY
cd "$w/guest"
host=ab91135ddcecd1ed672677d2876ab9f7f56f3805
radio=824812caa1412901c7e0a05cbb4292859b8fdf38
git -C "$here/../../.." archive "$host:xr/driver" src/frico_openvr_lifecycle.cpp \
    tests/{driver_callbacks.cpp,driver_callbacks.sh,driver_unload.cpp,pico_sensors.c} | tar -x
git -C "$here" show "$radio:xr/driver/tests/hand_transport.c" >tests/hand_transport.c
patch --batch --fuzz=0 -p1 -d tests <"$here/frame_stationary.patch"
if [[ ${2:-} == --warmup ]]; then
    patch --batch --fuzz=0 -p1 -d tests <"$here/frame_warmup.patch"
    cp "$here/frame_warmup.hpp" tests/
    c++ -std=c++17 -O2 -UNDEBUG "$here/frame_warmup_controls.cpp" -o controls
    ./controls
fi
mkdir -p sdk/pico4-monado
# The independent host uses the original SDK, before the plugin recipe's edits.
mkdir sdk/openvr
tar -xOzf "$w/monado.tar.gz" \
    monado-3b450e37b624f5edea366492ee2d267d673a35aa/src/external/openvr_includes/openvr_driver.h \
    >sdk/openvr/openvr_driver.h
tar -xzf "$w/packages.tar.gz" --strip-components=3 -C sdk/pico4-monado \
    packages-a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_{ssc,station}.h
# The same verified closure supplies both library search roots.
bash tests/driver_callbacks.sh "$w/Image" frame frame "$w/test-only/driver_monado.so" sdk tests
