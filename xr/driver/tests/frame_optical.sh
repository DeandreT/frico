#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
w=$(realpath "${1:?verified private inputs}")
export TMPDIR="$w" ZIG_GLOBAL_CACHE_DIR="$w/zig" ZIG_LOCAL_CACHE_DIR="$w/local"
export PYTHONPATH="$here:$repo/xr/driver:$repo/system/src:$repo/src:$repo/vm"
cd "$w"
if [[ ${2:-} == run || ${2:-} == preflight ]]; then
    cd optical
    test -f built
    if [[ $2 == preflight ]]; then
        python3 -IB "$here/frame_clock_replay.py" --controls
    fi
    status=0
    bash fixture/tests/guest.sh "$w/Image" "$w/models" "$here/frame_optical_score.py" "$2" || status=$?
    if [[ $2 == run && -s result.25 ]]; then
        python3 -IB "$here/frame_clock_replay.py" result.25
    fi
    exit "$status"
fi
[[ ${2:-} == build ]]
sha256sum -c <<EOF
0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc  Image
c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227  monado.tar.gz
b792cdf6f58c948084d61edc398b81ed0a2d8f0b9a38f24e4cb064dfe35dacfb  packages.tar.gz
EOF
mkdir optical
cd optical
mkdir -p fixture/tests sdk/{openvr,xrt,util} src
old=1cf31f1e76143ff7cc6d47537479a51b3df9164c
host=ab91135ddcecd1ed672677d2876ab9f7f56f3805
git -C "$repo" archive "$old:xr/driver/tests/optical_age" \
    build.sh guest.sh native.cpp observe.cpp transport.c wire.h | tar -x -C fixture/tests
git -C "$repo" archive "$host:xr/driver" src/frico_openvr_lifecycle.cpp \
    tests/{driver_callbacks.cpp,driver_unload.cpp} | tar -x -C fixture
git -C "$repo" show "$old:xr/driver/tests/pico_sensors.c" >fixture/pico_sensors.c
patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_optical.patch"
patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_tail.patch"
patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_primer.patch"
patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_icount.patch"
patch --batch --fuzz=0 -p1 -d fixture/tests <"$here/frame_live.patch"
cp "$here/frame_live.cpp" fixture/tests/native.cpp
cp "$here/frame_moving.cpp" fixture/tests/
python3 -B - <<'PY'
from pathlib import Path
import hashlib
import tarfile
from frame_elapsed import transition
from frame_elapsed_check import COMBINED_PIN, smoke, verify

verify(Path("../driver_monado.so"), COMBINED_PIN)
verify(Path("../observed.so"), (
    1_673_176,
    "589c45b3a45ca23e8ced451cd6254fd5a2ff3e822470258e0969dde264af1ef5",
    "34388529f8b8810273af295e62292628acb5e9cb",
))
lib = Path("../frame/usr/lib").resolve()
manifest = smoke.load_manifest(smoke.DEFAULT_MANIFEST_PATH)
expected = {Path(k).name: v for k,v in manifest.expected_member_digests.items() if k.startswith("usr/lib/")}
assert len(expected) == 50 and set(expected) == {p.name for p in lib.iterdir() if not p.is_symlink()}
for p in lib.iterdir():
    f = p.resolve(strict=True)
    assert f.parent == lib and hashlib.sha256(f.read_bytes()).hexdigest() == expected[f.name].sha256
with tarfile.open("../packages.tar.gz") as archive:
    prefix = "packages-a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/"
    for member in archive:
        if member.name.startswith(prefix) and member.isfile():
            name = Path(member.name).name
            if name.startswith("pico4_ctrack") or name in (
                "pico4_blemcu.h","pico4_blemcu.c","pico4_tcam.h","pico4_tcam.c","pico4_cam.h","pico4_station.h","pico4_ssc.h"
            ):
                (Path("src") / name).write_bytes(archive.extractfile(member).read())
transition(Path("src"), True)
with tarfile.open("../monado.tar.gz") as archive:
    prefix = "monado-3b450e37b624f5edea366492ee2d267d673a35aa/src/"
    for dest, folder, names in (
        ("openvr","external/openvr_includes",["openvr_driver"]),
        ("xrt","xrt/include/xrt",["xrt_defines","xrt_results","xrt_compiler"]),
        ("util","xrt/auxiliary/util",["u_logging","u_pretty_print","u_debug"]),
    ):
        for name in names:
            data = archive.extractfile(prefix + folder + "/" + name + ".h").read()
            (Path("sdk") / dest / (name + ".h")).write_bytes(data)
PY
motion=85b088c1fe15a3469152e726ac681f89540a00d7:xr/driver/tests
git -C "$repo" show "$motion/ctrack_motion.cpp" | sed -n '1,108p' >src/motion.inc
git -C "$repo" show "$motion/ctrack_aim.cpp" | sed -n '4p;9,34p' >fixture/tests/aim.inc
git -C "$repo" show aabdcadbdcda47c2912bcf9c6bd2f4d5cff02e33:xr/driver/tests/publication_oracle.hpp |
    sed -n '44,55p' >src/replay.inc
sed -n '43,48p' src/pico4_ctrack.cpp >src/axes.inc
sed -n '235p;242p' src/pico4_ctrack.cpp >src/convert.inc
bash fixture/tests/build.sh "$repo" "$w/Image" "$w/frame" "$w/frame" "$w/observed.so"
touch built
