#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
tests=$(dirname "$(realpath "$0")")
root=$(git -C "$tests" rev-parse --show-toplevel)
packages=$(realpath "${1:?public packages checkout}")
archive=$(realpath "${2:?Monado archive}")
models=$(realpath "${3:?approved family directory}")
work=$(mktemp -d "${TMPDIR:?private scratch}/bounded.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
pin=3b450e37b624f5edea366492ee2d267d673a35aa
echo "c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227  $archive" | sha256sum --check --status
xrt=$work/monado-$pin/src/xrt
tar -xzf "$archive" "monado-$pin/src/xrt/include" "monado-$pin/src/xrt/auxiliary"
schedule=d8f95abe8185d52d4e01c6d6ec2a4c866997ce4f
native=fa21b49f056a657f22a5d3b4b08be42f6ce6c044
mkdir fixture
git -C "$root" archive "$schedule:xr/driver/tests" ctrack_{aim.cpp,motion.cpp,observe.cpp,observe.hpp,schedule.cpp,schedule.sh} |
    tar -x -C fixture
git -C "$root" archive "$native:xr/driver/tests" combined_source.py quiet_handover.patch bounded_lookup.{patch,sh} |
    tar -x -C fixture
here=$work/fixture
parent=$here/ctrack_schedule.sh
# Reuse the frozen extraction/generator and build commands, replacing only the
# elapsed-only generation step with the verified #876 composition.
source <(sed -n '/^git -C "\$packages"/,/^printf /{s/git -C "\$here"/git -C "$root"/;p;}' "$parent")
python3 -IB "$here/combined_source.py"
source <(sed -n '/^cc -std=/,/^       -isystem/p' "$parent")
source "$here/bounded_lookup.sh"
sha256sum pico4_ctrack* >clean.sha256

# No instrumentation inside the candidate. Compare the fixture after stripping
# the observation-only lines too. Capture eligibility at the original push.
cd fixture
sed -i '
    /^#include "ctrack_observe.hpp"/a #include "scheduled_capture.hpp" // audit
    /r.begin = now()/i\    audit::before(self, h, counts[h]-1); // audit
    /r.output = self->output(h)/a\    audit::after(self, h, counts[h]-1); // audit
    /s.end = now()/a\    audit::frame_result(self, solved-1); // audit
' ctrack_observe.cpp
sed -i '
    /^static bool score(/i #include "scheduled_audit.hpp" // audit
    /eligible.push_back(t)/a\        audit::eligible[h][i] = true; // audit
    /^    return delivery /i\    audit::report(xyz); // audit
' ctrack_schedule.cpp
for file in ctrack_schedule.cpp ctrack_observe.cpp; do
    sed '/ \/\/ audit$/d' "$file" | cmp - <(git -C "$tests" show "$schedule:xr/driver/tests/$file")
done
cd "$work"
source <(sed -n '/^for part /,/^done$/p' "$parent")
flags+=(-I"$here" -I"$tests" -fno-access-control)
source <(sed -n '/^# The aim fixture/,/^c++ .*ctrack_observe.cpp/p' "$parent")
sha256sum --check --status clean.sha256
sha256sum --check --status <<EOF
047bba372ca321ab48aac31a666fe7f48370c8f24786968c0077a9f1534f8cf1  $models/led-models.json
ed2044ec4a0cd5d8633490cbbe5b8910ef6ace9a56b7fe81cd884fe4b445b582  $models/lever-arm.json
EOF
echo 'Pinned sources and stripped fixture match'
timeout 90 ./schedule "$models"
