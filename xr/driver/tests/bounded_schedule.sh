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

# Record the lock order, not callback times. Restore and check every original
# source after compilation. No probes in fusion, prediction or the C wrapper.
sed -i '
    /^#include "pico4_ctrack_runner.hpp"/a #include "publication_order.hpp" // audit
    /o = out_\[hand\];/a\        audit::selected(this, hand, o, t_ns); // audit
    /out_\[h\] = o\[h\];/a\            audit::published(this, Hand(h), out_[h]); // audit
' pico4_ctrack_runner.cpp
cd fixture
sed -i '/^struct Call {/a\    int generation = -1, sequence = 0; int64_t copied_at = 0; const Runner *owner = nullptr; OutputPose copied; // audit' ctrack_observe.hpp
sed -i '
    /^#include "ctrack_observe.hpp"/a #include "scheduled_capture.hpp" // audit
    /r.begin = now()/i\    audit::before(self, h, counts[h]-1); // audit
    /r.output = self->output(h)/a\    audit::after(self, h, counts[h]-1); // audit
    /s.end = now()/a\    audit::frame_result(self, solved-1); // audit
' ctrack_observe.cpp
sed -i '
    /^static bool score(/i #include "scheduled_audit.hpp" // audit
    /eligible.push_back(t)/a\        audit::eligible[h][i] = true; // audit
    /^int main(/a\    if (argc == 2 \&\& std::string(argv[1]) == "--analytic-controls") return audit::controls_only(); // audit
    /^    return delivery /i\    audit::report(xyz, delivery, delivery \&\& l \&\& r); // audit
' ctrack_schedule.cpp
for file in ctrack_schedule.cpp ctrack_observe.cpp ctrack_observe.hpp; do
    sed '/ \/\/ audit$/d' "$file" | cmp - <(git -C "$tests" show "$schedule:xr/driver/tests/$file")
done
cd "$work"
flags+=(-I"$here" -I"$tests")
source <(sed -n '/^for part /,/^done$/p' "$parent")
sed -i '/ \/\/ audit$/d' pico4_ctrack_runner.cpp
flags+=(-fno-access-control)
source <(sed -n '/^# The aim fixture/,/^c++ .*ctrack_observe.cpp/p' "$parent")
sha256sum --check --status clean.sha256
./schedule --analytic-controls
sha256sum --check --status <<EOF
047bba372ca321ab48aac31a666fe7f48370c8f24786968c0077a9f1534f8cf1  $models/led-models.json
ed2044ec4a0cd5d8633490cbbe5b8910ef6ace9a56b7fe81cd884fe4b445b582  $models/lever-arm.json
EOF
echo 'Pinned sources and stripped fixture match'
set +e
timeout 90 ./schedule "$models" | tee result
status=("${PIPESTATUS[@]}")
set -e
echo "frozen process exit=${status[0]}"
[[ ${status[1]} == 0 && ${status[0]} -le 1 ]]
[[ $(grep -c '^qualification ' result) == 1 ]]
grep -qx "qualification frozen=${status[0]} candidate=0" result
