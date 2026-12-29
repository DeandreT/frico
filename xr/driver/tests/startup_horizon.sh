#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(dirname "$(realpath "$0")")
parent=$here/combined_handover.sh
test "$(git hash-object "$parent")" = 00671d40d6362feeee24f6011e187a1dc636e822
# Insert the observer only in the disposable harness, after #856 assembles it.
launcher=$(sed '
    /^c++ .* -c pico4_ctrack_imu.cpp/i source "$here/bounded_lookup.sh"\nflags+=(-DFRICO_BOUNDED_LOOKUP)
    /^report=/i sed -i -f "$here/startup_horizon.sed" history.cpp
' "$parent")
exec bash -c "$launcher" "$parent" "$@"
