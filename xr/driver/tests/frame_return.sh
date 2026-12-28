#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Public host controls only. Reuse the pinned setup through callback composition.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
[[ $# == 2 ]]
setup=$(sed '/^    cp .*frame_handler.cpp/,$d' "$here/frame_moving.sh")
[[ $setup == *'bash "$here/frame_compose.sh"' ]]
# The setup uses $0 to locate the source tree. No model files are opened.
exec bash -c "$setup
fi
"'
sed "/^enum Fault/,\$d" "$here/frame_handler.cpp" >fixture/tests/handler.inc
sed -i "/^static bool check_callback/,/^}/ {
    s/1000 \* h + 250/1000 * h + 1180/g
    s/effective >= 1000000000/effective >= 4720000000L/
}" fixture/tests/frame_callback_score.inc
cp "$here/frame_return.cpp" fixture/tests/
c++ "${flags[@]}" -isystem sdk -Wno-unused-function fixture/tests/frame_return.cpp \
    ./*.o -Wl,--gc-sections -lcjson -o controls
./controls
' "$here/frame_moving.sh" "$1" . "$2"
