#!/usr/bin/sh
# SPDX-License-Identifier: MIT
set -eu
B=/usr/bin/busybox
printf '%s\n' "$DISPLAY" > /run/gfx/display
# A neutral stock window gives the no-OpenXR-client baseline a valid frame.
/usr/bin/xlogo -geometry 640x240 -fg '#202020' -bg '#202020' &
p=$!
trap 'kill -TERM "$p" 2>/dev/null || :; wait "$p" 2>/dev/null || :' EXIT
printf '%s\n' "$p" >/run/gfx/neutral-pid
while [ ! -f /run/gfx/baseline-taken ]; do "$B" sleep .2; done
kill -TERM "$p"
wait "$p" || :
trap - EXIT
echo yes >/run/gfx/baseline-ready
while [ ! -f /run/gfx/stop ]; do "$B" sleep .2; done
