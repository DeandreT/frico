#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
work=$(mktemp -d "${TMPDIR:?set TMPDIR to private scratch}/completed-present.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -- "${1:?supply pico4-swapchain-usage.c}" "$work/pico4-swapchain-usage.c"
pin=05ff0c3cb3ab24cdd2a78aea76daf079e096c22d6484fc9b742f0467bd103d62
test "$(sha256sum < "$work/pico4-swapchain-usage.c" | cut -d' ' -f1)" = "$pin" || {
    echo 'Expected pico4-swapchain-usage 2026.12.6-1 source' >&2
    exit 1
}
cc -std=c11 -D_GNU_SOURCE -UNDEBUG -O2 -Wall -Wextra -Werror -pthread \
    -I"$work" "$here/completed_present.c" -Wl,--wrap=clock_gettime \
    -Wl,--wrap=nanosleep -o "$work/control"
"$work/control"
cc -std=c11 -D_GNU_SOURCE -UNDEBUG -O2 -Wall -Wextra -Werror -pthread \
    -I"$work" "$here/present/requested.c" -Wl,--wrap=clock_gettime \
    -Wl,--wrap=nanosleep -o "$work/requested"
(cd "$work" && ulimit -c 0 && timeout 5 ./requested)
