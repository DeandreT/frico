#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
ulimit -c 0
work=$(mktemp -d "${TMPDIR:?set TMPDIR to absolute private scratch}/finite.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -- "${1:?supply pico4-swapchain-usage.c}" "$work/stock.c"
cd "$work"
sh "$here/finite.sh" stock.c > fixed.c
sh "$here/prepare.sh" stock.c > observed.c
set -- -I. -I"$here" -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -pthread \
    -Wl,--wrap=clock_gettime,--wrap=nanosleep
for variant in stock fixed; do
    cp "$variant.c" layer.c
    cc "$@" "$here/budget_control.c" -o "$variant"
    timeout 5 "./$variant" "$variant"
done
cc -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -pthread -fvisibility=hidden \
    -fPIC -shared fixed.c -o fixed.so
cp fixed.c pico4-swapchain-usage.c
cc "$@" "$here/../completed_present.c" -o completed
timeout 5 ./completed
for version in v1 v2; do
    if [ "$version" = v2 ]; then set -- "$@" -DFRICO_PRESENT_POLL_V2; fi
    cc "$@" -Wl,--wrap=sched_getscheduler "$here/repeated.c" -o "$version"
    timeout 5 "./$version" equal
    timeout 5 "./$version" advance
done
