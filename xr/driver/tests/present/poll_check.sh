#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
ulimit -c 0
work=$(mktemp -d "${TMPDIR:?set TMPDIR to private scratch}/poll.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
sh "$here/prepare.sh" "$1" > "$work/layer.c"
cd "$work"
set -- -I"$here" -I. -D_GNU_SOURCE -std=c11 -O2 -Wall -Wextra -Werror -fvisibility=hidden -pthread
cc "$@" "$here/poll_control.c" -o v1
cc "$@" -DFRICO_PRESENT_POLL_V2 -fPIC -shared layer.c -o layer.so
cc "$@" -DFRICO_PRESENT_POLL_V2 "$here/poll_control.c" -o v2
timeout 30 ./v2 controls
for pair in 'v1 v2' 'v2 v1' 'v1 v2' 'v2 v1' 'v1 v2'; do
    for version in $pair; do
        timeout 10 "./$version" bench
    done
done
