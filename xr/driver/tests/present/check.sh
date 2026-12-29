#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
work=$(mktemp -d "${TMPDIR:?set TMPDIR to a private build directory}/present.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
sh "$here/prepare.sh" "$1" > "$work/layer.c"
cd "$work"
set -- -I"$here" -I. -D_GNU_SOURCE -std=c11 -O2 -Wall -Wextra -Werror -fvisibility=hidden -pthread
cc "$@" -fPIC -shared layer.c -o layer.so
cc "$@" "$here/control.c" -o control
./control
