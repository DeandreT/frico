#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Offline inputs: a Gamescope source directory and a private scratch directory.
set -euo pipefail
umask 077
[[ $# == 2 && -d $1 && -d $2 ]]
here=$(realpath -- "$(dirname -- "$0")")
stage=$(mktemp -d -- "$(realpath -- "$2")/volume-group.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp -- "$1/LICENSE" "$1/src/wlserver.cpp" "$1/src/steamcompmgr.cpp" "$stage/"
cd "$stage"
# ValveSoftware/gamescope ea3579ed612151eaa005d526a2533e8932854f58
sha256sum --strict --check <<'PINS'
907dd845489cd09c25f18b6819f476805285e2adcad8c099e3506260023e9e5f  LICENSE
e7e3fe0883eac1a4d58d91099ff127ec6395cc444d30883aa487431ae10c1be3  wlserver.cpp
3171aed13acf8bb5cb8eb8a4810abcabc6b1e3dc26e4c7a0f89ec366406dc2ee  steamcompmgr.cpp
PINS
{
    sed 's|^|// |' LICENSE
    sed -n '1,30p;9743,9749p' steamcompmgr.cpp
    sed -n '288,337p' wlserver.cpp
} > routing.inc

libs=(wlroots-0.20 xkbcommon wayland-server)
pkg-config --exact-version=0.20.3 wlroots-0.20
pkg-config --exact-version=1.13.3 xkbcommon
pkg-config --exact-version=1.26.0 wayland-server
pkg-config --exact-version=2.49 xkeyboard-config
read -ra flags <<<"$(pkg-config --cflags --libs "${libs[@]}")"
export TMPDIR="$stage"
c++ -std=c++20 -O2 -Wall -Wextra -Werror -I"$stage" "$here/group.cpp" "${flags[@]}" -o group
ulimit -c 0
timeout -k 1 5 env -i HOME="$stage" XDG_RUNTIME_DIR="$stage" ./group
