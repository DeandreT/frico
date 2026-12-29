#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
w=$(realpath "${1:?private empty scratch}")
export TMPDIR="$w" ZIG_GLOBAL_CACHE_DIR="$w/zig" ZIG_LOCAL_CACHE_DIR="$w/local"
export PYTHONPATH="$here:$repo/xr/driver:$repo/system/src:$repo/src:$repo/vm"
mkdir -p "$w/optical/fixture/tests"
cd "$w/optical"
# Exercise the same nested bash, timeout, Python stdin and PATH lookup as #955.
cat >fixture/tests/guest.sh <<'SH'
set -euo pipefail
timeout 200 python3 -IB - qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=single -icount shift=0,align=off,sleep=off -smp 4 -m 1536 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -S -qmp unix:profile.sock <"$1"
SH
bash fixture/tests/guest.sh "$here/frame_stopped.py"
