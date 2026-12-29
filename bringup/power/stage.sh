#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Supply a new supplemental layer above the board's pico4-power scripts.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
guard=${1:?provide the ARM64 pico4-battery-guard executable}
out=${2:?provide a new output directory}
[[ -x $guard ]]
file -b "$guard" | grep -q 'ELF 64-bit LSB executable, ARM aarch64.*statically linked'
mkdir -m 0755 -- "$out"
cp -a "$here/overlay/." "$out/"
install -Dm755 "$guard" "$out/usr/libexec/pico4/battery-guard"
install -Dm755 "$here/powerkey.py" "$out/usr/libexec/pico4/powerkey"
