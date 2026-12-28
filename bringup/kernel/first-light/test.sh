#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(dirname "$(realpath "$0")")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pin=dc26a086d9744a3fbc6f0adedd0927ea4422a67f
root=${1:-}

# Compile only the verified private snapshots. Keep the original notices
# alongside each set of verbatim ranges in the temporary translation unit.
extract() {
    file=$tmp/$(basename "$1")
    if [ -n "$root" ]; then
        cp -- "$root/$1" "$file"
    else
        curl -fsS --max-time 30 \
            "https://raw.githubusercontent.com/overpressure/linux/$pin/$1" > "$file"
    fi
    printf '%s  %s\n' "$2" "$file" | sha256sum --check --status || {
        echo "Unexpected source: $1" >&2
        exit 1
    }
    sed -n "$3" "$file" >> "$tmp/pinned.h"
}

extract include/linux/backlight.h b180a10e49d808b1bb19226437388a571d0d0afa297ae270a15b10bd665fd6f4 \
    '1,7p;204,205p;234,235p;302,342p;355,359p'
extract drivers/gpu/drm/drm_bridge.c 6c5236ddd1c3449f82848275208a260b1c1eb1069ec86ec0b040bcf3788a401d \
    '1,22p;801,1038p'
extract drivers/gpu/drm/drm_panel.c 8bc517c8704a7563b6ca37c1e66f8912d343955017fcddfd47f3bce528bc7d06 \
    '1,22p;138,172p;184,227p;240,279p;290,338p'
extract drivers/gpu/drm/bridge/panel.c f5f7ba94872fd92fc2da5eefd2a2da24c253b78000872fcaef9b12c72e9746a7 \
    '1,5p;21,32p;113,187p;217p;220,223p;231p'
extract drivers/gpu/drm/panel/panel-pico4-ls026b3sa.c a09c79e02de5a2275ba74f530dd615fc485cb2692d978e6d0aad7e4345626157 \
    '1,13p;35p;65,298p;334,338p;340p'
extract drivers/gpu/drm/drm_atomic_helper.c 67d9c6d6a7c3140e292ad49c9a77b1474d748b3aeb02e92e0f263258b55cc937 \
    '1,26p;1389,1397p;1779,1789p'

cc -std=gnu11 -Wall -Wextra -Werror -I"$tmp" "$here/test.c" -o "$tmp/test"
"$tmp/test"
