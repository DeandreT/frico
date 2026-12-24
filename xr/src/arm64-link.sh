#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

args=()
for arg; do
    case "$arg" in
        # Zig selects its own linker and does not accept GNU ld's A53
        # workaround option. The production C build uses the same Zig target.
        -fuse-ld=lld|-Wl,--fix-cortex-a53-843419) ;;
        *) args+=("$arg") ;;
    esac
done
exec "${ZIG:-zig}" cc -target "${GLIBC_TARGET:-aarch64-linux-gnu.2.31}" "${args[@]}"
