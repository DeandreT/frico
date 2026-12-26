#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
out="$(realpath -e "${1:?private output directory}")"
cc="${ANDROID_NDK_ROOT:?}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
export TMPDIR="$out" RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-Zthreads=4 --remap-path-prefix=$HOME=/builder"
"$cc" -std=c11 -x c -fsyntax-only - <<'C'
#include <stddef.h>
#include <android/sensor.h>
_Static_assert(sizeof(ASensorEvent) == 104 && _Alignof(ASensorEvent) == 8, "event ABI");
_Static_assert(offsetof(ASensorEvent, type) == 8 && offsetof(ASensorEvent, timestamp) == 16 &&
               offsetof(ASensorEvent, data) == 24, "event fields");
_Static_assert(ASENSOR_TYPE_ACCELEROMETER == 1 && ASENSOR_TYPE_GYROSCOPE == 4, "sensor types");
C
cargo +nightly build --manifest-path "$(dirname "$0")/Cargo.toml" --offline --locked \
    --target aarch64-linux-android --release --target-dir "$out/target"
sha256sum "$out/target/aarch64-linux-android/release/frico-imu"
