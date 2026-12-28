#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")"
target=${1:?supply an absolute private build directory}
[[ $target = /* ]]
export RAM_COOLING_SCRATCH="$target"
args=(--locked --offline --target-dir "$target")
profile=(--config profile.dev.debug=0 --config profile.dev.incremental=false
         --config profile.test.debug=0 --config profile.test.incremental=false)
RUSTFLAGS='-Zthreads=4 -Clink-arg=-fuse-ld=mold' \
    cargo +nightly nextest run "${profile[@]}" "${args[@]}" --tests --build-jobs 2 --test-threads 1
arm=aarch64-unknown-linux-musl
export RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static'
cargo +nightly build "${args[@]}" --release --lib --target "$arm"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64 \
    cargo +nightly nextest run "${profile[@]}" "${args[@]}" --tests --target "$arm" --build-jobs 2 --test-threads 1
