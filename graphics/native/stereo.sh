#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
native="$(cd "$(dirname "$0")" && pwd)"
out="$(realpath -e "${2:?provide a private output directory}")"
export TMPDIR="$out" RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold"
case "$1" in
    android)
        target=aarch64-linux-android
        llvm="${ANDROID_NDK_ROOT:?}/toolchains/llvm/prebuilt/linux-x86_64"
        cc="$llvm/bin/aarch64-linux-android29-clang"
        export CC_aarch64_linux_android="$cc" AR_aarch64_linux_android="$llvm/bin/llvm-ar"
        export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc"
        export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-Zthreads=4 -Cstrip=symbols --remap-path-prefix=$HOME=/builder --remap-path-prefix=$native=/graphics/native --remap-path-prefix=$out=/build"
        export GFX_CLANG_ARGS="--target=aarch64-linux-android29 --sysroot=$llvm/sysroot -resource-dir=$("$cc" -print-resource-dir)"
        ;;
    host) target=x86_64-unknown-linux-gnu ;;
    *) echo "usage: stereo.sh {host|android} OUT_DIR" >&2; exit 2 ;;
esac
cargo +nightly build --offline --locked --release -j 3 --target "$target" \
    --manifest-path "$native/Cargo.toml" --target-dir "$out/target" \
    --features stereo-diagnostic --example frico-stereo
binary="$out/target/$target/release/examples/frico-stereo"
if [[ "$1" == android ]]; then
    sha256sum "$binary"
    exit
fi
control() {
    timeout -k 1 15 bwrap --unshare-all --die-with-parent --clearenv \
        --ro-bind /usr/lib /usr/lib --ro-bind-try /usr/lib64 /usr/lib64 \
        --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp --chdir / \
        --ro-bind "$binary" /check --ro-bind /usr/share/vulkan/icd.d/lvp_icd.json /icd.json \
        --setenv HOME /tmp --setenv VK_DRIVER_FILES /icd.json \
        --setenv VK_LOADER_LAYERS_DISABLE '~all~' /check "$@"
}
control
control --compat
rc=0
negative="$(control --stale)" || rc=$?
echo "$negative"
[[ $rc == 3 && "$negative" == *"frame=1 size=4320x2160 left=0 right=0 seam=0 bad=9331200 "* ]]
