#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the locked graphics checker or its existing C ABI harness offline.
set -euo pipefail

native="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mode="${1:-}"
case "$mode" in
    host-linked|host-dlopen|host-nextest|arm64|arm64-harness|arm64-display-test) ;;
    *) printf 'Usage: %s {host-linked|host-dlopen|host-nextest|arm64|arm64-harness|arm64-display-test} OUT_DIR\n' "$0" >&2; exit 2 ;;
esac
mkdir -p -- "${2:?missing output directory}"
out="$(cd -- "$2" && pwd -P)"
work="$(mktemp -d "$out/.graphics-build.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT

cargo="${CARGO:-cargo}"
rustc="${RUSTC:-rustc}"
toolchain="+${RUST_TOOLCHAIN:-nightly}"
jobs="${GFX_RUST_JOBS:-4}"
manifest="$native/Cargo.toml"
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true

vk="$(realpath -e "${VULKAN_INCLUDE_DIR:-/usr/include/vulkan}")"
video="${VK_VIDEO_INCLUDE_DIR:-/usr/include/vk_video}"
test -f "$vk/vulkan.h" && test -f "$vk/vk_icd.h"
mkdir "$work/include"
ln -s -- "$vk" "$work/include/vulkan"
if [[ -d "$video" ]]; then ln -s -- "$(realpath -e "$video")" "$work/include/vk_video"; fi
export GFX_VULKAN_INCLUDE_ROOT="$work/include"

host="$("$rustc" "$toolchain" -vV | sed -n 's/^host: //p')"
test -n "$host"
common=(--manifest-path "$manifest" --offline --locked --release --target-dir "$work/target")
threads="target.$host.rustflags=[\"-Zthreads=$jobs\"]"

publish_binary() {
    cp -- "$1" "$work/result"
    chmod 755 "$work/result"
    mv -fT -- "$work/result" "$out/$2"
}

case "$mode" in
    host-linked)
        "$cargo" "$toolchain" build "${common[@]}" -j "$jobs" --config "$threads" \
            --bin frico-gfx-check --features linked-vulkan
        publish_binary "$work/target/release/frico-gfx-check" frico-gfx-check
        exit 0
        ;;
    host-dlopen)
        "$cargo" "$toolchain" build "${common[@]}" -j "$jobs" --config "$threads" --bin frico-gfx-check
        publish_binary "$work/target/release/frico-gfx-check" frico-gfx-check-dlopen
        exit 0
        ;;
    host-nextest)
        "$cargo" "$toolchain" nextest run "${common[@]}" --build-jobs "$jobs" --config "$threads" --lib
        exit 0
        ;;
esac

zig="$(command -v "${ZIG:-zig}")"
zig_lib="$("$zig" env | sed -n 's/^[[:space:]]*\.lib_dir = "\(.*\)",$/\1/p')"
clang_include="$("${CLANG:-clang}" -print-resource-dir)/include"
if [[ "$mode" != arm64-harness ]]; then
    target=aarch64-unknown-linux-gnu
    family=glibc
    arch_headers=aarch64-linux-gnu
    zig_target="${GLIBC_TARGET:-aarch64-linux-gnu.2.31}"
    [[ "$zig_target" =~ ^aarch64-linux-gnu\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || {
        echo 'GLIBC_TARGET must pin an aarch64-linux-gnu glibc version' >&2
        exit 2
    }
else
    target=aarch64-unknown-linux-musl
    family=musl
    arch_headers=aarch64-linux-musl
    zig_target=aarch64-linux-musl
fi
include="$zig_lib/libc/include"
test -d "$include/$arch_headers" && test -d "$include/generic-$family" && test -d "$clang_include"
export GFX_CLANG_ARGS="--target=$target -nostdinc -isystem $clang_include -isystem $include/$arch_headers -isystem $include/generic-$family -isystem $include/aarch64-linux-any -isystem $include/any-linux-any"
export GFX_ZIG_BIN="$zig" GFX_ZIG_TARGET="$zig_target" GFX_RUST_TARGET="$target"
export ZIG_LOCAL_CACHE_DIR="$work/zig-local" ZIG_GLOBAL_CACHE_DIR="$work/zig-global"
cat > "$work/zig-cc" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
args=()
for arg; do
    case "$arg" in
        # cc-rs supplies a Clang target; Zig needs its own triple spelling.
        "--target=$GFX_RUST_TARGET") ;;
        # The checker targets Cortex-A76, not the affected Cortex-A53.
        -Wl,--fix-cortex-a53-843419) ;;
        *) args+=("$arg") ;;
    esac
done
exec "$GFX_ZIG_BIN" cc -target "$GFX_ZIG_TARGET" "${args[@]}"
SH
chmod 700 "$work/zig-cc"
export "CC_${target//-/_}=$work/zig-cc"

cross=(--target "$target" --config "target.$target.rustflags=[\"-Zthreads=$jobs\"]")
if [[ "$mode" != arm64-harness ]]; then
    sysroot="$("$rustc" "$toolchain" --print sysroot)"
    std_vendor="$sysroot/lib/rustlib/src/rust/library/vendor"
    test -d "$std_vendor" || { echo "The installed nightly needs rust-src with its vendored std dependencies" >&2; exit 1; }
    "$cargo" "$toolchain" vendor --offline --locked --versioned-dirs --manifest-path "$manifest" \
        "$work/vendor" > "$work/vendor.toml"
    for package in "$std_vendor"/*; do
        dest="$work/vendor/${package##*/}"
        if [[ ! -e "$dest" ]]; then ln -s -- "$package" "$dest"; fi
    done
    bin=frico-gfx-check
    features=()
    if [[ "$mode" == arm64-display-test ]]; then
        bin=display-test
        features=(--features display-test)
    fi
    "$cargo" "$toolchain" build "${common[@]}" -j "$jobs" "${cross[@]}" -Zbuild-std=std,panic_abort \
        --config "$work/vendor.toml" --config "target.$target.linker=\"$work/zig-cc\"" --bin "$bin" "${features[@]}"
    publish_binary "$work/target/$target/release/$bin" "$bin-aarch64"
else
    "$cargo" "$toolchain" build "${common[@]}" -j "$jobs" "${cross[@]}" \
        --config "target.$target.linker=\"rust-lld\"" --lib
    libdir="$("$rustc" "$toolchain" --print target-libdir --target "$target")"
    "$work/zig-cc" -static -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -I"$native/../src" \
        "$native/../tests/test_aarch64_harness.c" "$work/target/$target/release/libgraphics_check.a" \
        "$libdir/self-contained/libunwind.a" -ldl -lpthread -lm -o "$work/harness"
    publish_binary "$work/harness" test_aarch64_harness
fi
