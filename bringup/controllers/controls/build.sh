#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build only the local station client and the GNU/Linux OpenVR texture bridge.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=${1:?new absolute build directory}
shift
features=()
case "$#:${1-}" in
    0:|1:--permanent-maintenance|1:--observe-startup-cpu|1:--observe-rtc) ;;
    1:--observe-init) features=(--features observe-init) ;;
    *) exit 2 ;;
esac
[[ $work = /* ]]
mkdir -m700 "$work"
manifest="$here/Cargo.toml"
target=aarch64-unknown-linux-gnu
vendor="$(rustc +nightly --print sysroot)/lib/rustlib/src/rust/library/vendor"
test -d "$vendor"
cargo +nightly vendor --locked --offline --versioned-dirs --manifest-path "$manifest" \
    "$work/vendor" > "$work/vendor.toml"
for package in "$vendor"/*; do
    dest="$work/vendor/${package##*/}"
    if [[ ! -e $dest ]]; then ln -s -- "$package" "$dest"; fi
done
export ZIG_LOCAL_CACHE_DIR="$work/zig-local" ZIG_GLOBAL_CACHE_DIR="$work/zig-global"
cat > "$work/cc" <<'LINK'
#!/usr/bin/env bash
set -eu
args=()
for arg; do
    [[ $arg == -Wl,--fix-cortex-a53-843419 ]] || args+=("$arg")
done
exec zig cc -target aarch64-linux-gnu.2.31 "${args[@]}"
LINK
chmod 700 "$work/cc"
common=(--offline --locked --release --target-dir "$work/target")
RUSTFLAGS=-Zthreads=4 cargo +nightly build "${common[@]}" --manifest-path "$manifest" \
    --config "$work/vendor.toml" --config "target.$target.linker=\"$work/cc\"" \
    -Zbuild-std=std,panic_abort --target "$target" --lib "${features[@]}"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
    cargo +nightly build "${common[@]}" --manifest-path "$here/../../root-status/Cargo.toml" \
    --target aarch64-unknown-linux-musl --bin pico-station
sh "$here/stage.sh" "$work/overlay" "$work/target/$target/release/libpico_panel.so" \
    "$work/target/aarch64-unknown-linux-musl/release/pico-station" "$@"
