#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

sysroot=$1
source_dir=$2
out_dir=$3
target=$4
shift 4
# Cargo otherwise gives global host flags precedence over the GNU target flags.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
build=( "$@" build --offline --target-dir "$out_dir" --release --target "$target" )
if [[ ${FRICO_BUILD_IDENTITY:-} == 1 ]]; then
    build+=(--bin pico4-xr-identity --features gnu-cli,identity)
else
    build+=(--bin frico-xr-probe --features gnu-cli)
fi

# The distributed alloc may use unwinding even when this executable aborts
# on panic. Build core and alloc with the same strategy as the executable.
rust_library="$sysroot/lib/rustlib/src/rust/library"
if [[ ! -f "$rust_library/alloc/Cargo.toml" ]]; then
    printf 'error: GNU OpenXR probe for %s requires matching nightly rust-src to build core and alloc offline with panic=abort\n' "$target" >&2
    exit 1
fi

shopt -s nullglob
vendor=( "$rust_library/vendor"/*/Cargo.toml )
if (( ! ${#vendor[@]} )); then
    # Older rust-src packages can use the already provisioned Cargo cache.
    exec "${build[@]}" --locked -Zbuild-std=core,alloc --manifest-path "$source_dir/Cargo.toml"
fi

# Cargo records rust-src patches in the project lockfile. Keep that lock
# private and confirm the probe's registry dependency graph did not change.
mkdir -p "$out_dir"
work=$(mktemp -d "$out_dir/gnu-source.XXXXXXXX")
if [[ ${FRICO_BUILD_IDENTITY:-} == 1 ]]; then
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS+=" --remap-path-prefix=$work=/frico/xr"
fi
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src"
cp "$source_dir/"{Cargo.toml,Cargo.lock} "$work/src/"
for file in "$source_dir/"*.rs "$source_dir/frico_xr_probe.h"; do
    ln -s "$file" "$work/src/${file##*/}"
done
ln -s "$source_dir/../tests" "$work/tests"

{
    printf '[patch.crates-io]\n'
    for manifest in "${vendor[@]}"; do
        package=${manifest%/Cargo.toml}
        release=${package##*/}
        name=${release%%-[0-9]*}
        version=${release#"$name"-}
        if awk -v name="\"$name\"" -v version="\"$version\"" '
            /^name = / { package = $3 }
            /^version = / && package == name && $3 == version { found = 1 }
            END { exit !found }
        ' "$source_dir/Cargo.lock"; then
            continue
        fi
        # A TOML literal path is sufficient for installed toolchain paths.
        [[ "$package" != *"'"* ]] || { printf 'error: unsupported rust-src path: %s\n' "$package" >&2; exit 1; }
        printf "'%s' = { path = '%s' }\n" "$name" "$package"
    done
} > "$work/std.toml"

"${build[@]}" --manifest-path "$work/src/Cargo.toml" --config "$work/std.toml" -Zbuild-std=core,alloc
registry_lock() {
    awk '/^\[\[patch\.unused\]\]/ { exit } NF' "$1"
}
if ! cmp -s <(registry_lock "$source_dir/Cargo.lock") <(registry_lock "$work/src/Cargo.lock"); then
    printf 'error: offline rust-src build changed the locked OpenXR probe dependencies\n' >&2
    exit 1
fi
