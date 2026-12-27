#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run on the patched public source in a private directory.
set -eu
here=$(dirname "$(realpath "$0")")
export BASALT_SOURCE=$PWD BASALT_SYSROOT="$(realpath "${1:?ARM64 sysroot}")"
export PKG_CONFIG_SYSROOT_DIR="$BASALT_SYSROOT"
export PKG_CONFIG_LIBDIR="$BASALT_SYSROOT/usr/lib/pkgconfig"
export CCACHE_DISABLE=1
export BASALT_MATH_DIR="$PWD/build/scalar"
mkdir -p "$BASALT_MATH_DIR"
math="$BASALT_SYSROOT/usr/lib/libm.so.6"
test -f "$math"
if [[ ! -L "$BASALT_MATH_DIR/libm.so" ]]; then
    ln -s "$math" "$BASALT_MATH_DIR/libm.so"
fi
test "$BASALT_MATH_DIR/libm.so" -ef "$math"
cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE="$here/frame.cmake" \
    -DMOLD_PROGRAM=OFF \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib \
    -DCXX_MARCH=armv8.2-a -DBASALT_BUILD_SHARED_LIBRARY_ONLY=ON \
    -DBASALT_ENABLE_ROSBAG2=OFF -DBASALT_INSTANTIATIONS_DOUBLE=OFF \
    -DBASALT_BUILD_VISUALIZATION=OFF -DBUILD_TESTING=OFF -DSKIP_PERFORMANCE_COMPARISON=ON
cmake --build build --target basalt -j2
