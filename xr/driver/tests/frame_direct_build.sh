#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Offline, disposable QEMU fixture only. Never install this ICD on a host or board.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
i=$(realpath "${1:?private Frame KMS inputs}")
sys=$(realpath "${2:?private ARM64 sysroot}")
mesa=$(realpath "${3:?mesa-26.3.3.tar.xz}")
llvm=$(realpath "${4:?llvm-21-dev ARM64 deb}")
jobs=${JOBS:-4}
platforms=x11
case ${5:-} in
    '') ;;
    --multi-client) platforms=x11,wayland ;;
    --trace-display|--trace-first|--trace-sync|--trace-scene|--trace-draw|--trace-cache|--trace-codegen) ;;
    *) exit 2 ;;
esac
[[ $jobs =~ ^[1-9][0-9]*$ && $sys != / && $i != / ]]
[[ -f $i/extra/libLLVM.so.21.1 && ! -e $i/direct && ! -e $i/extra/libvulkan_lvp.so ]]
sha256sum -c - <<EOF
36d5dd6f96244ceb3ab27e93cd20da63c8c57800151d032955d4d7adc81df025  $mesa
f8c0772875c81c8e7cc58b092119a27789d46816788bce574197f51b7c5a7cda  $llvm
02995161efc32edfaf0613a247d763f705640e83a2a8ee8e7dbb72a1492a422b  $i/extra/libLLVM.so.21.1
EOF
w=$(mktemp -d "$i/mesa.XXXXXXXX")
trap 'rm -rf -- "$w"' EXIT
cd "$w"
export TMPDIR=$w
tar -xf "$mesa" --strip-components=1
patch -p1 --fuzz=0 <"$here/frame_direct.patch"
if [[ $platforms == x11,wayland ]]; then
    patch -p1 --fuzz=0 <"$here/frame_multiclient.patch"
elif [[ ${5:-} == --trace-* ]]; then
    patch -p1 --fuzz=0 <"$here/frame_trace.patch"
    cp "$here/frame_trace.h" src/vulkan/wsi/
    if [[ $5 != --trace-display ]]; then
        patch -p1 --fuzz=0 <"$here/frame_first.patch"
        cp "$here"/frame_first{,_impl}.h src/
        if [[ $5 != --trace-first ]]; then
            patch -p1 --fuzz=0 <"$here/frame_sync.patch"
            cp "$here"/frame_sync{,_impl}.h src/
            if [[ $5 != --trace-sync ]]; then
                patch -p1 --fuzz=0 <"$here/frame_scene.patch"
                cp "$here"/frame_scene{,_impl}.h src/
                if [[ $5 != --trace-scene ]]; then
                    patch -p1 --fuzz=0 <"$here/frame_draw.patch"
                    cp "$here"/frame_draw{,_impl}.h src/
                    if [[ $5 == --trace-codegen ]]; then
                        patch -p1 --fuzz=0 <"$here/frame_codegen.patch"
                        echo 'void frame_codegen(unsigned level);' >>src/frame_draw.h
                        cat "$here/frame_codegen_impl.h" >>src/frame_draw_impl.h
                    elif [[ $5 == --trace-cache ]]; then
                        patch -p1 --fuzz=0 <"$here/frame_cache.patch"
                        cp "$here/frame_cache_impl.h" src/
                        cp "$here/frame_cache_origin.h" src/util/
                        echo 'void frame_cache_sample(unsigned, unsigned);' >>src/frame_draw.h
                        echo '#include "frame_cache_impl.h"' >>src/frame_draw_impl.h
                    fi
                fi
            fi
        fi
    fi
fi
ar p "$llvm" data.tar.xz | tar -xJf - --wildcards './usr/include/llvm*'
mkdir -p subprojects/llvm
cat >subprojects/llvm/meson.build <<EOF
project('llvm','cpp',version:'21.1.8')
dep_llvm = declare_dependency(version:'21.1.8',
  compile_args:['-I$w/usr/include/llvm-21','-I$w/usr/include/llvm-c-21'],
  link_args:['$i/extra/libLLVM.so.21.1'])
EOF
cat >cross <<EOF
[binaries]
c=['clang','--target=aarch64-unknown-linux-gnu','--sysroot=$sys','--gcc-toolchain=$sys/usr']
cpp=['clang++','--target=aarch64-unknown-linux-gnu','--sysroot=$sys','--gcc-toolchain=$sys/usr']
c_ld='lld'
cpp_ld='lld'
ar='llvm-ar'
strip='llvm-strip'
pkg-config='pkg-config'
[properties]
sys_root='$sys'
pkg_config_libdir='$sys/usr/lib/pkgconfig:$sys/usr/share/pkgconfig'
needs_exe_wrapper=true
[host_machine]
system='linux'
cpu_family='aarch64'
cpu='aarch64'
endian='little'
EOF
meson setup out --cross-file cross --wrap-mode=nodownload --force-fallback-for=llvm \
    -Dplatforms="$platforms" -Dvulkan-drivers=swrast -Dgallium-drivers=llvmpipe \
    -Dglx=disabled -Degl=disabled -Dopengl=false -Dgles1=disabled -Dgles2=disabled \
    -Dgbm=disabled -Dllvm=enabled -Dshared-llvm=enabled -Dxlib-lease=enabled \
    -Dbuildtype=release -Doptimization=1 -Db_ndebug=true -Dvideo-codecs= \
    -Dvalgrind=disabled -Dlibunwind=disabled -Dbuild-tests=false
target=src/gallium/targets/lavapipe/libvulkan_lvp.so
ninja -C out -j "$jobs" "$target"
clang --target=aarch64-unknown-linux-gnu --sysroot="$sys" --gcc-toolchain="$sys/usr" \
    -fuse-ld=lld -O2 -Wall -Werror -I"$sys/usr/include/libdrm" \
    "$here/frame_direct.c" -lvulkan -ldrm -o direct
install -m 0755 direct "$i/direct"
install -m 0644 "out/$target" "$i/extra/libvulkan_lvp.so"
