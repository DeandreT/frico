#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run in private scratch containing sdk/{openvr,xrt,util} from Monado 3b450e37.
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
packages=${1:?public packages checkout}
kernel=${2:?Phoenix kernel}
frame=${3:?Frame root}
providers=${4:?Frame providers}
plugin=${5:?approved plugin}
test -d sdk
mkdir -p tree/{usr/lib,proc,run/user/1000,dev/input,home,sys/class/remoteproc/remoteproc0} src
ln -s usr/lib tree/lib
touch tree/run/pico-test
echo slpi >tree/sys/class/remoteproc/remoteproc0/name
install -m644 "$plugin" tree/driver_monado.so
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x -C src --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h pico4_tcam.c \
        pico4_cam.h pico4_station.h pico4_ssc.h
sha256sum -c <<EOF
0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc  $kernel
77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a  tree/driver_monado.so
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  sdk/openvr/openvr_driver.h
95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  src/pico4_ssc.h
57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  src/pico4_station.h
EOF
git -C "$repo" show 824812caa1412901c7e0a05cbb4292859b8fdf38:xr/driver/tests/hand_transport.c >src/hand_transport.c
motion=85b088c1fe15a3469152e726ac681f89540a00d7:xr/driver/tests
git -C "$repo" show "$motion/ctrack_motion.cpp" >src/ctrack_motion.cpp
git -C "$repo" show "$motion/ctrack_aim.cpp" | sed 's/^int main(/int aim_main(/' >src/aim.inc
python3 -IB "$here/host.py"
target=aarch64-linux-gnu.2.39
cc=(zig cc -target "$target" -fPIC -O2 -Isrc)
cpp=(zig c++ -target "$target" -O2 -std=c++17 -fno-exceptions -fno-rtti -Isrc -isystem sdk)
mkdir -p eigen
ln -sfn /usr/include/eigen3/Eigen eigen/Eigen
"${cc[@]}" -Dpico4_ssc_read=unused_base_read -Dpico4_station_get_controller=unused_base_hand \
    -Dpico4_station_close=hand_base_close -c "$here/../pico_sensors.c" -o base.o
"${cc[@]}" -DFRICO_HAND_CLOSE -c "$here/transport.c" -o transport.o
echo '{ global: pico4_cam_*; pico4_ssc_*; pico4_station_*; check_*; prepare_inputs; finish_inputs; duration_ms; local: *; };' >symbols
"${cc[@]}" -shared -Wl,--version-script=symbols transport.o base.o -o tree/lib/sensors.so
"${cpp[@]}" -c host.cpp -o host.o
"${cpp[@]}" -isystem eigen -Wno-return-type-c-linkage -c "$here/observe.cpp" -o observe.o
# Keep the header's inline gravity constants and guards private to the observer.
nm -g --defined-only observe.o | awk '/Gravity/ {print $3, "fixture_" $3}' >constants
llvm-objcopy --redefine-syms=constants observe.o private.o
"${cc[@]}" -rdynamic host.o private.o \
    -Ltree/lib -Wl,--no-as-needed -l:sensors.so "$frame/usr/lib/libstdc++.so.6" \
    -ldl -lm -lpthread -o tree/init
nm -D --defined-only tree/init >exports
comm -12 <(awk '{print $3}' exports | sort) \
    <(nm -D --defined-only tree/driver_monado.so | awk '{print $3}' | sort) >shared
[[ $(wc -l <shared) == 6 && $(grep -Ec '^(pico4_ctrack_|pico4_slam_get_head_pose|_ZN.*(predict_output|pose_at))' shared) == 6 ]]
loader=$frame/usr/lib/ld-linux-aarch64.so.1
cp "$loader" tree/lib/
for elf in tree/init tree/driver_monado.so; do
    qemu-aarch64 "$loader" --library-path "$frame/usr/lib:$providers/usr/lib:tree/lib" --list "$elf" >deps
    while read -r name arrow path rest; do
        if [[ $arrow == '=>' && $path == /* && $name != */* ]]; then cp -L "$path" "tree/lib/$name"; fi
    done <deps
done
cc -std=c11 -O2 -c src/pico4_tcam.c
flags=(-std=c++17 -O2 -ffp-contract=off -pthread -ffunction-sections -fdata-sections
       -isystem /usr/include/eigen3 -isystem sdk -Isrc)
for part in model calib imu; do
    c++ "${flags[@]}" -c "src/pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" "$here/native.cpp" pico4_*.o -Wl,--gc-sections -lcjson -o native
