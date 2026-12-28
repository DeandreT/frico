#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run once from empty private storage. No host devices, Valve client or compositor.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
kernel=$(realpath "${1:?Phoenix Image}")
frame=$(realpath "${2:?Frame root}")
providers=$(realpath "${3:?Frame providers}")
plugin=$(realpath "${4:?guarded Frame driver}")
sdk=$(realpath "${5:?driver and PICO headers}")
shared=$(realpath "${6:?public hand transport and scorer directory}")
mkdir tree
mkdir -p tree/{usr/lib,usr/bin,proc,run/user/1000,dev/input,home,sys/class/remoteproc/remoteproc0}
ln -s usr/lib tree/lib
touch tree/run/pico-test
echo slpi >tree/sys/class/remoteproc/remoteproc0/name
install -m644 "$plugin" tree/driver_monado.so
sha256sum -c <<EOF
0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc  $kernel
77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a  tree/driver_monado.so
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  $sdk/openvr/openvr_driver.h
95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  $sdk/pico4-monado/pico4_ssc.h
57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  $sdk/pico4-monado/pico4_station.h
EOF
[[ $(git hash-object "$shared/hand_transport.c") == d19c5c10c117a9120309fc83a800768770a12d15 ]]
host=driver_callbacks
if [[ ${7:-} == unload ]]; then
    host=driver_unload
else
    [[ $# == 6 ]]
    [[ $(git hash-object "$shared/hand_score.py") == e6bc43515efb680de0a02f66fc06425dfd0a217e ]]
    cp "$shared/hand_score.py" tree/
    cp "$here/callback_score.py" tree/score.py
    cp "$here"/callback_{controls,score}.py .
    cp tree/hand_score.py ./hand_score.py
    python3 -IB callback_controls.py
fi

target=aarch64-linux-gnu.2.39
cc=(zig cc -target "$target" -fPIC -O2 -I"$sdk/pico4-monado")
echo '{ global: pico4_cam_*; pico4_ssc_*; pico4_station_*; local: *; };' >symbols
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_hand \
    -Dpico4_station_close=hand_base_close -c "$here/pico_sensors.c" -o base.o
"${cc[@]}" -shared -DFRICO_HAND_CLOSE -Wl,--version-script=symbols \
    "$shared/hand_transport.c" base.o -o tree/lib/sensors.so
zig c++ -target "$target" -O2 -std=c++17 -fno-exceptions -fno-rtti \
    -isystem "$sdk" -c "$here/$host.cpp" -o host.o
"${cc[@]}" host.o -Ltree/lib -Wl,--no-as-needed -l:sensors.so -ldl -lpthread -o tree/init
nm -D --defined-only tree/lib/sensors.so >exports
for symbol in pico4_station_motor pico4_station_get_controller pico4_ssc_read pico4_station_close; do
    [[ $(grep -Ec " T $symbol\$" exports) == 1 ]]
done
if grep -q 'hand_base_close' exports; then exit 1; fi
echo 'Verified motor, controller, SSC and close exports; base close hidden'

elfs=(tree/init tree/driver_monado.so)
if [[ $host == driver_callbacks ]]; then
    cp "$frame/usr/bin/python3.12" tree/usr/bin/
    (cd "$frame/usr/lib" && tar --exclude=site-packages --exclude=__pycache__ -cf - python3.12) |
        tar -xf - -C tree/usr/lib
    elfs+=(tree/usr/bin/python3.12)
fi
loader=$frame/usr/lib/ld-linux-aarch64.so.1
cp "$loader" tree/lib/
for elf in "${elfs[@]}"; do
    qemu-aarch64 "$loader" --library-path "$frame/usr/lib:$providers/usr/lib:tree/lib" --list "$elf" >deps
    while read -r name arrow path rest; do
        if [[ $arrow == '=>' && $path == /* && $name != */* ]]; then cp -L "$path" "tree/lib/$name"; fi
    done <deps
done
chmod -R a+rX tree
(cd tree && find . -print0 | cpio -0 -o -H newc --owner=0:0) >initrd
timeout 150 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=multi -smp 4 -m 1536 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -kernel "$kernel" -initrd initrd \
    -append 'rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 quiet' >result 2>&1
if [[ $host == driver_unload ]]; then
    tr -d '\r' <result | grep '^UNLOAD '
    grep -q '^UNLOAD complete' result
    [[ $(grep -c '^UNLOAD child=0' result) == 2 ]]
    grep -q 'station_close=1 ssc_close=1' result
    [[ $(grep -c '^UNLOAD absent' result) == 2 ]]
    exit 0
fi
tr -d '\r' <result | grep -E '^(CALLBACK |DRIVER |HANDS |target/yaw/)'
tr -d '\r' <result | grep -E '^FIXTURE motor calls [0-9]+$' || :
grep -q '^CALLBACK PASS' result
grep -q 'FIXTURE station close' result
grep -q 'FIXTURE SSC close' result
