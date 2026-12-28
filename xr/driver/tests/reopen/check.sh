#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Public controls and provider-free archive only. No emulator or guest.
set -euo pipefail
ulimit -c 0
here=$(dirname "$(realpath "$0")")
sdk=$(realpath "${1:?public SDK directory}")
parent=$(realpath "${2:?private build parent}")
work=$(mktemp -d "$parent/reopen.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work" ZIG_GLOBAL_CACHE_DIR="$work/global" ZIG_LOCAL_CACHE_DIR="$work/local"
bash "$here/compose.sh" "$work/src"
cd "$work/src"
sha256sum -c <<EOF
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  $sdk/openvr/openvr_driver.h
95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  $sdk/pico4-monado/pico4_ssc.h
57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  $sdk/pico4-monado/pico4_station.h
EOF
c++ -std=c++17 -O2 -DGENERATED -isystem "$sdk" tests/reopen.cpp -ldl -o control
timeout 10 ./control

# Keep the #759 link commands, transport export list and ABI. No provider input.
mkdir -p tree/usr/lib
ln -s usr/lib tree/lib
target=aarch64-linux-gnu.2.39
cc=(zig cc -target "$target" -fPIC -O2 -I"$sdk/pico4-monado")
echo '{ global: pico4_cam_*; pico4_ssc_*; pico4_station_*; local: *; };' >symbols
"${cc[@]}" -Dpico4_ssc_read=unused_read -Dpico4_station_get_controller=unused_hand \
    -Dpico4_station_close=hand_base_close -c tests/pico_sensors.c -o base.o
"${cc[@]}" -shared -DFRICO_HAND_CLOSE -Wl,--version-script=symbols \
    tests/hand_transport.c base.o -o tree/lib/sensors.so
zig c++ -target "$target" -O2 -std=c++17 -fno-exceptions -fno-rtti \
    -isystem "$sdk" -c tests/reopen.cpp -o host.o
"${cc[@]}" host.o -Ltree/lib -Wl,--no-as-needed -l:sensors.so -ldl -lpthread -o tree/init
for elf in tree/init tree/lib/sensors.so; do
    readelf -h "$elf" >header
    grep -q 'Machine:.*AArch64' header
done
readelf -d tree/init >dynamic
grep -Fq '[sensors.so]' dynamic
! grep -Fq 'driver_monado' dynamic || exit 1
nm -D --defined-only tree/lib/sensors.so >exports
for symbol in pico4_station_motor pico4_station_get_controller pico4_ssc_read pico4_station_close; do
    [[ $(grep -Ec " T $symbol\$" exports) == 1 ]]
done
if grep -q hand_base_close exports; then exit 1; fi
printf '%s\n' init lib usr usr/lib usr/lib/sensors.so >plan
(cd tree && cpio -o -H newc --owner=0:0 <../plan) >partial.cpio
cpio -it <partial.cpio | cmp plan -
echo 'Provider-free ARM64 host and transport plan verified'
