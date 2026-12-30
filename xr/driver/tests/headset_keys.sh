#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Private scratch only. Boot a diskless virt guest with no host devices or network.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
kernel=$(realpath "${1:?Phoenix Image}")
frame=$(realpath "${2:?restored Frame root}")
providers=$(realpath "${3:?Frame provider overlay}")
plugin=$(realpath "${4:?frame-pico driver_monado.so}")
sdk=$(realpath "${5:?directory with openvr/openvr_driver.h and pico4-monado headers}")
board=$(realpath "${6:?PICO board overlay}")
pin=77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a
case ${7:-} in
    --ipd-delayed|--ipd-absent) pin=ce4258399cb6ec2907d37b20d7d435d8c9315fcb57335413c41eb9078d3cea26 ;;
    --ipd-baseline) ;;
    --ipd-*) exit 2 ;;
esac
echo "$pin  $plugin" | sha256sum -c -
echo "3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  $sdk/openvr/openvr_driver.h" | sha256sum -c -
echo "95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  $sdk/pico4-monado/pico4_ssc.h" | sha256sum -c -
echo "57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  $sdk/pico4-monado/pico4_station.h" | sha256sum -c -
python3 -I - "$frame" "$board" <<'PY'
import json, sys
from pathlib import Path
inputs = Path(sys.argv[2]) / "usr/share/steamvr-monado/resources/input"
profile = json.loads((inputs / "pico4_hmd_profile.json").read_text())
action_file = Path(sys.argv[1]) / "opt/steamvr/resources/config/vrcompositor_actions.json"
actions = {a["name"]: a["type"] for a in json.loads(action_file.read_text())["actions"]}
app = "openvr.component.vrcompositor"
url, = (b["binding_url"] for b in profile["default_bindings"] if b["app_key"] == app)
assert url == "pico4_hmd_vrcompositor_bindings.json"
data = json.loads((inputs / url).read_text())
assert data["app_key"] == app and data["controller_type"] == profile["controller_type"] == "pico4_hmd"
for group, key, action in [
    ("lasermouse", "pose/raw", "Pointer"),
    ("lasermouse", "input/volume_up", "LeftClick"),
    ("lasermouse_secondary", "input/head_control", "SwitchLaserHand"),
    ("lasermouse_secondary", "input/volume_up", "SwitchLaserHand"),
    ("system", "input/volume_down", "ToggleDashboard"),
]:
    pose = key.startswith("pose/")
    dest = f"/actions/{group}/in/{action}"
    assert actions[dest] == ("pose" if pose else "boolean")
    source = profile["input_source"]["/" + key]
    assert source["type"] == "pose" if pose else source["click"]
    entries = data["bindings"]["/actions/" + group]["poses" if pose else "sources"]
    assert any(e["path"] == "/user/head/" + key and
               (e if pose else e["inputs"]["click"])["output"] == dest for e in entries)
print("PICO HMD profile matches Frame compositor actions")
PY
box=$(mktemp -d)
trap 'rm -rf -- "$box"' EXIT
cd "$box"
umask 022  # Guest UID 1000 must traverse the staged runtime inside private scratch.
mkdir -p tree/{usr/lib,dev/input,home,sys/class/remoteproc/remoteproc0}
ln -s usr/lib tree/lib
touch tree/frico-key-guest
marker='HEADKEY PASS'
if [[ ${7:-} == --panel ]]; then
    marker='PANEL PASS'
    mkdir -p tree/sys/class/backlight/pico4-panel
    printf 4 >tree/sys/class/backlight/pico4-panel/bl_power
fi
echo slpi > tree/sys/class/remoteproc/remoteproc0/name
flags=()
if [[ ${7:-} == --mcu || ${7:-} == --ipd-* ]]; then
    flags=(-DFRICO_MCU_TEST)
    marker='MCU PASS'
    echo "0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc  $kernel" | sha256sum -c -
    echo "81899ac36a3ca784da208b1426e6e6f7fe777ebc6ece8c99eda84e97acf892cd  $board/usr/bin/pico4-fan" | sha256sum -c -
    mkdir -p tree/{run,proc,dev/pts,usr/bin,sys/class/thermal,tmp}
    ln -s usr/bin tree/bin
    cp "$frame/usr/bin/"{bash,env,python3.12} "$board/usr/bin/pico4-fan" tree/usr/bin/
    ln -s bash tree/usr/bin/sh
    ln -s python3.12 tree/usr/bin/python3
    cp "$here/../../../bringup/power/overlay/usr/lib/systemd/system-sleep/pico4-fan" tree/hook
    cp "$here/mcu_guest.py" tree/mcu.py
    if [[ $7 == --ipd-* ]]; then echo "${7#--ipd-}" >tree/scenario; fi
    (cd "$frame/usr/lib" && tar --exclude=site-packages --exclude=__pycache__ -cf - python3.12) |
        tar -xf - -C tree/usr/lib
fi
zig c++ -target aarch64-linux-gnu.2.39 -O2 -std=c++17 -fno-exceptions -fno-rtti \
    "${flags[@]}" -isystem "$sdk" -isystem "$sdk/pico4-monado" -c "$here/headset_keys.cpp" -o test.o
zig cc -target aarch64-linux-gnu.2.39 test.o -ldl -lpthread -rdynamic -o tree/init
install -m 0755 "$plugin" tree/driver_monado.so
loader=$frame/usr/lib/ld-linux-aarch64.so.1
cp "$loader" tree/lib/
elfs=(tree/init tree/driver_monado.so)
if [[ $marker == 'MCU PASS' ]]; then
    elfs+=(tree/usr/bin/{bash,env,python3.12} tree/usr/lib/python3.12/lib-dynload/{zlib,_bz2,_lzma}.*.so)
fi
for elf in "${elfs[@]}"; do
    qemu-aarch64 "$loader" --library-path "$frame/usr/lib:$providers/usr/lib" --list "$elf" >deps
    while read -r name arrow path rest; do
        if [[ $arrow == '=>' && $path == /* && $name != */* ]]; then cp -L "$path" "tree/lib/$name"; fi
    done <deps
done
(cd tree && find . -print0 | cpio -0 -o -H newc --owner=0:0) > initrd
timeout 90 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=multi -smp 2 -m 1024 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -kernel "$kernel" -initrd initrd \
    -append 'rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 quiet' | tee result
grep -q "^$marker" result
