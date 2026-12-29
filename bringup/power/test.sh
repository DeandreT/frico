#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run on x86-64 against extracted ARM64 userspace; no host bus or devices.
set -euo pipefail
frame=$(realpath "${1:?Frame root}")
board=$(realpath "${2:?board target overlay}")
layer=$(realpath "${3:?staged power overlay}")
here=$(dirname "$(realpath "$0")")
python3 -IB "$here/test_powerkey.py" "$layer/usr/libexec/pico4/powerkey"
box=$(mktemp -d)
trap 'rm -rf -- "$box"' EXIT
cd "$box"
mkdir -p usr/{bin,libexec/pico4} sys/class/power_supply/battery sys/firmware/devicetree/base run
cp -a "$layer/." .
cp "$board/usr/bin/pico4-fan" usr/bin/
cp "$board"/usr/libexec/pico4/status-led usr/libexec/pico4/
for name in fan battery-guard powerkey status-led; do
    svc=pico4-$name.service
    unit=usr/lib/systemd/system/$svc
    [[ etc/systemd/system/multi-user.target.wants/$svc -ef $unit ]]
    exe=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$unit")
    [[ -n $exe && -x .$exe ]]
done
for name in charger fan-control power-monitor led-control typec-logger; do
    [[ $(readlink "etc/systemd/system/deckard-$name.service") == /dev/null ]]
done
[[ $(readlink etc/systemd/user/steamos-powerbuttond.service) == /dev/null ]]
[[ -x usr/lib/systemd/system-sleep/pico4-fan ]]
# Verify against stock units without copying the Frame filesystem.
mkdir -p verify/{usr/lib/systemd,etc/systemd}
cp -a "$frame/usr/lib/systemd/system" verify/usr/lib/systemd/
cp -a "$frame/etc/systemd/system" verify/etc/systemd/
cp -a usr/lib/systemd/system/. verify/usr/lib/systemd/system/
cp -a etc/systemd/system/. verify/etc/systemd/system/
cp -a usr/libexec verify/usr/
mkdir -p verify/usr/bin
cp usr/bin/pico4-fan verify/usr/bin/
systemd-analyze --root="$box/verify" --generators=no --man=no verify pico4-{fan,battery-guard,powerkey,status-led}.service

printf 'pico,phoenix\0qcom,sm8250\0' > sys/firmware/devicetree/base/compatible
cat > usr/bin/systemctl <<'EOF'
#!/usr/bin/bash
echo "$*" >> /run/calls
EOF
chmod +x usr/bin/systemctl
isolated=(bwrap --unshare-all --die-with-parent --clearenv
    --bind "$box" / --dev /dev --proc /proc
    --ro-bind /usr/lib /host --symlink host /lib64
    --setenv LD_LIBRARY_PATH /host --ro-bind /usr/bin/bash /usr/bin/bash
    --ro-bind /usr/bin/qemu-aarch64 /qemu
    --ro-bind "$frame/usr/lib" /arm/usr/lib --symlink usr/lib /arm/lib
    --ro-bind "$frame/usr/bin/python3.12" /arm/usr/bin/python3.12
    --setenv PYTHONHOME /arm/usr)
bat=sys/class/power_supply/battery
# Each confirmed danger must work even if the other channels are absent.
for reading in 'capacity 0' 'temp 591'; do
    read -r field value <<<"$reading"
    echo "$value" > "$bat/$field"
    timeout 12 "${isolated[@]}" /qemu /usr/libexec/pico4/battery-guard
    [[ $(<run/calls) == '--no-block poweroff' ]]
    rm "$bat/$field" run/calls
done
# Boot the real fan entry point with delayed UART availability. The namespace
# has no ttyHS1. The controller must keep trying and publish the actual error.
mkdir -p sys/class/thermal/thermal_zone0
echo cpu0-thermal > sys/class/thermal/thermal_zone0/type
echo 96000 > sys/class/thermal/thermal_zone0/temp
rc=0
timeout -k 2 4 "${isolated[@]}" /qemu -L /arm /arm/usr/bin/python3.12 -B -s \
    /usr/bin/pico4-fan run || rc=$?
[[ $rc == 124 ]]
timeout 12 "${isolated[@]}" /qemu -L /arm /arm/usr/bin/python3.12 -B -s - <<'PY'
import fcntl, json, runpy, termios
from pathlib import Path
from types import SimpleNamespace

fan = SimpleNamespace(**runpy.run_path('/usr/bin/pico4-fan'))
key = SimpleNamespace(**runpy.run_path('/usr/libexec/pico4/powerkey'))
runpy.run_path('/usr/libexec/pico4/status-led')
boot = json.loads(Path('/run/pico4-fan/state.json').read_text())
assert boot['target'] == 100 and boot['error'] and boot['rpm'] is None
assert boot['sensors']['cpu0-thermal']['now_c'] == 96
button = key.Key()
button.event(1, 0)
assert button.event(0, 0.3) == 'suspend'
button.event(1, 1)
assert button.timeout(3)[1] == 'poweroff'
assert button.event(0, 4) is None

now, temp, rpm = 0, 96000, 4000
duties, actions = [], []
motor = SimpleNamespace(set_duty=duties.append, rpm=lambda: rpm)
daemon = fan.Daemon(fan.Controller(fan.PROFILES['early']),
                    [fan.Sensor('cpu0-thermal', 'temp')], motor, lambda _: temp,
                    clock=lambda: now, power_off=lambda: actions.append('off'))
state = daemon.cycle()
assert state['boost'] and duties == [100] and state['rpm'] == rpm
assert json.loads(Path('/run/pico4-fan/state.json').read_text())['duty'] == 100
daemon.wanted = True
assert daemon.cycle()['sleep'] and duties[-1] == 0
daemon.wanted = False
assert not daemon.cycle()['sleep'] and duties[-1] == 100
rpm = 0
for now in range(10, 120, 10):
    daemon.cycle()
assert not actions
now = 120
daemon.cycle()
assert actions == ['off']
print('ARM64 power fixtures passed')
PY
