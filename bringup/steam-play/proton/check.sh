#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
umask 077
ulimit -c 0
cd "$HOME"
if [[ ${1:-} != inner ]]; then
    [[ $UID == 1000 && $HOME == /home/steamos && -f /run/frico-proton-guest ]]
    [[ ! -e .local/share/Steam ]]
    if [[ ( ${1:-} == gamepad || ${1:-} == gamepad-reuse || ${1:-} == stereo || ${1:-} == mono || ${1:-} == alsa ) && -f /run/no-network ]]; then
        bash /run/no-network
    else
        [[ $(ls /sys/class/net) == lo ]]
    fi
    if [[ ${1:-} == gamepad-reuse ]]; then
        [[ -d compat/pfx && ! -L compat && ! -L compat/pfx && -f compat/pfx/user.reg ]]
        [[ $(sha256sum </run/gamepad.exe) == "$(sha256sum <gamepad.exe)" ]]
    elif [[ ${1:-} == pref-read || ${1:-} == title-reuse ]]; then
        [[ -d compat/pfx && ! -L compat && ! -L compat/pfx && -f compat/pfx/user.reg ]]
        [[ $(</run/challenge) == "$(<compat/pfx/drive_c/frico-preference.txt)" ]]
        [[ $(sha256sum </run/preference.exe) == "$(sha256sum <preference.exe)" ]]
    else
        [[ ! -e compat ]]
        mkdir compat
    fi
    cp /run/check .
    fb=()
    screen=1280x800x24
    if [[ ${1:-} == alsa ]]; then
        [[ ${FRICO_ALSA_VM:-} == loopback && -S $XDG_RUNTIME_DIR/pulse/native ]]
        [[ $(< /proc/asound/card0/id) == Loopback && ! -e /proc/asound/card1 ]]
        [[ $(readlink -f /sys/class/sound/card0/device/driver/module) == /sys/module/snd_aloop ]]
        [[ $(pactl get-default-source) == alsa_input.platform-snd_aloop.* ]]
        export PROTON_USE_XALIA=0
        cp /run/alsa.exe .
    elif [[ ${1:-} == mono ]]; then
        [[ ${FRICO_MONO_VM:-} == isolated && -S $XDG_RUNTIME_DIR/pulse/native ]]
        ! compgen -G '/dev/snd/pcm*' >/dev/null || exit 1
        [[ $(pactl get-default-source) == PICO4_Test_Mono ]]
        export PROTON_USE_XALIA=0
        cp /run/mono.exe .
    elif [[ ${1:-} == stereo ]]; then
        [[ -S $XDG_RUNTIME_DIR/pulse/native ]]
        ! compgen -G '/dev/snd/pcm*' >/dev/null || exit 1
        [[ $(pactl get-default-sink) == auto_null ]]
        export PROTON_USE_XALIA=0
        cp /run/stereo.exe .
    elif [[ ${1:-} == gamepad || ${1:-} == gamepad-reuse ]]; then
        export PROTON_USE_XALIA=0
        if [[ $1 == gamepad ]]; then cp /run/gamepad.exe .; fi
        if [[ ${FRICO_HOGP:-} == cold ]]; then cp /usr/libexec/pad.py .; fi
    elif [[ ${1:-} == title-reuse ]]; then
        export PROTON_USE_XALIA=0
        cp /run/openttd.py .
        mkdir fb
        fb=(-fbdir "$HOME/fb")
    elif [[ ${1:-} == pref-write || ${1:-} == pref-read ]]; then
        export PROTON_USE_XALIA=0
        if [[ $1 == pref-write ]]; then cp /run/preference.exe .; fi
        cp /run/challenge .
    elif [[ ${1:-} == swap12 || ${1:-} == wait12 ]]; then
        export PROTON_USE_XALIA=0
        cp /run/{swap12.exe,d3d12.py} .
        mkdir fb
        screen=320x240x24
        fb=(-fbdir "$HOME/fb" -nocursor)
    elif [[ ${1:-} == d3d12 ]]; then
        export PROTON_USE_XALIA=0
        cp /run/{readback.exe,d3d12.py} .
    elif [[ ${1:-} == openttd || ${1:-} == d3d11 ]]; then
        export PROTON_USE_XALIA=0
        cp "/run/$1.py" .
        mkdir fb
        fb=(-fbdir "$HOME/fb")
        if [[ $1 == d3d11 ]]; then
            screen=320x240x24
            fb+=(-nocursor)
            cp /run/{orbit.exe,challenge} .
        fi
    else
        cp /run/{x64.exe,openvr_api.dll} .
        echo "ab29257e8e75f8364047ff0a948c44c24f545547d50f4f29688b18fc990b91da  openvr_api.dll" | sha256sum -c -
        mkdir -p .config/openvr
        echo '{"jsonid":"vrpathreg","version":1,"runtime":["/opt/steamvr"]}' >.config/openvr/openvrpaths.vrpath
        export PRESSURE_VESSEL_FILESYSTEMS_RO=/opt/steamvr
    fi
    export DISPLAY=:0 XAUTHORITY="$XDG_RUNTIME_DIR/auth" LIBGL_ALWAYS_SOFTWARE=true
    touch "$XAUTHORITY"
    xauth add :0 . "$(mcookie)"
    coproc X { exec Xvfb :0 -auth "$XAUTHORITY" -nolisten tcp -noreset -screen 0 "$screen" "${fb[@]}" -displayfd 4 4>&1 >/dev/null 2>xlog; }
    server=$X_PID
    read -rt 30 number <&"${X[0]}" || { cat xlog; exit 1; }
    [[ $number == 0 ]]
    xdpyinfo >/dev/null || { cat xlog; exit 1; }
    openbox --sm-disable >wm.log 2>&1 &
    wm=$!
    trap 'kill "$wm" "$server" 2>/dev/null || :' EXIT
    if [[ ${1:-} == alsa ]]; then
        trap 'kill "$wm" "$server" 2>/dev/null || :; wait "$wm" "$server" 2>/dev/null || :' EXIT
    fi
    export STEAM_COMPAT_DATA_PATH="$HOME/compat"
    export STEAM_COMPAT_CLIENT_INSTALL_PATH="$HOME/.local/share/Steam"
    export STEAM_COMPAT_INSTALL_PATH="$HOME"
    export PROTONFIXES_DISABLE=1 PROTON_NO_FSYNC=1
    export WINEDEBUG=-all,err+all,+timestamp,+loaddll
    cd SteamLinuxRuntime_4-arm64
    pressure-vessel/bin/pv-verify
    kill -0 "$wm" || { cat "$HOME/wm.log"; exit 1; }
    ./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/bash "$HOME/check" inner "$(readlink /proc/self/ns/mnt)" "${1:-}"
    echo RUNTIME-EXIT=0
    kill -0 "$wm"
    exit 0
fi
. /usr/lib/os-release
[[ $ID:$VERSION_ID:$EUID == steamrt:4:1000 && $VARIANT_ID == com.valvesoftware.steamruntime.platform-arm64-steamrt4 ]]
[[ $BUILD_ID == 4.0.20261110.268882 && $(readlink /proc/self/ns/mnt) != "$2" ]]
echo "ARM64 $VARIANT_ID $BUILD_ID uid=$EUID"
python3 - <<'PY'
import ctypes
x = ctypes.CDLL("libX11.so.6")
x.XOpenDisplay.restype = ctypes.c_void_p
display = x.XOpenDisplay(None)
if not display:
    raise SystemExit("Container X11 connection failed")
x.XCloseDisplay(ctypes.c_void_p(display))
print("X11 connected")
PY
p=$HOME/UMU-Proton-11.0-2e-aarch64
[[ ! -v SteamGameId && ! -v SteamAppId && ! -v UMU_ID ]]
echo "196712088843f8b29e8d5c73f68df509aa414213d5cc030590613ba1b381674e  $p/proton" | sha256sum -c -
if [[ ${3:-} == stereo || ${3:-} == gamepad || ${3:-} == gamepad-reuse || ${3:-} == openttd || ${3:-} == title-reuse || ${3:-} == d3d11 || ${3:-} == d3d12 || ${3:-} == swap12 || ${3:-} == wait12 || ${3:-} == pref-write || ${3:-} == pref-read ]]; then
    for dep in libedit.so.0 libSPIRV-Tools.so libxcb-keysyms.so.1; do
        if [[ -f /run/host/usr/lib/$dep && $3 != pref-read && $3 != title-reuse && $3 != gamepad-reuse ]]; then ln -s "/run/host/usr/lib/$dep" sw/; fi
    done
    export LD_LIBRARY_PATH="$HOME/sw${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LIBGL_DRIVERS_PATH="$HOME/sw" LP_NUM_THREADS=2
    sed "s|/usr/lib/libvulkan_lvp.so|$HOME/sw/libvulkan_lvp.so|" \
        sw/lvp_icd.aarch64.json >lvp.json
    export VK_DRIVER_FILES="$HOME/lvp.json" VK_ICD_FILENAMES="$HOME/lvp.json"
    python3 - <<'PY'
import ctypes
import os
for name in ("swrast_dri.so", "libvulkan_lvp.so"):
    try:
        ctypes.CDLL(os.path.expanduser("~/sw/" + name))
        print("Loaded", name)
    except OSError as error:
        print("Software driver unavailable:", error)
PY
fi
if [[ ${3:-} == stereo || ${3:-} == mono || ${3:-} == alsa ]]; then
    [[ ! -v WINEDLLOVERRIDES ]]
    if [[ $3 == alsa ]]; then
        [[ ${FRICO_ALSA_VM:-} == loopback && $(< /proc/asound/card0/id) == Loopback && ! -e /proc/asound/card1 ]]
    else
        ! compgen -G '/dev/snd/pcm*' >/dev/null || exit 1
    fi
    export WINEPREFIX="$HOME/compat/pfx"
    target='Z:\home\steamos\'"$3.exe"
    path=$(timeout -k 5 300 "$p/proton" getcompatpath "$HOME/$3.exe" 2>bootstrap.log)
    [[ ${path%$'\r'} == "$target" ]]
    timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
    echo BOOTSTRAP-DRAINED
    export WINEDEBUG="$WINEDEBUG,+process,+steam"
    rc=0
    timeout -k 5 300 "$p/proton" waitforexitandrun "$target" >"$3.log" 2>&1 || rc=$?
    echo "WRAPPER-EXIT $rc"
    timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w
    echo "${3^^}-DRAINED"
    grep -HiE 'err:service|Loaded .*\\(steam.exe|stereo.exe|mono.exe|alsa.exe|winepulse.drv)|exit_code .*process_exiting 1' bootstrap.log "$3.log" || :
    report="$WINEPREFIX/drive_c/render.log"
    if [[ $3 != stereo ]]; then report="$WINEPREFIX/drive_c/capture.log"; fi
    cat "$report"
    [[ $rc == 0 ]]
    grep -q '^WASAPI-DONE' "$report"
    exit 0
fi
if [[ ${3:-} == gamepad || ${3:-} == gamepad-reuse ]]; then
    [[ ! -v WINEDLLOVERRIDES && ! -v SDL_GAMECONTROLLERCONFIG ]]
    export WINEPREFIX="$HOME/compat/pfx"
    [[ $FRICO_EVENT =~ ^/dev/input/event[0-9]+$ && -c $FRICO_EVENT ]]
    python3 - <<'PY'
import os
fd = os.open(os.environ["FRICO_EVENT"], os.O_RDONLY | os.O_NONBLOCK)
if os.fstat(fd).st_rdev != int(os.environ["FRICO_RDEV"]):
    raise SystemExit("Wrong event device")
os.close(fd)
print("RUNTIME-EVENT", os.environ["FRICO_EVENT"], os.environ["FRICO_RDEV"])
PY
    target='Z:\home\steamos\gamepad.exe'
    logs=()
    if [[ $3 == gamepad ]]; then
        path=$(timeout -k 5 300 "$p/proton" getcompatpath "$HOME/gamepad.exe" 2>bootstrap.log)
        [[ ${path%$'\r'} == "$target" ]]
        timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
        echo BOOTSTRAP-DRAINED
        logs+=(bootstrap.log)
    fi
    stat -c 'PREFIX %i %u %n' "$WINEPREFIX"
    export WINEDEBUG="$WINEDEBUG,+process,+steam,+winebus,+plugplay,+pid,+service,+ntoskrnl"
    if [[ ${FRICO_HOGP:-} == cold ]]; then
        python3 -Bu - <<'PY' &
from pathlib import Path
import os
import time
import pad
if os.getenv("FRICO_HOT") == "1":
    pad.read_pad(runtime=True, windows=True, held=True, signal=lambda state: Path("container-" + state).touch())
    for _ in range(900):
        if Path("replacement").is_file():
            break
        if Path("wrapper-done").exists():
            raise SystemExit("Client ended during disconnect")
        time.sleep(0.1)
    name, number = Path("replacement").read_text().split()
    if not name.startswith("event") or not name[5:].isdigit():
        raise SystemExit("Invalid event node")
    os.environ.update(FRICO_EVENT="/dev/input/" + name, FRICO_RDEV=number)
    pad.read_pad(runtime=True, windows=True, signal=lambda state: Path("back-" + state).touch())
    raise SystemExit(0)
pad.read_pad(runtime=True, windows=True, signal=lambda state: Path("container-" + state).touch())
PY
        observer=$!
        for ((i=0; i<150; i++)); do
            [[ ! -f container-OPEN ]] || break
            kill -0 "$observer"
            sleep 0.1
        done
        [[ -f container-OPEN ]]
    fi
    rc=0
    echo CLOCK-START
    timeout -k 5 300 "$p/proton" waitforexitandrun "$target" >"$3.log" 2>&1 || rc=$?
    echo "WRAPPER-EXIT $rc"
    timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w
    echo GAMEPAD-DRAINED
    if [[ ${FRICO_HOGP:-} == cold ]]; then
        touch wrapper-done
        wait "$observer" || rc=1
        if [[ ${FRICO_HOT:-} == 1 ]]; then
            [[ -f back-CENTERED && -f container-GONE ]] || rc=1
        else
            [[ -f container-CENTERED ]] || rc=1
        fi
    fi
    grep -HiE 'err:|Loaded .*\\(steam|gamepad)\.exe|Running command|exit_code .*process_exiting 1|IoSetDeviceInterfaceState.*IG_|(Loaded|Unloaded module) .*\\(winebus|winexinput)\.sys|process_send_start_message .*L"(PlugPlay|winebus|wineusb|winebth)"|service_start returning|starting service group|service_handler shutting down|service group .*stopped|control dispatcher exited' "${logs[@]}" "$3.log" || :
    cat "$WINEPREFIX/drive_c/pad.log"
    if [[ ${FRICO_HOT:-} == 1 ]]; then
        [[ $rc == 0 && -f $WINEPREFIX/drive_c/back-centered ]]
    else
        [[ $rc == 0 && -f $WINEPREFIX/drive_c/centered ]]
    fi
    exit 0
fi
if [[ ${3:-} == pref-write || ${3:-} == pref-read ]]; then
    export WINEPREFIX="$HOME/compat/pfx"
    [[ ! -v WINEDLLOVERRIDES && ! -v FRICO_WRITE ]]
    value=$(<challenge)
    [[ $value =~ ^[0-9a-f]{32}$ ]]
    if [[ $3 == pref-write ]]; then
        target=$(timeout -k 5 300 "$p/proton" getcompatpath "$HOME/preference.exe" 2>bootstrap.log)
        [[ ${target%$'\r'} == 'Z:\home\steamos\preference.exe' ]]
        timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
        export FRICO_WRITE=1
    fi
    stat -c 'PREFIX %i %u %a %n' "$WINEPREFIX" "$WINEPREFIX/drive_c"
    if [[ -e $WINEPREFIX/savereg.tmp ]]; then stat "$WINEPREFIX/savereg.tmp"; fi
    export FRICO_VALUE="$value" WINEDEBUG="$WINEDEBUG,+process,+steam"
    rc=0
    timeout -k 5 300 "$p/proton" waitforexitandrun 'Z:\home\steamos\preference.exe' >"$3.log" 2>&1 || rc=$?
    echo "$3 WRAPPER-EXIT $rc"
    timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w
    echo PREFIX-DRAINED
    stat -c 'PREFIX %i %u %a %n' "$WINEPREFIX" "$WINEPREFIX/drive_c"
    grep -Ei 'Loaded .*\\(steam|preference)\.exe|Running command|exit_code .*process_exiting 1|err:|could not save registry' "$3.log" || :
    if [[ -e $WINEPREFIX/savereg.tmp ]]; then stat "$WINEPREFIX/savereg.tmp"; fi
    [[ $rc == 0 ]]
    cmp challenge "$WINEPREFIX/drive_c/frico-preference.txt"
    grep -Fqx "\"Preference\"=\"$value\"" "$WINEPREFIX/user.reg"
    echo "$3 PREFERENCE-PASS"
    exit 0
fi
if [[ ${3:-} == d3d12 || ${3:-} == swap12 || ${3:-} == wait12 ]]; then
    exe=readback.exe
    if [[ $3 != d3d12 ]]; then exe=swap12.exe; fi
    target=$(timeout -k 5 300 "$p/proton" getcompatpath "$HOME/$exe" 2>bootstrap.log)
    [[ ${target%$'\r'} == 'Z:\home\steamos\'"$exe" ]]
    export WINEPREFIX="$HOME/compat/pfx"
    timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
    echo BOOTSTRAP-DRAINED
    if [[ $3 == swap12 ]]; then
        # Observe DLL resolution only; no device or presentation in this control.
        [[ ! -v WINEDLLOVERRIDES ]]
        FRICO_LOAD_ONLY=1 timeout -k 5 180 "$p/proton" runinprefix "${target%$'\r'}" >plain.log 2>&1
        echo PLAIN-LOAD
        grep -Ei 'Loaded .*\\(d3d12(core)?|dxgi)\.dll' plain.log
        timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
        echo PLAIN-DRAINED
    fi
    rc=0
    export VKD3D_DEBUG=info
    if [[ $3 == wait12 ]]; then
        [[ ! -v WINEDLLOVERRIDES && ! -v PROTON_USE_WINED3D && ! -v FRICO_LOAD_ONLY ]]
        export WINEDEBUG="$WINEDEBUG,+explorer,+steam,+process"
        python3 -u d3d12.py "$p" "${target%$'\r'}" waitforexitandrun || rc=$?
        grep -Ei 'Loaded .*\\(steam|swap12)\.exe|desktop message loop|Running command|exit_code .*process_exiting 1|failed to create process' readback.log | tail -24 || :
    else
        # Carry setup_prefix's native preferences into the separate runinprefix.
        WINEDLLOVERRIDES='dxgi,d3d12,d3d12core=n' \
            python3 -u d3d12.py "$p" "${target%$'\r'}" || rc=$?
    fi
    grep -Ei 'd3d12|dxgi.dll|winevulkan|llvmpipe|vkd3d-proton - build|failed|err:' readback.log | tail -35 || :
    if ! timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w; then
        echo D3D12-DRAIN-FAILED
        for exe in /proc/[0-9]*/exe; do
            if [[ $(readlink "$exe") == "$p/"* ]]; then
                echo "$exe $(cat "${exe%/exe}/comm")"
            fi
        done
        exit 1
    fi
    echo D3D12-DRAINED
    [[ $rc == 0 ]]
    if grep -Ei 'device.lost|device removed|submission failed|VK_ERROR_DEVICE_LOST' readback.log; then exit 1; fi
    exit 0
fi
if [[ ${3:-} == d3d11 ]]; then
    target=$(timeout -k 5 300 "$p/proton" getcompatpath "$HOME/orbit.exe" 2>bootstrap.log)
    [[ ${target%$'\r'} == 'Z:\home\steamos\orbit.exe' ]]
    export WINEPREFIX="$HOME/compat/pfx"
    timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
    echo BOOTSTRAP-DRAINED
    cp challenge "$WINEPREFIX/drive_c/"
    rc=0
    # runinprefix skips setup_prefix and its per-process DXVK preferences.
    export DXVK_LOG_LEVEL=info
    WINEDLLOVERRIDES='dxgi,d3d11=n' python3 -u d3d11.py "$p" "${target%$'\r'}" || rc=$?
    grep -Ei 'DXVK:|D3D11:|llvmpipe|err:|failed|device.lost|d3d11.dll|dxgi.dll|winevulkan' orbit.log | tail -35 || :
    timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w
    echo D3D11-DRAINED
    [[ $rc == 0 ]]
    grep -F 'D3D11: presented' orbit.log
    grep -F 'DXVK: v' orbit.log
    grep -Fi llvmpipe orbit.log
    if grep -Ei 'device.lost|device removed|submission failed|VK_ERROR_' orbit.log; then exit 1; fi
    exit 0
fi
if [[ ${3:-} == openttd || ${3:-} == title-reuse ]]; then
    sha256sum -c - <<'EOF'
90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7  title/openttd.exe
9389bcb0807058c80bd95121e978f05d9ef86b4b1bc3ac2da8da8bb02456043c  title/baseset/opengfx-8.0.tar
970cffbc340c93401427555fefe7d9265491d53bfb7543ca0168e14413589ef4  title/baseset/opntitle.dat
EOF
    cd title
    export WINEPREFIX="$HOME/compat/pfx"
    if [[ $3 == title-reuse ]]; then
        [[ ! -v WINEDLLOVERRIDES && ! -v PROTON_USE_WINED3D && ! -e $WINEPREFIX/drive_c/openttd.cfg ]]
        target='Z:\home\steamos\title\openttd.exe'
        export WINEDEBUG="$WINEDEBUG,+process,+steam"
        stat -c 'PREFIX %i %n' "$WINEPREFIX" "$WINEPREFIX/drive_c"
    else
        target=$(timeout -k 5 300 "$p/proton" getcompatpath "$PWD/openttd.exe" 2>../bootstrap.log)
        [[ ${target%$'\r'} == 'Z:\home\steamos\title\openttd.exe' ]]
        timeout -k 5 75 "$p/files/bin-arm64/wineserver" -w
        echo BOOTSTRAP-DRAINED
        export WINEDEBUG=-all,err+all,+timestamp,+loaddll,+explorer,+x11drv,+module
    fi
    rc=0
    python3 -u ../openttd.py "$p" "${target%$'\r'}" "$3" || rc=$?
    if [[ $rc != 0 ]]; then
        echo "Title observer failed: $rc"
        cp ../fb/Xvfb_screen0 ../title.xwd
        tail -12 ../title.log
        grep -iE 'winex11|winewayland|load_graphics_driver|desktop message loop|exception|libGL error|failed to load' ../title.log | tail -35 || :
    fi
    grep -Ei 'err:|warn:|openttd.exe|fex.dll|fatal|exception' ../title.log | tail -16 || :
    timeout -k 5 120 "$p/files/bin-arm64/wineserver" -w
    echo TITLE-DRAINED
    if [[ $3 == title-reuse ]]; then
        grep -Ei 'Loaded .*\\(steam|openttd)\.exe|Running command|exit_code .*process_exiting 1|flush|could not save registry' ../title.log
        cmp ../challenge "$WINEPREFIX/drive_c/frico-preference.txt"
        grep -Fqx "\"Preference\"=\"$(<../challenge)\"" "$WINEPREFIX/user.reg"
        echo TITLE-PREFERENCES-RETAINED
    fi
    exit "$rc"
fi
[[ -r /opt/steamvr/bin/linuxarm64/vrclient.so ]]
control=0
env -u STEAM_COMPAT_DATA_PATH "$p/proton" runinprefix 'Z:\home\steamos\x64.exe' >control.log 2>&1 || control=$?
[[ $control == 1 && ! -e compat/pfx ]]
grep -F "No compat data path?" control.log
echo "CONTROL=$control"
result=compat/pfx/drive_c/result.txt
timeout -k 5 300 "$p/proton" getcompatpath "$HOME/x64.exe" >path.log 2>bootstrap.log ||
    { tail -20 bootstrap.log; exit 1; }
target=$(tr -d '\r' <path.log)
[[ $target == 'Z:\home\steamos\x64.exe' ]]
[[ -f compat/pfx/system.reg && ! -e $result ]]
echo BOOTSTRAPPED
WINEPREFIX="$HOME/compat/pfx" timeout 75 "$p/files/bin-arm64/wineserver" -w
echo BOOTSTRAP-DRAINED
export FRICO_CHALLENGE=$RANDOM$RANDOM
expected=$(tr 0123456789 9876543210 <<<"$FRICO_CHALLENGE")
mkfifo ready
python3 - "$p" <<'PY' &
import ctypes, os, pathlib, signal, sys
signal.alarm(310)
libc = ctypes.CDLL(None)
fd = libc.inotify_init()
if libc.inotify_add_watch(fd, b"compat/pfx/drive_c", 8) < 0:
    raise SystemExit(1)
with open("ready", "w") as ready:
    print("watching", file=ready)
while b"result.txt\0" not in os.read(fd, 65536):
    pass
wine = pathlib.Path(sys.argv[1]) / "files/lib/wine"
required = {
    "/home/steamos/x64.exe", "/home/steamos/openvr_api.dll",
    str(wine / "aarch64-windows/libarm64ecfex.dll"),
    str(wine / "aarch64-windows/vrclient_x64.dll"),
    str(wine / "aarch64-unix/vrclient_x64.so"),
    str(wine / "aarch64-unix/ntdll.so"),
}
for m in pathlib.Path("/proc").glob("[0-9]*/maps"):
    try:
        paths = {line.split(maxsplit=5)[-1].strip() for line in m.read_text().splitlines()}
    except OSError:
        continue
    if required <= paths:
        print("LIVE", m)
        for path in sorted(required):
            print("MAP", path)
        if "/opt/steamvr/bin/linuxarm64/vrclient.so" in paths:
            raise SystemExit("Unexpected native VR connection path")
        break
else:
    raise SystemExit(1)
PY
watch=$!
read -rt 10 state <>ready
[[ $state == watching ]]
rc=0
timeout -k 5 300 "$p/proton" runinprefix "$target" >app.log 2>&1 || rc=$?
echo "LAUNCH=$rc"
grep -F 'err:vrclient:get_vulkan_extensions_from_registry' app.log || :
cat "$result" || :
if [[ ! -f $result ]]; then kill "$watch" 2>/dev/null || :; exit 1; fi
mapped=0
wait "$watch" || mapped=$?
echo "MAP-STATUS=$mapped"
verified=0
if [[ $rc == 37 && $mapped == 0 ]] &&
    grep -Fx "X64=$expected" "$result" &&
    grep -Fx FACTORY "$result" &&
    grep -Fx OPENVR=105 "$result" &&
    grep -F 'err:vrclient:get_vulkan_extensions_from_registry' app.log | grep -F 'status 0x2'; then
    echo "CHALLENGE-PASS input=$FRICO_CHALLENGE"
    verified=1
fi
drain() {
    WINEPREFIX="$HOME/compat/pfx" timeout -k 5 "$1" "$p/files/bin-arm64/wineserver" -w
}
clients() {
    for exe in /proc/[0-9]*/exe; do
        if [[ $(readlink "$exe") == "$p/"* ]]; then
            echo "$exe $(cat "${exe%/exe}/comm")"
        fi
    done
}
if drain 30; then
    echo "Passive drain"
else
    [[ $? == 124 ]]
    clients
    echo "Requesting clean session end"
    timeout -k 5 90 "$p/proton" runinprefix wineboot.exe -e -s >end.log 2>&1 ||
        { tail -16 end.log; clients; exit 1; }
    echo "Session ended"
    drain 120 || { clients; exit 1; }
fi
[[ -z $(clients) ]]
echo DRAINED
[[ $verified == 1 ]]
echo PROTON-X64-PASS
