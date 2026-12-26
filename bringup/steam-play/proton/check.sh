#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
umask 077
ulimit -c 0
cd "$HOME"
if [[ ${1:-} != inner ]]; then
    [[ $UID == 1000 && $HOME == /home/steamos && -f /run/frico-proton-guest ]]
    [[ $(ls /sys/class/net) == lo && ! -e compat && ! -e .local/share/Steam ]]
    cp /run/{x64.exe,openvr_api.dll,check} .
    echo "ab29257e8e75f8364047ff0a948c44c24f545547d50f4f29688b18fc990b91da  openvr_api.dll" | sha256sum -c -
    mkdir -p .config/openvr
    echo '{"jsonid":"vrpathreg","version":1,"runtime":["/opt/steamvr"]}' >.config/openvr/openvrpaths.vrpath
    export DISPLAY=:0 XAUTHORITY="$XDG_RUNTIME_DIR/auth" LIBGL_ALWAYS_SOFTWARE=true
    touch "$XAUTHORITY"
    xauth add :0 . "$(mcookie)"
    coproc X { exec Xvfb :0 -auth "$XAUTHORITY" -nolisten tcp -noreset -screen 0 1280x800x24 -displayfd 4 4>&1 >/dev/null 2>xlog; }
    server=$X_PID
    read -rt 30 number <&"${X[0]}" || { cat xlog; exit 1; }
    [[ $number == 0 ]]
    xdpyinfo >/dev/null || { cat xlog; exit 1; }
    openbox --sm-disable >wm.log 2>&1 &
    wm=$!
    trap 'kill "$wm" "$server" 2>/dev/null || :' EXIT
    export PRESSURE_VESSEL_FILESYSTEMS_RO=/opt/steamvr
    export STEAM_COMPAT_DATA_PATH="$HOME/compat"
    export STEAM_COMPAT_CLIENT_INSTALL_PATH="$HOME/.local/share/Steam"
    export STEAM_COMPAT_INSTALL_PATH="$HOME"
    export PROTONFIXES_DISABLE=1 PROTON_NO_FSYNC=1
    export WINEDEBUG=-all,err+all,+timestamp,+loaddll
    mkdir compat
    cd SteamLinuxRuntime_4-arm64
    pressure-vessel/bin/pv-verify
    kill -0 "$wm" || { cat "$HOME/wm.log"; exit 1; }
    ./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/bash "$HOME/check" inner "$(readlink /proc/self/ns/mnt)"
    kill -0 "$wm"
    exit 0
fi
. /usr/lib/os-release
[[ $ID:$VERSION_ID:$EUID == steamrt:4:1000 && $VARIANT_ID == com.valvesoftware.steamruntime.platform-arm64-steamrt4 ]]
[[ $BUILD_ID == 4.0.20261110.268882 && $(readlink /proc/self/ns/mnt) != "$2" ]]
[[ -r /opt/steamvr/bin/linuxarm64/vrclient.so ]]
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
