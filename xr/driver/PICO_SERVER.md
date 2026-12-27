# Production PICO driver under a private Valve server

This guest-only test connects a public background OpenVR client to the
installed ARM64 `vrserver`. It uses the production `frame-pico` plugin.
Keep all images, libraries, logs and guest files private. Do not install
these fixtures in a board image or an existing guest.

## Prepare two independent boots

Use a new private initramfs directory `$T` with `bin`, `proc`, `dev`, `sys`,
`base`, `guest`, and `add/run` directories. Use the Phoenix `Image` with
evdev and uinput, the authorized Frame Btrfs `rootfs-A` containing the stock
runtime and Xvfb, and its static BusyBox as `$T/bin/busybox`. The guest runs
as `steamos` with the Frame input group (994). It does not start Steam, a
compositor, a login session or the board's sensor services.

In `$T/add`, preserve the paths of the board's `usr/share/pico4`,
`usr/share/pico4-basalt`, `usr/lib/libbasalt.so*`, and the `resources` and
`driver.vrdrivermanifest` under `usr/share/steamvr-monado`. Add the original
[Frame providers and guarded driver](OPENVR_LIFECYCLE.md#steam-frame-system-image),
sensor overlay and private session layer with `60-pico4-env.conf` and
controller remapping. Use only trusted, guest-local copies. The guest checks
the production plugin against the checksum file before starting the server.

Use the pinned `openvr_capi.h` from the [controller fixture](OPENVR_LIFECYCLE.md)
and the same `$SDK/pico4-monado` headers as `headset_keys.sh`. From the repo:

```bash
tests=xr/driver/tests
run="$T/add/run"
install -m755 "$tests/pico_server_init.sh" "$T/init"
install -m755 "$tests/pico_server.sh" "$run/session"
install -m644 "$tests/pico_process.py" "$run/process.py"
install -m644 "$tests/pico_actions.json" "$run/actions.json"
install -m644 "$tests/pico_bindings.json" "$run/pico_bindings.json"
touch "$run/pico-test"
date +%s > "$T/epoch"
echo '77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a  /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so' > "$run/driver.sha256"
chmod 644 "$run/driver.sha256"
zig cc -target aarch64-linux-gnu.2.39 -O2 -I"$SDK" "$tests/pico_observer.c" -ldl -o "$run/observer"
# Include only for the synthetic hardware boot.
zig cc -target aarch64-linux-gnu.2.39 -O2 -shared -fPIC -I"$SDK/pico4-monado" \
  "$tests/pico_sensors.c" -o "$run/sensors.so"
```

Ensure guest directories are searchable and resources readable by UID 1000.
Pack each tree separately as root-owned `newc` with GNU cpio. Keep the archive
outside the tree. For each boot use a fresh private serial log:

```bash
(cd "$T" && find . -print0 | cpio -0 -o -H newc --owner=0:0) > "$INITRD"
timeout 180 qemu-system-aarch64 -no-user-config -nodefaults -no-reboot \
  -machine virt,gic-version=3 -cpu max,cntfrq=19200000 -accel tcg,thread=multi \
  -smp 4 -m 4096 -display none -nic none -serial stdio -kernel "$IMAGE" \
  -initrd "$INITRD" -append 'rdinit=/init console=ttyAMA0 panic=-1 loglevel=4' \
  -drive "if=none,id=stock,file=$ROOTFS,format=raw,readonly=on" \
  -device nvme,drive=stock,serial=stock </dev/null > "$LOG" 2>&1
```

## Interpret the observations

Both boots expose a guest-only `slpi` remoteproc name. Without `sensors.so`,
require `PICO-ABSENT-PASS`: actual SNS lookup failure **and** client error
108. Error 108 alone can also occur before probing.

With `sensors.so`, the selector receives a guest-local preload exporting
only the open-source PICO sensor and station functions. The fixture supplies
gravity, alternating yaw, hand presence and sensor loss. Camera SLAM is off.
The plugin performs fusion and handles a kernel uinput key device; the
observer uses `IVRSystem_023` and `IVRInput_010` with its own bindings.
`bits` records active presses in the second half of each window: head control
1, Volume Up 2, Volume Down 4. Require `PICO-ROUTING-PASS` for hand gating,
motion, invalidation, reacquisition and orderly exit. This does not verify
physical sensors, controller tracking, default dashboard actions or scanout.

Require `FINISH 0` as well as the appropriate pass marker. QEMU poweroff
alone does not establish success. These two boots allow the server to exit
on its own.

## Explicit stop with a live background client

Use another fresh synthetic hardware tree. Before packing it, run:

```bash
touch "$run/request-shutdown" "$run/hold-client" "$run/audio"
```

This test runs the packaged selector and `bin/linuxarm64/vrstartup -shutdown`
after the initial PICO tracking and input window. A background-only server
can shut itself down after 20 seconds waiting for a foreground app. Run the
longer routing and recovery sequence separately to avoid racing that timer.
The service's 20-second stop budget starts when the stop command is issued.

Require `PICO-STOP-PASS` and `FINISH 0`. Check the independent `PROCESS exit`
lines: zero for both server and launcher within the budget. Negative return
codes indicate signals. The server must record the request before sending
quit, stop its HMD thread and exit gracefully. The held client must receive
and acknowledge the OpenVR quit event. `audio` starts PipeWire and its Pulse
server and requires a ready Pulse context in the VR server. Omit `audio` for
the no-daemon control or `hold-client` to disconnect before the request.
Never add `request-shutdown` to the missing-service boot.

Adding `$run/waiter` to the live-client test also starts the packaged
`vrcmd --background --waitforquit` through the selector. This can start
`vrcompositor` even though the observer only needs `vrserver`. Allow eight
seconds for startup before requesting shutdown. An early exit or unexpected
compositor loss fails this control even if the waiter returns zero. A guest
without a working compositor cannot qualify the full service lifecycle.
These checks start the server directly and do not run systemd, the service's
startup helpers or its display cleanup.

## Native OpenVR overlay failure control

Run the explicit stop test above first. Use a **fresh** synthetic tree for
this separate negative control. Keep the original observer and sensor
fixture. Omit `hold-client` and `waiter`. Use the pinned OpenVR C header
from the same SDK as the observer.

```bash
touch "$run/request-shutdown" "$run/audio"
zig cc -target aarch64-linux-gnu.2.39 -O2 -I"$SDK" \
  "$tests/frame_overlay.c" -ldl -o "$run/overlay"
install -m644 "$tests/overlay_guest.py" "$run/overlay_guest.py"
```

Pack and boot as above. `request-shutdown` shortens the tracking window.
The overlay test observes the server's own shutdown after compositor loss;
it never races that shutdown with a second stop request. Only `vrserver`
receives the sensor preload. The probe uses the shipped ARM64 OpenVR loader
and checks that `/opt/steamvr/bin/linuxarm64/vrclient.so` is already loaded.
It mirrors the [Gamescope background client](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/src/Backends/OpenVRBackend.cpp#L589-L665)
using unprefixed native interfaces and records the error that the
[SDK accessor](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr.h#L5735-L5744)
discards. It never calls through these pointers.

Require `OVERLAY-IPC-307-PASS` and `FINISH 0`. The guest checks:

- A separate process with a missing runtime gets initialization error 100.
  The ordinary tracking client then verifies the PICO driver before any
  compositor request.
- Background initialization and `IVRSystem_023` succeed. `IVROverlay_028`
  passes version validation but repeatedly returns null with error 307
  (invalid compositor IPC response). Unsupported `IVROverlay_999` returns
  105 (interface missing). The probe exits 9 specifically for this outcome.
- The server attributes compositor startup to the probe, reports unexpected
  loss, sends that client Quit and exits cleanly. The guest requires a
  failed compositor child and no surviving VR processes. Read `compositor_code`
  and `status` as Linux `waitid` fields: code 1 reports an exit code, 2 a
  signal and 3 a signal with a core dump.

A background lookup can start `vrcompositor` even without a foreground
application. A process or log file alone cannot establish a working IPC
connection. On a separately qualified compositor-backed guest, the native
probe returns 0 only for repeated successful acquisition with the controls
intact. That outcome fails this negative test. Neither outcome proves frame
delivery or identifies the fault on a physical headset.

## Wear sensor and microphone policy

Run this separately in the [Frame user manager guest](FRAME_KMS.md#server-audio-and-shutdown)
with the production PICO plugin and a held background client. Keep the
offline VM guard, fake `slpi`, fresh `steamos` home, guest-only Xvfb and
direct `vrserver` startup. Use no audio hardware or passthrough. Include
the Phoenix power-button mask, the [audio overlay](../../bringup/audio/README.md)
LADSPA rule, `frico-pico4-micmute.service`, its `steamvr.service.wants`
link and `/usr/libexec/frico/pico4-micmute`. Keep the hardware volume
helper out of the guest. Let SteamVR pull the wear service in normally.

Build the guest sensor library above with `-DFRICO_TEST_PROXIMITY`.
Copy `tests/pico_wear.sh` into the private guest. As `steamos` on
the same user bus, start `pipewire-pulse.service` and run
`bash pico_wear.sh prepare` to create and mute a virtual source before
starting `steamvr.service`. Once the launcher has executed `vrserver`,
run `bash pico_wear.sh` alongside the held observer. The script checks
mute state without opening a playback or recording stream.

Only the sensor adapter reads `proximity-input`. It acknowledges on
the next SSC read: `L` reports low-confidence far, `F` reliable far,
and `N` reliable near. The production driver alone writes `pico4-worn`.
Require `WEAR-PASS` before ending the login. Inspect the server and
client shutdown results separately. This covers simulated indications,
the production writer and the user service, with no physical sensor or
microphone qualification.
