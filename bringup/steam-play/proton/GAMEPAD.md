# Windows gamepad input in an offline guest

Use the [private ARM64 guest](README.md#private-staging) and the
[software graphics stack](OPENTTD.md) without game files, OpenVR or
other clients. Use a fresh snapshot, `-nic none`, no input passthrough
and the normal outer guest deadline. Never run the input producer on
the host. Build the x64 diagnostic in private scratch:

```bash
x86_64-w64-mingw32-gcc -Os -Wall -Werror -mwindows \
  -Wl,--no-insert-timestamp -o gamepad.exe "$src/gamepad.c" \
  -ldinput8 -ldxguid -lxinput1_4
```

Load the matching `evdev` and `uinput` modules **inside the VM**.
Stage `gamepad.exe`, `gamepad.py`, executable `check.sh` as `check`
and the usual guard under guest `/run`. Before the user session,
run the following as guest root in the disposable recovery overlay:

```bash
chown 1000:1000 /dev/uinput
mkdir -p /run/udev/rules.d
echo 'SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="Frico VM gamepad", OWNER="1000", MODE="0600"' \
  >/run/udev/rules.d/99-frico.rules
/usr/lib/systemd/systemd-udevd --daemon
udevadm control --ping
```

As `steamos` in `/home/steamos`, run
`dbus-run-session -- python3 -IBu /run/gamepad.py`. The producer creates
one `BUS_VIRTUAL` pad with zero vendor and product IDs. It checks udev
classification and reads back the native events before launching the
wrapper. Each subsequent report waits for the x64 client to observe
the previous state. Only marker files cross the handshake; the client
reads state through Windows APIs.

Require `NATIVE-PASS`, then check the selected API and client log.
For XInput slot 0 require A released at left X 0, pressed at 32767,
released at -32768 and released at 0. Report any DirectInput 8 fallback
separately: it reads button 0 and subtracts 32768 from the X position.
Require zero client and helper exits, `WRAPPER-EXIT 0`, `GAMEPAD-DRAINED`,
`RUNTIME-EXIT=0` and `GAMEPAD-PASS`. Stop the guest-only udev daemon,
sync, unmount the home disk and power off. Retire private staging.

Check `bootstrap.log` and `gamepad.log` separately. The bootstrap Wine
server exits before the application runs. A PlugPlay start error there
cannot establish whether the next server registers the controller.
This check covers a preconnected gamepad, independently of Steam Input,
OpenVR hand actions and physical controllers.

## Bonded Bluetooth gamepad on Debian ARM64

Use the [HID-over-GATT guest](../../radios/hogp/) with `--btvirt` and
add `--proton "$CLIENT"`. Use a private, disposable `CLIENT` directory.
Build `gamepad.exe` there with the command above plus `-DFRICO_HOGP`.
The observer accepts either midpoint (0 or −1) for the symmetric signed
HID range −127…127. The original uinput test still requires zero.

Prepare the [pinned runtime home](README.md#private-staging) with only
SteamRT4, UMU-Proton and the [software libraries](OPENTTD.md) in `sw`.
Omit games, loaders for OpenVR, Steam IDs, existing prefixes and profiles.
Create the image with `mkfs.ext4 -q -E root_owner=1000:1000 -d home home.ext4 8G`.
Put a fresh **writable private copy** at `$CLIENT/home.ext4`; the guest
mounts it directly. Keep the source image detached and unchanged.

The first boot pairs and disconnects. Only the second boot attaches the
runtime disk and uses 6 GiB RAM. It requires the retained bond and waits
for a subscription without requesting a connection. The active `steamos`
login launches the runtime child without inherited or ambient capabilities
so Bubblewrap can start normally. No uinput, ownership changes or added
udev rules are needed.

Compare `NATIVE`, `CONTAINER` and `RUNTIME-EVENT` for the same event node
and device number. Both readers check neutral and the signed HID range,
then independently check the button and X/Y frames. Windows markers pace
the GATT notifications. Missing markers fail the Windows check even if
the Linux readers finish. Inspect the selected API and actual values in
`pad.log`, the PE and helper exits, `GAMEPAD-DRAINED`, runtime exit,
evdev hangup and guest home unmount. A successful XInput read does not
qualify DirectInput, Steam Input or a physical controller. Retire the
private disk copy, prefix, bond state, guest logs and binaries after review.

### Disconnect while the Windows client holds A

Add `--hot-return` to the bonded guest invocation above. Use a fresh
runtime copy and the same `-DFRICO_HOGP` build. The cold boot still
requires automatic connection before launching the client. In this mode
the client uses XInput slot 0 throughout and logs its Windows process ID.

The peripheral stops advertising and disconnects after the client and
both Linux readers see A pressed at positive X. Require both old handles
to hang up and return `ENODEV`, the old event node to disappear, and
XInput to report `ERROR_DEVICE_NOT_CONNECTED` (1167). The guest resets
the peripheral report to neutral while disconnected, then advertises
again. A bonded subscription can survive without a second `StartNotify`.

Check that the same peer returns automatically. The native reader finds
the new joystick by peer address and passes its current node and device
number to the container reader. Linux may reuse both. Require fresh
neutral, press, opposite stick with release and center from the same PE
process, with matching reports in both readers. Inspect `back-centered`,
client and helper exits, passive drain, final disconnect and unmount as
above. This is a peripheral-initiated disconnect in an offline Debian
guest; physical radio loss and installed Phoenix service timing remain
separate.

## Cold application launch on installed Phoenix

Follow the [installed Phoenix variant](PERSISTENCE.md#installed-phoenix-variant)
with the same private software stack and two ordinary starts. Replace the
preference and title inputs with `gamepad.exe` and `gamepad.py`. Keep the
guard and executable `/run/check`. Use the stock `check.sh` here: put the
linked offline interface checks in a root-owned, readable `/run/no-network`
and run them before mounting the probe disk. Keep `-nic none`.

Phoenix has built-in `uinput` and `evdev`. Use the running system udev
daemon. **Skip the Debian ownership change and custom udev rule.** After
graphical startup, stage `/run/gamepad.exe` and `/run/gamepad.py` and
prepare the private runtime directory and software libraries as above.
From the guest-only observer, with `phase` set to `seed` on the fresh
boot and `readback` on cold reuse, run:

```bash
cd /home/steamos
timeout -k 10 880 env -i PATH=/usr/bin:/bin HOME=/home/steamos \
  USER=steamos LOGNAME=steamos LANG=C.UTF-8 XDG_RUNTIME_DIR=/run/probe-runtime \
  setpriv --reuid=steamos --regid=steamos --init-groups bash -eu -c '
    export LD_LIBRARY_PATH="$HOME/sw" LIBGL_DRIVERS_PATH="$HOME/sw" LP_NUM_THREADS=2
    exec python3 -IBu /run/gamepad.py "$1"
  ' _ "$phase" 3>/dev/uinput
```

Only the producer needs the observer to open descriptor 3. It makes the
descriptor non-inheritable before starting any children. Compare `EVENT`
with `RUNTIME-EVENT`: the same device number must open inside SteamRT.
Compare the prefix inode and generation on both detached partitions.
The second boot archives the first client's markers under `seed-` names
and skips `getcompatpath` and its separate server lifetime.

Check `bootstrap.log`, `gamepad.log` and `gamepad-reuse.log` independently.
Compare HID interface enablement, any subsequent unload of `winexinput.sys`
or `winebus.sys`, the client load and the first Windows state. A transient
interface alone cannot pass. Exit 20 means the first state never matched;
inspect `drive_c/pad.log` for API selection and actual values. Preserve
the failure code and check passive drain and ordinary shutdown even when
the application cannot see the controller.

### Distinguish guest timing from controller loss

Keep the clean, detached `seed` disk immutable for the comparison.
Use a separate writable copy for each `readback`, one guest at a time.
Never attach duplicate state UUIDs together. Keep the same guest archive,
pad, prefix, x64 executable, four vCPUs, memory and tracing. Do not
bootstrap again. Change only these QEMU options:

* Keep `-accel tcg,thread=multi` for the original wall-clock control.
* Use `-accel tcg,thread=single` to measure the scheduling change.
* With that same single-thread setting, add `-icount shift=0,sleep=off`
  to measure instruction-based guest time. This is a diagnostic clock,
  not an estimate of device speed.

Forward each output line immediately to the timestamped guest console.
On the host, record monotonic time as each line arrives. Subtract
`CLOCK-START` from `WRAPPER-EXIT` on each clock separately. Use an
independent host deadline. The log excerpt printed after drain has Wine's
own timestamps; its console arrival time cannot measure service latency.

The gamepad application adds `+pid,+service,+ntoskrnl`. Tracing can
shift service timing, so keep it identical across controls. In the full
log, follow the PID from `starting service group L"WinePlugPlay"` through
any `shutting down` and `service group ... stopped` messages. A single
driver reporting `STOPPED` does not establish a group stop.

Match `process_send_start_message` to `service_start returning` on the
same PID and thread. Compare the service manager's shared process address
for `winebus`, `wineusb` and `winebth` separately from the host PID. Wine's
[service manager](https://github.com/ValveSoftware/wine/blob/e60892cc2398b0a83c332a2078c7b85e47bdb42b/programs/services/services.c#L1171-L1209)
can drop a timed-out service's reference while the driver host still
processes the command. A [stopped service](https://github.com/ValveSoftware/wine/blob/e60892cc2398b0a83c332a2078c7b85e47bdb42b/programs/services/rpc.c#L915-L924)
can trigger shutdown of the shared host. Check for a stop and driver
unload **before** the client loads, and for any subsequent reload.
Report service errors separately from the actual Windows transitions.
Preserve a failed wall-clock result even if another clock passes.
