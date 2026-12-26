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
