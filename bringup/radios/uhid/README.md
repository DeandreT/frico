# Gamepad reports through Linux UHID

Use the [radio guest inputs](../fixture/) with a new private `WORK` directory:

```bash
PYTHONPATH=src:native/src:system/src:vm:board python3 -B bringup/full/wifi_guest.py \
    --uhid --frame "$FRAME" --kernel "$KERNEL" --pico "$PICO" \
    --radios "$RADIOS" --work "$WORK"
```

This mode boots once with no wireless transport. Keep the guest files out of
deployment and remove the disposable disk and logs after inspection.

Frame's stock BlueZ input configuration defaults to userspace HID. The pinned
Phoenix 7.2-15 Image includes UHID, generic HID and evdev built in. The Debian
guest loads these as modules. The synthetic producer writes an eight-button
Game Pad descriptor and signed X/Y reports to `/dev/uhid` with Bluetooth bus
type and zero vendor/product IDs. A separate active `steamos` console session
opens the joystick event node directly under stock udev permissions. It checks
button press and release, opposite stick positions, centering and hangup on
removal. The producer checks that the device node disappears.

The [BlueZ control](../bluetooth/) connects an unbonded synthetic peer with
no HID service. The [Proton control](../../steam-play/proton/GAMEPAD.md)
starts at uinput. These cover separate portions of the path. None establishes
pairing, model-specific input mappings or a physical controller in a game.
