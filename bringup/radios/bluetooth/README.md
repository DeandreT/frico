# Frame BlueZ guest

Use the [Wi-Fi guest prerequisites](../fixture/) with a fresh private work
directory. Select Bluetooth to omit the simulated Wi-Fi radios and AP:

```bash
PYTHONPATH=src:native/src:system/src:vm:board python3 -B bringup/full/wifi_guest.py \
    --bluetooth --frame "$FRAME" --kernel "$KERNEL" --pico "$PICO" \
    --radios "$RADIOS" --work "$WORK"
```

Keep all inputs and console output private. Remove the disposable work
directory after review. Never include the test services or controller in a
deployment image. The guest uses no host radio, network backend or USB device.

The Debian ARM64 kernel lacks `CONFIG_BT_HCIVHCI`. Instead, Frame's `btattach`
connects the kernel H4 driver to a guest pseudo-terminal. A small scripted LE
controller answers startup commands and advertises a synthetic `TestPad` with
gamepad appearance. The guest loads `algif_hash` and `algif_skcipher` for
BlueZ's crypto interface; Phoenix builds those interfaces in.

Frame's hci0 rule starts the existing address unit after BlueZ. The PICO
helper reads an invented address from a read-only stand-in for persist.
Generic H4 already has that address and cannot program it. The helper must
report management status 11 (Not Supported), so its unit fails. This is an
expected limit of the virtual transport. The fixture leaves the failure
visible and checks it separately from the connection.

An active local `steamos` console session powers the adapter, sets an alias
and uses BlueZ discovery and `Device1.Connect`. The second cold boot checks
the retained adapter alias and explicitly connects again. The synthetic
peripheral offers no HID reports or bonding. This exercises the LE connection
path only. It does not establish automatic reconnection, controller input,
physical QCA6390 address programming, firmware loading or PICO hand tracking.
