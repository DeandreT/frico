# Phoenix radios on the Frame root

Use the PICO board layer, the [tracking overlay](../tracking/) for read-only
persist, and a verified firmware stage including Bluetooth. Stage the radio
overlay in private storage outside the checkout:

```bash
bash bringup/radios/stage.sh "$FRAME_ROOT" "$RADIOS"
bash bringup/radios/check.sh "$FRAME_ROOT" "$PICO_OVERLAY" "$TRACKING_OVERLAY" "$RADIOS"
```

Pass `--firmware "$FIRMWARE_STAGE" --overlay "$TRACKING_OVERLAY" --overlay "$RADIOS"`
to [the full-root packer](../full/). The initramfs `/lib` link makes Frame's
`regulatory.db` and companion signature available alongside the QCA6390
`amss.bin`, `m3.bin`, `board.bin`, `htbtfw20.tlv` and `htnv20.bin` during
built-in probing. Keep the stock regulatory rule and region policy. The
late-root Bluetooth rebind helper would interrupt an already initialized UART.

The Frame MAC units use Deckard EEPROM by default. These drop-ins instead run
the board helpers after `frico-pico4-persist.service`. Frame's `hci0` udev
rule starts Bluetooth address setup. NetworkManager pulls in Wi-Fi setup;
the stock ordering waits for `wlan0` and applies the address before scans.
The device wait expires after 15 seconds on targets without a radio.
Passing `/dev/null` as the helper's profiles directory skips profile edits.

Keep Frame's NetworkManager, D-Bus activated wpa_supplicant, systemd-resolved,
BlueZ and active-session permissions. The board's `10-pico4-wlan.link` keeps
`wlan0`, and its NetworkManager configuration preserves the assigned address.
The separate iwd backend is optional.

`check.sh` uses bubblewrap and QEMU user mode on x86-64 Arch Linux. It checks
the ARM64 userspace and unit composition offline. The separate [virtual Wi-Fi
guest](fixture/) exercises WPA2 association, DHCP, DNS, local HTTP and profile
reuse across a cold boot. Physical firmware acceptance, RF behavior and
pairing with a physical accessory still require a headset.

For a separate offline BlueZ connection and adapter persistence check, see
the [Bluetooth H4 guest](bluetooth/).
The [UHID control](uhid/) checks gamepad report handling and active-user
evdev access independently of Bluetooth.
The [HID-over-GATT guest](hogp/) links two emulated LE controllers for
stock pairing, gamepad input, disconnect and a cold reconnect.
