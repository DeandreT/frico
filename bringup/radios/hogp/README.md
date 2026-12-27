# Bluetooth LE gamepad through Frame BlueZ

Use the [offline radio guest](../fixture/) inputs and a new private `WORK`.
Build only the upstream ARM64 test emulator in private scratch space. Use
the [BlueZ 5.79 source](https://www.kernel.org/pub/linux/bluetooth/bluez-5.79.tar.xz)
and set `ROOT` to the matching extracted Frame root. From the archive's
directory, with Clang, LLD and Bash:

```bash
sha256sum -c <<< '4164a5303a9f71c70f48c03ff60be34231b568d93a9ad5e79928d34e6aa0ea8a  bluez-5.79.tar.xz'
tar -xf bluez-5.79.tar.xz
cd bluez-5.79
lib=$ROOT/usr/lib
export TMPDIR="$PWD/.."
clang --target=aarch64-linux-gnu --sysroot="$ROOT" -fuse-ld=lld -nostdlib \
  -pie -fPIE -std=gnu11 -O1 -ffunction-sections -fdata-sections \
  -Wl,--gc-sections,--threads=2,-dynamic-linker,/lib/ld-linux-aarch64.so.1 \
  -I. -DVERSION='"5.79"' -DHAVE_SYS_RANDOM_H -DHAVE_GETRANDOM \
  "$lib"/{Scrt1,crti}.o emulator/{main,serial,server,vhci,btdev,phy,amp,le}.c \
  src/shared/{mainloop,mainloop-notify,io-mainloop,timeout-mainloop,queue,util,crypto,ecc}.c \
  lib/bluetooth.c "$lib"/gcc/aarch64-unknown-linux-gnu/15.1.1/libgcc.a \
  "$lib"/{libc.so.6,libc_nonshared.a,ld-linux-aarch64.so.1,crtn.o} -o ../btvirt
BTVIRT="$PWD/../btvirt"
```

From the repository root:

```bash
PYTHONPATH=src:native/src:system/src:vm:board python3 -B bringup/full/wifi_guest.py \
    --btvirt "$BTVIRT" --frame "$FRAME" --kernel "$KERNEL" --pico "$PICO" \
    --radios "$RADIOS" --work "$WORK"
```

Inside the guest, two `btattach` H4 endpoints connect through byte relays
to `btvirt -s` on private Unix sockets. One stock Bluetooth daemon manages
both adapters. The peripheral exports a synthetic Game Pad using BlueZ's
GATT and advertising APIs. The active `steamos` session discovers it and
calls `Pair`. The caller and the incoming side use separate `DisplayYesNo`
agents that compare both confirmation prompts. BlueZ owns bond storage.

The first boot checks HID reads and subscription. Both boots send GATT
notifications and check the peer's generic HID joystick through evdev:
button press and release, opposite X/Y positions, centering, then hangup
and `ENODEV` after disconnect. Only BlueZ creates the UHID device.

The cold boot checks `Bonded` before advertising and never calls `Pair`.
`explicit Connect` in the console means the guest requested a connection;
without it a successful cold run observed automatic reconnection.
Keep the disk, console and emulator private and discard them after review.
This checks Debian ARM64 kernel drivers and Frame userspace. It cannot
qualify physical Phoenix radio behavior, controller mappings or a Steam title.
