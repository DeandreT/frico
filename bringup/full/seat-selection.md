# One Bluetooth stick movement on the offline Frame seat

Use a fresh [virtual seat](virtual-seat.md#guest-only-early-boot) with the
headless 1280 × 800 Gamescope session, SDDM, two Xwayland servers and the
login gate. Keep the six client masks from the pointer control and omit
its Wi-Fi fixture, XTEST program and all network interfaces except loopback.
Never install this overlay outside the disposable ARM64 guest.

Add `hci_uart algif_hash algif_skcipher ccm cmac gcm` to the early module
closure. Keep `uhid`, `hid_generic` and `evdev`. Use the [pinned BlueZ
emulator build](../radios/hogp/README.md) and stock Frame Bluetooth daemon,
`btattach` and Python `dbus_next`. Only the two local H4 endpoints may be
present. Use an empty, volatile home and Bluetooth state. Do not stage the
radio test login, gamepad executable or the ordinary HOGP check services.

Stage the [typed capture client and module](seat-capture.md) used by
`seat_pointer.composition`. From `bringup/full`, with the virtual seat's
complete ARM64 toolchain:

```bash
bin="$WORK/extra/private/usr/libexec"
units="$WORK/extra/private/etc/systemd/system"
mkdir -p "$bin" "$units"
rustc +nightly -Zthreads=4 --edition 2024 --crate-type lib -Cpanic=abort \
  -Copt-level=2 --target aarch64-unknown-linux-musl --emit=obj \
  seat_selection.rs -o "$WORK/selection.o"
"$CC" --sysroot="$SYSROOT" -std=gnu11 -Wall -Werror seat_selection.c \
  "$WORK/selection.o" -o "$bin/seat-selection" -lXcomposite -lX11 -lpng -lz
install -m755 "$BTVIRT" "$bin/btvirt"
install -m644 guest_uhid.py "$bin/pad.py"
install -m644 guest_hogp.py "$bin/hogp.py"
install -m644 seat_pointer.py seat_selection.py "$bin/"
install -m644 ../radios/hogp/seat-h4.service.in "$units/seat-h4.service"
install -m644 seat-login-gate.sh "$bin/seat-login-gate"
install -m755 observe-pointer.sh "$bin/watch-seat"
```

The Rust object uses only `core` and the ARM64 C ABI; the Frame linker
supplies libc. Set `ExecStart=/usr/libexec/watch-seat --selection` for
`seat-journal.service`, add `frico.selection=once` to the guest command
line, and retain the paired serial observer and failure shutdown.

Require the active local `steamos` session, unchanged notified Gamescope
identity, and a single bonded, subscribed test peer matching the joystick
descriptor. The unprivileged application inherits only that input handle.
On `:1` require natural focus, sole viewable window at the origin, the
centered pointer and clear masks. A focus loss or unmap invalidates the run.

Before mapping, record the current focus and check that the root pointer
is centered. Consume events in order. When focus moves from `PointerRoot`
to the window under the pointer, [X11](https://www.x.org/releases/current/doc/xproto/x11protocol.html)
can deliver `FocusOut(NotifyPointer)` along the pointer path followed by
`FocusIn(NotifyNonlinear)` on the new target. See also the
[Xwayland implementation](https://gitlab.freedesktop.org/xorg/xserver/-/blob/xwayland-24.1.9/dix/enterleave.c#L1334-1394).
Allow that departure only during acquisition from a sampled `PointerRoot`
and require its direct arrival. Reject grabs, repeated departures, motion,
competing maps and any loss after direct arrival. The root subscription
observes structure only. All input event selections are on the owned window.

Require the direct focus query, placement, centered pointer and neutral
joystick to agree before and after a one-second ownership interval. Check
the previous colors before each redraw. The startup witness is white.
Verify the running child against the installed executable and repeat
ownership checks around each composition. Missing or ambiguous evidence
stops notifications. On failure, retain the last stage, child exit or
signal and device removal outcome.

Read the window and its newly named pixmap around every full 1280 × 800
Gamescope PNG. Each of four 48 × 48 patches must match in all three views:
yellow invariant, left and right selections (green/blue then blue/green),
and a red, magenta, then cyan phase marker. Only the marker changes on
neutral so a held frame cannot stand in for a fresh final capture.
Require exactly X +127 then X 0 with separate synchronization reports,
Y and keys clear, one selection change, and no queued repeat through the
final check. Reject missing or stale captures, observer failures or a
changed identity. Require `REMOVED hangup ENODEV`, `SELECTION COMPLETE`,
`TRANSPORT-REMOVED`, `IDENTITY verified`, serial reboot, complete storage
detachment and successful QEMU exit independently.

This measures native evdev delivery and presentation. Gamescope displays
the result; the application handles the stick. Steam, SteamVR, physical
Bluetooth and network setup are outside this control.
