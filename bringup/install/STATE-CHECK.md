# Check a freshly staged state image

Use this separate, optional PID 1 only **before the first mount** after
external provisioning. It compares `userdata` from byte zero through the
exact length of the prepared `state.ext4`, including zeros. Extra partition
padding is ignored. It opens the checked block node exclusively for reading,
never mounts it and has no installation or repair command.

For guarded media add `--state-spec-sha256 "$STATE_SPEC_SHA256"` to
`prepare` using the original independent pin and matching guarded verifier.
The full scan includes the final `G` page and checks the shorter ext4 extent,
UUID and complete page before and after the scan. A pass cannot substitute
for an authenticated boot installation receipt.

## Execution limits

This requires a supported way to run a separate storage-enabled boot image
and an independent recovery route. The diagnostic trial has storage disabled.
If only ordinary authorized flashing is available, running the verifier can
itself require replacing `boot`. A restart can run the verifier again.
Preserve original recovery material before any replacement. Loader return
does not undo a flash, restore Android data or put the paired system in place.
Neither a transfer receipt nor a prefix match proves startup, verifies
installed boot bytes, or grants permission to write. Do not start Android
or recovery between staging and checking: either can change the partition.

## Prepare privately

Use the [packer environment](../full/README.md#prepare), including the paired
`FRICO_RS_BIN`, a fresh private absolute `WORK`, the original Linux UFS
`GEOMETRY` from this board and the unchanged inspected `MEDIA`, `ROOT` and
`BUNDLE`. Preserve the exact fresh pair independently. First mount changes
the filesystem. Never check a populated volume against the fresh image.

```sh
umask 077
export PYTHONPATH=bringup/full:vm:native/src:system/src:board:target/src:steamframe/src:src:.
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml --example state_check \
    --locked --offline --release --target aarch64-unknown-linux-musl --target-dir "$WORK/target"
CHECK=bringup/install/state_check.py
python3 -B "$CHECK" prepare --media "$MEDIA" --root "$ROOT" --geometry "$GEOMETRY" \
  --bundle "$BUNDLE" --init "$WORK/target/aarch64-unknown-linux-musl/release/examples/state_check" \
  --output "$WORK/check"
```

Only use successful output. Keep `check/boot.img`, its ramdisk and
`state.ticket` private and together. The verifier contains a fixed plan
from the inspected pair, no installer key. The ticket identifies this
package to the verifier. It and the fresh observation challenge prevent
accidental mix-ups; neither authenticates a device. Use trusted inputs
and a trusted direct cable.

## Observe

Start the observer on the selected direct Linux USB port before execution.
It tolerates an initial Fastboot connection and waits up to two hours for
the [full-root ACM interface](../full/README.md#transfer). Ensure access
in advance. The verifier binds it only after checking. The tty's first
read allows 25 seconds, and the observer has ten seconds for the exchange.

```sh
python3 -B "$CHECK" observe 1-3 --ticket "$WORK/check/state.ticket" --reboot-bootloader
```

`STATE PREFIX PASS` means the measured layout matched, the state identity
and every planned chunk matched, and the inventory remained stable.
`STATE PREFIX FAIL` includes a stale layout, unavailable target or read
error. Treat a missing verdict as unverified. A failure cannot identify
which bytes differ. Keep incomplete state unmounted.

The optional flag requests loader return **after either verdict** on the
same connection. It requires the Phoenix PON `bootloader` mode. Otherwise
the verifier requests poweroff, also on protocol failure or a two-hour
watchdog timeout. Exit zero requires a pass and acknowledgment of the
requested action. Confirm the next mode separately: the acknowledgment
precedes the restart syscall and cannot prove loader entry. If USB fails
or the kernel hangs, use the independent recovery route.

After Phoenix identification the verifier requires an independent battery
worker before scanning. It checks immediately, every five seconds through
observation and cooling shutdown, and again before loader return.
Zero capacity or a temperature above 59 °C requests emergency poweroff,
even after a return acknowledgment. Missing readings do not block the check.
Poweroff can interrupt observation; a missing verdict remains unverified.

Blower control is optional. Discovery retries every 250 ms until it opens
the Phoenix UART or the check ends. It checks the controller and device
number before use. A missing UART never delays the scan for readiness.
**An F1-only reply can set panel brightness to 63** to wake the controller.
With the UART active, a sustained hot warning (mean at least 95.1 °C for
120 seconds) together with stalled or silent fan feedback requests poweroff.
Neither emergency waits for a blocked scan or observer. An acknowledged
loader request cannot override it. Normal shutdown cancels and joins the
blower worker without sending a final duty command.
