# Paired recovery after a full boot update

Keep the delivery mode with the acknowledged installation record. For a
[guarded boot update](../README.md#guarded-boot-updates), add `--stock-suffix`
to the common arguments for [paired measurement](../../ufs/MEASURE.md)
(`prepare`, `observe`, `compare`) and [boot-only return](../RESTORE.md).
Pass `stock_suffix=True` to `whole_return.Operation` and `final_boot.Evidence`.
Omit the option for an ordinary final install. There is no automatic retry
with a different mode.

Use the canonical repack, measured Frame root, original capture and independent
pins. Keep the actual authenticated final install result. The full update
plan covers the repack followed by the captured stock suffix. Both modes
check the same complete boot and companions. Even when the installed bytes
match, a different plan digest changes the measurement binding and final
operation ID. Obtain a fresh protected observation for the new installation.
If the repack exactly fills boot, the plans coincide.

Both prepared host objects accept `transfer_fd(fd, key)` on a caller-owned
nonblocking session. The caller configures and closes it. Whole return
finishes with `None`; final boot returns the verified operation ID. Both
require receipt verification and the ACK write. The existing AF_UNIX
`send` and `transfer` methods remain available. No method selects a device.

## Generated comparison

Use the [native observer setup](WHOLE-RETURN.md#generated-native-check)
through the observer build. Keep `RETURN_OBSERVER` pointed at that binary.
Use **this checkout's** `bringup/ufs` for the Python host:

```sh
export PYTHONPATH="$PWD/bringup/install:$PWD/bringup/ufs:$PWD/bringup/full:$PWD/bringup/root-status:$PWD/vm:$PWD/native/src:$PWD/board:$PWD/system/src:$PWD/src"
TMPDIR="$WORK" cargo +nightly nextest run --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --test return_order --run-ignored only -E 'test(=whole::paired_suffix::recovery)'
```

The fixture uses regular files, two authenticated boot deliveries, separate
protected observations and private sockets. It checks wrong modes, stale
evidence, padding and companion changes, then verifies exact original
userdata and boot after separate return sessions. It cannot establish
hardware behavior, device identity or physical recovery access.

### Switching between repacks

Use the same observer and command above with either exact test filter:

- `test(=whole::paired_suffix::switches::repack)` keeps the legacy root
  and changes the kernel length. Both full writes use fresh-image inspection.
- `test(=whole::paired_suffix::switches::measured)` first installs A with
  the full stock suffix. `GeneratedPack` runs the permanent packer for B
  with an 8 KiB fixture profile, inert board, init and kernel inputs, and
  a stub CV guest. The host verifies the rebound state pin and measured
  boot, then reselects the retained canonical A. Both writes cover all of
  boot. Neither selected media directory contains a state image. The two
  full A installations have the same plan digest, so completion requires
  separate authenticated sessions and ACKs.

The file sender and native Frame reader exchange one generated file and
verify a closed-file readback and ACK. The fixture models publication with
that separate regular file. It does not enable fs-verity, migrate writable
state, run the init or establish that the selected root exists on userdata.

Each switch checks the complete boot partition against the canonical image
and captured stock suffix, including the bytes displaced by the longer
repack. Userdata, including the guard and original tail, must match the
used baseline throughout. The local observer also runs the capture protocol
with a fresh recipient for each Linux backup. Each backup must match the
baseline and fail verification against the original Android manifest.
The host rejects the file receipt as a boot record, mismatched installation
records, crossed reports and wrong delivery modes. On each disposable copy,
a damaged guard must stop boot delivery before the sink gets any bytes.
After repairing that fixture byte, Android return restores userdata first.
Final boot must refuse the used volume and accept the restored userdata.
