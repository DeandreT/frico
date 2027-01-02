# Standard PICO 4: assemble the Phoenix layers

Start with [Prepare](README.md#prepare). Run the blocks in the same Bash
shell at the repository root. Use a fresh private `WORK` and absolute input
paths. Keep the stages, generated media and logs local. With existing verified
stages, set their variables directly and skip their creation commands.

For local controller pairing and motorized IPD on a new build, add the
[PICO Controls user layer](../controllers/controls/README.md) to `common`
after defining the shared arguments. Keep the controller rules in place.

## Base and driver

- `ROOT` defaults to the original Steam Frame Btrfs filesystem. `FRAME_ROOT` is the
  matching restored directory for reading packaged files. Only `ROOT` goes
  into the stream or persistent volume. Leave the client archive in place;
  SteamOS creates the user home and owns first-run setup.
- Use the complete default [native bundle](../../native/README.md) `BUNDLE`
  and its `--pico-only` board export `LAYER` with the independently recorded
  `MANIFEST_SHA256`. This includes the DSP helper, Basalt, audio and power
  payloads. An `xr-core` subset lacks required files.
- Use the [Frame driver build](../../xr/driver/OPENVR_LIFECYCLE.md#steam-frame-system-image)
  for `FRAME_SO` and the pinned `pico4-runtime` packages including the Basalt
  delta for `PKG_DIR`. Select the corrected `frame-pico` (#472), SHA-256
  `77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a`.
  Avoid the superseded Frame10 driver (`b5decb0c…`).

The bundle's `target/overlay` has the stock plugin. Read the actual
`pico-only` predecessor from the verified board filesystem for `stage --frame`.
The session builder needs the full template tree from the bundle.

```bash
python3 -m frico_native verify-board-layer "$LAYER" --pico-only \
  --bundle "$BUNDLE" --expected-manifest-sha256 "$MANIFEST_SHA256"
plugin=usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so
mkdir -p "$WORK/predecessor/${plugin%/*}"
debugfs -R "cat /overlay/$plugin" "$LAYER/board-layer.ext4" > "$WORK/predecessor/$plugin"
DRIVER="$WORK/frame-driver"
PROVIDERS="$WORK/providers"
SESSION="$WORK/session"
PYTHONPATH="xr/driver:$PYTHONPATH" python3 -m frico_xr_driver.pico_driver stage --frame \
  --stock-root "$WORK/predecessor" --pico-only-driver "$FRAME_SO" --output "$DRIVER"
PYTHONPATH="xr/driver:$PYTHONPATH" python3 -m frico_xr_driver.frame_libraries \
  --inputs-dir "$PKG_DIR" --output "$PROVIDERS"
PYTHONPATH="xr/session:$PYTHONPATH" python3 -m frico_xr_session.frame_overlay \
  --base-root "$FRAME_ROOT" --pico-overlay "$BUNDLE/target/overlay" --output "$SESSION"
REPAIR="$WORK/steam-repair"
python3 -IB bringup/steam-repair/stage.py --base-root "$FRAME_ROOT" --output "$REPAIR"
```

For the reviewed Frame recovery image only, replace the `frame_overlay`
command above with this one to apply the PICO Steam client settings from
first startup. Use a fresh `SESSION` and pack it as usual.

```bash
PYTHONPATH="xr/session:$PYTHONPATH" python3 -m frico_xr_session.frame_overlay \
  --base-root "$FRAME_ROOT" --pico-overlay "$BUNDLE/target/overlay" \
  --output "$SESSION" --frame-recovery-steam-client-env
```

This requests the `0xf0` launcher and desktop app masks, volume handling,
Zink and Vulkan CEF while retaining `-skipinitialbootstrap`. Omit the flag
for stock Steam settings and for software-CEF guests. See the
[login layer](../../xr/session/README.md#physical-steam-frame-login-layer)
for precedence and limits.

## Firmware, calibration and services

Set `OTA` to an authorized local copy of the global PICO OS 5.13.8 b10102 full OTA.
Use it for both [firmware](../firmware/README.md) with Bluetooth and the
[controller calibration and private render resources](../controller-models/README.md).
Specify b10102 in both commands: the calibration extractor defaults to b10113.
Keep the render layer separate from the audited open bundle. Export the paired
`FRICO_FIRMWARE_IMAGE_BIN` and set `PHOENIX` to the extractor checkout
pinned in the model instructions. `GUARD` is the static
ARM64 [battery guard](../power/README.md).

```bash
FIRMWARE_STAGE="$WORK/firmware"
MODELS="$WORK/models"
RENDER_MODELS="$WORK/render-models"
POWER="$WORK/power"
RADIOS="$WORK/radios"
python3 -B bringup/firmware/stage.py stage --ota "$OTA" \
  --expected-target phoenix_ovs --expected-version 5.13.8 \
  --expected-component-set b10102 --bluetooth --output "$FIRMWARE_STAGE"
python3.15 -IB bringup/controller-models/stage.py \
  --ota "$OTA" --expected-component-set b10102 \
  --phoenix "$PHOENIX" --output "$MODELS" --render-output "$RENDER_MODELS"
bash bringup/power/stage.sh "$GUARD" "$POWER"
bash bringup/radios/stage.sh "$FRAME_ROOT" "$RADIOS"
```

For a retained firmware stage, check the original verification record or
repeat the firmware command with `compare` instead of `stage` and
`--firmware-stage` instead of `--output`. Keep `--bluetooth` and the
component selection. The same OS version and file counts can hide different
ADSP, CDSP, SLPI and Adreno ZAP `.mdt` files. Use one verified set intact.
Pass its root to `--firmware`; the packer includes only `usr/`.

Use the matching [sensor services](../../system/sensors/README.md) from
this checkout, including the `ble_mcu` wait. The [tracking layer](../tracking/README.md)
links to this headset's read-only persist data at boot. Models do not
replace per-device camera and sensor calibration.

## Optional PICO selection without Frame CV

For the reviewed recovery image, [prepare a private selected root](CV.md)
before defining `common`. Keep the original `FRAME_ROOT` for reading the
packaged inputs above. Use the selected `ROOT` for **both** packing and
streaming or provisioning. Skip this option for the original Frame image.

## Shared pack arguments

```bash
common=(
  --bundle "$BUNDLE" --layer "$LAYER" --manifest-sha256 "$MANIFEST_SHA256"
  --kind btrfs --root "$ROOT" --init "$INIT" --firmware "$FIRMWARE_STAGE"
  --overlay "$PROVIDERS" --overlay "$DRIVER" --overlay "$SESSION"
  --overlay "$REPAIR"
  --overlay bringup/tracking/overlay --overlay system/sensors/overlay
  --overlay "$MODELS" --overlay "$RENDER_MODELS" --overlay bringup/controllers/overlay
  --overlay "$POWER" --overlay bringup/graphics/overlay
  --overlay bringup/audio/overlay --overlay "$RADIOS"
)
```

For the verified selection only, append `common+=(--cv-kernel "$CV_KERNEL")`.
This checks the actual filesystem and masks the omitted Frame DSP manager.

Both home profiles use [restartable Steam repair](../steam-repair/README.md).
The packer merges these trees above the board, which sits above Frame.
Conflicting supplemental files fail even if listed last. Keep symlinks and
execute bits. Build PID 1 from the same checkout: it releases the installed
staging mounts before switching roots and monitors the battery during both
installed and USB startup. The Btrfs packer lets PipeWire start before SteamVR. The
[audio layer](../audio/README.md) supplies SteamVR LADSPA links and preserves
explicit microphone mute across wear transitions.

### Optional Phoenix compat-input kernel

For a guarded `--permanent-return` repack with the measured Frame 0.5.11
root, use Python with the kernel auditor's `libfdt` bindings and the
[full builder paths](README.md#prepare), including `steamframe/src`.
Append both arguments to the usual `pack.py` command:

```bash
--compat-input-bundle "$COMPAT_BUNDLE" \
--compat-input-manifest-sha256 "$TRUSTED_COMPAT_SHA256"
```

Obtain the SHA-256 of the exact `artifacts.json` bytes independently from
the approved kernel build. Computing it from the directory being admitted
would let that directory choose its own authority. Supply the complete
[six-file candidate](../kernel/README.md) separately. Keep the stock native
bundle, pico-only layer, board manifest, firmware, service layers, measured
init and state pins, CV maintenance kernel and selected release epoch unchanged.

The packer checks the candidate audit, embedded config, Frame prerequisites,
built-in drivers and stock DTB equality. It packs the audited `Image.gz` and
DTB, and reports `7.2.0-pico4-compat-input` and its digests separately from
the stock board manifest. Keep those identities with the boot digest.
Omit both arguments for the stock release. Raw images, trials, fresh state
and other root profiles cannot select this kernel. This option changes no
installer or recovery pins and provides no device validation.

### Optional measured permanent release clock floor

For a new measured permanent Frame 0.5.11 boot, pin the compatible permanent
init and optionally pass `--release-epoch-utc SECOND` to `pack.py`. Supply
Unix seconds as ten decimal digits without a leading zero. Choose a conservative
lower bound from a verified operator clock, review it with the boot digest
and reuse that exact input for rebuilds. Boot authentication protects the
value; the operator establishes its accuracy.

The packer reserves `usr/lib/clock-epoch` and `var/lib/systemd/timesync/clock`
in measured overlays. It stores the approved second plus a newline in
`private/usr/lib/clock-epoch`. Before mounting OverlayFS, init sets only that
RAM file's mtime. Verify the timestamp at the merged path during qualification:
an existing writable upper can hide the lower file. With the option omitted,
no release epoch is added.

Stock systemd compares the epoch with its built-in floor and the generation's
own saved clock. A later valid RTC stays ahead. This does not establish
synchronization or carry time between switches. Exact rollback keeps the
original boot and its own writable state.

### Recommended Basalt shutdown repair

For new streamed and installed builds, append this layer to `common` before
packing. A full IMU queue can hang the stock tracker during shutdown.
To reproduce the stock library, skip this block and use `common` unchanged.

Set `BASALT` to a private directory containing the [repaired ARM64
library](https://github.com/DeandreT/frico/blob/274bacbf6b934a26bf34b9bf1213e2c4f449a566/xr/driver/basalt/README.md)
and its `LICENSE` and `NOTICE`. The SHA-256 below identifies the tested
build. For an independent rebuild, first qualify its dependencies, motion
and full-queue shutdown, then substitute that build's verified digest.

```bash
fix="$WORK/basalt-stop"
mkdir -m 700 "$fix" &&
  install -Dm755 "$BASALT/libbasalt.so.2.0.1" "$fix/usr/lib/libbasalt.so.2.0.1" &&
  install -Dm644 -t "$fix/usr/share/licenses/pico4-basalt" "$BASALT/LICENSE" "$BASALT/NOTICE" &&
  (cd "$fix" && echo '499e8baebf3540b2c938c4d52c60ef1e91523b9e337306d25b8a8d84dd4c24bd  usr/lib/libbasalt.so.2.0.1' | sha256sum -c -) &&
  common+=(--overlay "$fix")
```

Stop if staging fails. The board links `libbasalt.so` to `libbasalt.so.2`,
which resolves to `libbasalt.so.2.0.1` in the supplemental layer.
Check that digest through `/usr/lib/libbasalt.so` in the composed root.
Keep the board links, `pico4-vio.json`, Frame driver and providers unchanged.

### Profile selection

- [Streamed media](README.md#streamed-media) adds compressed, volatile home.
- [Fresh installation](PROVISION.md#create-and-inspect-the-pair) adds
  `--state-gib`; [reuse](STORAGE.md#build-a-pair) takes the paired
  `--state-spec`. Keep the UUID and root measurement together. Omit
  compressed home in both storage cases.

Neither command includes guest display adapters, test services or a remote
operator. For a [temporary installed trial](INSTALLED-TRIAL.md), use the
matching guarded repack and trial loader. The ordinary persistent loader
does not create an ACM gadget. For a separate **streamed** trial, add the
[ACM status and reboot service](../root-status/README.md) to that pack
command only. Its optional station helper enables pairing, the graphics
helper enables a Turnip probe, and `trial.conf` enables bootloader return
after systemd starts. [Early stream return](stream-return.md) requires a
separate opt-in init build. The ordinary build powers off on transfer
failure. A confirmed battery emergency always takes the power-off path.
[UFS export](../ufs/README.md) is a separate privileged choice. Keep keys
and trial controls out of ordinary installations.

Packing checks input and image structure. It cannot confirm a retail loader
will boot the image, a panel will light, controllers will track or SteamVR
and a game will launch.
