# Opt-in ARM64 OpenVR Driver Lifecycle Diagnostic (`frico_xr_driver.openvr_lifecycle`)

## PICO-only board plugin (`frico_xr_driver.pico_driver`)

### Steam Frame system image

Use `frame-pico` with the Steam Frame glibc 2.39 runtime. The ordinary
`pico-only` export targets glibc 2.42, including newer versions of
`cfsetispeed` and `cfsetospeed`. The Frame build uses Zig's ARM64 glibc
2.39 target and headers for both compilers, while retaining the pinned
OpenCV and C++ dependencies. Both physical variants disable simulation.
The Frame recipe also lists PICO in the legacy builder's driver table.
Registering only the auto-prober leaves that table empty when all other
drivers are off. In that case Monado rejects the builder before checking
for a sensor DSP. A missing-hardware rejection alone cannot detect this.
The builder also rejects an empty head role: Monado's selector can return
zero with no devices, and the SteamVR adapter expects a head on success.

```bash
export PYTHONPATH=xr/driver:system/src:src:vm
python3 -m frico_xr_driver.frame_libraries \
  --inputs-dir "$PKG_DIR" --output "$WORK/providers"
python3 -m frico_xr_driver.reproduce_repaired_driver --variant frame-pico \
  --pkg-dir "$PKG_DIR" --monado-tarball "$MONADO" \
  --overpressure-tarball "$OVERPRESSURE" \
  --work-dir "$WORK/build-frame" --output "$WORK/frame.so"
python3 -m frico_xr_driver.pico_driver stage --frame \
  --stock-root "$BOARD/overlay" --pico-only-driver "$WORK/frame.so" \
  --output "$WORK/frame-driver"
```

Use the `pico4-runtime` archive pool including the Basalt delta for the
provider step. The default `--profile 0.3.0` supplies versioned OpenCV,
fmt and codec/math libraries and leaves the system loader and libc in place.

For **0.5.11**, replace only the provider command above. Point `FRAME_ROOT`
at the matching restored base before adding any overlays:

```bash
python3 -m frico_xr_driver.frame_libraries --profile 0.5.11 \
  --base-root "$FRAME_ROOT" --inputs-dir "$PKG_DIR" --output "$WORK/providers"
```

The profile checks the native fmt and JPEG XL links and backing libraries
and rejects collisions before staging. Only `blas`, `cblas`, `imath`,
`lapack`, `opencv` and `openexr` contribute versioned files and links
under `/usr/lib`. Use a fresh output; never layer the older provider tree
over this base. Keep the `frame-pico` plugin at
`/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so`.

Layer `providers`
and `frame-driver` above the verified `pico-only` board export alongside
the [private login layer](../session/README.md#physical-steam-frame-login-layer).
The driver step verifies both the existing board plugin and its replacement.
Keep the original board export intact.

### Basalt startup without cameras

In an empty private scratch directory use the same inputs as the headset
fixture below, plus the board's Basalt library and tuning and the private
session layer's `60-pico4-env.conf`:

```sh
bash "$REPO/xr/driver/tests/pico_basalt.sh" "$IMAGE" "$FRAME_ROOT" \
  "$PROVIDERS" "$FRAME_SO" "$SDK" "$BOARD/overlay" "$ENV_FILE"
```

The diskless guest uses the OpenVR lifecycle host and the PICO server
fixture's synthetic IMU and station. Each child starts with SLAM enabled.
Missing calibration must stop setup before VIT. With four invented
calibrations, Basalt must initialize even when its tuning file is missing.
Only the complete case should report loading `pico4-vio.json`. Neither
calibrated case has camera devices: require capture failure, VIO shutdown
and zero frame sets. All cases require changing valid headset orientation,
deactivation, cleanup and normal child exit. Check the script exit status;
the guest marker alone does not verify the tracker logs.

This checks fallback, not positional tracking. The [direct VIT test](BASALT_VIT.md)
exercises estimator motion separately.

### Paired Basalt camera motion

For a separate run in fresh scratch, append `motion` to the command above.
Include the matching `pico4-monado/pico4_cam.h` under `$SDK`. Nightly Rust
and mold build the host renderer shared with the direct VIT fixture.

The guest supplies invented four-camera calibration, RAW10 frames at the
capture API, station camera operations and SSC samples. Both runs use the
same gravity and zero angular velocity at 1024 Hz in sensor time. One repeats
the initial views; the other translates the rig at 0.09 m/s. The host checks
each outgoing camera's center-row checksum against the rendered pixels.
The pinned driver, Basalt, tuning and OpenVR callbacks run unchanged.

Compare image-time SLAM displacement with the rendered motion. Separately
compare the driver's position-valid and position-tracked XRT samples with
valid OpenVR callbacks over the same guest-time windows. The fixture supplies
every third scene exposure at quarter speed to bound emulation costs. The
driver predicts from sensor time to guest time, so the reported positions
can overshoot the image-time trajectory. This checks visual contribution
and shutdown, without qualifying real-time accuracy or physical capture.
Require the host scorer to exit successfully for both runs.

### Prediction at guest sensor time

Use `aligned` in place of `motion` in a fresh directory. This measurement
uses the guest's unscaled 19.2 MHz counter for both sensor streams. It
delivers every twelfth scene exposure (480 ms apart) and retains the middle
120 textured rows. At 0.0225 m/s the moving rig advances 10.8 mm per set.
The stationary arm receives the same gravity and zero gyro. The renderer
and outgoing row checks are shared with `motion`.

Read the timing report alongside the guest log. It lists missing visual
updates, delivery and fusion lag, and samples with tracked XRT position
separately from all queried XRT poses and valid OpenVR callbacks. The
driver can hold a position after 500 ms without a fresh visual update.
OpenVR validity alone cannot distinguish that condition.

Within the trajectory, XRT availability uses every sampled query as the
denominator. Position-invalid rows count toward missing availability only.
Position-valid errors include held positions; tracked errors require both
position bits. Gaps measure intervals between successive qualifying samples
and exclude leading and trailing absence. The OpenVR stream samples every
eighth accepted callback independently. Orientation alone can qualify a
callback, and its position can reflect the standing offset or a held pose.
It has no per-position flags to match against the XRT queries.

Run `python3 -IB xr/driver/tests/test_camera_time.py` for the synthetic
scoring regression without a guest.

The reference starts at the first scheduled exposure midpoint. Compare
XRT at query time and OpenVR at callback time against the rig's +Z
trajectory with the fixed headset offset and OpenVR standing height.
The report separates the first five exposure intervals from the remainder
and retains prediction error without fitting a time shift or distance scale.
A successful diagnostic exit means the inputs and shutdown were verified;
it does not certify tracking cadence, accuracy or hardware performance.

### Headset key fixture

Use a private scratch directory on Linux, the Phoenix `Image`, restored
ARM64 Frame root, provider layer and board overlay. Under `$SDK`, put the
pinned `openvr/openvr_driver.h` described below and the two public headers
`pico4-monado/{pico4_ssc.h,pico4_station.h}` from the pinned Overpressure
archive's `phoenix` directory.

```sh
bash xr/driver/tests/headset_keys.sh "$IMAGE" "$FRAME_ROOT" \
  "$WORK/providers" "$WORK/frame.so" "$SDK" "$BOARD/overlay"
```

The test boots a disposable QEMU `virt` initramfs at the 19.2 MHz timer
frequency the driver requires. It uses the actual plugin, Frame libraries
and OpenVR lifecycle host, with synthetic sensor and station replies and
two FIFOs in place of evdev. Only the fixture answers key ioctls. The
guest runs the prober and HMD as UID 1000 with the Frame input group.
It checks the driver input callbacks and compares the PICO profile with
Frame's compositor action manifest. This does not run the compositor or
verify hardware, tracking or a visible click. Never stage this initramfs
or host in a production image.

Append `--panel` to run the standby control separately. PID 1 gives the
synthetic `pico4-panel/bl_power` file the Frame `video` group (985) and
compares mode 0644 with the [panel rule's](../../bringup/graphics/README.md)
0664. Both children use UID 1000 with the same groups. The host supplies
accelerometer and gyro samples and delivers enter/leave standby through
`PollNextEvent` during `RunFrame`. Only the plugin writes the attribute
after initialization. Require `PANEL PASS`: the denied case stays at `4`,
and the writable case reads `0` at startup, `4` on standby, `0` on wake,
`4` on another standby and `0` after cleanup. Check valid pose callbacks
before standby and after wake. This covers driver requests only; the guest
has no panel, compositor or system suspend.

Append `--mcu` instead to stage the board's packaged `pico4-fan`, the
repository's sleep hook and Frame's Python 3.12, `env` and Bash. This mode
uses a guest devpts pair at `/dev/ttyHS1`. The test supplies invented MCU
replies and observes the plugin's OpenVR IPD property and eye transforms.
It rejects unexpected requests, including lens and brightness writes.
The empty thermal tree selects the fan's failsafe duty. Compare acknowledged
duty commands with the daemon's state before, during and after the hook.
Require the driver to retain its first spacing across bad checksums and
accept a new spacing after wake. `MCU PASS` requires normal fan and driver
host exit. The guest never suspends or operates hardware.

After HMD activation in each scenario, the host requests `IVRDisplayComponent_003`
and compares its window and eye viewports with the
[bonded Sharp modes](../../graphics/tests/fixtures/modes_pico4_full.txt).
The pinned plugin reports a 4320×2160 window at `(1920,0)`. The connector
mode specifies the extent only. The left and right 2160×2160 viewports start
at `(0,0)` and `(2160,0)` within the output. The recommended 3024×3024
intermediate render target per eye is separate from those visible pixels.
The host checks the HMD's
`Prop_DisplayFrequency_Float` against the nominal 72 and 90 Hz modes and
checks that `Prop_DisplayAvailableFrameRates_Float_Array` advertises both.
These are driver declarations. The fixture does not select a connector,
switch refresh rates or present a frame.

With `ble_mcu` available, the same guest activates both registered controllers.
It supplies synthetic key records through `pico4_ssc_read`, leaving the
plugin's packet decoder and OpenVR mapping in place. The host associates
each property container with its reported hand role. Each matching frame
must supply fresh boolean and scalar callbacks for both hands: X/Y or A/B,
system, trigger, grip and stick clicks, trigger and grip values and both
stick axes. The sequence covers isolated hands, simultaneous changes and
release to neutral.

The host also queues `VREvent_Input_HapticVibration` events for the registered
outputs. An inert `pico4_station_motor` records hand, level and duration.
The check ends before station transport or physical motor scaling. It
does not exercise radio traffic, tracking, application bindings or hardware.
Keep the OpenXR smoke separate and free of haptic requests.

For an independent public client, kernel evdev input and sensor loss under
the installed Valve server, see the [private server test](PICO_SERVER.md).

### Standalone board and controller fixture

The opt-in `pico-only` build uses the same public sources and toolchain below.
It disables the simulated driver at build time, so a failed PICO probe cannot
select the fallback simulated HMD. It changes only the OpenVR plugin. The
stock package, standalone OpenXR service and default staging stay unchanged.

Overpressure's [PICO driver](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L1900-L1913)
creates controllers only when the station and radio service are available.
Monado's [OpenVR provider](https://gitlab.freedesktop.org/monado/monado/-/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp#L1556-1581)
allocates each wrapper conditionally but dereferences both during cleanup.
The board build and `controller-fixture` share the same source edit: safely
delete and reset optional wrappers, signal pose threads with atomic flags and
free each joined thread. Only the fixture includes the simulated driver and
its battery callback repair. Neither variant establishes stock activation.

With the verified source archives, package directory, paired `frico-rs` and
unmodified OpenVR header described below, use fresh output paths in private
working storage:

```bash
export PYTHONPATH=xr/driver:system/src:src
for variant in pico-only controller-fixture; do
  python3 -m frico_xr_driver.reproduce_repaired_driver \
    --pkg-dir "$PKG_DIR" --monado-tarball "$MONADO" \
    --overpressure-tarball "$OVERPRESSURE" --variant "$variant" \
    --work-dir "$WORK/build-$variant" --output "$WORK/$variant.so" || exit 1
done
python3 -m frico_xr_driver.pico_driver check \
  --pkg-dir "$PKG_DIR" --openvr-header "$WORK/openvr_driver.h" \
  --work-dir "$WORK/check" --pico-only-driver "$WORK/pico-only.so" \
  --controller-fixture "$WORK/controller-fixture.so"
```

`check` resolves the staged plugin through the Frico system injection parser
and virtual rootfs over the exact stock predecessor. It loads the resulting
blob at `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` in the
isolated ARM64 guest and requires `HmdNotFound` (108) with zero registrations
even when simulation is requested. The separate fixture exercises HMD-only,
left-only, right-only and both-controller activation through unload. Each
build must reject a withheld settings interface (105). These checks use the
public SDK host shim; actual SteamVR selection and hardware remain unverified.

To opt in during offline board assembly, use the verified stock target
overlay as `--stock-root`:

```bash
python3 -m frico_xr_driver.pico_driver stage \
  --stock-root "$TARGET/overlay" --pico-only-driver "$WORK/pico-only.so" \
  --output "$WORK/board-plugin"
```

Append the returned `frico_system_args` as two arguments to `frico_system
plan` and `assemble` using that same target overlay. The SHA-256-pinned
`--inject-file` selects only this plugin as the final layer. Keep the stock
driver manifest, input resources and licenses. The separate staging tree
contains only the plugin; using it alone would omit the required board stack.

## Optional Valve ARM64 host check (private guest only)

`frame-controller-fixture` combines the controller and battery repairs with
the Frame glibc 2.39 toolchain. It also selects `XRT_INPUT_WMR_GRIP_POSE`
for WinMR controllers. The provider's fallback asks for a head pose and can
mark an unset relation valid when the controller rejects that request.
This fixture has its own ELF pin. Neither board staging
mode accepts it. Keep it out of physical images and normal user sessions.

Use the same public inputs as `frame-pico` and the unmodified
[OpenVR C header](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr_capi.h)
in `$SDK` (SHA-256 `c268bdef60bbeac7e53d264eac11c84e65ec92cd3e265f30592b701e424de481`).
If the GitLab download uses a tag prefix, `git archive --prefix="monado-$commit/"`
with the pinned commit as its tree argument, piped through `gzip -n`, produces
the commit-prefixed source. The normal archive digest check still applies.

```bash
export PYTHONPATH=xr/driver:system/src:src:vm
python3 -m frico_xr_driver.reproduce_repaired_driver \
  --variant frame-controller-fixture --pkg-dir "$PKG_DIR" \
  --monado-tarball "$MONADO" --overpressure-tarball "$OVERPRESSURE" \
  --work-dir "$WORK/build-fixture" --output "$WORK/fixture.so"
zig cc -target aarch64-linux-gnu.2.39 -O2 -I"$SDK" \
  xr/driver/tests/frame_observer.c -ldl -o "$WORK/probe"
```

Use a disposable ARM64 QEMU `virt` guest with no network adapter, hardware
passthrough or host shares. Mount the owner's clean Steam Frame system and
runtime read-only with fresh RAM overlays. Use the Frame provider layer,
driver resources, PICO settings and OpenVR paths described above. Replace
only the guest copy of `driver_monado.so` with `fixture.so`. Copy the observer
to `/run/probe`. Keep logs private. Start a fresh unprivileged D-Bus session
with guest Xvfb and software graphics; no Steam sign-in is needed. In the
guest, seed `~/.config/openvr/openvrpaths.vrpath` and the corresponding
Steam `config/steamvr.vrsettings` from `/usr/share/pico4/`. Confirm the
runtime resolves to `/opt/steamvr` and the external driver to
`/usr/share/steamvr-monado`. Run as the guest user with a bounded outer
guest timeout. Keep the three statuses separate:

```bash
selector=/usr/share/deckard/select_steamvr.sh
SIMULATED_ENABLE=1 SIMULATED_LEFT=wmr SIMULATED_RIGHT=wmr \
  timeout -k 5 110 "$selector" bin/linuxarm64/vrstartup &
startup=$!
probe=1
shutdown=automatic
for delay in 8 8 15; do
  sleep "$delay"
  pgrep -x vrserver >/dev/null || continue
  if timeout -k 2 25 /run/probe; then probe=0; break; else probe=$?; fi
done
if pgrep -x vrserver >/dev/null; then
  shutdown=0
  timeout -k 4 40 "$selector" bin/linuxarm64/vrstartup -shutdown || shutdown=$?
fi
launch=0
wait "$startup" || launch=$?
printf 'observer=%s startup=%s shutdown=%s\n' "$probe" "$launch" "$shutdown"
```

Check the private server log for the selected driver, device activation and
shutdown. The background observer uses the stock loader and `IVRSystem_023`.
It requires the simulated HMD and both WinMR models with their corresponding
roles, connected devices, repeated finite valid poses and a changing HMD
matrix. `changed` counts samples different from the first valid matrix.
Each valid controller position must match the simulated builder's fixed
grip center within 1 mm: left (−0.2, 1.3, −0.5) m and right (0.2, 1.3, −0.5) m.
`expected` counts those matches for controllers and changes for the HMD.
Require a zero observer exit, controller and HMD pose thread stops, device
deactivation, a graceful server exit and no surviving VR processes. Client
shutdown alone cannot establish provider cleanup. Inspect compositor startup
separately; pose availability
does not establish presentation, physical tracking or stock package activation.

For an active DRM connector, independent server control and kernel exit
statuses, use the [private virtio KMS procedure](FRAME_KMS.md).

## Stock PICO devices with synthetic sensor transport

Run `bash xr/driver/tests/stock_pico.sh "$IMAGE" "$PKG_DIR" "$SDK"` with
the pinned Phoenix Image, the 31 original FOSS archives, and the public
headers `openvr/openvr_driver.h`, `pico4_ssc.h` and `pico4_station.h`
under `$SDK`. Supply the matching `frico-rs` verifier as for the load-only
smoke test. Use a private `TMPDIR` with space for the extracted closure,
Zig build and initramfs.

The diskless guest supplies an SLPI discovery entry and SSC and station
transport. The unchanged `-41` plugin selects and creates the devices.
Its PICO headset and controller implementations install battery callbacks.
The host requires all three exact PICO identities and device classes before
activation. A separate process withholds `IVRSettings_003` and requires
error 105 with zero registrations.

This checks changing HMD orientation, controller callbacks, frame polling
and shutdown. It does not establish positional tracking, optical controller
tracking or lens calibration. The stock `SIMULATED` activation refusal
below still applies.

## Stock and repaired simulation diagnostics

This separate opt-in diagnostic exercises the ARM64 Monado SteamVR plugin
(`driver_monado.so`) inside the same 31-archive unprivileged
`bwrap --unshare-all --clearenv` + `qemu-aarch64` isolation used by
`frico_xr_driver run`, without Valve's SteamVR runtime, `monado-service`, a
compositor, host sysfs/devices, or host user configuration.

It never runs as part of `frico_xr_driver run` (whose never-`Init()` smoke
contract is unchanged) or default offline test suites, and makes no claim about
physical PICO 4 hardware, display output, or SteamVR runtime compatibility.

## Pinned Inputs & Trust Anchors

All inputs are validated by hardcoded fixed byte sizes, SHA-256 digests, and
ELF metadata before staging or guest launch. There is no arbitrary driver
override argument, caller-supplied digest flag, or environment override.

- **31-archive ARM64 runtime closure:** verified by
  `xr/driver/manifests/pico4_driver_monado_closure.json` via the shared trusted
  verifier (`pico4-monado-25.1.0-41` stock `driver_monado.so`: `1,958,544` B,
  SHA-256 `7087f20389855e2d1f7cefde119acef7c74ea3f0389f3a9c61a9076248029906`,
  ELF Build ID `a03a939d251374efaa83c4d38a0db0bde83af851`).
- **Valve OpenVR 1.16.8 `openvr_driver.h` (BSD-3-Clause):** unmodified file from
  pinned Monado `v25.1.0` commit `3b450e37b624f5edea366492ee2d267d673a35aa`
  ([`src/external/openvr_includes/openvr_driver.h`](https://gitlab.freedesktop.org/monado/monado/-/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/external/openvr_includes/openvr_driver.h),
  [Valve BSD-3-Clause `LICENSE`](https://gitlab.freedesktop.org/monado/monado/-/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/external/openvr_includes/LICENSE)):
  `176,606` B, SHA-256 `3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4`.
  This header provides `IVRDriverInput_003` matching the plugin ABI (the newer
  system SDK advertises `IVRDriverInput_005`).
- **Pinned repaired ARM64 `driver_monado.so` (for `--mode full` only):**
  `1,678,472` B, SHA-256
  `dd9b4f8c990561749892d0797c8fa91b35a9053f12c2c9f0bc383b53a167be64`,
  ELF Build ID `fbefe6ddb38fb007feb3071ef2ea10bdf3f8f4e7`.

The closed ARM64 Rust guest binary (`frico-openvr-lifecycle`) independently
computes SHA-256 (`sha2`) of the staged
`/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` inside the sandbox
before calling `dlopen()`, refusing any unauthenticated bytes or stock `-41`
activation.

## Modes

### 1. Stock Registration-Only Verification (`--mode registration-only`, default)

Verifies the unchanged stock `pico4-monado-25.1.0-41` plugin without invoking
`Activate()` or triggering the known upstream `SIGSEGV`:

- `missing-settings`: withholds `IVRSettings_003` and requires `Init` error
  `105` (`VRInitError_Init_InterfaceNotFound`), zero registrations, and clean
  `dlclose`.
- `registration`: sets `SIMULATED_ENABLE=1 SIMULATED_LEFT=wmr SIMULATED_RIGHT=wmr`
  (both controllers are required because the driver's `Cleanup()` dereferences
  both), requires `Init` `0`, registration of `Simulated HMD` and both WinMR
  simulated controllers, three changing finite valid normalized synchronous
  `GetPose()` samples, three `RunFrame()` event-queue polls, `Cleanup()`, and
  `dlclose`.
- Explicitly reports `stock_activation_verified: false` and
  `activation_verified: false`. `--repaired-simulated-driver` is rejected in
  this mode so stock registration remains strictly stock.

```bash
PYTHONPATH=xr/driver python3 -m frico_xr_driver.openvr_lifecycle \
  --mode registration-only \
  --pkg-dir /path/to/pinned-31-archives \
  --work-dir /path/to/empty-private-work \
  --openvr-header /path/to/pinned/openvr_driver.h
```

### 2. Full Activation Lifecycle (`--mode full`)

- **Stock `-41` refusal:** Running `--mode full` without
  `--repaired-simulated-driver` refuses **before staging or guest launch**
  (exit `1`, `passed: false`, `refused_before_guest: true`, `cases: []`) because
  `overpressure/packages` `monado-steamvr-battery.patch` invokes
  `xrt_device_get_battery_status()` after the first HMD pose callback while
  Monado `v25.1.0`'s `simulated_hmd_create()` leaves `get_battery_status` unset
  (`NULL`).
- **Pinned repaired driver proof:** Pass the exact reproduced ARM64 driver via
  `--repaired-simulated-driver`. Runs `missing-settings`, `registration`, and
  `simulated` (requiring `Activate` on all three devices, `IVRDriverInput_003`
  component creation and updates, `SetDisplayEyeToHead`, changing valid finite
  normalized HMD pose callbacks, controller pose callbacks, `RunFrame`,
  `Deactivate` with zero post-deactivation callbacks, `Cleanup`, and `dlclose`).
  Reports the 50 unchanged stock closure runtime ELFs separately from the single
  substituted driver and always reports `stock_driver_passed_full: false` and
  `stock_activation_verified: false`. Never passes on a partial result.

```bash
PYTHONPATH=xr/driver python3 -m frico_xr_driver.openvr_lifecycle \
  --mode full \
  --pkg-dir /path/to/pinned-31-archives \
  --work-dir /path/to/empty-private-work \
  --openvr-header /path/to/pinned/openvr_driver.h \
  --repaired-simulated-driver /path/to/repaired/driver_monado.so
```

Each isolated guest case uses a 20-second deadline and a 64 KiB cap per stream.

## Reproducing the Pinned Repaired Driver Offline (`reproduce_repaired_driver`)

The repository ships no prebuilt driver binary. Users reproduce the exact
pin-matched ARM64 `driver_monado.so` offline from pinned public FOSS archives
using `frico_xr_driver.reproduce_repaired_driver`.

### 1. Upstream Public FOSS Archives, Licenses & Verified SHA-256s

Download these exact upstream archives before running the offline helper (use
the exact GitLab URL for Monado so gzip/tarball bytes match the pinned digest;
GitHub mirrors recompress archives with different SHA-256s):

1. **Monado `v25.1.0`** (`BSL-1.0`, commit `3b450e37b624f5edea366492ee2d267d673a35aa`):
   - URL: `https://gitlab.freedesktop.org/monado/monado/-/archive/3b450e37b624f5edea366492ee2d267d673a35aa/monado-3b450e37b624f5edea366492ee2d267d673a35aa.tar.gz`
   - Size: `5,263,875` B
   - SHA-256: `c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227`
   - Contains unmodified `src/external/openvr_includes/openvr_driver.h`
     (`BSD-3-Clause`, `176,606` B, SHA-256 `3356bc35...`) and
     `src/xrt/drivers/simulated/simulated_hmd.c` (`BSL-1.0`, SHA-256
     `28bc12994a8de38bbf72f94016d741cb4f56f5d34943b9bcfdb83f6929935c82`).
2. **`overpressure/packages` tag `2026.12.6`** (upstream terms, commit
   `a78867170d00cbc4cfc6854eb6968813da10eaf3`):
   - URL: `https://github.com/overpressure/packages/archive/a78867170d00cbc4cfc6854eb6968813da10eaf3.tar.gz`
   - Size: `824,343` B
   - SHA-256: `b792cdf6f58c948084d61edc398b81ed0a2d8f0b9a38f24e4cb064dfe35dacfb`
   - `phoenix/pico4-monado/PKGBUILD`: SHA-256
     `dfbce411bab0eb38a4abc49a9546fc17a1d76e90d9ac450d38c26baef0c99392` (parsed
     strictly as data to verify all 105 local files; never executed).
3. **31 verified ARM64 closure `.pkg.tar.zst` archives** pinned in
   `xr/driver/manifests/pico4_driver_monado_closure.json` (verified by the
   shared trusted verifier before unpacking the 30 non-`pico4-monado` packages).

### 2. Host Toolchain Prerequisites

Exact host toolchain versions that reproduce the pinned `dd9b4f8c...` digest:

- `zig` `0.17.1` (Clang `22.1.8` / `lld`, bundled AArch64 UAPI headers under
  `/usr/lib/zig/libc/include/{aarch64-linux-any,any-linux-any}`)
- GCC `16` C++ headers (`gcc 16.2.1`, `/usr/include/c++/16` and
  `/usr/include/c++/16/x86_64-pc-linux-gnu`)
- `eigen` `5.0.1` (`/usr/share/eigen3/cmake`)
- `cmake` `4.5.2`, `ninja` `1.13.2`, `pkgconf` `3.0.11`, `llvm` `23.1.7`
  (`llvm-ar`, `llvm-ranlib`, `llvm-strip`), `patch`, and `tar` with `zstd`.
- **Simple build and tool paths:** `--work-dir` and the resolved host tool
  paths on `PATH` must be simple absolute paths containing only
  `[A-Za-z0-9._/+-]` (no spaces or shell/CMake metacharacters), because they
  are interpolated into the generated bash compiler wrappers and CMake
  toolchain file. Unsupported paths are rejected before creating any files.

### 3. Minimal Repair & Runnable Offline Command

The helper verifies all archive pins, applies the 17 `phoenix/pico4-monado`
patches and copies the 46 `pico4_*` driver files, applies the single-call
upstream repair in `src/xrt/drivers/simulated/simulated_hmd.c` (replacing the
four manual default assignments with
`u_device_populate_function_pointers(&hmd->base, simulated_hmd_get_tracked_pose, simulated_hmd_destroy);`),
and deterministically sorts Monado's build-time `parent_profiles` set iteration
in `src/xrt/auxiliary/bindings/bindings.py` (`sorted(parent_profiles, key=attrgetter("name"))`,
eliminating heap-address ordering variance in generated `b_ovrd_generated_bindings.c`).
It then cross-builds strictly the `driver_monado` target deterministically
(`LC_ALL=C`, `TZ=UTC`, `SOURCE_DATE_EPOCH=1767225600`, `ZERO_AR_DATE=1`,
`PYTHONHASHSEED=0`, `-ffile-prefix-map`/`-fmacro-prefix-map`, `-O2 -g0 -fno-ident`,
`llvm-ar qcD`, `-Wl,--as-needed,-z,relro,-z,now,--build-id=sha1,--hash-style=gnu`,
`llvm-strip --strip-unneeded`), and refuses to write `--output` unless the
final ELF matches `1,678,472` B, SHA-256 `dd9b4f8c...`, and ELF Build ID
`fbefe6dd...`:

```bash
# 1. Extract the unmodified Valve OpenVR 1.16.8 header from the pinned Monado tarball
tar -xzf /path/to/monado-3b450e37b624f5edea366492ee2d267d673a35aa.tar.gz \
  -O monado-3b450e37b624f5edea366492ee2d267d673a35aa/src/external/openvr_includes/openvr_driver.h \
  > /path/to/private/openvr_driver.h

# 2. Reproduce the exact pin-matched ARM64 driver_monado.so offline
PYTHONPATH=xr/driver:system/src:src python3 -m frico_xr_driver.reproduce_repaired_driver \
  --pkg-dir /path/to/pinned-31-archives \
  --monado-tarball /path/to/monado-3b450e37b624f5edea366492ee2d267d673a35aa.tar.gz \
  --overpressure-tarball /path/to/overpressure-packages-a78867170d00cbc4cfc6854eb6968813da10eaf3.tar.gz \
  --work-dir /path/to/empty-private-build-work \
  --output /path/to/private/driver_monado.repaired.so

# 3. Run the isolated ARM64 full activation lifecycle proof against the reproduced ELF
PYTHONPATH=xr/driver:system/src:src python3 -m frico_xr_driver.openvr_lifecycle \
  --mode full \
  --pkg-dir /path/to/pinned-31-archives \
  --work-dir /path/to/empty-private-lifecycle-work \
  --openvr-header /path/to/private/openvr_driver.h \
  --repaired-simulated-driver /path/to/private/driver_monado.repaired.so
```
