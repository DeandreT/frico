# Public PICO 4 tracking support (offline only)

`stock_support.py` projects a separate root-relative layer for standard PICO 4.
It takes local public files only. It does not fetch, install, mount, enable
units, run package hooks or start any staged program. Keep the output outside
the base, board and recovery layers. The ordinary catalog and SteamVR profile
continue to select Basalt.

## Inputs and provenance

Use the [2026.12.6 release](https://github.com/overpressure/packages/releases/tag/2026.12.6)
at `a78867170d00cbc4cfc6854eb6968813da10eaf3`. Its `SHA256SUMS` has SHA-256
`f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8`.
Supply these exact archives, each declaring `Unlicense`:

- `pico4-slamd-2026.12.4-1-aarch64.pkg.tar.zst`
- `pico4-xr-2026.11.25-2-any.pkg.tar.zst`
- `sm8250-base-2026.11.25-1-any.pkg.tar.zst`

The fourth input, [lib.sh](https://github.com/overpressure/overpressure/blob/01e5180b5960a519fed5ca5820ef2db6435b85be/overpressure/runtime/usr/libexec/overpressure/lib.sh),
is unmodified Unlicense source from the runtime pinned in
[Phoenix overpressure.json](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/overpressure.json).
The [base recipe](https://github.com/overpressure/packages/blob/a7886717/common/overpressure-base/PKGBUILD#L1-L7)
expects the image builder to supply it separately. Preserve upstream notices
and source provenance. These public licenses do not cover PICO OS inputs.

On Linux with Python 3.12+, `/usr/bin/zstd` and `renameat2`, use physical
absolute paths in private scratch. `OUT` must be absent. Repeat `--against`
for each applicable unpacked public layer. This checks destination ancestors,
file conflicts and occupied mount points without following links. Shared
directory ancestors and empty mount points are allowed. This check cannot
identify unit overrides, activation edges or conflicts in unprovided layers.

```sh
python3 -IB bringup/full/stock_support.py --inputs "$INPUTS" --output "$OUT" \
  --against "$PWD/system/sensors/overlay" --against "$PWD/bringup/tracking/overlay" \
  --against "$PWD/bringup/audio/overlay"
python3 -IB -m unittest discover -s bringup/full -p test_stock_support.py
```

## Layout and ownership

- `/usr/lib/pico4-stock-slam/pico4/`: `pico4-slamd`, `libandroid.so`,
  `libpico4-slam-stubs.so`, `libpico4-fastrpc-bridge.so`. The host uses
  `/system/bin/bootstrap/linker64` inside the runtime root. Its direct
  dependencies are bionic `libc.so`, `libm.so` and `libdl.so`.
- Empty directories beside `pico4/`: `system`, `vendor`, `dev`, `proc`,
  `sys`, `data`, `tmp`, `mnt/vendor/persist/pvr` and `mnt/vendor/pvr`.
- `/usr/libexec/pico4/stock-slam`, `/usr/libexec/sm8250/remoteproc-boot`
  and `/usr/libexec/overpressure/lib.sh`. The shared library optionally
  sources `/etc/overpressure/headset`; no such file is supplied here.
- `/usr/lib/systemd/system/`: `pico4-cdsp.service` runs the CDSP starter
  after `systemd-udev-trigger.service` and remains active.
  `pico4-cdsprpcd.service` requires and follows CDSP, restarting on failure
  after two seconds. `pico4-slamd.service` requires and follows the listener,
  restarting even after a clean generation change after one second.
  These are unchanged privileged system units without install links. No
  preset, login service, user unit, permissions rule or trigger is included.

## Boundary for physical composition

See [offline join and trial boundaries](stock-join.md) for checking a
separately verified private stage without composing a boot image.

Keep this layer inactive. A later join must independently verify the
[read-only runtime layout](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-base/preinit-mounted.sh#L23-L33):
compatible `system` and `vendor`, CDSP modules at `vendor/dsp/cdsp`,
the public `pico4/libandroid.so` bound at `system/lib64/libandroid.so`,
the bionic loader and libraries, vendor listener, tracker and configuration.
Leave these destinations empty here; do not overwrite inventory files.
The public host cannot supply that runtime.

Other unresolved prerequisites include kernel CDSP remoteproc and FastRPC,
matching CDSP material, DMA heaps, system shell and mount tools, `getent`
and the `video` group, shared `/dev/shm/pico4-slam` (root:video, 0660),
and a dedicated writable `/var/lib/pico4-stock-slam` for maps, boundary
and station state. The [launcher](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-xr/stock-slam#L20-L53)
changes that state. Keep it separate from same-headset read-only
[factory calibration](../tracking/README.md). Check ownership, permissions,
space and the effective service graph before considering any activation.
Unit conditions can skip a start; running units do not establish fresh poses.

Preserve Frico's SLPI sensors, ADSP audio, SDDM, the Frame CV exclusion
and `dsp_service.service` mask. The existing SteamVR driver owns cameras
and IMU. Backend selection, system-manager activation, runtime access and
tracking qualification are separate from this public projection.
