# Standard PICO 4 tracking: offline join

`stock_join.py` checks the [public projection](stock-support.md) in memory
against an owner-verified b10102 stage. It writes no joined tree. Keep the
inputs stable and private for the entire check. Use physical absolute paths,
Linux, Python 3.12+, `/usr/bin/zstd` and GNU `/usr/bin/readelf`. Supply:

- `--inputs`: the four pinned public inputs used by `stock_support.py`.
- `--root`: the private overlay root with **sibling** `manifest.json`
  (`frico.stock_tracker.v1`, build `b10102`). Supply its trusted SHA-256
  from the producer on stdin line one, independently of the input tree.
- `--baseline`: the existing verified firmware stage containing `usr/`.
  Supply the custodian's space-separated overlapping CDSP basenames on
  stdin line two. Only those files are opened. Without a baseline the
  dependency check still runs, but the comparison is incomplete and exits
  nonzero. Keep local pins, lists, paths and output private.

The checker validates file sets, modes and hashes and rejects links and
unexpected directories. It models Phoenix's [read-only binding](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-base/preinit-mounted.sh#L23-L33)
of `pico4/libandroid.so` at `system/lib64/libandroid.so` inside
`/usr/lib/pico4-stock-slam`. The private stage must leave that name absent.
An actual trial needs a separate read-only mapping with a prepared file
target, or a byte-identical public copy at that path in a separate immutable
overlay. Do not write through either source root. The stock launcher alone
does not create the binding.

The checker follows ARM64 `DT_NEEDED` names from the bootstrap linker, both
preloads, listener and tracker, including explicit tracker, exposure, ION
and listener loads. It reports the optional passthrough entry separately.
The [launcher](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-xr/stock-slam)
searches `/system/lib64/bootstrap` then `/system/lib64`; only the listener
prepends `/vendor/lib64`. Keep both versions of `libcdsprpc.so`.
This is a filename and architecture check. It cannot establish symbol or
version compatibility, linker namespace behavior, every dynamic load,
DSP execution, permissions on a running system or pose quality.

## Installation boundary

Keep the ordinary `--firmware` stage. [pack.entries](pack.py) serializes
its files as 0644 regardless of source mode. Compare shared CDSP files
before composition and keep the baseline copy; reject differing bytes.
The extra firmware (including `cdspr.jsn`) belongs under `usr/lib/firmware/`.
Use overlay semantics for the runtime and host. The packer merges equal
entries, rejects discrepancies and encodes root:root, directories 0755,
executable files 0755 and other files 0644. Never include the manifest.
The bootstrap linker, `vendor/bin/cdsprpcd`, public daemon and both
launchers need execute bits. The two library trees, `vendor/dsp/cdsp`,
`vendor/lib/rfsa/adsp` and configuration must stay readable and immutable.
The merged Frame root has a writable upper layer; a lower directory alone
does not enforce read-only access. Keep writable state outside this tree.

## Optional offline overlay

After a successful join, `stock_overlay.py` accepts the same inputs and
two private stdin lines. Require `--baseline` and add `--output` with a
fresh absolute name under your own private 0700 directory outside all
input stages. Keep the producer's sibling manifest at 0600. The preparer
rechecks the join, omits the nine shared files, and installs the public
shim at both paths as independent regular files. It publishes the complete
tree without replacing an existing destination.

For a separately authorized trial, pair the original `--firmware` with
this single `--overlay` directory. Keep the other overlays and masks.
Do not pass the parent, the manifest or either source overlay. Protect
the result like the private stage and retire it when the trial consumer
releases it. Preparation adds no enablement links or session settings.

## Temporary trial contract (inactive)

Use a separate trial image/profile with no persistent enablement. The
system manager owns the existing privileged public units. A trial-only
system target can pull in `pico4-slamd.service`; keep the existing
`Requires=` and `After=` chain through `pico4-cdsprpcd.service` to
`pico4-cdsp.service` after udev trigger. Order the listener after and
require successful runtime preparation and `frico-pico4-persist.service`,
with `/var` available. Both launcher invocations need the same preparation.
Verify actual conditions separately: a skipped condition can leave a
dependent unit starting. Keep login independent. Confirm these prerequisites:

- Matching `cdsp.mdt` and segments, CDSP remoteproc, `/dev/fastrpc-cdsp`,
  `/dev/dma_heap/system`, signed compute resources, shared `/dev/shm`,
  and the existing `video` group. Keep the Valve CV DSP mask in place.
- `/bin/bash`, `/bin/sh`, `cat`, `seq`, `sleep`, `mkdir`, `rm`, `unshare`,
  `mount`, `env`, `/usr/bin/chroot`, `getent` and `cut`. Review any
  `/etc/overpressure/headset` sourced by the remoteproc helper. Check the
  actual installed PATH, unit overrides and namespace restrictions.
- [Same-headset persist](../tracking/README.md) exposed read-only at
  `/usr/share/qcom/pico4/calibration/pvr`, with `mav0/cam{0..3}/sensor.yaml`
  readable by the session. The launcher binds it to `/mnt/vendor/persist/pvr`
  and `/mnt/vendor/pvr` inside the runtime.
- Dedicated fresh root-owned 0700 `maps`, `boundary` and `stationservice`
  under `/var/lib/pico4-stock-slam`. The launcher removes two boundary
  files on entry. Never point it at existing user state. `/data` and
  `/tmp` are temporary; camera module IDs live under `stationservice`.

Wait for `pico4-imu-ready.service` and the daemon's correctly sized,
initialized root:video 0660 `/dev/shm/pico4-slam` before trial SteamVR.
The existing [sensor chain](../../system/sensors/README.md) owns SLPI,
ADSP stays with audio. The ordinary session's PICO driver alone opens the
four CAMSS cameras and feeds IMU and frames. Its existing sensor rules
assign CAMSS video/media nodes and DMA heaps to `video` with mode 0660.
Check effective group membership and shared feed visibility; no new grants.

For the trial only, render `usr/lib/systemd/user/steamvr.service.d/60-pico4-env.conf`
with the five unchanged [pacing variables](../../xr/session/frico_xr_session/_systemd_env.py),
`PICO4_SLAM=1` and `PICO4_SLAM_BACKEND=stock`. Clear inherited
`VIT_SYSTEM_LIBRARY_PATH` and `PICO4_SLAM_VIO_CONFIG` with `UnsetEnvironment=`.
Validate the effective environment explicitly: the current production
validator requires Basalt, and the upstream driver accepts any non-Basalt
backend string as stock. Keep the stock launcher library environment inside
its chroot. No second Monado, session manager or user-to-system control.

Abort the trial if prerequisites fail. After driver attachment require
advancing frame, IMU and pose counters for the new generation, positive
confidence and monotonic pose age below 200 ms. The daemon waits for the
driver before tracking; an active unit cannot prove 6DoF. Stale tracking
can leave 3DoF and a held position. Stop the trial on sustained loss or
restart loops. Keep the shared feed inode through driver restarts; the
daemon exits on generation change and its unit restarts it. End trial
SteamVR before stopping the trial daemon and listener; do not force a DSP
reset. Return to the unchanged Basalt profile in a fresh session.
