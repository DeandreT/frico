# PICO 4 factory tracking data

Supply `bringup/tracking/overlay` as a root-relative layer in the full Phoenix
image alongside the board export and private firmware. Preserve symlinks and
executable modes. Nothing from the headset belongs in this directory.

On the standard PICO 4, `frico-pico4-persist.service` runs after `/var` and
before user sessions. It matches the internal UFS controller to its device-tree
node, selects a unique partition labelled `persist` beneath that controller,
and checks the device number before supplying `/dev/block/by-name/persist`.
The board's `/usr/libexec/sm8250/persist` sets the partition read-only and
mounts ext4 with `ro,noload,nodev,nosuid,noexec`. Steam Frame's `/mnt` points
to `var/mnt`. This requires the full UFS-enabled kernel; the diagnostic kernel
deliberately cannot provide these files.

The links expose these paths from **the same headset**:

- `/mnt/vendor/persist/pvr` at `/usr/share/qcom/pico4/calibration/pvr`.
  Monado's default calibration directory and the standalone supervisor use
  `mav0/cam{0..3}/sensor.yaml` there. Check that the actual session user can
  traverse the directories and read all four nonempty regular files.
  The supervisor checks metadata; Monado parses and fits the camera models.
- `/mnt/vendor/persist/sensors/registry/{registry,sns_reg_version}` at
  `/usr/share/qcom/pico4/sensors/{registry,sns_reg_version}`. The firmware
  layer supplies the adjacent `config/` and `sns_reg.conf`.

Order sensor preparation after `frico-pico4-persist.service`. Follow the
[SLPI sequence](../../target/docs/pico4-dsp-runtime.md#offline-build-and-staging)
to prepare `/run/pico4/sensors-root` for `hexagonrpcd`. The mount alone
doesn't start SLPI or prove live tracking. If persist is absent or ambiguous,
unrelated boot can continue. Check partition discovery and permissions on the
device; don't copy factory data from another unit or change stock permissions.

Run `bash bringup/tracking/test.sh` with Bubblewrap on Linux for isolated
synthetic partition and link fixtures. Optionally set `FRICO_DSP_RUNTIME_BIN`
to the absolute path of the pinned ARM64 DSP helper to also exercise sensor
root preparation (`qemu-aarch64` on x86-64). The fixture stubs device and
mount operations and never mounts a physical partition.
