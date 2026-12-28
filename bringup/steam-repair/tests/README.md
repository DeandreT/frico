# Interrupt a stock client repair

Use this destructive test only with a fresh, private QEMU fixture. It boots
the pinned ARM64 Frame filesystem read-only, with a RAM overlay and no NIC,
GPU, passthrough or graphical target. It creates its own ext4 images. Never
attach a real home, account, updater disk or device. Do not invoke the guest
program on the host.

From a mode 0700 directory on a reflink-capable build volume, provide:

- `rootfs-A` (read-only raw Frame Btrfs image), `busybox` (static ARM64)
  and `kernel/{boot,usr/lib/modules}` from the Debian ARM64 kernel package
  used by the [virtual seat](../../full/virtual-seat.md). Keep the module
  dependency indexes and compressed modules together.
- Read-only access to the matching `usr/lib/steam/steam.tar.zst`. The host
  streams it into an in-memory manifest. No host extraction is needed.
- Python 3.10+, QEMU system AArch64, GNU coreutils, kmod, zstd, cpio and
  e2fsprogs. Run unprivileged, with normal local resource admission.

```sh
python3 -IB "$TESTS/run.py" "$ARCHIVE" seed interrupt resume missing complete
```

`TESTS` is this directory and `ARCHIVE` is the absolute private archive
path. The launcher refuses existing output names. Each phase boots its own
guest and checks the stopped filesystem with read-only `e2fsck`. A phase
can also run separately with its sealed predecessor in the same directory.

- `seed`: run the packaged `--track-started` on an empty home. Create
  synthetic registry, settings, library and save probes. Verify the marker
  and all archive members.
- `interrupt`: clone the seed, recheck it and invoke `--repair-now` from
  the UID 1000 user manager. Kill that process group only after the first
  regular member larger than 200 MB changes to a nonzero partial size.
  This selects a reproducible point in the overwrite. It does not emulate
  a SteamVR failure counter, service deadline or power loss.
- `resume`: cold-mount a clone of the interrupted image, inspect it before
  any health action, then run the ordinary `--track-started` and inspect again.
- `missing`: independently clone the same interrupted image, remove only
  its installation marker and repeat the ordinary check.
- `complete`: clone the original seed and let `--repair-now` finish.

Inventory records give the phase boundary, sentinel presence, number and
first few zero-based indexes of mismatching archive entries, intact probes,
matching transient registry backups and whether `select_steam.sh --print`
selected the provisioned tree. File checks compare bytes by SHA-256; links
and directories are checked separately. Extra files are outside the archive
comparison. Health records report status, unpack attempt and failure text.
The selector does not run Steam. An accepted path alone says nothing about
the integrity of its contents. Compare cold observations with the immediate
ones: `/run/user/1000` is transient and only `/home` persists.

Keep the inputs and images private. Retire consumed clones after recording
aggregates and release the seed when its qualification consumer finishes.
