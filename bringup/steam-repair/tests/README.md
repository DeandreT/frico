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
first twenty zero-based indexes of mismatching archive entries, intact probes,
matching transient registry backups and whether `select_steam.sh --print`
selected the provisioned tree, then pending marker presence. File checks compare bytes by SHA-256; links
and directories are checked separately. Extra files are outside the archive
comparison. Health records report status, unpack attempt and failure text.
The selector does not run Steam. An accepted path alone says nothing about
the integrity of its contents. Compare cold observations with the immediate
ones: `/run/user/1000` is transient and only `/home` persists.

Keep the inputs and images private. Retire consumed clones after recording
aggregates and release the seed when its qualification consumer finishes.

## Check login ordering in a disposable manager

Use a fresh private directory with the same kernel and module indexes,
the matching OpenVR template and Debian static ARM64 BusyBox (the
`ordering` phase checks its own digest). Supply the composed PICO
`session/{etc,usr/lib}/systemd/user` trees, including enablement links,
with private overrides taking precedence over the board. Keep the repair
layer separate.

```sh
python3 -IB "$REPLAY/stage.py" --early-pending --base-root "$FRAME_ROOT" --output "$REPAIR"
python3 -IB "$TESTS/run.py" --overlay "$REPAIR" "$ARCHIVE" ordering
```

The guest checks the assembled transaction for ordering cycles. It then
masks peripheral services and substitutes inert Gamescope, SteamVR and
Steam commands before starting the packaged user target. It retains the
unit dependencies and automatic retries. A FIFO holds the real extractor
while a second health request runs. The test checks interrupted and
successful preparation, fresh intent, mandatory replay, healthy startup,
stop during restart and a new graphical session in the same user manager.
The final control restores the pending-only condition and checks for
repeat extraction after both a skip and a success. This fixture measures
ordering and admission only; it cannot establish full-client timing.

## Check the staged replay

Use the same sealed stock `seed.img`, the untouched restored Frame root and
the matching board `openvrpaths.vrpath` copied to the private working directory.
The controller checks the staged helper and board template digests. Generate
the layer in a new private directory using the production composer. Keep it
outside the source tree. Run these phases serially:

```sh
python3 -IB "$REPLAY/stage.py" --base-root "$FRAME_ROOT" --output "$REPAIR"
python3 -IB "$TESTS/run.py" --overlay "$REPAIR" "$ARCHIVE" \
    break-replay recover admit blocked clean-repair lost-marker
```

The executable-home boots run the staged first-init script, health checks
and preparation as the user, without starting the Steam unit. `break-replay`
requests twice and interrupts the extractor at the same member as the stock
test. `recover` cold-mounts that copy before any request, verifies the nine
deferred archive links and partial regular file, then calls `--track-started`
and `prepare` in order. Both phases independently check all canaries and
the two markers. `clean-repair` and `lost-marker` start from separate seed
copies and require a complete archive match after preparation.

Only `admit` and `blocked` start the effective Steam user unit. Both require
a separate **noexec** home from boot. They mask the SteamVR dependency,
disable Steam retries, allow 540 seconds for startup under TCG, and capture
unit output in guest RAM. The shipped stop deadline and staged commands
stay in effect. `admit` uses a completed copy with no pending request. Check
the registered main PID, absence of replay and the selector's permission
error executing `RUNSTEAM.sh`. This is an expected failed launch, never a
successful Steam launch. `blocked` uses an interrupted copy and a same-UID
observer with its process name temporarily set to `steam`. Require explicit
active-client deferral before extraction or main process admission. This
exercises the process-name check without running any Steam binary.
