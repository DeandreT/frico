# Dedicated Phoenix RAM backup host

`backup.py` prepares a private Android v2 image or receives one full userdata
stream. It never boots the image, writes a partition or requests a return to
Fastboot. Only use it with the matching dedicated `backup-init`. A successful
backup establishes neither Android recovery nor permission to install or restore.

Use a trusted Linux host with Python 3.12+, `cryptography`, the
[full packer dependencies](../full/README.md#prepare), `mkbootimg`,
`unpack_bootimg` and the paired `FRICO_RS_BIN` artifact verifier. From the
checkout root, use a private shell with `umask 077` and these import roots:

```sh
export PYTHONPATH=bringup/ufs:bringup/full:bringup/root-status:vm:native/src:system/src:board:target/src:steamframe/src:src:.
python3 -B bringup/ufs/backup.py prepare --help
python3 -B bringup/ufs/backup.py receive --help
```

Keep paths, output, keys and all artifacts private. Use separate stable,
owner-only physical directories outside the checkout. The saved images and
private key are **unencrypted at rest**. Use protected local storage.

## What the five images cover

The [installed capture](README.md) saves `boot`, `recovery`, `dtbo` and
`vbmeta`. The dedicated backup adds all 113,885,650,944 bytes of `userdata`,
including the 69,017,600-byte tail beyond a 106 GiB installation prefix.
Keep [shared-storage exports](../../docs/pico4-backup.md) separately.

On PICO OS 5.13.8 b10102, `/vendor/etc/fstab.qcom` and the active mounts
show F2FS at `/data` and a separate ext4 filesystem at `/metadata`.
The `/data` row has no explicit `/metadata` reference. That does not
establish that Android can recover or decrypt `userdata` independently.

The five images exclude `metadata`, `persist`, `super` and all other
partitions. Preserve those partitions, the original hardware state and
the original captures. [Offline verification](../install/RESTORE.md#verify-the-combined-backup-offline)
checks the saved bytes. It cannot prove Android recovery or decryption.

## Inputs and preparation

Both actions require:

- `--root`: absolute path for this attempt under a trusted private parent.
  It must be absent for `prepare`. Keep the resulting directory intact.
- `--images`: original `images/` containing `geometry.txt`, `installed.json`
  and `boot.img`, `recovery.img`, `dtbo.img`, `vbmeta.img`.
- `--geometry-sha256` and `--installed-sha256`: independent lower-case
  SHA-256 pins of the exact approved files. Confirm that the original geometry
  is also the approved current geometry. Both actions rehash all four full
  files including boot padding and check the exact manifest encoding.
- `--init` and `--init-sha256`: independently approved static ARM64
  `backup-init` release executable and digest. The profile marker and greeting
  identify the expected build profile; provenance requires the separate pin.

`prepare` also takes `--board`, the pinned bundle's `board/` directory.
Record the verified `boot.img` SHA-256 separately after successful preparation.
Only the kernel, DTB and dedicated ramdisk belong in the temporary image.
The archive contains `/init`, `/usr/lib/frico/ufs-recipient.der`,
`/geometry.txt`, `/backup.plan`, their directories, `/sys`, `/proc`, `/dev`
and the empty character device `/dev/console` (5:1, mode 0600).
The plan holds a fresh 16-byte tag followed by four little-endian
`<Q32s` length and SHA-256 pairs in the order above. Keep `owner.pem` and
the reference files on the host. The default expects the complete original
boot on the device. For installed Linux use the explicit mode below.

## Preserve installed paired Linux separately

Use a **new private Linux backup directory** and the same read-only
`backup-init` before any future [paired return](PAIRED-RECOVERY.md).
Keep the original Android `images/`, `preserved/`, manifests and pins
intact and separate. Never use the later Linux copy or its manifest pin
as the Android original. No Linux restoration is authorized or provided.

Use the [paired measurement import roots](MEASURE.md#prepare-and-observe-a-paired-installation)
including `bringup/install`. Keep the original `--images`, installed
manifest pin and exact geometry pin. Do **not** replace them with a new
live export. Supply the last installed canonical `boot.img`, `initramfs.gz`
and `state.spec` in `MEDIA`, its measured Frame root, the independent
specification pin and the result retained from the authenticated final
boot installation and host ACK. A calculated plan digest cannot prove
installation. Stop on missing or uncertain records.

```bash
linux=(--paired-linux --root "$LINUX_KIT" --images "$IMAGES"
  --geometry-sha256 "$GEOMETRY" --installed-sha256 "$INSTALLED"
  --init "$BACKUP_INIT" --init-sha256 "$INIT_PIN"
  --media "$MEDIA" --frame "$FRAME" --spec-sha256 "$SPEC" --final-sha256 "$FINAL")
# Only for a recorded full-partition guarded update: linux+=(--stock-suffix)
python3 -B bringup/ufs/backup.py prepare "${linux[@]}" --board "$BOARD"
```

Both actions reconstruct the exact installation plan, then expect the
canonical boot plus the original suffix and all three original companions.
Ordinary and full-partition deliveries can leave identical live bytes.
The pinned temporary image includes `/paired.binding`, a read-only digest
of the mode byte and binary geometry, installed, spec and final pins.
The host reconstructs it on receipt. The receiver still uses the same
176-byte `backup.plan`, fresh recipient and protected CAP1 exchange.

Retain the temporary image digest independently as `LINUX_BOOT_PIN`.
Follow **One attempt** below, including the separate launch authority.
The direct host command for this mode is:

```bash
python3 -B bringup/ufs/backup.py receive "${linux[@]}" \
  --boot-sha256 "$LINUX_BOOT_PIN" --port "$PORT" --publish-observation
```

Keep the resulting `preserved/`, `observation/`, local manifest pin and
kit records together under Linux custody. The capture includes the entire
tail, even if it changed. CAP1 reports current placement and references.
It cannot attest installation history, a healthy Linux filesystem, or
eligibility for any return. A future return still needs its own protected
measurement and original Android source. The split-volume supervisor
below uses the default stock inputs.

For generated checks, set `BACKUP_INIT` to the static release binary and
use the paired import roots, host verifier and a private `TMPDIR`. Select
`test(=paired::paired_backup)` in the UFS `measure_source` nextest target
with `--features measure-target --run-ignored all`. It uses generated
kernel and DT inputs, authenticated installations, closed ext4 edits,
private sockets and the backup request with scaled file-backed storage.

## One attempt

`receive` requires `--boot-sha256` from preparation and `--port` for the
[direct connector](../full/README.md) with scoped access. It reconstructs
the archive and checks the prepared image, recipient and plan before opening
a port.

By default, received files go under `--root`. To write directly to another
volume, pass `--output` to `receive` only. Create that directory first with
mode 0700. Use an absolute physical path without symlinks, separate from the
kit, checkout and original `images/` directory in both directions. For
example, use a new sibling of `images/`. Keep the paths and mounts stable
throughout the operation. Existing `preserved`, `observation`, `attempted`
or `owner.pem` entries in an explicit output cause refusal before acquisition.

Allow 113,885,650,944 bytes plus 1 GiB free on the selected output filesystem.
The check reserves no space. The receiver stages, syncs, rereads and publishes
`preserved/` there without overwriting an existing backup. Optional
`observation/` goes alongside it. Keep the original kit writable for the
`attempted` marker. The key, boot image and plan stay in that kit. The marker
consumes this preparation even on discovery failure or a change of output.
Never remove it to retry.

Arm before a separately authorized temporary boot. Wait for the transition
message. Start with the port absent or in Fastboot. Stop other clients first.
The host rejects a preexisting ACM device, waits up to 300 seconds for one
`Frico Phoenix root` transition, checks the connection generation and opens
the tty exclusively in raw mode. USB identity is shared; verify the actual
selected boot image independently. The only request is `FRICO_CAPTURE_V1\n`.
There is no fallback, reopen or test mode.

The host starts its 16-hour limit after acquisition; the target starts at
its greeting window. Each includes greeting (60 seconds) and terminal receipt
(15 seconds). Stream idle is 300 seconds including pauses for source checks.
The target also enforces 15 seconds per 64 KiB credit. These limits do not
predict physical speed or bound blocking host filesystem operations.

The receiver checks the protected geometry, userdata role, exact chunks,
digest, one 226-byte `CAP1` observation and `complete`. It requires the tag,
geometry digest, a permutation of LUNs 0–5 in canonical disk order, the four
reference pairs and the full userdata length. The target checks live links
and stability. This reports current observations only. There is no historical
placement, device identity or continuity claim.

## Supervising a split-volume attempt

`backup_supervisor.supervise` runs the same `receive` CLI in a child with
the import roots above. Its caller supplies the authorization boundary,
an endpoint identity check and a single launch callback. The module has
no launcher of its own. Hold the operator lock for the entire call.

Pass a `Plan` with independently approved pins, an expected physical mount
and filesystem device number, a fresh private evidence directory, and an
**absent** output path below a private parent on that mount. The supervisor
creates the directory for `--output`. Keep inputs and mounts stable. The
receiver checks the reference files and prepared image before it creates
`attempted`. Even a refusal or interruption after that claim consumes it.

`ready_by` is an absolute host monotonic deadline for preflight and handoff.
Only the exact dedicated backup transition line permits a launch. Recheck
the selected endpoint and receiver immediately before dispatch. Report a
confirmed refusal separately from an uncertain launch: an uncertain sender
may still be active. The receiver retains its own transition and wire
deadlines. Let it finish local publication even if the device disappears.

Keep `events` (wall and monotonic nanoseconds) and the separately retained
`manifest.sha256` private. The supervisor calls `verify_backup.verify` on
the original images and published `preserved/` using the receiver's pin,
including on exit 2 with a verified publication. `pin_error` means the
private pin could not be saved and synced reliably. Verification still
uses the value in memory. Never rely on a partial pin file or substitute
the observation copy. `event_error` independently flags event log failures.

Run on the main thread. A launch callback may raise `NotDispatched` only
before dispatch. Other launch exceptions leave the attempt uncertain and
the receiver running. On ordinary cancellation the supervisor reaps the
receiver before releasing control, deferring signals during pin persistence.
Keep any completed evidence and the one-use marker. Inspect each `Outcome`
field separately. Neither a queued receipt nor a missing endpoint confirms
poweroff. Independent file verification establishes no source quiescence,
historical continuity, or Android recovery.

## Results

The terminal dot precedes local sync and full readback. Queuing it proves
neither target receipt nor shutdown. Keep the verified manifest SHA-256
separately. `preserved/` contains `userdata.img`, `geometry.txt` and
`manifest.json`. `--publish-observation` separately saves `capture.bin`,
`manifest.sha256` and the host receipt outcome under `observation/`.

- Exit 0: the requested action succeeded. For reception the dot was queued.
- Exit 1: verification or preparation failed. Preserve any existing output
  for independent inspection; do not assume publication succeeded.
- Exit 2 after a verified backup: dot send failed or optional publication
  was unconfirmed. Retain `preserved/`. Argument errors also exit 2 and
  print usage before any attempt.

For offline controls, `python3 -B -m unittest test_backup` uses generated
data, mock release pins and ELF validation, private sockets and a PTY.
Only tests substitute a small capacity.
