# Temporary Phoenix installer

This is a **different boot image** from the normal Frame system. Its only
job is to deliver one prepared image to one measured partition, sync, read
back the written bytes and power down. The normal root feeder, status
service and UFS exporter do not accept installation requests.

**Replacing `userdata` destroys Android apps, settings, saves and personal
files.** A Linux filesystem there can prevent Android from starting. Android
or recovery may reformat it. Leaving `boot` intact does not preserve Android
data or guarantee an Android fallback. If you want to keep Android data,
retain the temporary profile or investigate a separately identified volume.
This installer does not select a spare partition, `other`, a path, a slot
or a raw disk. Its two destinations are the unique unsuffixed `userdata`
and `boot` roles in a matching [UFS inventory](../ufs/README.md).

## Prepare offline

First try the [ordinary temporary system](../full/README.md) and collect
`geometry.txt` from the intended headset. Preserve any important data and
available [recovery material](../../docs/pico4-stock-restore.md). The four
boot references do not back up personal data. For a later [boot return](RESTORE.md),
keep the complete pre-install `images/` and separately record the capture
digest before changing storage. Inventory alone is insufficient.

Use the [fresh paired media procedure](../full/PROVISION.md) with the same
verified Valve `ROOT` and `BUNDLE`, normal Phoenix session and board inputs,
`--fresh-userdata` for sizing, and no compressed-home or test overlays.
Check `system_shortfall_bytes` before staging. Even when both images fit
their partitions, Steam setup can exhaust the filesystem before a game
is installed. Size the pair for updates and your intended library.
Keep that original `$MEDIA` directory unchanged for both operations. Its
`boot.img` is **the paired system**, never the installer. Allow enough
time for the host to inspect the complete root and hash the state image.

From the checkout root in Bash with an absolute private `$WORK`:

```sh
umask 077
export PYTHONPATH=bringup/full:vm:native/src:system/src:board:target/src:steamframe/src:src:.
export CARGO_TARGET_DIR="$WORK/installer-target"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
    --locked --offline --release --target aarch64-unknown-linux-musl
INIT="$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/phoenix-install"
I=bringup/install/installer.py
inputs=(--geometry "$GEOMETRY" --media "$MEDIA" --root "$ROOT" \
        --bundle "$BUNDLE" --init "$INIT")
python3 "$I" prepare "${inputs[@]}" --erase-userdata --installer "$WORK/stage"
```

Use a fresh output directory. The generated installer `boot.img` and
`initramfs.gz` contain a random shared key and the exact installation plan.
Protect the entire directory like a credential. Do not publish it or put
it in any system overlay. Each build chooses a new key. The service handles
one connection per temporary launch; an old installer can still be booted
again with its matching key. Retire the files after use.

### Guarded media

The commands below default to the original two-line specification. For a
[guarded pair](../full/STORAGE.md), add `--state-spec-sha256` with the
independently retained lowercase digest of the complete `state.spec` to
**both** `prepare` and `feed` for **each** operation. Include the final LF
when hashing. Keep the pin separately from the generated sidecar.
Preparation checks the installed init capability, embedded specification,
measured root, fresh filesystem and complete guard. Packaging requires a
guarded installer marker. Verify executable provenance separately.

Both guarded plans use `FRICOI02`. The exact canonical specification follows
the ordinary header and 4 MiB chunk entries. Older targets reject this
version before writing state. The existing authenticated exchange covers
the entire plan. The last 4096 bytes of the prefix are all `G`, outside
ext4. The partition tail starts after that page. Staging verifies every
prefix byte on readback and checks the UUID, actual ext4 extent and full
guard before reporting success. Fresh destinations need no existing guard.

Guarded final boot requires the same identity, extent and intact page at
admission and again after buffering the verified boot payload. The mutable
filesystem can change after first startup. Keep the final authenticated
boot receipt for [boot-only return](RESTORE.md). A calculated plan digest,
Fastboot transfer or separate state check cannot supply it.

For **later boot-only maintenance** over installed Frico, see the optional
[full-partition update](#guarded-boot-updates). The ordinary final installer
writes only the image length. A shorter replacement can pass readback yet
leave predecessor bytes that prevent stock return.

### Optional verified userdata staging

For a guarded stage prepared above, `check-stage` checks local files only.
`feed-verified` runs the same checks and then uses the ordinary authenticated
userdata feeder. It replaces the stage **feed** command in step 1 below.
Existing `prepare`, `feed` and boot return commands are unchanged.

Use the [backup host dependencies](../ufs/BACKUP.md), including
`cryptography`. Keep the original private `images/` and `preserved/`
directories and retrieve the [three independent backup pins](RESTORE.md#verify-the-combined-backup-offline).
Use the independently verified SHA-256 of the exact uncompressed Frame
root file and the original guarded specification pin. Supply lowercase
hex digests. Do not generate expected values from the files being checked.

```bash
export PYTHONPATH="bringup/ufs:$PYTHONPATH"
stage=(--images "$IMAGES" --preserved "$PRESERVED" \
       --installed-sha256 "$CAPTURE_SHA256" --geometry-sha256 "$GEOMETRY_SHA256" \
       --manifest-sha256 "$MANIFEST_SHA256" \
       --root "$ROOT" --root-sha256 "$ROOT_SHA256" \
       --media "$MEDIA" --state-spec-sha256 "$STATE_SPEC_SHA256" \
       --installer "$WORK/stage")
python3 -B "$I" check-stage "${stage[@]}"
```

The backup result covers both exact manifests, matching geometry, the
four installed partitions including padding and the entire saved userdata
including the tail. The planned transfer covers **only the Linux prefix**.
The host inspects the fresh filesystem, stored root, embedded specifications,
guard and paired boot against the saved geometry. It rebuilds the complete
chunk table, including local zeros and the last short chunk, and checks the
plan and key against the prepared installer ramdisk and sidecars. The plan
digest identifies intended bytes. It is not a receipt. Verify executable
provenance separately.

For destructive staging, start the following **before** launching the
temporary stage receiver. A previous offline result is never reused.

```bash
python3 -B "$I" feed-verified "${stage[@]}" --erase-userdata --acm -
```

Wait for `Ready for userdata staging: enter the new ACM path`. Use the
same temporary launch as step 1 and enter the selected new ACM path on
one line (LF or CRLF). **Supplying the path authorizes destructive staging.**
Blank or unfinished input stops before opening the port. `--acm "$ACM"`
also works if the path is known and timing allows. The receiver's initial
read window is short; full backup verification can take much longer.

Keep files and mounts private and stable through delivery. The host checks
file identity, size and change times across inspection, again after endpoint
selection and immediately before write authorization. These checks cannot
freeze files or establish physical headset identity. During delivery the
feeder still checks each transmitted chunk; a failure after authorization
may leave partial state. Authenticated userdata readback establishes neither
final boot installation nor [Android data recovery](../ufs/BACKUP.md#what-the-five-images-cover).

### Read the feeder result

For `feed-verified` and `feed`, `<role>` is `userdata` or `boot` and
`<digest>` is the plan SHA-256. Check the role, digest and exit status.

- **Success (exit 0):** `Verified on target: <role> <digest>` means the
  host authenticated the readback receipt, completed the ACK write and
  cleaned up the terminal.
- **Late cleanup failure (nonzero):**
  `Terminal cleanup failed after verified readback and ACK: <role> <digest>; do not retry automatically`
  means the same receipt check and host ACK write completed, but restoring
  the tty or closing the port failed. The feeder prints no success line.
  Keep the diagnostic and stop to assess the disconnect.
- **Transfer failure (nonzero):** The original error remains primary, even
  if followed by `Terminal cleanup also failed: <error>`. A missing or
  invalid receipt leaves readback unconfirmed. An ACK write failure after
  a valid receipt leaves the acknowledgment incomplete. Neither case
  produces a success line or the late cleanup diagnostic.

A completed host write proves neither that the peer received the ACK nor
that it powered off. Confirm poweroff separately. **Never retry automatically
on uncertainty:** the target may already have been written.

## Operator sequence

Use only a trusted direct link with the intended device. This procedure
depends on temporary loader acceptance, working Phoenix USB ACM and UFS,
and the ability to start another temporary image after changing storage.
The installer does not establish those capabilities. The physical operator
selects the current ACM endpoint; do not have a second reader on it.

1. **Stage state.** Temporarily launch `$WORK/stage/boot.img` through the
   tested RAM boot path. Have the feeder ready when ACM appears. This
   command starts the destructive transfer:

   ```sh
   python3 "$I" feed --media "$MEDIA" --installer "$WORK/stage" \
     --erase-userdata --acm "$ACM"
   ```

   Check the [feeder result](#read-the-feeder-result) for `userdata`.
   Stop on a nonzero exit. Confirm poweroff before the trial. This
   operation replaces the state image extent from byte zero, leaving stock
   `boot` unchanged. The remaining partition tail is untouched, so this
   does not securely erase old data. No filesystem was mounted by the installer.

2. **Trial the paired system.** Return directly to the loader and temporarily
   launch `$MEDIA/boot.img`. No root feeder is involved. Check for the
   expected systemd session, writable home, `/var` and storage space. First
   boot creates the fs-verity tree, so the earlier raw state digest will no
   longer match. Check saved data after a second temporary launch. If the
   trial fails, investigate while the stock boot image is still present.

3. **Install normal boot only if wanted after the trial.** Prepare another
   temporary installer using the same original pair:

   ```sh
   python3 "$I" prepare "${inputs[@]}" --replace-boot --installer "$WORK/final"
   ```

   Temporarily launch `$WORK/final/boot.img`, then use its new ACM port:

   ```sh
   python3 "$I" feed --media "$MEDIA" --installer "$WORK/final" \
     --replace-boot --acm "$ACM"
   ```

   This replaces the normal Android kernel and ramdisk with `$MEDIA/boot.img`.
   The installer checks the ext4 UUID on `userdata`, receives the entire boot
   image in memory and verifies its chunks before writing. It does not
   reinstall state. Check the [feeder result](#read-the-feeder-result) for
   `boot`. Stop on a nonzero exit and confirm poweroff separately.
   Authenticated boot readback reports byte integrity only.
   Loader verification, placement and autonomous startup can still fail.
   Neither operation changes GPT, `recovery`, `dtbo`, `vbmeta` or firmware.
   Keep the boot plan digest from the success line or late cleanup
   diagnostic privately with the paired `$MEDIA/boot.img` and
   `$MEDIA/state.spec` for restoration. These files come from the pair,
   outside the temporary installer directory.

## Guarded boot updates

Use `boot_update.py` to replace a known installed guarded pair on the same
headset without selecting Android between writes. It takes the new canonical
`boot.img` of length `N` and appends bytes `[N:]` from the verified original
boot partition **only in a separate delivery file**. The ordinary `FRICOI02`
plan, authenticated transfer and readback then cover the complete partition.
The receiver still checks the live guarded state twice. It does not identify
the predecessor, check live companions during installation or authorize
recovery from an unknown or torn write. Keep the original records and
establish the current device and installed context separately.

Use the [host setup](#prepare-offline) and a fresh private `$WORK/update`.
Keep prior media, captures and kits unchanged. In a separate `$MEDIA`
directory assemble the [guarded repack](../full/STORAGE.md#guarded-state-opt-in)
(`boot.img`, `initramfs.gz`, `state.spec`) and a private copy of the
original fresh `state.ext4` for offline inspection. Use the same Frame
`$ROOT`. The host never delivers the state image. Supply the independently
retained guarded specification pin, the trusted new repack's canonical
`BOOT_SHA256`, and the [pre-install capture](RESTORE.md#preserve-the-source-and-installation-record)
with the original `installed.json` and `geometry.txt` pins. Do not derive
expected values from the copies being checked.

```bash
U=bringup/install/boot_update.py
update=(--images "$IMAGES" --capture-sha256 "$CAPTURE_SHA256" \
        --geometry-sha256 "$GEOMETRY_SHA256" --media "$MEDIA" \
        --state-spec-sha256 "$STATE_SPEC_SHA256" --root "$ROOT" \
        --boot-sha256 "$BOOT_SHA256" --installer "$WORK/update")
python3 -B "$U" prepare "${update[@]}" --bundle "$BUNDLE" --init "$INIT"
```

Protect the entire kit. Its `boot.img` is the temporary installer;
`boot.payload` is the full delivery file. Never flash either file. The
printed plan digest describes intended bytes. It cannot prove completion.
For a separately authorized update, start the feeder **before** launching
the temporary installer:

```bash
python3 -B "$U" feed "${update[@]}" --replace-boot --acm -
```

The feeder repeats inspection, rebuilds the payload and plan, and checks
the kit's payload, plan, key and embedded copies of the plan and key.
Wait for `Ready for boot update: enter the new ACM path`. Use the temporary
launch procedure above with `$WORK/update/boot.img`. Entering the new ACM
path authorizes the complete boot write. Keep files stable throughout.
Apply the [feeder result rules](#read-the-feeder-result), including ACK
and cleanup failures. Retain the authenticated result with the canonical
pair and record **`--stock-suffix`** for [both return commands](RESTORE.md#prepare-privately-and-return-boot).
No interim stock boot is needed. Power loss can still leave a partial boot.

### Select a published Frame generation or return to the original

Save a working internet connection on the current installation before
[preparing the first Frame file delivery](tests/FRAME-PACKAGE.md).
When you run `prepare --selection delivered`, the new generation is already published.
Later changes to the old generation, including Wi-Fi settings, won't copy
over automatically. Migrated profiles cannot guarantee connectivity. Steam
may need internet access before it can show Wi-Fi setup. If an online update
fails, restore connectivity before retrying.

Use the same `boot_update.py` inputs for `prepare` and `feed`. With either
explicit selection, supply the selected canonical media, root, boot SHA-256
and state specification SHA-256. Neither selection reads or sends `state.ext4`.
Keep the original capture and geometry pins. Supply `--original-receipt` from
the acknowledged original installation and `--original-mode canonical` or
`--original-mode stock-suffix` according to that installation's actual plan.
Without `--selection`, the fresh-image inspection above still applies.

* `--selection delivered`: include `measured-root.spec` with the selected
  media. Add `bringup/ufs` to the host import path and use the paired
  measurement host dependencies. Supply retained `--original-media`,
  `--original-root`, `--original-spec-sha256`, `--original-root-sha256` and
  `--placement` (six `disk:LUN` arguments in geometry order). Supply the
  approved `--provenance-sha256`, `--root-bytes`, whole-file `--root-sha256`
  and kernel fs-verity `--root-verity`. Use `--published-plan-sha256` from
  the authenticated Frame file delivery. Use `--confirmed-publication` only
  after separately confirming publication of both the file and its writable
  generation. The sender's verified receipt from the trusted maintenance
  receiver for that exact reviewed plan establishes that both commits and
  [cold readback](tests/FRAME-WIRE.md#receiving-into-guarded-state) succeeded.
  Rebuilding the plan checks its binding. Neither the calculated digest,
  a claim marker nor a visible file proves publication. If readback is
  unconfirmed, stop and reconcile the attempt.
  See [sender outcomes](tests/FRAME-SENDER.md#deferred-maintenance-feed)
  for ACK and cleanup failures. File delivery does not activate the root.
  The file receiver checks the predecessor at `/state/frame.btrfs`.
  A measured selection supports paired recovery but cannot serve as the
  predecessor for another file delivery.
* `--selection original`: use the retained original canonical media and root
  as the selected inputs. Omit all delivered-only options. This switches
  back to the original writable directories without copying newer changes.

Establish the live predecessor, companions and selected files independently
before each switch. Stop on unknown outcomes. Retain each new authenticated
**boot** result after readback and ACK, with its canonical inputs (including
the measured sidecar when present). Use `--stock-suffix` and a fresh observation
for [paired measurement and return](tests/PAIRED-SUFFIX.md). Preserve Linux
separately before returning Android userdata.

## Transfer and failure semantics

The plan fixes the canonical #429 geometry digest, operation, image length,
state UUID and ordered SHA-256 values for 4 MiB chunks. Zero chunks are
written as zeros without transmission. The device checks the board and
UFS host ancestry, inventory, partition role, extent, exclusivity and
device number. Disk letters can change: a changed inventory needs fresh
measurement and a new plan. Identical inventories on different units are
possible. This is not device attestation.

Host and guest authenticate both nonces and the plan digest with HMAC-SHA256.
The payload travels in cleartext. The sender cannot supply offsets or a
destination. The guest checks nonzero chunks before writing, syncs the
exclusive partition, invalidates its block cache, reads back **every**
chunk including zeros, rechecks geometry and authenticates the result.
This path uses no Fastboot large-file or sparse support.

Disconnect, timeouts, bad data and storage errors can leave a partial
installation. The gadget allows 25 seconds of input inactivity. No authenticated
receipt means the outcome is unknown, even if poweroff followed. Stop and
check the target before deciding whether a fresh temporary launch and a
complete repeat are necessary. Repeating state staging **erases later Linux
changes too**. A failed boot write may need independent loader recovery.
Power loss during a write is not atomic and there is no automatic rollback.

### Battery and blower protection

Before setting up USB, the installer checks the same Phoenix compatible
prefix as the UFS inventory and starts the [streamed root's battery
monitor](../full/src/battery.rs). It samples immediately, then independently
every five seconds through authentication, delivery, local zero writes,
sync, readback and the receipt exchange. It checks once more on exit.
A valid reading above 59.0 °C or 0% capacity requests immediate poweroff,
even while charging. Missing or invalid readings neither block installation
nor cancel a valid reading on the other channel. If the polling thread
cannot start, PID 1 powers off before USB setup. The kernel owns charging
and caches temperature.

For state, paired boot and boot-only return, the [RAM cooling worker](../power/ram/README.md)
looks for `ttyHS1` under `984000.serial` independently of USB and disk I/O.
It accepts late CPU/GPU registration. Missing or mismatched UARTs and cooling
thread startup failure leave cooling unavailable; recovery can still proceed.
No duty or airflow can be assumed. The upstream F1-only wake writes **panel
brightness 63**. A mean of at least 95.1 °C sustained for 120 seconds with
silence or stall at the warning requests the same immediate poweroff as a
battery emergency. On ordinary exit PID 1 stops and joins cooling without a
final duty command, then finishes the battery monitor and powers off.
The worker retains the [upstream Unlicense and Frico MIT attribution](../power/ram/README.md#licensing).

Emergency shutdown does not wait for a blocked transfer, flush or write
to finish. It can leave **torn userdata or boot**, including during boot
restoration. Checking a complete boot payload in RAM before writing does
not make the write atomic. Independent loader recovery may be necessary.
Without a verified receipt the result remains unknown, even if the write
finished. A valid receipt already received before shutdown still confirms
the completed readback; it does not confirm that the final acknowledgment
arrived or that the system will boot.

## Offline verification

Run `cargo +nightly nextest run --manifest-path bringup/install/Cargo.toml
--locked --offline` with Python available. The cross-language test connects
the production Rust session to the Python feeder over a socket. Separate
tests exercise stale geometry, wrong partitions, auth, interruption,
corruption and readback. The [isolated guest procedures](GUEST.md) cover
the feeder and ARM64 installer together over a raw serial link, and a
separate full-system startup using the installed partitions.
