# Restore the installed Android boot partition after Frico

If original boot is still installed over a used guarded trial, see the
separate [stock userdata operation](../ufs/STOCK-RECOVERY.md). It cannot
return userdata under an installed Linux boot.

To return the saved Android userdata under installed paired boot, see
[paired RAM recovery](../ufs/PAIRED-RECOVERY.md) **before any boot write**.
Its separate final operation requires complete original userdata.

This procedure covers one completed [paired installation](README.md) on
the same standard PICO 4. It returns the whole unsuffixed `boot` partition
to its captured bytes, including padding. It leaves Linux `userdata` in
place. **Android data erased during staging stays lost.** Save Linux files
elsewhere before attempting Android startup. Android may refuse the volume
or reformat it. A factory reset can destroy the Linux system and saves.

The [physical diagnostic trial](../../docs/pico4-stock-restore.md#flashed-diagnostic-and-android-return)
returned to Android using a matching signed OTA boot image. The engineering
bootloader remained installed. That trial had no independent capture of the
original boot bytes and did not exercise this paired restore procedure.

## Preserve the source and installation record

1. While the original stock build is still installed, obtain a complete
   [installed capture](../ufs/README.md) through a trusted temporary launch.
   Keep `images/` intact on private storage. Record the headset, build,
   edition, region and capture provenance privately. At capture time run
   `sha256sum < "$IMAGES/installed.json"` and retain the hex digest
   independently as `CAPTURE_SHA256`. Use the absolute `images/` path.
   An inventory, OTA, extracted kernel, recovery checklist, another unit's
   files or a later capture of Frico boot cannot substitute for this source.
2. Keep the original paired `boot.img` and `state.spec` under `$MEDIA`.
   Record the hex digest printed by the authenticated **final install**
   after `Verified on target: boot` as `BOOT_RECEIPT`. Keep these records
   together privately. The digest identifies the plan; it cannot prove
   completion by itself. Do not reconstruct missing records from suspect
   inputs. No old installer key or export decryption key is needed.
3. Use this route only if the existing unlocked loader can still temporarily
   boot the dedicated image, and Phoenix UFS and ACM work. Establish the
   temporary route before installing. If the loader refuses, the device
   disappears or the original context is uncertain, stop. The [engineering
   loader RAM trial](../../docs/pico4-stock-restore.md#ram-startup-and-interrupted-root-transfer)
   used a different image and did not test the restore installer.

## Verify the combined backup offline

This check verifies the [four installed images](../ufs/README.md) and
the [full raw `userdata` backup](../ufs/BACKUP.md#what-the-five-images-cover).
It excludes the separate `metadata` and `persist` partitions. Keep both
owner-only directories unchanged.

From the checkout root, use the [capture host environment](../ufs/README.md#prepare-on-the-trusted-host)
and the original `images/` and `preserved/` paths. Retrieve the three
lowercase SHA-256 digests from independent records: the original
`installed.json` and `geometry.txt` pins approved before backup, and the
`manifest.json` pin retained when preservation succeeded. If any pin is
missing, stop. Never derive an expected pin from the copy under inspection.

```bash
python3 -B bringup/ufs/verify_backup.py \
  --images "$IMAGES" --preserved "$PRESERVED" \
  --installed-sha256 "$CAPTURE_SHA256" --geometry-sha256 "$GEOMETRY_SHA256" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

Wait for exit zero and the verification message. The command compares both
exact geometry files and checks both manifest encodings against every byte
of `boot`, `recovery`, `dtbo`, `vbmeta` and `userdata`, including boot
padding and all 113,885,650,944 userdata bytes. On failure or interruption,
preserve both copies and investigate before relying on them.

No key, CAP1 observation or board/storage comparison is needed. Success
establishes file contents only. It cannot establish device identity, common
session, delivery receipt, Android readability or restorability. It does
not replace `BOOT_RECEIPT`. The procedure below restores **boot only**;
it never writes the saved userdata image.

## Prepare privately and return boot

For `FRICO_STATE_V2`, also retain the paired `initramfs.gz`, original Frame
root image and independent specification pin. Add `--root "$ROOT"` and
`--state-spec-sha256 "$STATE_SPEC_SHA256"` to `return_args` below for both
commands. The host checks the measured root, embedded root description,
installed init capability and exact external and embedded specification.
It reconstructs the `FRICOI02` final boot plan against the original geometry
and compares its digest with the independently recorded successful boot
installation. A different repack needs its own completed installation record.

For an installation made with [boot_update.py](README.md#guarded-boot-updates),
add **`--stock-suffix`** to `return_args` for both `prepare` and `feed`.
Use the canonical repack as `$MEDIA`, never the temporary installer or
`boot.payload`. The host verifies the canonical image and reconstructs the
full installation plan from that image and the original capture's suffix.
Supply the authenticated result from this update. A predecessor result or
the digest of a shorter plan cannot substitute. Omit the flag for ordinary
final installs. If the image fills boot exactly, the two plans coincide.
The flag never relaxes the target's whole-partition comparison or repairs
residue from an earlier short write.

`FRICOR02` appends the exact specification after the four full context
digests. The target checks live partition identities and sizes, ext4 UUID
and extent, all 4096 guard bytes, paired boot with stock tail and all three
companions. It repeats admission after buffering and verifying the entire
original boot, before committing any boot byte. Missing, partial or mixed
context stops the operation. Never retry a mixed boot automatically.
Return leaves userdata and the guard untouched.

Use the [host setup and current production init](README.md#prepare-offline)
with a fresh output directory. Keep the input files unchanged. `prepare`
checks the exact exporter metadata, lengths, hashes, geometry and paired
install plan. It packages only the restore plan and fresh session key with
the installer. Protect the output like a credential.

```bash
R=bringup/install/restore.py
return_args=(--images "$IMAGES" --capture-sha256 "$CAPTURE_SHA256" \
  --media "$MEDIA" --boot-receipt "$BOOT_RECEIPT" --installer "$WORK/return")
python3 "$R" prepare "${return_args[@]}" --bundle "$BUNDLE" --init "$INIT"
```

After private preparation, keep the inputs unchanged. Guarded `feed` reads
the whole Frame root twice. Finish that work **before** launching the
temporary receiver: its first read allows only 25 seconds.

1. Start the feeder in the preparation shell:

   ```bash
   python3 "$R" feed "${return_args[@]}" --acm -
   ```

2. Wait for `Ready for boot return: enter the new ACM path` on stdout.
   If preflight fails, stop. Leave the feeder running.
3. In another shell, temporarily launch the receiver on the selected
   bootloader endpoint with `fastboot -s "$TARGET" boot "$WORK/return/boot.img"`.
   Never flash the installer.
4. On a trusted direct link, identify its new ACM endpoint. **Supplying
   this path authorizes replacing boot.** Enter the path alone on one line
   in the feeder shell, or send that line to its stdin from automation.
   End the line with LF or CRLF. A blank line or EOF before the newline
   stops the feeder without opening the port. The payload travels in cleartext.

The existing direct form remains available when the selected path is
known and preflight fits the receiver window:

```bash
python3 "$R" feed "${return_args[@]}" --acm "$ACM"
```

The receiver checks the exact inventory, unique roles, whole boot length
and paired ext4 UUID. It compares current boot against the paired image
plus the original untouched tail, and reads all of `recovery`, `dtbo` and
`vbmeta` against their original hashes. These checks cannot identify a
particular unit or attest firmware, `super` or the truth of host records.
Changed geometry, later boot replacements or a partial installation need
separate investigation. Do not edit a plan to force a match.

The installer buffers and verifies every chunk before writing boot. It
syncs, drops cached pages and rereads the full partition before issuing
the authenticated `Verified on target: boot` result. Wait for poweroff.
Power loss during writing can leave boot unusable. Without a receipt the
outcome is unknown; use an independent read-only capture in a fresh location
if available. A repeat after success should fail the current-boot check.
Retire the temporary installer and key. Check Android startup, build and
recovery separately; readback alone establishes none of them.

## Why boot return cannot compose with a data restore

The paired UUID identifies the staged Linux header. It does not verify the
rest of the volume. Returning boot first can therefore succeed while data
is incomplete. An interruption would leave stock boot selected against
that volume. Replacing the header first removes the identity this boot
return requires, even if every original data byte was recovered. Neither
order provides a supported combined return.

The dedicated RAM path uses the [first-return engine](tests/WHOLE-RETURN.md)
and a separate [final transition](tests/FINAL-BOOT.md). Neither changes
the eligibility of this boot-only command.

The [regular-file test](tests/return_order.rs) exercises the host planner,
receipt exchange and receiver checks with generated bytes. Only the test
simulates a userdata return. A prefix comparison cannot detect a changed
tail; the test also compares the whole volume to its pre-install contents.
It does not test device access, a real filesystem or power loss.

The [restart simulation](tests/restart/mod.rs) gives two generated targets
identical contents, layout and Linux UUID. Both pass the paired preflight.
Before staging, a separate simulated observer compares the four original
extents with `images/installed.json` and records the full userdata result
in the `preserved/manifest.json` format. It binds both manifests, geometry
and all five lengths and digests to one fresh session. A separate in-memory
key lets the fixture compare invented board and storage labels without
recording them. Entry and restart check the independent record, even after
the Linux header is gone. Identical manifests are interchangeable. Neither
the session tag nor the stream proves origin or identifies the earlier
capture's device. The test assumes trusted observation, stable labels,
independent custody and a separate recovery environment.

## Disposable guest check

Use the [serial guest build](GUEST.md#serial-session-with-a-small-disk)
and the normal packaging prerequisites, then run:

```bash
python3 -B bringup/install/restore_guest.py --work "$WORK" --bundle "$BUNDLE" \
  --kernel "$WORK/wire-Image" \
  --init "$WORK/wire-target/aarch64-unknown-linux-musl/release/phoenix-install"
```

The fixture creates a private GPT disk, synthetic capture and small byte
patterns with a simulated state superblock. It runs both installer stages
and the return over PL011, checks rejection of mismatches, and compares
the entire disk after poweroff. It cannot boot Android or test physical
USB, UFS, the retail loader or recovery.
