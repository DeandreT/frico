# Standard consumer PICO 4: stock restore runbook

Frico checks local evidence. It has no verified, data-preserving method for reinstalling the full stock OS on a standard consumer PICO 4. An authorized way to start a diagnostic and an independently verified way to restore stock are two separate requirements. An already-unlocked bootloader satisfies neither.

## Start from the headset's current condition

- **Stock PICO OS still boots.** Keep it bootable. Protect shared files and verify an export or sync for each important app save; see [data preservation](pico4-backup.md). If the goal is ordinary maintenance, use the matching consumer model and region on [PICO OS](https://www.picoxr.com/global/software/pico-os) and follow PICO's [system-upgrade guidance](https://www.picoxr.com/global/support/faq/system-upgrade). Its online and offline flows use working stock software to install a newer version. An update is not a rollback or a way to preserve `super` byte-for-byte.
- **Only stock recovery is reachable.** If local data must survive, stop. PICO's [factory-reset guidance](https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings) wipes user data; it does not reinstall stock partition images or downgrade the OS. If data loss is acceptable and a reset is what you intend, use the vendor's documented reset as a reset only.
- **No trusted stock recovery is reachable.** Stop with the device and evidence unchanged. The published consumer upgrade and reset instructions do not establish an independent restore route in this condition. Do not substitute an unsupported unlock, a security bypass, or an unverified flashing procedure.

## Preserve and check only the exact references needed

1. **Define the proposed write set first.** Record the exact partition roles and slots the operation would change. For a data-preserving diagnostic, `super`, user-data and related metadata, and device-specific calibration must stay outside the write set. Stop if the write set, slot, or side effects cannot be established. Keep shared-file backups and app-save verification separate from stock partition evidence.
2. **Keep originals and independent records.** Make separate private copies on host storage outside the repository; copy, never move or overwrite. Use neutral names and owner-only files and directories. For each role, retain its source and applicability, exact length, and independently recorded SHA-256. Capture-time sums can detect later changes. Identical copies only show that the copies agree. Neither authenticates the source nor verifies a later restore. GPT labels describe layout and can contain identifiers. They are not saved partition bytes; keep the raw listing private.
3. **Compare privately, offline.** `REFERENCE` and `COPY` below are two already-selected local files. A failed comparison is a stop. Keep the outputs local and compare the length and sum against the independent record.

   ```sh
   cmp -s -- "$REFERENCE" "$COPY" &&
     stat -c '%s' -- "$COPY" &&
     sha256sum < "$COPY"
   ```

   List the exact roles in `requested_partition_roles` using a [v2 recovery manifest](pico4-recovery-evidence.md#requested-partition-scope-v2). An unsuffixed role is distinct from either slot; omit unavailable copies so they report as missing. `PROBE` is an existing sanitized local report, and `MANIFEST` is the private v2 manifest.

   ```sh
   frico-rs --format json device assess "$PROBE" --recovery-manifest "$MANIFEST"
   ```

   As a synthetic dry run, request `recovery` and `boot` and list only a fictitious `recovery` file using the example bytes and digest in the [manifest guide](pico4-recovery-evidence.md#requested-partition-scope-v2). The report should match `recovery`, list `boot` as missing, and return `scope_complete: false`. A complete scope means only that the declared reference bytes match. A listed file that is invalid or mismatches must fail; a successful assessment grants no authorization.

An `abl`/`devinfo` pair supplies references for those two roles only. Even with matching sums, it cannot replace missing `boot`, `recovery`, `dtbo`, or `vbmeta` bytes or restore `super`, app saves, or protected data. Matching OTA component digests can identify package contents; they do not establish a full per-device partition readback or prove that the package is accepted as a restore. If an OTA component's length differs from the captured partition, keep it as a package reference only. Do not trim or pad either file to force a match.

## Require an independent restore before any diagnostic write

Proceed past the evidence check only if you have a documented, authorized restore method and lawfully supplied stock material for the exact model, region, and applicable build. The method must remain available if the partition you intend to change becomes unusable. It must cover every affected role and slot and explicitly preserve `super` and user data for a no-loss operation. Stop if the route, suitable stock material, or independent readback evidence is missing. Do not treat the first diagnostic write as the test of recovery.

If a separately verified restore method is used, check its results independently: compare each restored role's readback length and SHA-256 against the trusted baseline for the same role, slot, and byte representation; confirm the expected stock build starts, the recovery route remains available, and preserved user data is still readable. A tool's success message or a factory reset is not readback. If any check is unavailable or disagrees, stop and retain the evidence privately.
