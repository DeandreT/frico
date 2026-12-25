# Standard consumer PICO 4: temporary boot and return to stock

**Leave the headset as it is. There’s nothing to plug in or reset.** The known [one-time test](https://docs.overpressure.org/phoenix/docs/internals/kernel/#a-one-shot-test-boot) overwrites the headset’s rescue software. Even if your headset is unlocked, that doesn’t guarantee it can run a test just from memory.

If you already have a private copy of this headset’s original rescue software, or original service instructions for restoring it when the headset won’t start, just note where it is for yourself. You don’t need to find a guide, collect anything, or send files.

## Where to stop

For the retail PICO 4 (`A8110`, `Phoenix_ovs`, PICO OS `5.13.8`), Frico has no verified start from memory through the unchanged stock bootloader and no verified way back to the same stock system after such a test hangs. **Stop here with the headset unchanged.** If the stock system won’t start and your data matters, leave it alone; a factory reset wipes user data.

## What comes next, in order

1. **Verify the way in and out.** Frico maintainers need evidence that the stock bootloader can start the test from memory without writing anything, and that there is a supported way back to stock even if the test hangs.
2. **Qualify the test itself.** Frico checks where the real headset puts the test in memory, how it reads the real battery safely, how to tell the test ran, and how it stops. A virtual machine cannot verify those things on the headset.
3. **Boot temporarily, then check stock.** Only when both checks above are satisfied, within the owner-authorized scope, can a temporary physical test go ahead. Verify afterwards in stock software that the same build starts and the previously chosen files and app saves open. Stop if any check is unavailable or disagrees.
4. **Consider installation separately, and only after temporary boot and return are verified.** Any write requires a verified independent backup and an authorized restore that works even if the stock system and its rescue software cannot start. The one-time test that writes `recovery` would replace the rescue software and therefore needs that backup and restore too. A successful start of the normal home screen would not show that the rescue software was restored.

## Optional technical checks

### Check only saved files, offline

Keep originals untouched. Make any working copies on private host storage outside the repository; copy, never move or overwrite. Use neutral names and owner-only files and directories. For each partition role and exact slot, keep its source, applicable edition, region and build, exact length, and independently recorded SHA-256. A capture-time sum can detect later changes; identical copies alone do not authenticate the source or verify restore.

Set `REFERENCE` and `COPY` to the exact paths of two already-selected local files for the same role and slot. Stop if the comparison fails or the reported length or SHA-256 differs from the independent record. Keep the output private.

```sh
REFERENCE=/absolute/path/to/reference
COPY=/absolute/path/to/copy
cmp -s -- "$REFERENCE" "$COPY" &&
  stat -c '%s' -- "$COPY" &&
  sha256sum < "$COPY"
```

If you already have a saved, sanitized Frico report, replace the paths below with your trusted, already-built executable, your saved `frico.probe.v1` JSON, and (if you have recovery references) your private [v2 recovery manifest](pico4-recovery-evidence.md#requested-partition-scope-v2). Declare the exact roles and slots in `requested_partition_roles`. An unsuffixed role is distinct from either slot. Leave unavailable copies out of `files` so their roles show as missing. Without a manifest, leave off `--recovery-manifest "$MANIFEST"` to check the saved report alone.

```sh
FRICO_RS=/absolute/path/to/frico-rs
PROBE=/absolute/path/to/probe.sanitized.json
MANIFEST=/absolute/path/to/recovery.json
"$FRICO_RS" --format json device assess "$PROBE" --recovery-manifest "$MANIFEST"
```

The command reads local files only. As a synthetic dry run, request `recovery` and `boot` and list only a fictitious `recovery` file using the example bytes and digest in the [manifest guide](pico4-recovery-evidence.md#requested-partition-scope-v2). Expect `matched_partition_roles: ["recovery"]`, `missing_partition_roles: ["boot"]`, and `scope_complete: false`. A listed file that is invalid or mismatches fails the check. A missing role blocks restore qualification. Even `scope_complete: true` only shows the declared bytes match the supplied records. `observed_boot_state` describes the saved report, and `ram_boot_ready` and `device_installation_allowed` stay false. Keep the inputs and output local.

An `abl`/`devinfo` pair supplies references for those two roles only. Even with matching sums, it cannot replace missing `boot`, `recovery`, `dtbo`, or `vbmeta` bytes or restore `super`, app saves, or protected data. A GPT listing describes layout and may contain identifiers; keep it private. OTA component digests identify package contents. They cannot prove a full per-device partition readback or that the package can restore stock. If sizes differ, keep the OTA component as a package reference only. Never trim or pad either file to force a match.

### Qualify boot and return on the exact build

- **Stock bootloader:** Require authoritative evidence for the exact consumer edition, region and build that the unchanged stock bootloader accepts an authorized one-time start from RAM without changing storage or boot settings. Require a documented return to stock on normal exit and on a hang, independent of the diagnostic running. Overpressure's [PICO 4 boot notes](https://docs.overpressure.org/phoenix/docs/internals/recovery/#booting) do not demonstrate this stock route.
- **Frico payload:** Check the [image and handoff evidence](../bringup/image/README.md#compare-separately-supplied-handoff-ranges) offline. Require trustworthy evidence of the actual placement of the kernel, initial RAM filesystem and final device tree, including RAM reservations, and that the payload leaves storage untouched. Require passive readings of real pack temperature and remaining charge, a bounded run with a qualified power-off and hang plan, and an identifiable signal from that diagnostic's init on an approved output. A logo or USB enumeration alone cannot show init ran. The [physical profile](../bringup/README.md#ram-only-diagnostic) is designed to stop before USB without the battery readings. QEMU exercises the payload in a guest; it cannot verify actual placement, power-off, or stock return.
- **Independent return check:** Before any future run, record the exact stock build and select known local files and app saves to check privately. After return, confirm in stock software that the same build starts normally and the selected data is readable. This verifies usability of what was checked independently of the diagnostic's output. Evidence that the test made no writes comes from qualifying both the loader and payload.

### Require independent restore before writes

Record the exact partition roles and slots the operation would change. Stop if the scope, side effects, or suitable stock material are uncertain. For a no-loss operation, keep `super`, user data and related metadata, and device-specific calibration outside the write set. Require a verified independent backup for every affected role and slot, authenticated, lawfully supplied stock material for the exact edition, region and applicable build, and a documented, authorized restore that remains usable if both stock OS and `recovery` cannot start. Keep [shared-file copies and app-save verification](pico4-backup.md) separate. Do not use the first write to test recovery.

[Android app backup](https://developer.android.com/identity/data/backup) and shared-file copies do not export stock partitions. The [AOSP fetch specification](https://source.android.com/docs/core/architecture/bootloader/fastbootd#fastbootd-changes) describes `vendor_boot` on unlocked, debuggable builds. Frico has no verified PICO-documented `recovery` export for this retail build. PICO's [system upgrade](https://www.picoxr.com/global/support/faq/system-upgrade) uses working stock software; its [factory reset](https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings) wipes user data. Neither is an independent stock restore.

If an independent restore is qualified later, compare each restored role's readback length and SHA-256 against the trusted baseline for the same role, slot, and byte format. Verify stock startup, availability of stock recovery, and the data checks above. A tool's success message is not readback. Stop if evidence is missing or differs, and keep it private. Installation remains subject to its own verification and owner authorization.
