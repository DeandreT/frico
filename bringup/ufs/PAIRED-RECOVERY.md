# Return saved userdata under installed paired boot

Use this path only for a completed, authenticated guarded installation
on the original standard Phoenix. **The userdata operation overwrites
the entire Linux volume, including saves.** [Preserve Linux content separately](BACKUP.md#preserve-installed-paired-linux-separately)
first. If original boot is still installed over a trial, see
[stock recovery](STOCK-RECOVERY.md) instead.

Each action uses a new RAM image, key and direct connection. No action
launches an image, starts the next action or selects Android. Only use a
separately authorized, supported temporary RAM launch with established
access to the same device. Stop if that route is unavailable. Never flash
the RAM image. Do not use normal boot, START, reset or a forced restart
as a recovery step. Android may reformat Linux or incomplete data.

## Inputs held independently

Use the [measurement environment](MEASURE.md#prepare-and-observe-a-paired-installation),
the same pinned kernel and DTB, trusted host tools including `frico-rs`,
stable private files and `umask 077`. Build with the measurement release
flags, replacing its feature and binary with
`--features paired-recovery --bin paired-recovery-init`. Retain its
independent `INIT_PIN`. Use the [RAM target](BACKUP-TARGET.md) board,
power, cooling and isolation requirements.

- Keep the original verified [five images](../install/RESTORE.md#verify-the-combined-backup-offline),
  geometry and both manifest pins. A Linux backup is separate. Its userdata
  manifest cannot attest the live boot. Never accept a new live export as
  authority for its own contents.
- Keep the exact last installed canonical `boot.img`, `initramfs.gz`,
  `state.spec`, specification pin and measured Frame root. `FINAL` comes
  from the authenticated **installation** result with host ACK. A locally
  computed plan digest, temporary observation boot, predecessor receipt or
  staging result cannot replace it. The tools can compare digests but
  cannot establish their provenance.
- Use `--stock-suffix` consistently for a [full-partition guarded update](../install/README.md#guarded-boot-updates)
  only. In either mode the expected live boot includes the exact original
  suffix beyond the canonical image. An older longer payload may leave
  incompatible padding. Never guess the mode or repair a discrepancy here.
- Use the independently known six LUN numbers in canonical disk order as
  twelve hex digits (`LINKS`). Placement and geometry cannot identify a
  handset. Maintain uninterrupted custody.

From the checkout root, use private absolute paths outside the checkout:

```bash
tool=bringup/ufs/paired_recovery.py
common=(--images "$IMAGES" --preserved "$PRESERVED" --geometry-sha256 "$GEOMETRY"
  --installed-sha256 "$INSTALLED" --manifest-sha256 "$MANIFEST"
  --media "$MEDIA" --frame "$FRAME" --spec-sha256 "$SPEC"
  --final-sha256 "$FINAL" --links "$LINKS" --init "$INIT" --init-sha256 "$INIT_PIN")
# For recorded full-partition delivery only: common+=(--stock-suffix)
```

## One operation per kit

Select one operation below. Use a **new**, absent `KIT` outside all inputs.
Keep the entire kit private; the image embeds its key. Record the printed
temporary image SHA-256 independently as `BOOT_PIN`. The authenticated
transport sends payloads in cleartext. Use only a trusted direct link.

```bash
python3 -B "$tool" "$OP" prepare "${common[@]}" "${extra[@]}" --kit "$KIT" --board "$BOARD"
```

After separate authorization for that operation, start its host action
before the temporary launch. It rebuilds the approval, checks the pinned
image and embedded archive and consumes the attempt before waiting for the
transition. Allow time for full host reads. Wait for `Waiting for dedicated
paired recovery transition` before the approved temporary launch of that
kit's `boot.img` on the selected port.

```bash
python3 -B "$tool" "$OP" feed "${common[@]}" "${extra[@]}" --kit "$KIT" \
  --boot-sha256 "$BOOT_PIN" --port "$PORT" "${authorization[@]}"
```

1. **`OP=userdata`**. First retain the protected paired [MSR1 observation](MEASURE.md)
   of the closed, known Linux state with the same installation mode. Set
   `extra=(--report "$REPORT" --report-sha256 "$REPORT_PIN" --cut "$CUT")`
   and `authorization=(--restore-original-userdata)`. Use the original
   observation cut. A layout label or guard cannot prove history. The
   receiver verifies all eight measurements on read-only and writable
   claims, the complete paired boot, companions and original tail. It
   verifies the exclusion page and surviving bytes, restores the body,
   checks it with the original page substituted and releases that page
   last. It syncs, invalidates, reopens and checks all 113,885,650,944
   bytes before the verified response. Paired boot remains installed.
2. **`OP=classify`**. Set `extra=()` and `authorization=()`. A fresh
   read-only scan checks full original userdata and companions. Only
   then can it report exact `Paired`, exact `Original` or `Unknown` boot.
   A failed check gives no classification. The authenticated result is
   bound to the scan challenge. Preserve it separately. Only `Paired`
   warrants considering the separate final action. `Original` needs no write.
3. **`OP=boot`**. Set `extra=()` and `authorization=(--restore-original-boot)`.
   The final receiver buffers and verifies the entire stock boot and
   independently repeats eligibility before a fresh commit exchange.
   It holds userdata and companions read-only, checks disk write counters
   and inventory across contact, writes only boot, syncs, invalidates,
   reopens and classifies the full set as `Original` before replying.
   A new read-only operation can confirm equality independently.

## Stop conditions

Preserve the authenticated result and host ACK status even if later cleanup
fails. A host ACK write cannot prove target receipt or shutdown. Without a
verified result, delivery is uncertain. Never reuse an attempt, automatically
retry, or infer completion from transfer progress. A separately authorized
read-only observation can establish equality, never replace a missing
receipt. Partial body writes, a surviving exclusion marker, torn pages,
changed tails or mixed boot bytes confer no resume or repair authority.
Preserve the evidence and stop on uncertainty.

RAM-only PID 1, checked exclusive descriptors, quiet checks and holder
checks protect the operation. Exclusive claims end at close; isolation must
span all reopens. Power loss, the 16-hour receiver watchdog or a disconnect
can interrupt writes. Verification excludes `metadata`, `persist` and
hardware-backed state. It cannot establish power-loss durability, Android
startup, decryption or application recovery.

## Generated check

Use the measurement import roots, private `TMPDIR`, `PAIRED_INIT` pointing
to the release binary and `FRICO_RS_BIN` pointing to the checkout's host
verifier. Select `test(=paired::paired_ram)` in the `measure_source`
nextest target with `--features measure-target --run-ignored all`. The
fixture packages the actual ELF with generated kernel and DT inputs. It
uses authenticated generated installation, closed ext4 edits, protected
measurement, independent kit reconstruction and native receiver sessions.
Files, private sockets and test hooks replace UFS, USB and RAM startup.
For six-LUN qualification, use the stock guest's block and isolation
checks with the same-media full-return sequence, passing each extracted
approval to `paired_recovery::Request` and comparing detached disks
between independent boots. The older guest alone does not test this adapter.
