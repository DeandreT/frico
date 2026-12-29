# Read-only Phoenix userdata measurements

`measure-init` is a separate RAM PID 1. It reads the unmounted volume once,
keeps the data local and sends a fixed-size report to a new private host
recipient. There is no installer, partition write, disk mount, reboot to
Android or dispatch to the backup exchange. This procedure does not boot
the image or grant permission to do so.

## Prepare and observe a paired installation

Use the [backup host prerequisites](BACKUP.md), a trusted direct connection
and the [RAM target](BACKUP-TARGET.md) kernel, cooling and battery requirements.
Run from the checkout root. Use absolute physical paths and stable private
storage outside the checkout. Keep the sealed backup kit separate. Never
reuse its directory, recipient or marker. The new key, reports and pins
are private and unencrypted at rest.

```bash
umask 077
export PYTHONPATH="$PWD/bringup/ufs:$PWD/bringup/install:$PWD/bringup/full:$PWD/bringup/root-status:$PWD/vm:$PWD/native/src:$PWD/system/src:$PWD/board:$PWD/target/src:$PWD/steamframe/src:$PWD/src:$PWD"
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml --target-dir "$WORK/target" \
  --locked --offline --release --features measure-target --bin measure-init \
  --target aarch64-unknown-linux-musl
```

Use independently retained lowercase SHA-256 pins. `IMAGES` is the
original `images/` directory, `MEDIA` the installed guarded pair's boot
media, `FRAME` its measured root. `FINAL` is the digest of the exact
acknowledged final boot installation plan. `SPEC` includes the final LF.
`MANIFEST` binds the saved userdata manifest; the saved volume itself is
only needed for offline comparison. `CUT` is an explicit byte offset, a
positive 4 MiB multiple strictly inside the guarded prefix. Use the same
offset and provenance for baseline and later observations.

```bash
common=(--images "$IMAGES" --geometry-sha256 "$GEOMETRY" --installed-sha256 "$INSTALLED"
  --manifest-sha256 "$MANIFEST" --media "$MEDIA" --frame "$FRAME"
  --spec-sha256 "$SPEC" --final-sha256 "$FINAL" --cut "$CUT")
attempt=(--root "$NEW" --init "$INIT" --init-sha256 "$INIT_PIN")
python3 -B bringup/ufs/measure.py prepare "${common[@]}" "${attempt[@]}" --board "$BOARD"
```

`NEW` must be absent. Preserve an independent pin of the approved
`$NEW/boot.img`. Before an independently authorized RAM transition, start:

```bash
python3 -B bringup/ufs/measure.py observe "${common[@]}" "${attempt[@]}" \
  --boot-sha256 "$BOOT_PIN" --port "$PORT"
```

Both actions check the original installed manifest and geometry and
reconstruct the guarded boot receipt from the pinned specification,
embedded pair and measured root. The expected live boot includes every
original padding byte beyond the paired image. Recovery, dtbo and vbmeta
must match the originals. A stock or mixed boot fails that comparison.
Observation checks the exact package and recipient before consuming its
own one-use marker. A disconnect before the protected `complete` leaves
that marker consumed without publishing an observation. Losing the final
dot after both records arrive still allows local publication. Retain
`$NEW/observation/measurement.bin` and its
independent digest together with the operation and custody records.

## Compare offline

```bash
python3 -B bringup/ufs/measure.py compare "${common[@]}" --preserved "$PRESERVED" \
  --report "$REPORT" --report-sha256 "$REPORT_PIN" \
  --prior "$BASELINE" --prior-sha256 "$BASELINE_PIN"
```

Omit both prior arguments for the first observation. Comparison reads the
saved original in bounded chunks and checks its exact manifest and geometry.
With a prior report, require the same context, candidate offset and observed
LUN mapping, plus guarded layout and original tail in that prior observation.

- `guarded layout and original tail` checks the ext4 magic, UUID, block size,
  low and high block counts, guard and full tail. It cannot prove use,
  filesystem health or unchanged contents of the mutable body.
- `candidate boundary bytes` requires original bytes up to the cut, the
  prior surviving body up to the reserved page, the exact 4096-byte `X`
  exclusion page and the original tail. It requires a displaced header.
  This is one byte pattern, independent of sender progress. It establishes
  neither interruption history nor a safe resume point.
- `original bytes` means whole userdata agreement while boot is still the
  padded installed boot. This result needs no delivery receipt.
- Other mixtures are unknown. Missing evidence and failed checks exit
  nonzero. No label proves physical identity, snapshot consistency,
  durability, decryption, Android startup or authority to write.

## Record and proof

The dedicated greeting is `FRICO_MEASURE_V1\n`. The 224-byte plan contains
a fresh 16-byte tag, four length/digest references in backup order, little-
endian u64 prefix and cut, and SHA-256 of the concatenated binary geometry,
installed, manifest, spec and final pins. The plan never carries userdata.
The RAM process repeats the quiet check, holds checked read-only descriptors
and remeasures the four references and inventory before emitting anything.
The silent scan and exchange share a 7200-second deadline. Only two protected
records follow: a 338-byte `MSR1` report and `complete`. The terminal dot
acknowledges delivery only. The stored file is the plan followed by the
report. The transport protects confidentiality for the recipient; custody
of the session and approved image remains essential for sender provenance.

The report includes plan and geometry digests, six LUN numbers in canonical
disk order, total bytes (little-endian u64), then SHA-256 of the whole
volume, guarded layout fields, superblock `[1024,2048)`, prefix, `[0,cut)`,
`[cut,prefix-4096)`, reserved page and `[prefix,total)`. The layout fields
follow `measurement.rs` in on-disk order of bytes within each field.

For the generated socket check, set `MEASURE_INIT` to the built ARM64 ELF
and `FRICO_RS_BIN` to the paired offline verifier. Use the absolute import
roots above and a private `TMPDIR`.

```bash
cargo +nightly nextest run --manifest-path bringup/ufs/Cargo.toml \
  --target-dir "$WORK/target" --locked --offline --features measure-target \
  --bin measure-init --test measure_source --run-ignored all
```

The peer uses generated boot inputs, closed regular files and the protected
record transport. The test substitutes regular-file opens and a synthetic
inventory for block and RAM environment checks. It runs the measurement
request and source rechecks, including damage to the last boot padding byte
after the first reference pass. It does not exercise a physical controller,
a real ACM port or a guest boot.

## Initial staging while stock boot remains selected

Use `stock_measure.py` for this separate read-only purpose. Follow the
same prerequisites, private storage, independent pins and one-use rules
above. Every action takes the complete [verified staging](../install/README.md#optional-verified-userdata-staging)
`check-stage` arguments, including the original five saved images,
prepared installer and guarded media. Here `--root` is the Frame file.
Allow time for full local verification **before** the dedicated transition.

- `prepare` also takes `--kit NEW --init INIT --init-sha256 INIT_PIN --board BOARD`.
  Use a new absolute directory separate from all inputs. Retain the approved
  temporary boot image pin independently.
- `observe` takes the same kit and init arguments, plus `--port PORT`
  and `--boot-sha256 BOOT_PIN` in place of `--board`. It waits for the
  measurement transition. It cannot launch the image. Only a protected
  report followed by protected completion publishes
  `NEW/observation/measurement.bin`, even if the acknowledgment is lost.
  Keep its SHA-256 separately and privately. Never reuse an attempted kit.
- `compare` adds only `--report FILE --report-sha256 REPORT_PIN`.
  `original bytes` and `fresh stage and original tail` each mean that
  exactly one candidate matched every reported range, including the guard
  location and final byte. `unknown` (neither) and `ambiguous` (both)
  exit nonzero. Unavailable or inconsistent evidence also exits nonzero.

The same MSR1 request carries the four complete original references,
including boot padding. Its last digest covers `FRICO_STOCK_STAGE_V1`
with a trailing LF, then the binary geometry, installed, manifest,
state specification, Frame and reconstructed stage plan SHA-256 digests
in order. The fixed 4 MiB split is only a measurement boundary. There
is no final boot receipt input. The generated `stock_interop` test above
uses a guarded ext4 image and requires the verified staging host tools.

Stock boot may start Android against incomplete userdata. These observations
do not establish safe entry, intervening activity, durability, delivery
history or permission to retry, repair, boot or write anything.

### Compare a separately retained full capture offline

Ordinary Linux use can change the guarded filesystem on each boot. The
second state can still have the original tail and stock boot while `compare`
reports `unknown`. The [interrupted return fixture](../install/tests/INTERRUPTED-STOCK.md)
already knows which closed source to expect. It cannot derive that source
from the bytes left on a headset.

`stock_measure.py compare-capture` checks agreement between two existing
records. Use the same arguments as `compare`, keeping `--preserved` and
`--manifest-sha256` pointed at the **original Android backup**. Add
`--capture` for the separate [full capture](BACKUP.md#results) `preserved/`
directory and `--capture-manifest-sha256` for its independently retained
manifest pin. Use the separately retained stock measurement and its pin
for `--report` and `--report-sha256`. Keep all inputs private and stable.
No port or recipient key is used.

The check verifies the later backup against the original geometry and
installed references, reads the captured userdata twice, compares all
eight MSR1 fields and checks the tail against the original. Even two
agreeing records fail if that tail changed. Success means byte agreement
only. It can also occur for an original, partial or unfamiliar image.
It does not check CAP1 placement against the measurement, establish device
identity, freshness or trial order, select a trusted checkpoint, or change
any return decision. Neither record establishes what is on the device now.

The separate [stock recovery operation](STOCK-RECOVERY.md) requires the
independently selected checkpoint and checks the live bytes again.

The [five images](BACKUP.md#what-the-five-images-cover) exclude Android
metadata and hardware-backed state. Restoring matching bytes alone would
not establish that Android can mount or decrypt them. The supported
[boot restoration](../install/RESTORE.md) does not restore userdata.
