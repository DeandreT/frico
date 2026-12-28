# First whole-userdata return from guarded use

`whole_return.prepare` and `Prepared.send` are the host endpoints.
`src/whole_return.rs` supplies `Return::session`. Only the native
`return_order` test links the receiver. The only `Target` implementation
uses generated regular files. There is no packaging command, physical
adapter, CLI or production installer dispatch. Never pass a return table to
an ordinary installer: its userdata operation stages Linux without these
recovery checks. [Boot-only return](../RESTORE.md) remains separate.

## Inputs and trust

The host verifies the [five saved images](../../ufs/BACKUP.md), both
manifests and geometry against independent pins. It reconstructs the
guarded `FRICOR02` context from the retained paired media, Frame root,
specification pin and digest recorded from the authenticated final boot
installation. That digest alone cannot prove installation. The boot
context covers original padding beyond the paired image.

Use an independently retained observation made during exclusive,
quiescent custody. The host consumes the exact 224-byte measurement plan
and 338-byte `MSR1` report. It compares the report pin, operation binding,
references, prefix, candidate cut, layout, original tail and expected
disk-to-LUN links. The label is never an input. A measurement cannot prove
use, sender provenance or unit identity. The links are in canonical disk
order; they need not be the identity permutation. The synthetic sixth-LUN
witness in the [ARM64 comparison](RETURN-READER.md) is absent from MSR1.

The receiver expects independently provisioned hashes of the approved
wire table, context and retained observation, the original whole digest,
the exact capacity and expected links. These are local inputs, never
chosen by the sender on the socket. `FRICOU01` uses the staging table
layout with a distinct magic and role zero. Ordinary plan parsing and
feeding reject it. Only the return receiver translates the checked table
for the shared chunk decoder. Staging and boot tables cannot enter return.
Keep all inputs private, stable and bound to the same operation.

## Contact during long reads

Both ends assemble `FRICOU01 || SHA256(table) || SHA256(boot context) ||
SHA256(plan and MSR1) || original SHA256 || six links || LE64(capacity)`.
The pinned measurement includes the five-pin binding and cut. The first
ordinary challenge exchange authenticates this fixed record before any
full scan. Subsequent exchanges append that first target nonce and one
of `claim`, `exclude`, `body`, `release` to the record, in order. Each
uses fresh host and target randomness and the existing hello/write tags.
Only the release exchange supplies the terminal verified tag, sent after
final readback. No intermediate exchange acknowledges persisted bytes.

The host may queue a greeting during each scan. It waits up to 7,200
seconds of silence for that phase's challenge and for final readback.
It sends no body until the exclusion readback passes. The receiver
rejects a phase taking 30 seconds or more from starting the exchange,
including receipt and verification of the first chunk for displacement.
The adapter must bound blocking I/O separately. Disconnect after a valid
response can still race its write. Missing receipt remains unknown.
Ordinary install and boot retain their original greeting, write and
receipt deadlines.

## Receiver ordering

The engine checks the live inventory and placement, holds read-only boot
and companion descriptors, and compares their complete contents. It
checks the guarded ext4 identity and remeasures all eight MSR1 fields
after initial contact and again on the authenticated writable claim.
Only userdata can be selected. A guarded header with a different body
does not suffice.

After writing the `X` exclusion page, the receiver syncs and reopens. It
requires the exact page and compares the whole surviving volume with the
used digest by substituting the former guard in memory. It then streams
from offset zero, generating zero chunks locally and withholding the
original reserved page. The reopened body must hash to the original
whole digest with that page substituted in memory and exclusion still on
disk. The engine rechecks the references and exclusion, writes the page
last, syncs and reopens again for whole-volume and context verification.
Only then can the authenticated session issue its verified reply.

The standard 113,885,650,944-byte extent needs 27,153 entries, including
a final 1,908,736-byte chunk. The host and engine retain the chunk table,
fixed evidence and bounded buffers, never the whole userdata image. The
generated test oracle may read its small files in full.

An error can leave partial data. A missing receipt means unknown delivery
even when a separate read finds complete equality. The protocol has no
midstream acknowledgment. The candidate cut describes observation ranges,
never an offset to resume from. A displaced header, incomplete exclusion
or mixed boot cannot start this first-return operation. No result here
selects stock boot, authorizes a boot write or establishes Android key
availability, filesystem health or startup.

## Generated native check

Use the [host prerequisites](RETURN-READER.md), including the paired
offline verifier and absolute Python import roots, plus a fresh private
`WORK`. Run from the repository root. Build the adapter in a disposable
copy of the #1071 UFS sources; its feature-independent example calls
`measurement::Request` with regular files and substitutes the quiet checks.
No guest kernel, firmware or device is used.

```bash
git archive e8e0f470 bringup/ufs bringup/power/ram | tar -x -C "$WORK"
cp bringup/install/tests/whole/observer.rs "$WORK/bringup/ufs/examples/return_observer.rs"
cargo +nightly build --locked --offline --release --example return_observer \
  --manifest-path "$WORK/bringup/ufs/Cargo.toml" --target-dir "$WORK/observer"
export RETURN_OBSERVER="$WORK/observer/release/examples/return_observer"
export PYTHONPATH="$PWD/bringup/install:$WORK/bringup/ufs:$PYTHONPATH"
TMPDIR="$WORK" cargo +nightly nextest run --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --test return_order --run-ignored ignored-only -E 'test(=whole::first_return)'
```

The test runs authenticated staging and final boot installation, writes
a generated file through offline ext4 tools, then checks the real protected
MSR1 exchange against a closed-file oracle. The generated request uses
the fixture's authenticated installation receipt. The six files include
a 64 MiB prefix followed by the full 69,017,600-byte tail (sixteen full
chunks and a partial chunk). There is no GPT or controller. It checks
contact loss at each transition, host expiry, a delayed valid response,
an interruption after one transmitted chunk and
one local zero chunk, readback faults, lost exclusion, reference drift,
lost reply and acknowledged completion. Each fault starts from its own
copy of the retained used bytes.

Production integration still needs trusted operation provisioning,
independent RAM entry, power and cooling supervision and measured timing.
A target must prevent other opens, writes, mounts and remapping throughout
all scans and descriptor changes. Per-open exclusivity ends at close;
the adapter needs continuous custody and must revalidate identity and
extent on every reopen. After sync it must invalidate the relevant cache
before close and ensure the new reader sees storage. Abort on any failure.
A regular-file sync and reopen cannot establish power-loss
durability. Restart after displacement, first-install loss, mixed boot and
post-return boot transition need separate handling. The
[same-media fixture](FINAL-BOOT.md#same-media-generated-check) exercises
a separately approved final boot session on the returned bytes. The saved images
exclude Android `metadata` and `persist`.
