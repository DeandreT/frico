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
chosen by the sender on the socket. The existing `FRICOI01` chunk table
and fresh session key authenticate delivery of the original bytes. They
do not authenticate the local evidence or grant permission to use it.
Keep all inputs private, stable and bound to the same operation.

## Receiver ordering

The engine checks the live inventory and placement, holds read-only boot
and companion descriptors, and compares their complete contents. It
checks the guarded ext4 identity and remeasures all eight MSR1 fields
before the session and again on the authenticated writable claim.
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
offline verifier and absolute Python import roots, plus a private `WORK`.
No guest kernel, firmware or device is used.

```bash
TMPDIR="$WORK" cargo +nightly nextest run --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --test return_order --run-ignored ignored-only -E 'test(=whole::first_return)'
```

The test runs authenticated staging and final boot installation, writes
a generated file through offline ext4 tools, then encodes an independent
closed-file baseline. It uses the six roles and scaled 69,017,600-byte
extent of the ARM64 comparison, with separate partition files and no GPT
or controller. It checks an interruption after one transmitted chunk and
one local zero chunk, readback faults, lost exclusion, reference drift,
lost reply and acknowledged completion. Each fault starts from its own
copy of the retained used bytes.

Production integration still needs trusted operation provisioning,
independent RAM entry, exclusive live claims across reopens, cache
invalidation on the real storage path, power and cooling supervision,
and compatible deadlines. In particular the initial scan precedes the
greeting and further full scans precede payload consumption. The normal
90-second greeting and 180-second writable waits are unqualified for
those scans. A regular-file sync and reopen cannot establish power-loss
durability. Restart after displacement, first-install loss, mixed boot and
post-return boot transition need separate handling. The saved images
exclude Android `metadata` and `persist`.
